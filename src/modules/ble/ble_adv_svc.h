#pragma once
// Raw BLE advertisement service-UUID matching.
//
// Why this exists: the e79ce4c rebase onto arduino-esp32 3.x / ESP-IDF 5.x changed the
// Bluedroid stack so BLEAdvertisedDevice no longer reliably populates m_serviceUUIDs from the
// raw advertisement. As a result haveServiceUUID() / isAdvertisingService() / getServiceUUID()
// return empty/false for UUIDs that the 2.x core (V1) matched. Manufacturer data (AD 0xFF) and
// service data (AD 0x16) still parse, which is why attack/beacon detection kept working while
// pure service-UUID detection (Flipper, Chameleon, bitchat peers, some LED bulbs) silently
// stopped. These helpers walk the raw payload (getPayload/getPayloadLength) directly.
//
// AD structure: [len][type][data...]. 16-bit service UUID lists are AD type 0x02 (incomplete)
// / 0x03 (complete), little-endian; 128-bit lists are 0x06 / 0x07, little-endian (16 bytes).
#include <Arduino.h>

namespace evil {
namespace bleadv {

// Match a 16-bit service UUID: in the 16-bit lists, and in 128-bit lists as its Bluetooth SIG
// base expansion (0000xxxx-0000-1000-8000-00805f9b34fb).
inline bool hasService16(const uint8_t* p, size_t len, uint16_t want) {
  if (!p) return false;
  static const uint8_t base[16] = {0xfb,0x34,0x9b,0x5f,0x80,0x00,0x00,0x80,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00};
  size_t i = 0;
  while (i + 1 < len) {
    uint8_t adlen = p[i];
    if (adlen == 0 || i + 1 + adlen > len) break;
    uint8_t adtype = p[i + 1];
    size_t ds = i + 2, de = i + 1 + (size_t)adlen;
    if (adtype == 0x02 || adtype == 0x03) {
      for (size_t j = ds; j + 1 < de; j += 2)
        if ((uint16_t)(p[j] | (p[j + 1] << 8)) == want) return true;
    } else if (adtype == 0x06 || adtype == 0x07) {
      for (size_t j = ds; j + 16 <= de; j += 16) {
        bool ok = true;
        for (int k = 0; k < 16 && ok; k++) {
          uint8_t exp = (k == 12) ? (uint8_t)(want & 0xFF) : (k == 13) ? (uint8_t)(want >> 8) : base[k];
          if (p[j + k] != exp) ok = false;
        }
        if (ok) return true;
      }
    }
    i += 1 + adlen;
  }
  return false;
}

// Parse a canonical 128-bit UUID string ("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", case-
// insensitive, dashes optional) into 16 big-endian bytes. Returns false on malformed input.
inline bool parseUuid128BE(const char* s, uint8_t out[16]) {
  int n = 0;
  auto hexval = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  int hi = -1;
  for (const char* c = s; *c; ++c) {
    if (*c == '-') continue;
    int v = hexval(*c);
    if (v < 0) return false;
    if (hi < 0) hi = v;
    else { if (n >= 16) return false; out[n++] = (uint8_t)((hi << 4) | v); hi = -1; }
  }
  return n == 16 && hi < 0;
}

// Match a 128-bit service UUID (given canonical string) in the 128-bit lists. The payload
// stores 128-bit UUIDs little-endian, so we compare against the reversed big-endian bytes.
inline bool hasService128(const uint8_t* p, size_t len, const char* uuidStr) {
  if (!p) return false;
  uint8_t be[16];
  if (!parseUuid128BE(uuidStr, be)) return false;
  size_t i = 0;
  while (i + 1 < len) {
    uint8_t adlen = p[i];
    if (adlen == 0 || i + 1 + adlen > len) break;
    uint8_t adtype = p[i + 1];
    size_t ds = i + 2, de = i + 1 + (size_t)adlen;
    if (adtype == 0x06 || adtype == 0x07) {
      for (size_t j = ds; j + 16 <= de; j += 16) {
        bool ok = true;
        for (int k = 0; k < 16 && ok; k++) if (p[j + k] != be[15 - k]) ok = false;   // payload LE vs BE
        if (ok) return true;
      }
    } else if (adtype == 0x21) {
      // AD type 0x21 = Service Data - 128-bit UUID: the first 16 bytes of the data are the
      // UUID (little-endian), the rest is the service's own data. BitChat (#110) advertises
      // its service THIS way, not as a 0x06/0x07 UUID list, which is why peer detection found
      // 0 peers although the phone was advertising (confirmed by a raw-ADV dump).
      if (ds + 16 <= de) {
        bool ok = true;
        for (int k = 0; k < 16 && ok; k++) if (p[ds + k] != be[15 - k]) ok = false;   // payload LE vs BE
        if (ok) return true;
      }
    }
    i += 1 + adlen;
  }
  return false;
}

}  // namespace bleadv
}  // namespace evil
