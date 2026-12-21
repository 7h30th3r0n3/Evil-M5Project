#pragma once

// EVIL_NIMBLE_GATED: this module uses NimBLE-host-only APIs (ble_store / ble_gap /
// ble_svc / BLE_OWN_ADDR_RANDOM ...). The m5stack core runs BLE on NimBLE for the
// S3 family (Cardputer) but on Bluedroid for the classic ESP32 (Core2), where those
// symbols do not exist. On a Bluedroid build the whole module is replaced by an inert
// stub so the firmware links; porting it to the Bluedroid GAP/security API is future
// work. Additive, same idea as the USB-OTG gating in src/core/usb_ncm.cpp.
//
// Tab5 (ESP32-P4): host NimBLE is also absent (BLE runs on the ESP32-C6 via C6BLE).
// The module compiles under the BOARD_TAB5 branch too, but the full NimBLE-host
// transport below (bonded/encrypted GATT central + ChameleonUltra NUS protocol) is
// NOT ported to C6BLE; on Tab5 the module reports "not supported" (see the BOARD_TAB5
// branch near the end of the file). Wiring it is a follow-up (C6BLE has a full GATT
// client - connect/discover/write/subscribe/secure - that could carry the transport).
#if (defined(__has_include) && __has_include(<host/ble_store.h>)) || defined(BOARD_TAB5)
// Chameleon - ChameleonUltra BLE client, faithful port of V1 src/chameleon_ble.h
// + chameleonMenu(). The ChameleonUltra command protocol (LRC framing, cmd/parse,
// the reader/slot/emulate/transfer ops) is copied byte-for-byte. The BLE transport
// uses the 3.x core BLE lib, which on the m5stack 3.3.10 core runs on the NimBLE host
// (stale-bond removal uses the NimBLE ble_store_util_delete_peer, not Bluedroid GAP).
// The UI is drawn through the Display facade. The radio arbiter owns the BLE host, so
// this never calls BLEDevice::init/deinit (acquire(BLE) brought it up).
//
// Protocol (RfidResearchGroup/ChameleonUltra chameleon_com.py):
//   frame = 11 | LRC1 | CMD(2 BE) | STATUS(2 BE) | LEN(2 BE) | LRC2 | DATA | LRC3
//   LRC(range) = (0x100 - (sum(range) & 0xFF)) & 0xFF
#include <Arduino.h>
#include <vector>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"   // Tab5: BLE runs on the ESP32-C6 (NimBLE host absent)
#else
#include "ble_adv_svc.h"   // raw-ADV service-UUID match (arduino-esp32 3.x fix)
#include <BLEDevice.h>
#include <BLEClient.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>
#include <BLESecurity.h>
#include <host/ble_store.h>    // ble_store_util_delete_peer (NimBLE host): drop a stale bond
extern "C" int ble_gap_conn_cancel(void);   // #91: cancel a pending GAP connect so a retry doesn't fail EALREADY
#endif
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/str_compat.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

#if !defined(BOARD_TAB5)
// ===== Full NimBLE-host implementation (S3 family, e.g. Cardputer) ===========
namespace evil {
namespace cham {

static const char* CU_SVC    = "6e400001-b5a3-f393-e0a9-e50e24dcca9e";
static const char* CU_WRITE  = "6e400002-b5a3-f393-e0a9-e50e24dcca9e";
static const char* CU_NOTIFY = "6e400003-b5a3-f393-e0a9-e50e24dcca9e";

enum {
  CMD_GET_APP_VERSION = 1000, CMD_CHANGE_DEVICE_MODE = 1001, CMD_GET_DEVICE_MODE = 1002,
  CMD_SET_ACTIVE_SLOT = 1003, CMD_SET_SLOT_TAG_TYPE = 1004, CMD_GET_DEVICE_CHIP_ID = 1011,
  CMD_GET_ACTIVE_SLOT = 1018, CMD_GET_BATTERY_INFO = 1025, CMD_HF14A_SCAN = 2000,
  CMD_MF1_READ_ONE_BLOCK = 2008, CMD_HF14A_RAW = 2010, CMD_EM410X_SCAN = 3000,
  CMD_MF1_WRITE_EMU_BLOCK = 4000, CMD_HF14A_SET_ANTI_COLL = 4001, CMD_MF1_READ_EMU_BLOCK = 4008,
  CMD_HF14A_GET_ANTI_COLL = 4018,
};

// ---- connection state (buffers heap-allocated on connect, 0 static RAM) ----
static BLEClient* cu_client = nullptr;
static BLERemoteCharacteristic* cu_write = nullptr;
static BLERemoteCharacteristic* cu_notify = nullptr;
static bool cu_ready = false;
static BLEAdvertisedDevice cu_dev; static bool cu_found = false;
static uint32_t cu_pin = 123456;
static volatile bool cu_auth_ok = false;

static const int CU_RXBUF = 600;
static uint8_t* cu_rx = nullptr; static volatile uint16_t cu_rx_len = 0;
static uint16_t cu_resp_cmd = 0, cu_resp_status = 0, cu_resp_dlen = 0;
static uint8_t* cu_resp_data = nullptr;
static volatile bool cu_resp_ready = false;
static uint8_t cu_last_em[5]; static bool cu_have_em = false;
static uint8_t cu_last_uid[10]; static int cu_last_uidlen = 0;
static uint8_t cu_last_atqa[2]; static uint8_t cu_last_sak = 0;

// ---- BLE security: ChameleonUltra NUS needs an encrypted, paired link -------
// 3.x shims the Bluedroid security API onto NimBLE (ESP_IO_CAP_IN ->
// BLE_HS_IO_KEYBOARD_ONLY, BLESecurity/BLESecurityCallbacks present). We are the
// central with KeyboardOnly IO; onPassKeyRequest supplies the bind password.
class ChamSecCB : public BLESecurityCallbacks {
  uint32_t onPassKeyRequest() override { return cu_pin; }
  void onPassKeyNotify(uint32_t) override {}
  bool onSecurityRequest() override { return true; }
  bool onConfirmPIN(uint32_t) override { return true; }
  void onAuthenticationComplete(ble_gap_conn_desc*) override {}
};
static void cu_sec_setup() {
  static bool done = false;
  if (!done) { static ChamSecCB scb; BLEDevice::setSecurityCallbacks(&scb); done = true; }
  BLESecurity sec;
  sec.setAuthenticationMode(true, true, true);  // bonding + MITM + LESC
  sec.setCapability(ESP_IO_CAP_IN);             // input the peripheral's passkey
  // THE "bon PIN mais ne connecte pas" root cause: V1 set both key-distribution
  // masks; V2 had dropped them. Without sm_our_key_dist / sm_their_key_dist the
  // SMP pairing completes the passkey exchange but never distributes the LTK/IRK,
  // so encryption/bonding fails and secureConnection() returns false even with the
  // correct PIN and a freshly cleared bond. Restore the V1 masks verbatim.
  sec.setInitEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
  sec.setRespEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
  sec.setKeySize(16);
}

static uint8_t cu_lrc(const uint8_t* p, int n) {
  uint16_t s = 0; for (int i = 0; i < n; i++) s += p[i];
  return (uint8_t)((0x100 - (s & 0xFF)) & 0xFF);
}
static void cu_drop(int k) {
  if (k <= 0) return; if (k >= cu_rx_len) { cu_rx_len = 0; return; }
  memmove(cu_rx, cu_rx + k, cu_rx_len - k); cu_rx_len -= k;
}
static void cu_try_parse() {
  if (!cu_rx || !cu_resp_data) return;
  for (;;) {
    while (cu_rx_len >= 1 && cu_rx[0] != 0x11) cu_drop(1);
    if (cu_rx_len < 10) return;
    if (cu_rx[1] != cu_lrc(cu_rx, 1)) { cu_drop(1); continue; }
    if (cu_rx[8] != cu_lrc(cu_rx, 8)) { cu_drop(1); continue; }
    uint16_t cmd = (cu_rx[2] << 8) | cu_rx[3];
    uint16_t st  = (cu_rx[4] << 8) | cu_rx[5];
    uint16_t dl  = (cu_rx[6] << 8) | cu_rx[7];
    if (dl > 512) { cu_drop(1); continue; }
    uint16_t total = 9 + dl + 1;
    if (cu_rx_len < total) return;
    if (cu_rx[9 + dl] != cu_lrc(cu_rx, 9 + dl)) { cu_drop(1); continue; }
    cu_resp_cmd = cmd; cu_resp_status = st; cu_resp_dlen = dl;
    memcpy(cu_resp_data, cu_rx + 9, dl);
    cu_resp_ready = true; cu_drop(total); return;
  }
}
static void cu_notify_cb(BLERemoteCharacteristic*, uint8_t* data, size_t len, bool) {
  if (!cu_rx) return;
  for (size_t i = 0; i < len && cu_rx_len < CU_RXBUF; i++) cu_rx[cu_rx_len++] = data[i];
  cu_try_parse();
}

static bool cu_cmd(uint16_t cmd, const uint8_t* data, uint16_t dlen, uint32_t to_ms = 1500) {
  if (!cu_ready || !cu_write) return false;
  if (dlen > 512) return false;
  uint8_t f[600]; int n = 0;
  f[n++] = 0x11; f[n++] = 0x00;
  f[n++] = cmd >> 8; f[n++] = cmd & 0xFF;
  f[n++] = 0x00; f[n++] = 0x00;
  f[n++] = dlen >> 8; f[n++] = dlen & 0xFF;
  f[n++] = 0x00;
  if (data && dlen) { memcpy(f + n, data, dlen); n += dlen; }
  f[n++] = 0x00;
  f[1] = cu_lrc(f, 1); f[8] = cu_lrc(f, 8); f[9 + dlen] = cu_lrc(f, 9 + dlen);
  cu_resp_ready = false; cu_rx_len = 0;
  cu_write->writeValue(f, n, true);
  uint32_t t0 = millis();
  while (!cu_resp_ready && millis() - t0 < to_ms) delay(5);
  return cu_resp_ready;
}

class ChamScanCB : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice d) override {
    if (cu_found) return;
    String nm = d.haveName() ? d.getName() : String();
    bool match = nm.startsWith("ChameleonUltra");
    if (!match && evil::bleadv::hasService128(d.getPayload(), d.getPayloadLength(), CU_SVC)) match = true;  // 3.x raw-ADV parse
    if (match) { cu_dev = d; cu_found = true; }
  }
};

static bool cu_connect(uint32_t scan_s = 8) {
  cu_sec_setup();
  cu_found = false;
  BLEScan* scan = BLEDevice::getScan();
  static ChamScanCB cb; scan->setAdvertisedDeviceCallbacks(&cb, true);
  scan->setActiveScan(true); scan->setInterval(100); scan->setWindow(99);
  scan->start(scan_s, false); scan->stop(); scan->clearResults();
  if (!cu_found) { Serial.println("[CHAM] not found (Chameleon powered/awake? BLE advertising?)"); return false; }
  // #91 diagnostic (like V1's "[cham] found"): confirm we matched the REAL device and
  // show its address type, so a connect->0 tells us scan-vs-connect and public-vs-random.
  Serial.printf("[CHAM] found addr=%s type=%d name=%s\n",
                cu_dev.getAddress().toString().c_str(), (int)cu_dev.getAddressType(),
                cu_dev.haveName() ? cu_dev.getName().c_str() : "(no name)");
  // #91: a NimBLE CENTRAL must connect from a VALID own identity address. Other NimBLE
  // modules (FindMyEvil, BLE Name Flood) call setOwnAddrType(BLE_OWN_ADDR_RANDOM), which
  // leaves the host's own-addr type RANDOM; with no valid random identity set here,
  // ble_gap_connect fails SYNCHRONOUSLY -> connect returns 0 on every attempt/type (exactly
  // the trace we saw). Reset to PUBLIC before connecting. V1 (Bluedroid) never needed this.
  BLEDevice::setOwnAddrType(BLE_OWN_ADDR_PUBLIC);
  if (!cu_client) cu_client = BLEDevice::createClient();
  if (cu_client->isConnected()) { cu_client->disconnect(); for (int i = 0; i < 50 && cu_client->isConnected(); i++) delay(20); }
  delay(60);
  // THE "bon PIN mais ne connecte pas" fix: drop any stale bond for this peer BEFORE
  // connecting so the just-entered PIN drives a fresh pairing. This core builds BLE on the
  // NimBLE host (no Bluedroid esp_ble_remove_bond_device), so we use the NimBLE store API.
  // Without this, the lib only deletes the stale key on the FIRST failed enc attempt, so the
  // first connect fails and you'd have to retry; deleting up front makes the first try work.
  {
    ble_addr_t addr;
    addr.type = cu_dev.getAddress().getType();
    memcpy(addr.val, cu_dev.getAddress().getNative(), 6);
    int rb = ble_store_util_delete_peer(&addr);
    Serial.printf("[CHAM] drop stale bond -> %d\n", rb);
  }
  // #91 persistent "connect -> 0": the GAP connect (not the pairing) keeps failing.
  // Root cause = wrong peer address TYPE. The functional V1 connects with
  // connect(&cu_dev) - the BLEAdvertisedDevice overload, which uses the device's own
  // stored address type (the ChameleonUltra advertises with a RANDOM address). V2 had
  // switched to connect(getAddress()), whose stored type can be lost on some host
  // paths, so the random-addr peer was dialed as PUBLIC and failed every time.
  // Attempt 1 = the V1 path; then fall back to an explicit type, flipping
  // public<->random, in case getAddressType() itself is unreliable on this host.
  // Each attempt is timeout-capped so a bad type can't hang the retry; secureConnection
  // runs only once a GAP link is up.
  bool conn = false;
  for (int attempt = 0; attempt < 3 && !conn; attempt++) {
    if (attempt) {
      // #91 THE retry bug: attempt 1 leaves a PENDING GAP connection; without cancelling it,
      // ble_gap_connect returns BLE_HS_EALREADY synchronously (attempts 2/3 failed in 0ms in
      // the trace). Cancel the pending attempt so each retry actually dials the peer.
      ble_gap_conn_cancel();
      if (cu_client->isConnected()) cu_client->disconnect();
      for (int i = 0; i < 25 && cu_client->isConnected(); i++) delay(20);
      delay(300);
    }
    uint32_t ct0 = millis();   // #91 diag: fast fail (<500ms)=NimBLE refuses synchronously;
                               // ~timeout=peer not answering (busy w/ phone app? asleep? wrong dev?)
    if (attempt == 0) {
      conn = cu_client->connect(&cu_dev);                      // V1-proven path
      Serial.printf("[CHAM] connect attempt 1 (device) -> %d in %lums\n", (int)conn, (unsigned long)(millis()-ct0));
    } else {
      uint8_t t = (attempt == 1) ? cu_dev.getAddressType() : (uint8_t)(cu_dev.getAddressType() ^ 1);
      conn = cu_client->connect(cu_dev.getAddress(), t, 6000); // fallback: explicit addr type
      Serial.printf("[CHAM] connect attempt %d type=%u -> %d in %lums\n", attempt + 1, t, (int)conn, (unsigned long)(millis()-ct0));
    }
  }
  if (!conn) return false;
  cu_client->setMTU(247); delay(150);
  cu_auth_ok = cu_client->secureConnection();   // pair + encrypt (passkey via callback)
  Serial.printf("[CHAM] secureConnection auth_ok=%d (pin=%06lu)\n", (int)cu_auth_ok, (unsigned long)cu_pin);
  // On pairing failure, also wipe the bond so the next attempt starts clean (no reboot needed).
  if (!cu_auth_ok) {
    ble_addr_t addr;
    addr.type = cu_dev.getAddress().getType();
    memcpy(addr.val, cu_dev.getAddress().getNative(), 6);
    ble_store_util_delete_peer(&addr);
    cu_client->disconnect();
    return false;
  }
  delay(200);
  BLERemoteService* svc = cu_client->isConnected() ? cu_client->getService(BLEUUID(CU_SVC)) : nullptr;
  if (!svc) { cu_client->disconnect(); return false; }
  cu_write  = svc->getCharacteristic(BLEUUID(CU_WRITE));
  cu_notify = svc->getCharacteristic(BLEUUID(CU_NOTIFY));
  if (!cu_write || !cu_notify) { cu_client->disconnect(); return false; }
  if (!cu_rx) cu_rx = (uint8_t*)malloc(CU_RXBUF);
  if (!cu_resp_data) cu_resp_data = (uint8_t*)malloc(CU_RXBUF);
  if (!cu_rx || !cu_resp_data) { cu_client->disconnect(); return false; }
  cu_rx_len = 0; cu_resp_ready = false;
  cu_notify->registerForNotify(cu_notify_cb);
  cu_ready = true;
  return true;
}
static void cu_disconnect() {
  cu_ready = false;
  if (cu_notify) cu_notify->registerForNotify(nullptr);
  cu_write = cu_notify = nullptr;
  if (cu_client && cu_client->isConnected()) cu_client->disconnect();
  if (cu_rx) { free(cu_rx); cu_rx = nullptr; }
  if (cu_resp_data) { free(cu_resp_data); cu_resp_data = nullptr; }
}
static bool cu_is_connected() { return cu_ready && cu_client && cu_client->isConnected(); }
static void cu_shutdown() {
  cu_disconnect();
  cu_client = nullptr;   // arbiter owns the host; never deinit here
}

// ---- high-level helpers (verbatim protocol) --------------------------------
static bool cu_set_reader() { uint8_t m = 1; return cu_cmd(CMD_CHANGE_DEVICE_MODE, &m, 1) && cu_resp_status == 0x68; }
static bool cu_set_tag()    { uint8_t m = 0; return cu_cmd(CMD_CHANGE_DEVICE_MODE, &m, 1) && cu_resp_status == 0x68; }
static bool cu_slot_save()  { return cu_cmd(1009, nullptr, 0, 2000) && cu_resp_status == 0x68; }

static bool cu_hf_scan() {
  cu_set_reader(); delay(50);
  if (!cu_cmd(CMD_HF14A_SCAN, nullptr, 0, 2500) || cu_resp_status != 0x00) return false;
  const uint8_t* d = cu_resp_data; int dl = cu_resp_dlen;
  if (dl < 1) return false;
  int ul = d[0]; if (ul < 4 || ul > 10 || 1 + ul + 3 > dl) return false;
  memcpy(cu_last_uid, d + 1, ul); cu_last_uidlen = ul;
  cu_last_atqa[0] = d[1 + ul]; cu_last_atqa[1] = d[2 + ul]; cu_last_sak = d[3 + ul];
  return true;
}
static int cu_mf_block_count(uint8_t sak) { return sak == 0x18 ? 256 : (sak == 0x09 ? 20 : 64); }

static const uint8_t CU_MF_KEYS[][6] = {
  {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF}, {0xA0,0xA1,0xA2,0xA3,0xA4,0xA5}, {0xD3,0xF7,0xD3,0xF7,0xD3,0xF7},
  {0x00,0x00,0x00,0x00,0x00,0x00}, {0xA0,0xB0,0xC0,0xD0,0xE0,0xF0}, {0xB0,0xB1,0xB2,0xB3,0xB4,0xB5},
  {0x4D,0x3A,0x99,0xC3,0x51,0xDD}, {0x1A,0x98,0x2C,0x7E,0x45,0x9A}, {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF},
  {0x71,0x4C,0x5C,0x88,0x6E,0x97}, {0x58,0x7E,0xE5,0xF9,0x35,0x0F}, {0xA0,0x47,0x8C,0xC3,0x90,0x91},
  {0x53,0x3C,0xB6,0xC7,0x23,0xF6}, {0x8F,0xD0,0xA4,0xF2,0x56,0xE9},
};
static const int CU_MF_NKEYS = sizeof(CU_MF_KEYS) / 6;

static bool cu_mf_read(uint8_t block, uint8_t keytype, const uint8_t* key6, uint8_t out16[16]) {
  uint8_t req[8]; req[0] = keytype; req[1] = block; memcpy(req + 2, key6, 6);
  if (cu_cmd(CMD_MF1_READ_ONE_BLOCK, req, 8, 1200) && cu_resp_status == 0x00 && cu_resp_dlen >= 16) {
    memcpy(out16, cu_resp_data, 16); return true;
  }
  return false;
}
static int cu_mf_dump(int nblocks, uint8_t (*blocks)[16], uint8_t* known) {
  int got = 0;
  for (int b = 0; b < nblocks; b++) {
    known[b] = 0; memset(blocks[b], 0, 16);
    for (int t = 0; t < 2 && !known[b]; t++) {
      uint8_t kt = t ? 0x61 : 0x60;
      for (int k = 0; k < CU_MF_NKEYS; k++)
        if (cu_mf_read((uint8_t)b, kt, CU_MF_KEYS[k], blocks[b])) { known[b] = 1; got++; break; }
    }
  }
  return got;
}
static bool cu_mf_checkkeys(int nsectors, bool* haveA, uint8_t keyA[][6], bool* haveB, uint8_t keyB[][6]) {
  for (int i = 0; i < nsectors; i++) { haveA[i] = haveB[i] = false; }
  uint8_t mask[10]; memset(mask, 0xFF, 10);
  int nslots = nsectors * 2;
  for (int slot = 0; slot < nslots; slot++) mask[slot >> 3] &= ~(0x80 >> (slot & 7));
  uint8_t req[10 + 6 * CU_MF_NKEYS];
  memcpy(req, mask, 10);
  for (int k = 0; k < CU_MF_NKEYS; k++) memcpy(req + 10 + 6 * k, CU_MF_KEYS[k], 6);
  uint32_t to = 2000 + (uint32_t)(nslots + 1) * CU_MF_NKEYS * 120; if (to > 30000) to = 30000;
  if (!cu_cmd(2012, req, 10 + 6 * CU_MF_NKEYS, to)) return false;
  if (cu_resp_status != 0x00 || cu_resp_dlen < 490) return false;
  const uint8_t* d = cu_resp_data;
  for (int slot = 0; slot < nslots; slot++) {
    bool found = (d[slot >> 3] >> (7 - (slot & 7))) & 1;
    if (!found) continue;
    int sec = slot >> 1; const uint8_t* key = d + 10 + 6 * slot;
    if ((slot & 1) == 0) { memcpy(keyA[sec], key, 6); haveA[sec] = true; }
    else                 { memcpy(keyB[sec], key, 6); haveB[sec] = true; }
  }
  return true;
}
static bool cu_set_anticoll(const uint8_t* uid, int ulen, const uint8_t* atqa2, uint8_t sak) {
  uint8_t d[20]; int n = 0; d[n++] = (uint8_t)ulen;
  memcpy(d + n, uid, ulen); n += ulen;
  d[n++] = atqa2[0]; d[n++] = atqa2[1]; d[n++] = sak; d[n++] = 0;
  return cu_cmd(CMD_HF14A_SET_ANTI_COLL, d, n) && cu_resp_status == 0x68;
}
static bool cu_write_emu(uint8_t block_start, const uint8_t* data, int nbytes) {
  uint8_t d[1 + 256]; if (nbytes > 256) nbytes = 256;
  d[0] = block_start; memcpy(d + 1, data, nbytes);
  return cu_cmd(CMD_MF1_WRITE_EMU_BLOCK, d, 1 + nbytes, 2000) && cu_resp_status == 0x68;
}
static bool cu_read_emu(uint8_t block_start, uint8_t count, uint8_t* out) {
  uint8_t d[2] = { block_start, count };
  if (cu_cmd(CMD_MF1_READ_EMU_BLOCK, d, 2, 2000) && cu_resp_status == 0x68) {
    // `out` is sized for the REQUESTED count*16 bytes; a rogue peer can return more (dlen capped 512),
    // so clamp to what the caller asked for instead of trusting the device length -> no heap overflow.
    uint16_t want = (uint16_t)count * 16;
    uint16_t n = cu_resp_dlen > want ? want : cu_resp_dlen;
    memcpy(out, cu_resp_data, n); return true;
  }
  return false;
}
static int cu_get_anticoll(uint8_t* uid, uint8_t* atqa2, uint8_t* sak) {
  if (!cu_cmd(CMD_HF14A_GET_ANTI_COLL, nullptr, 0) || cu_resp_status != 0x68) return 0;
  const uint8_t* d = cu_resp_data; int dl = cu_resp_dlen; if (dl < 1) return 0;
  int ul = d[0]; if (ul < 4 || ul > 10 || 1 + ul + 3 > dl) return 0;
  memcpy(uid, d + 1, ul); atqa2[0] = d[1 + ul]; atqa2[1] = d[2 + ul]; *sak = d[3 + ul];
  return ul;
}
static bool cu_set_slot_type(uint8_t slot, uint16_t tagtype) {
  uint8_t d[3] = { slot, (uint8_t)(tagtype >> 8), (uint8_t)(tagtype & 0xFF) };
  return cu_cmd(CMD_SET_SLOT_TAG_TYPE, d, 3) && cu_resp_status == 0x68;
}
static bool cu_get_slot_info(uint16_t* hf, uint16_t* lf) {
  if (!cu_cmd(1019, nullptr, 0) || cu_resp_status != 0x68) return false;
  for (int i = 0; i < 8 && (i * 4 + 3) < cu_resp_dlen; i++) {
    hf[i] = (cu_resp_data[i*4] << 8) | cu_resp_data[i*4+1];
    lf[i] = (cu_resp_data[i*4+2] << 8) | cu_resp_data[i*4+3];
  }
  return true;
}
static const char* cu_tagtype_name(uint16_t t) {
  switch (t) { case 0: return "-"; case 100: return "EM410x"; case 1001: return "MF 1K"; case 1000: return "MF Mini";
    case 1002: return "MF 2K"; case 1003: return "MF 4K"; case 1100: return "NTAG213"; case 1101: return "NTAG215";
    case 1102: return "NTAG216"; default: return "other"; }
}
static bool cu_em_scan() {
  cu_set_reader(); delay(50);
  if (!cu_cmd(CMD_EM410X_SCAN, nullptr, 0, 2500) || cu_resp_status != 0x40) return false;
  if (cu_resp_dlen >= 5) { memcpy(cu_last_em, cu_resp_data, 5); cu_have_em = true; return true; }
  return false;
}
static bool cu_em_clone_t55(const uint8_t* id5) {
  cu_set_reader(); delay(50);
  uint8_t d[13]; memcpy(d, id5, 5); memset(d + 5, 0, 8);
  return cu_cmd(3001, d, 13, 3000) && cu_resp_status == 0x40;
}
static bool cu_em_emulate(const uint8_t* id5) {
  uint8_t slot = 0; if (cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0) && cu_resp_dlen >= 1) slot = cu_resp_data[0];
  if (!cu_set_slot_type(slot, 100)) return false;
  if (!(cu_cmd(5000, id5, 5) && cu_resp_status == 0x68)) return false;
  cu_set_tag(); return cu_slot_save();
}

// ---- minimal inline Flipper .nfc (MIFARE Classic) via Storage --------------
// Replaces the Cap-NFC subsystem's nfc_export_flipper/nfc_parse_dump (absent in
// V2). Enough for Chameleon dump->SD and Evil .nfc->Chameleon transfer.
static bool nfcSaveFlipper(const uint8_t* uid, int ulen, const uint8_t* atqa2, uint8_t sak,
                           uint8_t (*blk)[16], int nb, char* outPath, int outSz) {
  char name[64]; int p = 0;
  for (int i = 0; i < ulen && i < 7; i++) p += snprintf(name + p, sizeof name - p, "%02X", uid[i]);
  snprintf(outPath, outSz, "/evil/nfc/%s.nfc", name);
  fs::File f = storage().open(outPath, "w", true);
  if (!f) return false;
  f.println("Filetype: Flipper NFC device");
  f.println("Version: 4");
  f.println("Device type: Mifare Classic");
  f.print("UID:"); for (int i = 0; i < ulen; i++) f.printf(" %02X", uid[i]); f.println();
  f.printf("ATQA: %02X %02X\n", atqa2[1], atqa2[0]);
  f.printf("SAK: %02X\n", sak);
  f.printf("Mifare Classic type: %s\n", nb > 64 ? "4K" : (nb <= 20 ? "Mini" : "1K"));
  f.println("Data format version: 2");
  for (int b = 0; b < nb; b++) {
    bool known = (b == 0);
    for (int j = 0; j < 16 && !known; j++) if (blk[b][j]) known = true;
    f.printf("Block %d:", b);
    for (int j = 0; j < 16; j++) { if (known) f.printf(" %02X", blk[b][j]); else f.print(" ??"); }
    f.println();
  }
  f.close();
  return true;
}
static int nfcParseFlipper(const char* path, uint8_t (*blk)[16], int maxb, uint8_t* uid, int* ulen) {
  fs::File f = storage().open(path, "r", false);
  if (!f) return -1;
  int nb = 0; *ulen = 0;
  while (f.available()) {
    String l = f.readStringUntil('\n'); l.trim();
    if (l.startsWith("UID:")) {
      String h = l.substring(4); h.trim(); int u = 0;
      for (int i = 0; i + 1 < (int)h.length() && u < 10; ) {
        while (i < (int)h.length() && h[i] == ' ') i++;
        if (i + 1 >= (int)h.length()) break;
        uid[u++] = (uint8_t)strtol(h.substring(i, i + 2).c_str(), nullptr, 16); i += 2;
      }
      *ulen = u;
    } else if (l.startsWith("Block ")) {
      int c = l.indexOf(':'); if (c < 0) continue;
      int bn = l.substring(6, c).toInt(); if (bn < 0 || bn >= maxb) continue;
      String h = l.substring(c + 1); h.trim(); int j = 0;
      for (int i = 0; i + 1 < (int)h.length() && j < 16; ) {
        while (i < (int)h.length() && h[i] == ' ') i++;
        if (i + 1 >= (int)h.length()) break;
        blk[bn][j++] = (uint8_t)strtol(h.substring(i, i + 2).c_str(), nullptr, 16); i += 2;
      }
      if (bn + 1 > nb) nb = bn + 1;
    }
  }
  f.close();
  return nb;
}

// ---- V1 chameleon_console print/scan wrappers (headless serial) ------------
// These are the thin helpers V1's console drives (cu_version/cu_hf14a_scan/...).
// The on-screen module uses cu_cmd directly; these exist only so the serial
// console can print byte-for-byte like V1. They reuse the SAME transport
// (cu_cmd / cu_resp_*), adding no new framing.
static void cu_print_resp_hex(const char* tag) {
  Serial.printf("  %s status=%04X len=%u:", tag, cu_resp_status, cu_resp_dlen);
  for (int i = 0; i < cu_resp_dlen; i++) Serial.printf(" %02X", cu_resp_data[i]);
  Serial.println();
}
static const char* cu_status_name(uint16_t s) {
  switch (s) {
    case 0x00: return "HF_TAG_OK";  case 0x01: return "HF_TAG_NO";  case 0x03: return "HF_ERR_CRC";
    case 0x40: return "LF_TAG_OK";  case 0x41: return "LF_TAG_NO";  case 0x60: return "PAR_ERR";
    case 0x66: return "MODE_ERROR"; case 0x67: return "INVALID_CMD";
    case 0x68: return "SUCCESS";    case 0x69: return "NOT_IMPL";   default: return "?";
  }
}
static bool cu_set_mode(bool reader) {
  uint8_t d = reader ? 1 : 0;
  bool ok = cu_cmd(CMD_CHANGE_DEVICE_MODE, &d, 1);
  Serial.printf("  mode -> %s (%s)\n", reader ? "reader" : "tag/emulate", ok ? "ok" : "fail");
  return ok;
}
static bool cu_get_mode() {
  if (!cu_cmd(CMD_GET_DEVICE_MODE, nullptr, 0)) return false;
  if (cu_resp_dlen >= 1) Serial.printf("  mode = %s\n", cu_resp_data[0] ? "reader" : "tag/emulate");
  return true;
}
static bool cu_set_slot(uint8_t slot) {
  bool ok = cu_cmd(CMD_SET_ACTIVE_SLOT, &slot, 1);
  Serial.printf("  slot -> %u (%s)\n", slot, ok ? "ok" : "fail"); return ok;
}
static bool cu_get_slot() {
  if (!cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0)) return false;
  if (cu_resp_dlen >= 1) Serial.printf("  active slot = %u\n", cu_resp_data[0]);
  return true;
}
static bool cu_version() {
  if (!cu_cmd(CMD_GET_APP_VERSION, nullptr, 0)) return false;
  if (cu_resp_dlen >= 2) Serial.printf("  fw v%u.%u\n", cu_resp_data[0], cu_resp_data[1]);
  cu_print_resp_hex("version"); return true;
}
static bool cu_chipid() {
  if (!cu_cmd(CMD_GET_DEVICE_CHIP_ID, nullptr, 0)) return false;
  cu_print_resp_hex("chipid"); return true;
}
static bool cu_battery() {
  if (!cu_cmd(CMD_GET_BATTERY_INFO, nullptr, 0)) return false;
  if (cu_resp_dlen >= 3) {
    uint16_t mv = (cu_resp_data[0] << 8) | cu_resp_data[1];
    Serial.printf("  battery %u mV  %u%%\n", mv, cu_resp_data[2]);
  }
  cu_print_resp_hex("battery"); return true;
}
// HF ISO-14443A scan (console form): prints every tag + the raw frame, like V1.
static bool cu_hf14a_scan() {
  cu_set_mode(true); delay(60);
  if (!cu_cmd(CMD_HF14A_SCAN, nullptr, 0, 2500)) { Serial.println("  scan: no reply"); return false; }
  if (cu_resp_status != 0x00) {
    Serial.printf("  no 14443A tag (status %02X %s)\n", cu_resp_status, cu_status_name(cu_resp_status));
    return false;
  }
  const uint8_t* d = cu_resp_data; int dl = cu_resp_dlen, off = 0, tag = 0;
  while (off < dl) {
    int ul = d[off++]; if (ul < 4 || ul > 10 || off + ul + 3 > dl) break;
    Serial.printf("  tag%d UID:", ++tag); for (int i = 0; i < ul; i++) Serial.printf(" %02X", d[off + i]);
    int o = off + ul;
    Serial.printf("  ATQA %02X%02X  SAK %02X", d[o], d[o + 1], d[o + 2]); o += 3;
    int al = (o < dl) ? d[o++] : 0;
    if (al && o + al <= dl) { Serial.print("  ATS:"); for (int i = 0; i < al; i++) Serial.printf(" %02X", d[o + i]); }
    Serial.println(); off = o + al;
  }
  cu_print_resp_hex("hf14a"); return true;
}
static bool cu_em410x_scan() {
  cu_set_mode(true); delay(60);
  if (!cu_cmd(CMD_EM410X_SCAN, nullptr, 0, 2500)) { Serial.println("  em410x: no reply"); return false; }
  if (cu_resp_status != 0x40) {
    Serial.printf("  no EM410x tag (status %02X %s)\n", cu_resp_status, cu_status_name(cu_resp_status));
    return false;
  }
  if (cu_resp_dlen >= 5) { memcpy(cu_last_em, cu_resp_data, 5); cu_have_em = true; }
  Serial.print("  EM410x ID:"); for (int i = 0; i < cu_resp_dlen; i++) Serial.printf(" %02X", cu_resp_data[i]);
  Serial.println(); return true;
}
// HF-14A raw transceive (EMV/APDU). Returns response length (-1 on error).
static int cu_raw14(uint8_t opt, const uint8_t* data, int dlen, uint16_t to_ms, uint8_t* out, int omax) {
  if (dlen > 250) return -1;
  uint8_t req[5 + 256]; int n = 0;
  req[n++] = opt; req[n++] = to_ms >> 8; req[n++] = to_ms & 0xFF;
  uint16_t bits = (uint16_t)(dlen * 8); req[n++] = bits >> 8; req[n++] = bits & 0xFF;
  if (data && dlen) { memcpy(req + n, data, dlen); n += dlen; }
  if (!cu_cmd(CMD_HF14A_RAW, req, n, (uint32_t)to_ms + 500)) return -1;
  int c = cu_resp_dlen; if (c > omax) c = omax; if (c > 0) memcpy(out, cu_resp_data, c);
  return c;
}
// Diagnostic: list every advertising BLE device in one scan window (V1 scanlist).
class ChamListCB : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice d) override {
    String nm = d.haveName() ? d.getName() : String("(no name)");
    bool cham = nm.startsWith("ChameleonUltra") || evil::bleadv::hasService128(d.getPayload(), d.getPayloadLength(), CU_SVC);
    Serial.printf("  %s  rssi=%d  %s%s\n", d.getAddress().toString().c_str(), d.getRSSI(),
                  nm.c_str(), cham ? "   <== CHAMELEON" : "");
  }
};
static void cu_scanlist(uint32_t scan_s = 8) {
  radio().acquire(Radio::BLE);   // V2: arbiter brings BLE up (WiFi off + init), replacing V1's manual BLEDevice::init
  BLEScan* scan = BLEDevice::getScan();
  static ChamListCB cb; scan->setAdvertisedDeviceCallbacks(&cb, true);
  scan->setActiveScan(true); scan->setInterval(100); scan->setWindow(99);
  Serial.printf("[cham] scanlist %lus (all BLE; press the Chameleon button to wake it)...\n", (unsigned long)scan_s);
  scan->start(scan_s, false); scan->stop(); scan->clearResults();
  Serial.println("[cham] scanlist done");
}

// palette (exact V1 RGB565)
static constexpr Color BAR = 0x0841, ORA = 0xFC00, FOOT = 0x5AEB, GREY = 0x8410;

}  // namespace cham

class ChameleonModule : public Module {
 public:
  const char* name() const override { return "Chameleon"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override { (void)ctx; radio().acquire(Radio::BLE); return true; }
  void exit(Context& ctx) override { (void)ctx; cham::cu_shutdown(); radio().release(); }

  Tick loop(Context& ctx) override {
    using namespace cham;
    runMenu(ctx);     // the whole V1 chameleonMenu runs here, blocking, then exits
    return Tick::DONE;
  }

 private:
  // input: poll the board directly (V1 kp()-style blocking menus)
  struct Keys { Nav nav; char ch; };
  Keys keys() { Input* in = board().input; in->update(); return { in->next(), in->nextChar() }; }

  void header(Display& d, const char* title = "Chameleon") {
    bool on = cham::cu_is_connected();
    d.fillRect(0, 0, d.width(), lay::px(d, 16), cham::BAR);
    d.drawFastHLine(0, lay::px(d, 16), d.width(), cham::ORA);
    d.setText(cham::ORA, cham::BAR, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 2), title);
    Color c = on ? color::Green : cham::GREY;
    d.fillCircle(d.width() - lay::px(d, 74), lay::px(d, 8), lay::px(d, 4), c);
    d.setText(c, cham::BAR, lay::body(d)); d.text(d.width() - lay::px(d, 64), lay::px(d, 4), on ? "BLE link" : "no link");
  }
  void footer(Display& d, const char* s) {
    d.fillRect(0, d.height() - lay::px(d, 14), d.width(), lay::px(d, 14), cham::BAR);
    d.setText(cham::FOOT, cham::BAR, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 12), s);
  }
  void msg(Display& d, const char* l1, Color c1, const char* l2) {
    d.clear(color::Black); header(d);
    d.setText(c1, color::Black, lay::title(d)); d.text(lay::px(d, 8), lay::px(d, 44), l1);
    if (l2) { d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 8), lay::px(d, 64), l2); }
    footer(d, "BACK=menu"); d.flush();
  }
  void waitKey() { for (;;) { Keys k = keys(); if (k.nav == Nav::BACK || k.nav == Nav::SELECT) return; delay(10); } }

  void showLines(Display& d, std::vector<String>& L) {
    int top = 0; const int vis = 6; bool rd = true;
    for (;;) {
      if (rd) {
        d.clear(theme().menuBg); header(d);
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
        for (int i = 0; i < vis && top + i < (int)L.size(); i++) d.text(lay::px(d, 6), lay::px(d, 19) + i * lay::px(d, 16), L[top + i].c_str());
        footer(d, L.size() > (size_t)vis ? ";/. scroll  BACK" : "BACK=menu"); d.flush(); rd = false;
      }
      Keys k = keys();
      if (k.nav == Nav::BACK) return;
      if (k.nav == Nav::UP) { if (top > 0) { top--; rd = true; } }
      if (k.nav == Nav::DOWN) { if (top + vis < (int)L.size()) { top++; rd = true; } }
      delay(10);
    }
  }
  int pick(Display& d, const char* title, const char** items, int n) {
    int sel = 0, start = 0; bool draw = true; const int lineH = lay::px(d, 17), listY = lay::px(d, 19), maxVis = (d.height() - listY - lay::px(d, 14)) / lineH;
    for (;;) {
      if (draw) {
        if (sel < start) start = sel; if (sel >= start + maxVis) start = sel - maxVis + 1;
        d.clear(theme().menuBg); header(d, title); d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
        for (int i = 0; i < maxVis && start + i < n; i++) {
          int idx = start + i, y = listY + i * lineH;
          if (idx == sel) { d.fillRect(0, y, d.width(), lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
          else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
          d.text(lay::px(d, 10), y + lay::px(d, 2), items[idx]);
        }
        footer(d, ";/. ENT  BACK"); d.flush(); draw = false;
      }
      Keys k = keys();
      if (k.nav == Nav::BACK) return -1;
      if (k.nav == Nav::UP) { sel = (sel - 1 + n) % n; draw = true; }
      if (k.nav == Nav::DOWN) { sel = (sel + 1) % n; draw = true; }
      if (k.nav == Nav::SELECT) return sel;
      delay(10);
    }
  }
  bool needLink(Display& d) {
    if (cham::cu_is_connected()) return true;
    msg(d, "Not connected.", color::Orange, "run Connect first"); waitKey(); return false;
  }

  void actConnect(Display& d) {
    using namespace cham;
    if (cu_is_connected()) { cu_disconnect(); msg(d, "Disconnected.", color::Orange, nullptr); waitKey(); return; }
    msg(d, "Connecting over BLE...", color::Yellow, "keep Chameleon awake");
    bool ok = cu_connect(10);
    if (ok) msg(d, "Connected + paired.", color::Green, nullptr);
    else if (!cu_found) msg(d, "Chameleon not found.", color::Red, "wake it, BLE on");
    else if (!cu_auth_ok) msg(d, "Pairing failed.", color::Red, "set PIN (bind pw)");
    else msg(d, "Link dropped.", color::Red, "retry");
    waitKey();
  }
  void actInfo(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "Reading device info...", color::Yellow, nullptr);
    std::vector<String> L; char b[48];
    if (cu_cmd(CMD_GET_APP_VERSION, nullptr, 0) && cu_resp_dlen >= 2) { snprintf(b, sizeof b, "FW:   v%u.%u", cu_resp_data[0], cu_resp_data[1]); L.push_back(b); }
    if (cu_cmd(CMD_GET_BATTERY_INFO, nullptr, 0) && cu_resp_dlen >= 3) { uint16_t mv = (cu_resp_data[0] << 8) | cu_resp_data[1]; snprintf(b, sizeof b, "Batt: %u mV  %u%%", mv, cu_resp_data[2]); L.push_back(b); }
    if (cu_cmd(CMD_GET_DEVICE_CHIP_ID, nullptr, 0) && cu_resp_dlen >= 1) { String s = "Chip: "; for (int i = 0; i < cu_resp_dlen && i < 8; i++) { char h[4]; snprintf(h, 4, "%02X", cu_resp_data[i]); s += h; } L.push_back(s); }
    if (cu_cmd(CMD_GET_DEVICE_MODE, nullptr, 0) && cu_resp_dlen >= 1) { snprintf(b, sizeof b, "Mode: %s", cu_resp_data[0] ? "reader" : "tag/emul"); L.push_back(b); }
    if (cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0) && cu_resp_dlen >= 1) { snprintf(b, sizeof b, "Slot: %u", cu_resp_data[0]); L.push_back(b); }
    if (L.empty()) L.push_back("no response");
    showLines(d, L);
  }
  void actReadHf(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "HF scan (place tag)...", color::Yellow, nullptr);
    uint8_t rm = 1; cu_cmd(CMD_CHANGE_DEVICE_MODE, &rm, 1); delay(60);
    std::vector<String> L;
    if (cu_cmd(CMD_HF14A_SCAN, nullptr, 0, 2500) && cu_resp_status == 0x00) {
      const uint8_t* d2 = cu_resp_data; int dl = cu_resp_dlen; int ul = (dl > 0) ? d2[0] : 0;
      if (ul >= 4 && ul <= 10 && 1 + ul + 3 <= dl) {
        String u = "UID: "; for (int i = 0; i < ul; i++) { char h[4]; snprintf(h, 4, "%02X", d2[1 + i]); u += h; u += ' '; } L.push_back(u);
        char b[40]; snprintf(b, sizeof b, "ATQA %02X%02X  SAK %02X", d2[1 + ul], d2[2 + ul], d2[3 + ul]); L.push_back(b);
      } else L.push_back("tag read (raw)");
    } else L.push_back("no 14443A tag");
    showLines(d, L);
  }
  void actReadLf(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "LF EM410x (place tag)...", color::Yellow, nullptr);
    uint8_t rm = 1; cu_cmd(CMD_CHANGE_DEVICE_MODE, &rm, 1); delay(60);
    std::vector<String> L;
    if (cu_cmd(CMD_EM410X_SCAN, nullptr, 0, 2500) && cu_resp_status == 0x40) {
      String s = "EM410x: "; for (int i = 0; i < cu_resp_dlen; i++) { char h[4]; snprintf(h, 4, "%02X", cu_resp_data[i]); s += h; } L.push_back(s);
    } else L.push_back("no EM410x tag");
    showLines(d, L);
  }
  void actMfDump(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "MIFARE: place tag...", color::Yellow, nullptr);
    if (!cu_hf_scan()) { msg(d, "No 14443A tag.", color::Red, nullptr); waitKey(); return; }
    int nb = cu_mf_block_count(cu_last_sak);
    uint8_t (*blk)[16] = (uint8_t(*)[16])malloc(256 * 16); uint8_t* known = (uint8_t*)malloc(256);
    if (!blk || !known) { if (blk) free(blk); if (known) free(known); msg(d, "Out of memory.", color::Red, nullptr); waitKey(); return; }
    char pm[32]; snprintf(pm, sizeof pm, "Reading %d blocks...", nb);
    msg(d, pm, color::Yellow, "trying key dictionary");
    int got = cu_mf_dump(nb, blk, known);
    char path[96]; bool okf = nfcSaveFlipper(cu_last_uid, cu_last_uidlen, cu_last_atqa, cu_last_sak, blk, nb, path, sizeof path);
    free(blk); free(known);
    std::vector<String> L; char b[48];
    String u = "UID: "; for (int i = 0; i < cu_last_uidlen; i++) { char h[4]; snprintf(h, 4, "%02X", cu_last_uid[i]); u += h; } L.push_back(u);
    snprintf(b, sizeof b, "Blocks: %d/%d read", got, nb); L.push_back(b);
    if (okf) { L.push_back("Saved:"); L.push_back(String(path)); } else L.push_back("SD save failed");
    showLines(d, L);
  }
  void actFindKeys(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "Find keys: place tag...", color::Yellow, nullptr);
    if (!cu_hf_scan()) { msg(d, "No 14443A tag.", color::Red, nullptr); waitKey(); return; }
    int nsec = (cu_last_sak == 0x18) ? 40 : 16;
    msg(d, "Checking keys (dict)...", color::Yellow, "may take a few s");
    bool hA[40], hB[40]; uint8_t kA[40][6], kB[40][6];
    if (!cu_mf_checkkeys(nsec, hA, kA, hB, kB)) { msg(d, "Check failed/timeout.", color::Red, nullptr); waitKey(); return; }
    char path[80]; int p = snprintf(path, sizeof path, "/evil/nfc/keys/cham_");
    for (int i = 0; i < cu_last_uidlen; i++) p += snprintf(path + p, sizeof path - p, "%02X", cu_last_uid[i]);
    snprintf(path + p, sizeof path - p, "_keys.txt");
    fs::File f = storage().open(path, "w", true); int nf = 0; std::vector<String> L;
    for (int s = 0; s < nsec; s++) {
      char la[24], lb[24]; int q;
      q = snprintf(la, sizeof la, "S%02d A:", s);
      if (hA[s]) { for (int j = 0; j < 6; j++) q += snprintf(la + q, sizeof la - q, "%02X", kA[s][j]); nf++; } else snprintf(la + q, sizeof la - q, "------------");
      q = snprintf(lb, sizeof lb, "    B:");
      if (hB[s]) { for (int j = 0; j < 6; j++) q += snprintf(lb + q, sizeof lb - q, "%02X", kB[s][j]); nf++; } else snprintf(lb + q, sizeof lb - q, "------------");
      L.push_back(la); L.push_back(lb);
      if (f) f.printf("%s %s\n", la, lb + 4);
    }
    if (f) f.close();
    char hd[40]; snprintf(hd, sizeof hd, "found %d/%d keys (SD)", nf, nsec * 2); L.insert(L.begin(), String(hd));
    showLines(d, L);
  }
  void actLfClone(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "Place EM410x to read...", color::Yellow, nullptr);
    if (!cu_em_scan()) { msg(d, "No EM410x tag.", color::Red, nullptr); waitKey(); return; }
    d.clear(color::Black); header(d, "Clone EM410x");
    String s = "Read ID: "; for (int i = 0; i < 5; i++) { char h[4]; snprintf(h, 4, "%02X", cu_last_em[i]); s += h; }
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 28), s.c_str());
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 48), "Place a blank T5577,"); d.text(lay::px(d, 6), lay::px(d, 62), "then press ENTER.");
    footer(d, "ENT=write  BACK=cancel"); d.flush();
    bool go = false; for (;;) { Keys k = keys(); if (k.nav == Nav::SELECT) { go = true; break; } if (k.nav == Nav::BACK) break; delay(10); }
    if (!go) return;
    bool ok = cu_em_clone_t55(cu_last_em);
    msg(d, ok ? "Cloned to T5577." : "Clone failed.", ok ? color::Green : color::Red, ok ? nullptr : "T5577 present?"); waitKey();
  }
  void subReader(Display& d) {
    const char* it[] = { "HF-14A scan", "MIFARE dump -> SD", "Find keys (dict)", "LF EM410x read", "Clone EM410x -> T5577" };
    for (;;) { int s = pick(d, "Reader", it, 5); if (s < 0) return;
      if (s == 0) actReadHf(d); else if (s == 1) actMfDump(d); else if (s == 2) actFindKeys(d); else if (s == 3) actReadLf(d); else actLfClone(d); }
  }

  void actSlot(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    uint8_t slot = 0, reader = 0;
    if (cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0) && cu_resp_dlen >= 1) slot = cu_resp_data[0];
    if (cu_cmd(CMD_GET_DEVICE_MODE, nullptr, 0) && cu_resp_dlen >= 1) reader = cu_resp_data[0];
    bool rd = true;
    for (;;) {
      if (rd) {
        d.clear(color::Black); header(d);
        char b[32]; snprintf(b, sizeof b, "Active slot: %u", slot);
        d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 10), lay::px(d, 30), b);
        snprintf(b, sizeof b, "Mode: %s", reader ? "reader" : "tag/emul");
        d.setText(reader ? color::Orange : color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 10), lay::px(d, 56), b);
        footer(d, ";/. slot  r/t mode  BACK"); d.flush(); rd = false;
      }
      Keys k = keys();
      if (k.nav == Nav::BACK) return;
      if (k.nav == Nav::UP)   { slot = (slot + 7) & 7; cu_cmd(CMD_SET_ACTIVE_SLOT, &slot, 1); rd = true; }
      if (k.nav == Nav::DOWN) { slot = (slot + 1) & 7; cu_cmd(CMD_SET_ACTIVE_SLOT, &slot, 1); rd = true; }
      if (k.ch == 'r' || k.ch == 'R') { reader = 1; cu_cmd(CMD_CHANGE_DEVICE_MODE, &reader, 1); rd = true; }
      if (k.ch == 't' || k.ch == 'T') { reader = 0; cu_cmd(CMD_CHANGE_DEVICE_MODE, &reader, 1); rd = true; }
      delay(10);
    }
  }
  void actSlotList(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "Reading slots...", color::Yellow, nullptr);
    uint16_t hf[8] = {0}, lf[8] = {0}; std::vector<String> L;
    if (cu_get_slot_info(hf, lf)) {
      uint8_t act = 0; if (cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0) && cu_resp_dlen >= 1) act = cu_resp_data[0];
      for (int i = 0; i < 8; i++) { char b[40]; snprintf(b, sizeof b, "%c%d HF:%s LF:%s", i == act ? '*' : ' ', i + 1, cu_tagtype_name(hf[i]), cu_tagtype_name(lf[i])); L.push_back(b); }
    } else L.push_back("no response");
    showLines(d, L);
  }
  void actSetType(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    const char* it[] = { "MIFARE 1K", "MIFARE 4K", "NTAG215", "EM410x" };
    uint16_t tt[] = { 1001, 1003, 1101, 100 };
    int s = pick(d, "Set tag type", it, 4); if (s < 0) return;
    uint8_t slot = 0; if (cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0) && cu_resp_dlen >= 1) slot = cu_resp_data[0];
    bool ok = cu_set_slot_type(slot, tt[s]);
    msg(d, ok ? "Tag type set." : "Failed.", ok ? color::Green : color::Red, ok ? "Save to persist" : nullptr); waitKey();
  }
  void subSlots(Display& d) {
    const char* it[] = { "List slots", "Select & Mode", "Set tag type", "Save config" };
    for (;;) { int s = pick(d, "Slots", it, 4); if (s < 0) return;
      if (s == 0) actSlotList(d); else if (s == 1) actSlot(d); else if (s == 2) actSetType(d);
      else { bool ok = cham::cu_slot_save(); msg(d, ok ? "Slots saved to flash." : "Save failed.", ok ? color::Green : color::Red, nullptr); waitKey(); } }
  }

  void actSetUid(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    if (cu_last_uidlen < 4) { msg(d, "No UID captured.", color::Orange, "do a HF scan first"); waitKey(); return; }
    bool ok = cu_set_anticoll(cu_last_uid, cu_last_uidlen, cu_last_atqa, cu_last_sak);
    msg(d, ok ? "UID set on slot." : "Failed.", ok ? color::Green : color::Red, ok ? "Save to persist" : nullptr); waitKey();
  }
  void actMfkey(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    uint8_t en = 1; cu_cmd(4004, &en, 1);
    uint32_t cnt = 0; if (cu_cmd(4005, nullptr, 0) && cu_resp_dlen >= 4)
      cnt = ((uint32_t)cu_resp_data[0] << 24) | (cu_resp_data[1] << 16) | (cu_resp_data[2] << 8) | cu_resp_data[3];
    std::vector<String> L; char b[48];
    snprintf(b, sizeof b, "Detection ON. nonces=%lu", (unsigned long)cnt); L.push_back(b);
    L.push_back("Emulate a slot, let a"); L.push_back("reader auth, then rerun.");
    if (cnt > 0) {
      fs::File f = storage().open("/evil/nfc/keys/cham_mfkey32.txt", "w", true); int saved = 0;
      uint8_t idx[4] = {0, 0, 0, 0};
      if (cu_cmd(4006, idx, 4, 3000) && cu_resp_status == 0x68) {
        const uint8_t* dd = cu_resp_data; int dl = cu_resp_dlen;
        for (int p = 0; p + 18 <= dl; p += 18) {
          if (f) { int bf = dd[p + 1]; char line[112];
            snprintf(line, sizeof line, "blk%u %c uid%02X%02X%02X%02X nt%02X%02X%02X%02X nr%02X%02X%02X%02X ar%02X%02X%02X%02X",
              dd[p], (bf & 1) ? 'B' : 'A', dd[p+2], dd[p+3], dd[p+4], dd[p+5], dd[p+6], dd[p+7], dd[p+8], dd[p+9],
              dd[p+10], dd[p+11], dd[p+12], dd[p+13], dd[p+14], dd[p+15], dd[p+16], dd[p+17]);
            f.println(line); saved++; }
        }
      }
      if (f) f.close();
      snprintf(b, sizeof b, "Saved %d nonces", saved); L.push_back(b);
      L.push_back("/evil/nfc/keys/cham_mfkey32.txt");
    }
    showLines(d, L);
  }
  void actLfEmu(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    if (!cu_have_em) { msg(d, "No EM410x id captured.", color::Orange, "read EM410x first"); waitKey(); return; }
    bool ok = cu_em_emulate(cu_last_em);
    msg(d, ok ? "Emulating EM410x." : "Failed.", ok ? color::Green : color::Red, ok ? "tag mode, saved" : nullptr); waitKey();
  }
  void subEmulate(Display& d) {
    const char* it[] = { "Mode: tag (emulate)", "Mode: reader", "Set UID (last HF scan)", "Emulate EM410x (LF)", "mfkey capture" };
    for (;;) { int s = pick(d, "Emulate", it, 5); if (s < 0) return;
      if (s == 0) { bool ok = cham::cu_set_tag(); msg(d, ok ? "Tag/emulate mode." : "Failed.", ok ? color::Green : color::Red, nullptr); waitKey(); }
      else if (s == 1) { bool ok = cham::cu_set_reader(); msg(d, ok ? "Reader mode." : "Failed.", ok ? color::Green : color::Red, nullptr); waitKey(); }
      else if (s == 2) actSetUid(d); else if (s == 3) actLfEmu(d); else actMfkey(d); }
  }

  void actChamToEvil(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    msg(d, "Reading slot emulator...", color::Yellow, nullptr);
    uint8_t uid[10] = {0}, atqa[2] = {0}, sak = 0; int ul = cu_get_anticoll(uid, atqa, &sak);
    int nb = sak == 0x18 ? 256 : (sak == 0x09 ? 20 : 64);
    uint8_t (*blk)[16] = (uint8_t(*)[16])malloc(256 * 16);
    if (!blk) { msg(d, "Out of memory.", color::Red, nullptr); waitKey(); return; }
    bool okread = true;
    for (int b = 0; b < nb && okread; b += 16) { int cnt = (nb - b) < 16 ? (nb - b) : 16; if (!cu_read_emu(b, cnt, &blk[b][0])) okread = false; }
    uint8_t fuid[10]; int ful; if (ul >= 4) { memcpy(fuid, uid, ul); ful = ul; } else { memcpy(fuid, blk[0], 4); ful = 4; }
    uint8_t fatqa[2] = { atqa[0], atqa[1] }; uint8_t fsak = sak ? sak : 0x08;
    char path[96]; bool okf = nfcSaveFlipper(fuid, ful, fatqa, fsak, blk, nb, path, sizeof path);
    free(blk);
    std::vector<String> L; char b[40]; snprintf(b, sizeof b, "Slot -> %d blocks %s", nb, okread ? "" : "(partial)"); L.push_back(b);
    if (okf) { L.push_back("Saved:"); L.push_back(String(path)); } else L.push_back("SD save failed");
    showLines(d, L);
  }
  void actEvilToCham(Display& d) {
    using namespace cham;
    if (!needLink(d)) return;
    std::vector<String> files;
    { fs::File dir = storage().open("/evil/nfc", "r", false);
      if (dir) { for (fs::File e = dir.openNextFile(); e; e = dir.openNextFile()) {
        String nm = e.name(); bool isdir = e.isDirectory(); e.close();
        if (!isdir && nm.endsWith(".nfc") && files.size() < 40) files.push_back(nm);
      } dir.close(); } }
    if (files.empty()) { msg(d, "No .nfc in /evil/nfc", color::Orange, nullptr); waitKey(); return; }
    std::vector<const char*> cs; for (auto& s : files) cs.push_back(s.c_str());
    int s = pick(d, "Pick .nfc", cs.data(), (int)cs.size()); if (s < 0) return;
    String path = files[s]; if (!path.startsWith("/")) path = "/evil/nfc/" + files[s];
    uint8_t uid[10] = {0}; int ul = 0;
    uint8_t (*blk)[16] = (uint8_t(*)[16])malloc(256 * 16);
    if (!blk) { msg(d, "Out of memory.", color::Red, nullptr); waitKey(); return; }
    int nb = nfcParseFlipper(path.c_str(), blk, 256, uid, &ul);
    if (nb <= 0) { free(blk); msg(d, "Parse failed.", color::Red, nullptr); waitKey(); return; }
    msg(d, "Writing to Chameleon...", color::Yellow, nullptr);
    uint8_t slot = 0; if (cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0) && cu_resp_dlen >= 1) slot = cu_resp_data[0];
    uint16_t tt = 1001; uint8_t atqa[2] = {0x04, 0x00}, sak = 0x08;
    if (nb > 64) { tt = 1003; atqa[0] = 0x02; sak = 0x18; } else if (nb <= 20) { tt = 1000; sak = 0x09; }
    cu_set_slot_type(slot, tt);
    if (ul < 4) { ul = 4; memcpy(uid, blk[0], 4); }
    cu_set_anticoll(uid, ul, atqa, sak);
    bool okw = true;
    for (int b = 0; b < nb && okw; b += 8) { int cnt = (nb - b) < 8 ? (nb - b) : 8; if (!cu_write_emu(b, &blk[b][0], cnt * 16)) okw = false; }
    free(blk);
    bool oks = cu_slot_save();
    std::vector<String> L; char b[40]; snprintf(b, sizeof b, "Slot %u <- %d blocks", slot, nb); L.push_back(b);
    L.push_back(okw ? "emu write OK" : "emu write FAIL"); L.push_back(oks ? "saved to flash" : "save FAIL");
    showLines(d, L);
  }
  void subTransfer(Display& d) {
    const char* it[] = { "Chameleon slot -> Evil", "Evil .nfc -> Chameleon" };
    for (;;) { int s = pick(d, "Transfer", it, 2); if (s < 0) return; if (s == 0) actChamToEvil(d); else actEvilToCham(d); }
  }

  void actPin(Display& d) {
    using namespace cham;
    char buf[7] = {0}; int n = 0; bool rd = true;
    for (;;) {
      if (rd) {
        d.clear(color::Black); header(d);
        d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 26), "Bind password (6 digits):");
        char cur[24]; snprintf(cur, sizeof cur, "current: %06lu", (unsigned long)cu_pin);
        d.setText(cham::GREY, color::Black, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 44), cur);
        d.setText(color::Green, color::Black, lay::big(d)); d.text(lay::px(d, 8), lay::px(d, 66), n ? buf : "______");
        footer(d, "type digits  ENT=set  BACK"); d.flush(); rd = false;
      }
      Keys k = keys();
      if (k.nav == Nav::BACK) return;
      if (k.nav == Nav::SELECT) { if (n == 6) { cu_pin = (uint32_t)atol(buf); msg(d, "PIN set.", color::Green, "Connect to apply"); waitKey(); } return; }
      if (k.ch >= '0' && k.ch <= '9' && n < 6) { buf[n++] = k.ch; buf[n] = 0; rd = true; }
      delay(10);
    }
  }

  void runMenu(Context& ctx) {
    using namespace cham;
    Display& d = ctx.display;
    const int lineH = lay::px(d, 17), listY = lay::px(d, 19), N = 7;
    int sel = 0, start = 0; bool draw = true;
    const int maxVis = (d.height() - listY - lay::px(d, 14)) / lineH;
    for (;;) {
      if (draw) {
        bool on = cu_is_connected();
        const char* items[N] = { on ? "Disconnect" : "Connect", "Device Info", "Reader  (HF/LF)", "Slots", "Emulate", "Transfer", "Set PIN" };
        if (sel < start) start = sel; if (sel >= start + maxVis) start = sel - maxVis + 1;
        d.clear(theme().menuBg); header(d); d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
        for (int i = 0; i < maxVis && (start + i) < N; i++) {
          int idx = start + i, y = listY + i * lineH;
          if (idx == sel) { d.fillRect(0, y, d.width(), lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
          else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
          d.text(lay::px(d, 10), y + lay::px(d, 2), items[idx]);
        }
        footer(d, ";/. ENT  BACK=exit"); d.flush(); draw = false;
      }
      Keys k = keys();
      if (k.nav == Nav::BACK) break;
      if (k.nav == Nav::UP) { sel = (sel - 1 + N) % N; draw = true; }
      if (k.nav == Nav::DOWN) { sel = (sel + 1) % N; draw = true; }
      if (k.nav == Nav::SELECT) {
        switch (sel) {
          case 0: actConnect(d); break; case 1: actInfo(d); break; case 2: subReader(d); break;
          case 3: subSlots(d); break; case 4: subEmulate(d); break; case 5: subTransfer(d); break;
          case 6: actPin(d); break;
        }
        draw = true;
      }
      delay(10);
    }
  }
};

// Headless ChameleonUltra serial console (V1 chameleon_console) over BLE. Unlike nfc/st25
// (stateless HAT), this is a stateful BLE client: 'connect' acquires the BLE radio (WiFi-XOR-BLE
// arbiter, so WiFi drops) and holds the link until 'disconnect'. Defined at evil:: scope and
// called from the kernel dispatcher; the on-screen Chameleon module remains the full UI.
void chameleonSerialConsole(const String& rawArgs) {
  using namespace cham;
  String a = rawArgs; a.trim();
  int sp = a.indexOf(' ');
  String sub = (sp < 0 ? a : a.substring(0, sp)); sub.toLowerCase();
  String rest = (sp < 0 ? String() : a.substring(sp + 1)); rest.trim();

  // ---- V1 chameleon_console (byte-for-byte). Two V2-only adaptations, noted:
  //  * connect prints V2's result line (the V1 BLE pairing trace lives in the
  //    Bluedroid callbacks V2 does not have; the NimBLE path cannot reproduce it).
  //  * scanlist/bleoff/bletest route BLE bring-up/teardown through the radio
  //    arbiter (acquire/release) instead of V1's raw BLEDevice::init/deinit; the
  //    arbiter is silent, so the printed heap report format is unchanged.
  //  reader/tag are V2-only extras kept working; everything else matches V1.
  if (sub == "" || sub == "help") {
    Serial.println("== chameleon (ChameleonUltra BLE) ==");
    Serial.println("  chameleon pin <123456>     set bind password before connect");
    Serial.println("  chameleon scanlist [secs]  list ALL advertising BLE (diagnostic)");
    Serial.println("  chameleon connect [secs]   scan + connect (pairs with pin)");
    Serial.println("  chameleon disconnect");
    Serial.println("  chameleon status");
    Serial.println("  chameleon version | chipid | batt");
    Serial.println("  chameleon mode r|t         reader / tag(emulate)");
    Serial.println("  chameleon modeget");
    Serial.println("  chameleon slot <0-7> | slotget");
    Serial.println("  chameleon scan             HF ISO-14443A scan (reader)");
    Serial.println("  chameleon dump             MIFARE Classic dump (reader)");
    Serial.println("  chameleon checkkeys        native dict key check -> SD");
    Serial.println("  chameleon em410x           LF EM410x scan (reader)");
    Serial.println("  chameleon lfclone          clone last EM410x id -> T5577");
    Serial.println("  chameleon lfemu [10hex]    emulate EM410x (LF)");
    Serial.println("  chameleon slotinfo         list slot tag types");
    Serial.println("  chameleon settype <s> <t>  set slot tag type");
    Serial.println("  chameleon save             persist slots to flash");
    Serial.println("  chameleon mfkey            enable detection + dump nonces");
    Serial.println("  chameleon raw14 <opt> <hex> raw 14A transceive (EMV/APDU)");
    Serial.println("  chameleon cmd <hhhh> [hex] raw protocol command");
    return;
  }
  if (sub == "pin")        { if (rest.length()) cu_pin = (uint32_t)rest.toInt(); Serial.printf("  pin = %06lu\n", (unsigned long)cu_pin); return; }
  if (sub == "scanlist")   { cu_scanlist(rest.length() ? (uint32_t)rest.toInt() : 8); return; }
  if (sub == "connect")    { radio().acquire(Radio::BLE);
    Serial.println(cu_connect(rest.length() ? (uint32_t)rest.toInt() : 8) ? "[cham] connected" : "[cham] connect failed (ChameleonUltra on + in range?)"); return; }
  if (sub == "disconnect") { cu_shutdown(); radio().release(); Serial.println("[cham] disconnected"); return; }
  if (sub == "status")     { Serial.printf("  %s\n", cu_is_connected() ? "connected" : "not connected"); return; }
  if (sub == "heap")       { Serial.printf("  free=%u  largest=%u  (sprite needs 32400)\n", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap()); return; }
  if (sub == "bleoff" || sub == "bleoffhard") {
    bool release = (sub == "bleoffhard");
    Serial.printf("  before: free=%u largest=%u\n", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
    cu_shutdown(); radio().release(); delay(60);   // V2: arbiter release() == deinit(false), frees the BLE heap region
    Serial.printf("  after %s: free=%u largest=%u\n", release ? "deinit(true)" : "deinit(false)", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
    return;
  }
  if (sub == "bletest") {   // isolate deinit heap behaviour without the Chameleon
    Serial.printf("  fresh:            largest=%u\n", (unsigned)ESP.getMaxAllocHeap());
    radio().acquire(Radio::BLE);
    Serial.printf("  after init:       largest=%u\n", (unsigned)ESP.getMaxAllocHeap());
    radio().release(); delay(60);
    Serial.printf("  after deinit(F):  largest=%u\n", (unsigned)ESP.getMaxAllocHeap());
    radio().acquire(Radio::BLE);
    radio().release(); delay(60);
    Serial.printf("  after deinit(F2): largest=%u\n", (unsigned)ESP.getMaxAllocHeap());
    return;
  }

  if (!cu_is_connected()) { Serial.println("[cham] not connected (run: chameleon connect)"); return; }

  if (sub == "version")  { cu_version(); return; }
  if (sub == "chipid")   { cu_chipid(); return; }
  if (sub == "batt" || sub == "battery") { cu_battery(); return; }
  if (sub == "mode")     { cu_set_mode(rest.startsWith("r")); return; }
  if (sub == "modeget")  { cu_get_mode(); return; }
  if (sub == "slot")     { cu_set_slot((uint8_t)rest.toInt()); return; }
  if (sub == "slotget")  { cu_get_slot(); return; }
  if (sub == "scan")     { cu_hf14a_scan(); return; }
  if (sub == "em410x")   { cu_em410x_scan(); return; }
  if (sub == "reader")   { Serial.println(cu_set_reader() ? "[cham] reader mode" : "[cham] fail"); return; }   // V2-only extra
  if (sub == "tag")      { Serial.println(cu_set_tag()    ? "[cham] tag mode"    : "[cham] fail"); return; }   // V2-only extra
  if (sub == "slotinfo") {
    uint16_t hf[8] = {0}, lf[8] = {0};
    if (!cu_get_slot_info(hf, lf)) { Serial.println("  no response"); return; }
    uint8_t act = 0; if (cu_cmd(CMD_GET_ACTIVE_SLOT, nullptr, 0) && cu_resp_dlen >= 1) act = cu_resp_data[0];
    for (int i = 0; i < 8; i++) Serial.printf("  %c slot%d  HF:%s  LF:%s\n", i == act ? '*' : ' ', i + 1, cu_tagtype_name(hf[i]), cu_tagtype_name(lf[i]));
    return;
  }
  if (sub == "dump") {    // reader MIFARE Classic dump (serial)
    if (!cu_hf_scan()) { Serial.println("  no 14443A tag"); return; }
    Serial.printf("  UID:"); for (int i = 0; i < cu_last_uidlen; i++) Serial.printf(" %02X", cu_last_uid[i]);
    Serial.printf("  ATQA %02X%02X SAK %02X\n", cu_last_atqa[0], cu_last_atqa[1], cu_last_sak);
    int nb = cu_mf_block_count(cu_last_sak);
    uint8_t (*blk)[16] = (uint8_t(*)[16])malloc(256 * 16); uint8_t* known = (uint8_t*)malloc(256);
    if (!blk || !known) { if (blk) free(blk); if (known) free(known); Serial.println("  OOM"); return; }
    int got = cu_mf_dump(nb, blk, known);
    Serial.printf("  %d/%d blocks read\n", got, nb);
    for (int b = 0; b < nb; b++) { Serial.printf("  blk%02d%s:", b, known[b] ? "" : "?");
      for (int j = 0; j < 16; j++) Serial.printf(" %02X", blk[b][j]); Serial.println(); }
    free(blk); free(known);
    return;
  }
  if (sub == "checkkeys") {   // native dictionary key check across sectors
    if (!cu_hf_scan()) { Serial.println("  no 14443A tag"); return; }
    int nsec = (cu_last_sak == 0x18) ? 40 : 16;
    bool hA[40], hB[40]; uint8_t kA[40][6], kB[40][6];
    Serial.printf("  checking %d sectors (%d-key dict)...\n", nsec, CU_MF_NKEYS);
    if (!cu_mf_checkkeys(nsec, hA, kA, hB, kB)) { Serial.println("  check failed/timeout"); return; }
    char path[80]; int p = snprintf(path, sizeof path, "/evil/nfc/keys/cham_");
    for (int i = 0; i < cu_last_uidlen; i++) p += snprintf(path + p, sizeof path - p, "%02X", cu_last_uid[i]);
    snprintf(path + p, sizeof path - p, "_keys.txt");
    fs::File f = storage().open(path, "w", true); int nf = 0;   // V2: storage() facade (makeParent) replaces V1 evilFS().mkdir/evilFS().open
    for (int s = 0; s < nsec; s++) {
      Serial.printf("  S%02d A:", s); if (hA[s]) { for (int j = 0; j < 6; j++) Serial.printf("%02X", kA[s][j]); nf++; } else Serial.print("------------");
      Serial.print(" B:"); if (hB[s]) { for (int j = 0; j < 6; j++) Serial.printf("%02X", kB[s][j]); nf++; } else Serial.print("------------");
      Serial.println();
      if (f) { f.printf("S%02d A:", s); if (hA[s]) for (int j = 0; j < 6; j++) f.printf("%02X", kA[s][j]); else f.print("------------");
               f.print(" B:"); if (hB[s]) for (int j = 0; j < 6; j++) f.printf("%02X", kB[s][j]); else f.print("------------"); f.println(); }
    }
    if (f) f.close();
    Serial.printf("  found %d/%d keys, saved %s\n", nf, nsec * 2, path);
    return;
  }
  if (sub == "mfkey") {   // enable detection + count + dump nonce log
    uint8_t en = 1; cu_cmd(4004, &en, 1);
    uint32_t cnt = 0; if (cu_cmd(4005, nullptr, 0) && cu_resp_dlen >= 4)
      cnt = ((uint32_t)cu_resp_data[0] << 24) | (cu_resp_data[1] << 16) | (cu_resp_data[2] << 8) | cu_resp_data[3];
    Serial.printf("  detection ON, nonces=%lu\n", (unsigned long)cnt);
    if (cnt) { uint8_t idx[4] = {0,0,0,0};
      if (cu_cmd(4006, idx, 4, 3000) && cu_resp_status == 0x68) {
        const uint8_t* d = cu_resp_data; int dl = cu_resp_dlen;
        for (int p = 0; p + 18 <= dl; p += 18) Serial.printf("  blk%u %c uid%02X%02X%02X%02X nt%02X%02X%02X%02X nr%02X%02X%02X%02X ar%02X%02X%02X%02X\n",
          d[p], (d[p+1]&1)?'B':'A', d[p+2],d[p+3],d[p+4],d[p+5], d[p+6],d[p+7],d[p+8],d[p+9], d[p+10],d[p+11],d[p+12],d[p+13], d[p+14],d[p+15],d[p+16],d[p+17]);
      }
    }
    return;
  }
  if (sub == "settype") { // settype <slot> <mf1k|mf4k|ntag215|em410x>
    int s2 = rest.indexOf(' '); if (s2 < 0) { Serial.println("  usage: settype <slot> <mf1k|mf4k|ntag215|em410x>"); return; }
    uint8_t slot = (uint8_t)rest.substring(0, s2).toInt(); String ty = rest.substring(s2 + 1); ty.trim();
    uint16_t tt = ty == "mf4k" ? 1003 : ty == "ntag215" ? 1101 : ty == "em410x" ? 100 : 1001;
    Serial.printf("  settype slot%u %s: %s\n", slot, ty.c_str(), cu_set_slot_type(slot, tt) ? "ok" : "fail"); return;
  }
  if (sub == "save") { Serial.printf("  slot save: %s\n", cu_slot_save() ? "ok" : "fail"); return; }
  if (sub == "lfclone") {   // clone last-read EM410x id onto a blank T5577
    if (!cu_have_em) { Serial.println("  no EM id (run: chameleon em410x first)"); return; }
    Serial.print("  cloning"); for (int i = 0; i < 5; i++) Serial.printf(" %02X", cu_last_em[i]);
    Serial.printf(" -> T5577: %s\n", cu_em_clone_t55(cu_last_em) ? "ok" : "fail"); return;
  }
  if (sub == "lfemu") {     // lfemu [5-byte hex] (defaults to last read EM id)
    uint8_t id[5]; bool have = false;
    String h = rest; h.replace(" ", "");
    if (h.length() >= 10) { for (int i = 0; i < 5; i++) id[i] = (uint8_t)strtol(h.substring(i*2, i*2+2).c_str(), nullptr, 16); have = true; }
    else if (cu_have_em) { memcpy(id, cu_last_em, 5); have = true; }
    if (!have) { Serial.println("  usage: chameleon lfemu <10 hex> (or em410x first)"); return; }
    Serial.printf("  emulate EM410x: %s\n", cu_em_emulate(id) ? "ok (tag mode, saved)" : "fail"); return;
  }
  if (sub == "raw14") {     // raw14 <optHex> <dataHex> - arbitrary 14A transceive
    int s2 = rest.indexOf(' ');
    String oh = (s2 < 0 ? rest : rest.substring(0, s2));
    String dh = (s2 < 0 ? String() : rest.substring(s2 + 1)); dh.replace(" ", "");
    uint8_t opt = (uint8_t)strtol(oh.c_str(), nullptr, 16);
    uint8_t data[128]; int dl = 0;
    for (int i = 0; i + 1 < (int)dh.length() && dl < 128; i += 2) data[dl++] = (uint8_t)strtol(dh.substring(i, i+2).c_str(), nullptr, 16);
    uint8_t out[256]; int n = cu_raw14(opt, dl ? data : nullptr, dl, 500, out, sizeof out);
    if (n < 0) { Serial.println("  raw14: no reply"); return; }
    Serial.printf("  resp (%d):", n); for (int i = 0; i < n; i++) Serial.printf(" %02X", out[i]); Serial.println(); return;
  }
  if (sub == "cmd") {
    int s2 = rest.indexOf(' ');
    String ch = (s2 < 0 ? rest : rest.substring(0, s2));
    String dh = (s2 < 0 ? String() : rest.substring(s2 + 1)); dh.replace(" ", "");
    uint16_t cmd = (uint16_t)strtol(ch.c_str(), nullptr, 16);
    uint8_t data[256]; int dl = 0;
    for (int i = 0; i + 1 < (int)dh.length() && dl < 256; i += 2)
      data[dl++] = (uint8_t)strtol(dh.substring(i, i + 2).c_str(), nullptr, 16);
    if (!cu_cmd(cmd, dl ? data : nullptr, dl, 2500)) { Serial.println("  no reply"); return; }
    cu_print_resp_hex("cmd"); return;
  }
  Serial.println("[cham] unknown subcommand (try: chameleon help)");
}

}  // namespace evil

#else  // ---- Tab5 (ESP32-P4): BLE runs on the C6; Chameleon GATT client not wired ----
// Chameleon is a bonded/encrypted GATT *central* speaking the ChameleonUltra NUS
// protocol: scan -> connect -> pair (passkey) -> NUS write + notify (cu_cmd transport).
// The whole transport above is built on NimBLE-host types (BLEClient, BLESecurity,
// BLERemoteCharacteristic, ble_store_util_delete_peer, ble_gap_conn_cancel,
// BLEDevice::setOwnAddrType, BLE_OWN_ADDR_*), none of which exist on the Tab5.
// C6BLE exposes a clean BLE scan AND a full GATT client (C6BLE::Client: connect /
// discoverServices / discoverChars / read / write / subscribe / setNotifyCb /
// secure(pin)), so a faithful port IS possible as a follow-up - but it means rebuilding
// cu_connect / cu_cmd / cu_notify_cb / the security callbacks on C6BLE::Client, which is
// out of scope here. Rather than fake a half-working link, the Tab5 build reports
// "not supported" so the firmware links cleanly and the gap is explicit.
namespace evil {
class ChameleonModule : public Module {
 public:
  const char* name() const override { return "Chameleon"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_SD; }
  bool enter(Context& ctx) override {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::Orange, color::Black, lay::title(d));
    d.text(lay::px(d, 8), lay::px(d, 36), "Chameleon");
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 8), lay::px(d, 60), "Not supported on Tab5");
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 8), lay::px(d, 82), "BLE GATT client over C6");
    d.text(lay::px(d, 8), lay::px(d, 96), "not wired yet. BACK=exit");
    d.flush();
    return true;   // show the notice; no radio acquired
  }
  Tick loop(Context& ctx) override { return ctx.nav == Nav::BACK ? Tick::DONE : Tick::CONTINUE; }
};
// Serial console hook the kernel links against (src/core/kernel.cpp). Inert on Tab5:
// the ChameleonUltra transport is not ported to C6BLE (see the module comment above).
void chameleonSerialConsole(const String&) {
  Serial.println(F("chameleon: not supported on Tab5 (BLE GATT client over C6 not wired)"));
}
}  // namespace evil

#endif  // !BOARD_TAB5 (full NimBLE implementation vs Tab5 "not supported" stub)

#else  // ---- Bluedroid (classic ESP32, e.g. Core2): inert stub so every board links ----
#include <Arduino.h>
#include "../../core/module.h"
namespace evil {
class ChameleonModule : public Module {
 public:
  const char* name() const override { return "Chameleon"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_SD; }
  bool enter(Context&) override { return false; }  // NimBLE-host only; not ported to Bluedroid
  Tick loop(Context&) override { return Tick::DONE; }
};
// Serial console hook the kernel links against (src/core/kernel.cpp). Inert on
// Bluedroid: the ChameleonUltra BLE console needs the NimBLE host.
void chameleonSerialConsole(const String&) {
  Serial.println(F("chameleon: unavailable (NimBLE-host only; this board uses Bluedroid)"));
}
}  // namespace evil
#endif
