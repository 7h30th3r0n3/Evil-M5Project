#pragma once
// evilpins.conf: optional SD pin-override file, format-aligned with Bruce's
// /brucePins.conf so a community board's Bruce pin map is (nearly) drop-in.
//
//   - JSON, top level keyed by the device MAC ("AA:BB:..."), with a "*" wildcard
//     block as an Evil convenience for "any device". A FLAT file (groups at the
//     root, no MAC key) is also accepted.
//   - Per-bus objects reuse Bruce's names and keys, e.g.
//       "CC1101_Pins": { "sck":40, "miso":39, "mosi":14, "cs":5, "io0":15, "io2":-1 }
//     Evil extensions add keys Bruce lacks but Evil hardware needs (e.g. "rfsw"
//     for the CC1101 Cap RF switch). A missing file, block, or key -> the caller's
//     default is returned, so stock boards stay byte-identical (0 behaviour change).
//
// No ArduinoJson dependency (V2 has none): a small, targeted scraper pulls the
// integer for a known group.key. Loaded lazily once (on the first radio enter),
// capped at 8 KiB, cached as a String. This is a per-viewer opt-in override file.
#include <Arduino.h>
#include "sd_card.h"
#if defined(EVIL_HAS_LFS)
#include <LittleFS.h>   // SD-less boards (StickS3, sticks): read /evil/evilpins.conf from LittleFS
#endif
#include <ctype.h>
#include <esp_mac.h>

namespace evilpins {

inline String& raw()  { static String s; return s; }
inline bool&   tried(){ static bool t = false; return t; }

inline String macStr() {
  uint8_t m[6]; esp_read_mac(m, ESP_MAC_WIFI_STA);
  char b[18]; snprintf(b, sizeof b, "%02X:%02X:%02X:%02X:%02X:%02X",
                       m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}

inline void reload() {
  raw() = "";
  tried() = false;
}

inline void ensureLoaded() {
  if (tried()) return;
  tried() = true;                       // cache miss too; callers invoke reload() explicitly on module enter
  // The whole Evil data tree lives under /evil, so the pin-override file does too:
  // /evil/evilpins.conf, nowhere else. SD-less boards read it from LittleFS.
  File f = SD.open("/evil/evilpins.conf", FILE_READ);
#if defined(EVIL_HAS_LFS)
  if (!f) f = LittleFS.open("/evil/evilpins.conf", FILE_READ);   // SD-less fallback (StickS3)
#endif
  if (!f) return;
  size_t n = f.size();
  if (n == 0 || n > 8192) { f.close(); return; }
  String s; s.reserve(n + 1);
  while (f.available()) s += (char)f.read();
  f.close();
  raw() = s;
  Serial.printf("[EVILPINS] /evil/evilpins.conf loaded (%u bytes), mac=%s\n",
                (unsigned)s.length(), macStr().c_str());
}

// Range [outStart,outEnd) between the braces of the object named `name` (search
// from `from`). Brace-matched so nested objects are handled. false if absent.
inline bool findObj(const String& s, int from, const char* name, int& outStart, int& outEnd) {
  String tok = String('"') + name + '"';
  int k = s.indexOf(tok, from);
  if (k < 0) return false;
  int br = s.indexOf('{', k);
  if (br < 0) return false;
  int depth = 0; bool inStr = false;
  for (int i = br; i < (int)s.length(); i++) {
    char c = s[i];
    if (inStr) { if (c == '\\') { i++; continue; } if (c == '"') inStr = false; continue; }
    if (c == '"') inStr = true;
    else if (c == '{') depth++;
    else if (c == '}') { if (--depth == 0) { outStart = br + 1; outEnd = i; return true; } }
  }
  return false;
}

// Integer value of "key": <int> within s[from,to). Sets found=true if parsed cleanly.
inline int findIntFound(const String& s, int from, int to, const char* key, int def, bool& found) {
  found = false;
  String tok = String('"') + key + '"';
  int k = s.indexOf(tok, from);
  if (k < 0 || k >= to) return def;
  int c = s.indexOf(':', k);
  if (c < 0 || c >= to) return def;
  int i = c + 1;
  while (i < to && (s[i] == ' ' || s[i] == '\t')) i++;
  bool neg = false;
  if (i < to && (s[i] == '-' || s[i] == '+')) { neg = (s[i] == '-'); i++; }
  if (i >= to || !isdigit((unsigned char)s[i])) return def;
  long v = 0;
  while (i < to && isdigit((unsigned char)s[i])) { v = v * 10 + (s[i] - '0'); i++; }
  found = true;
  return (int)(neg ? -v : v);
}

inline int findInt(const String& s, int from, int to, const char* key, int def) {
  bool ok = false;
  return findIntFound(s, from, to, key, def, ok);
}

inline bool resolveGroupRange(const String& s, const char* group, int& os, int& oe) {
  if (s.length() == 0) return false;
  int ds = 0, de = s.length(), gs, ge;
  String mac = macStr();
  if      (findObj(s, 0, mac.c_str(), gs, ge)) { ds = gs; de = ge; }   // MAC block
  else if (findObj(s, 0, "*",         gs, ge)) { ds = gs; de = ge; }   // wildcard block
  // else flat: scan the whole file.
  if (!findObj(s, ds, group, os, oe)) return false;
  if (os >= de) return false;             // group lives in a different device block
  return true;
}

inline bool hasGroup(const char* group) {
  ensureLoaded();
  int os = 0, oe = 0;
  return resolveGroupRange(raw(), group, os, oe);
}

// pin(group,key,def): device block (this MAC, else "*", else flat root) -> group
// object -> integer key. Any miss returns def. group e.g. "CC1101_Pins".
inline int pin(const char* group, const char* key, int def) {
  ensureLoaded();
  int os = 0, oe = 0;
  if (!resolveGroupRange(raw(), group, os, oe)) return def;
  return findInt(raw(), os, oe, key, def);
}

// pinAlias(group,key,alias,def): tries primary key first, then alias (e.g. "io0" / "gdo0").
inline int pinAlias(const char* group, const char* key, const char* alias, int def) {
  ensureLoaded();
  int os = 0, oe = 0;
  if (!resolveGroupRange(raw(), group, os, oe)) return def;
  bool found = false;
  int v = findIntFound(raw(), os, oe, key, def, found);
  if (found) return v;
  if (alias && alias[0]) {
    v = findIntFound(raw(), os, oe, alias, def, found);
    if (found) return v;
  }
  return def;
}

// Convenience: SX126x LoRa control pins from "LoRa_Pins". Bruce keys cs=NSS,
// io0=DIO1/IRQ; Evil extensions rst, busy (the 6-key Bruce struct has no RST/BUSY).
// The SPI data pins stay on the shared global bus. Each arg keeps its value if the
// file/block/key is absent, so stock boards are unchanged.
inline void loadLora(int& nss, int& irq, int& rst, int& busy) {
#if !defined(BOARD_PAPERMONO)   // soldered radio: a card prepared for another board must not move its pins
  nss  = pin("LoRa_Pins", "cs",   nss);
  irq  = pin("LoRa_Pins", "io0",  irq);
  rst  = pin("LoRa_Pins", "rst",  rst);
  busy = pin("LoRa_Pins", "busy", busy);
#endif
}

// Convenience: nRF24L01+ pins from "NRF24_Pins". Bruce keys: sck/miso/mosi on the
// shared SPI bus, cs=CSN, io0=CE (Evil maps io0->CE, as the PINGEQUA Hydra RF /
// cardputer-adv-cc1101-nrf24-auto-switch brucePins.conf does). io2/IRQ unused here.
// Each arg keeps its value if the file/block/key is absent, so stock boards are unchanged.
inline void loadNrf24(int& sck, int& miso, int& mosi, int& csn, int& ce) {
  if (!hasGroup("NRF24_Pins")) return;
  sck  = pin("NRF24_Pins", "sck",  sck);
  miso = pin("NRF24_Pins", "miso", miso);
  mosi = pin("NRF24_Pins", "mosi", mosi);
  csn  = pin("NRF24_Pins", "cs",   csn);
  ce   = pinAlias("NRF24_Pins", "io0", "ce", ce);
}

}  // namespace evilpins
