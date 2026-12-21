#pragma once
// Full module when BLE is available: native NimBLE off Tab5, or the ESP32-C6 (via C6BLE) on the
// Tab5 (host NimBLE off = EVIL_BLE_DISABLED, but the C6 runs the BLE stack). Stubbed only on
// boards with neither (classic-ESP32 Core2: Bluedroid gated out for the 128K IRAM budget).
#if !defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)
// BLE Beacon Scan - FAITHFUL port of V1 beaconScanMenu() / bcn_draw / bcn_detail
// (passive iBeacon + Eddystone recon). Pixel-exact: cyan 0x0841-barred header
// "Beacon Scan N", 9-row list (type tag + rssi + per-type info), navy selection,
// "Scanning beacons..." placeholder, 0x5AEB footer; ENTER opens a per-beacon
// detail screen. Decodes iBeacon (Apple 4C 00 02 15) and Eddystone service
// 0xFEAA frames (UID/URL/TLM/EID) byte-for-byte from the raw advertisement.
// Continuous callback scan (V1 behaviour: responsive nav + live-accumulating list).
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <string>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // Tab5: scan + ADV parse on the C6 (AdvDevice is a BLEAdvertisedDevice work-alike)
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEUUID.h>
#endif
#include "../../core/module.h"
#include "../../core/str_compat.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

namespace bcn {
// Per-backend type aliases: the decode()/onResult bodies below are identical across backends
// because C6BLE::AdvDevice mirrors BLEAdvertisedDevice's getter surface.
#if defined(BOARD_TAB5)
using AdvDev   = C6BLE::AdvDevice;
using UuidT    = C6BLE::Uuid;
#else
using AdvDev   = BLEAdvertisedDevice;
using UuidT    = BLEUUID;
#endif
enum { IBEACON = 0, UID, URL, TLM, EID };
struct Entry {
  uint8_t  mac[6];
  int      rssi;
  uint8_t  type;
  uint8_t  uuid[16];   // iBeacon proximity UUID
  uint16_t major, minor;
  int8_t   txp;
  uint8_t  ns[10];     // Eddystone-UID namespace
  uint8_t  inst[6];    // Eddystone-UID instance / EID
  char     url[48];    // Eddystone-URL
  uint16_t battmv;     // Eddystone-TLM
  float    tempC;
  uint32_t advcnt;
  uint32_t lastSeen;
};
static constexpr int MAX = 40;
static Entry*        s_list = nullptr;   // lazy: calloc in enter(), free in exit() (~4.6K)
static volatile int  s_count = 0;
static portMUX_TYPE  s_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool s_active = false;

inline int findIdx(const uint8_t* mac, uint8_t type) {
  for (int i = 0; i < s_count; i++)
    if (s_list[i].type == type && memcmp(s_list[i].mac, mac, 6) == 0) return i;
  return -1;
}

// Eddystone-URL compression scheme, verbatim from V1 bcn_url_decode.
inline void urlDecode(const uint8_t* d, int len, char* out, int outsz) {
  static const char* SCHEME[] = { "http://www.", "https://www.", "http://", "https://" };
  static const char* SUF[]    = { ".com/", ".org/", ".edu/", ".net/", ".info/", ".biz/", ".gov/",
                                  ".com",  ".org",  ".edu",  ".net",  ".info",  ".biz",  ".gov" };
  int o = 0;
  if (len < 1) { out[0] = 0; return; }
  uint8_t sc = d[0];
  if (sc < 4) { const char* p = SCHEME[sc]; while (*p && o < outsz - 1) out[o++] = *p++; }
  for (int i = 1; i < len && o < outsz - 1; i++) {
    uint8_t c = d[i];
    if (c < 14) { const char* p = SUF[c]; while (*p && o < outsz - 1) out[o++] = *p++; }
    else if (c >= 0x20 && c < 0x7f) out[o++] = (char)c;
  }
  out[o] = 0;
}

inline const char* typeStr(uint8_t t) {
  switch (t) { case IBEACON: return "iBcn"; case UID: return "eUID";
    case URL: return "eURL"; case TLM: return "eTLM"; default: return "eEID"; }
}

// Decode one advertisement into e; returns true if it is a beacon we track.
inline bool decode(AdvDev& dev, Entry& e) {
  memset(&e, 0, sizeof(e));
  memcpy(e.mac, dev.getAddress().getNative(), 6);
  e.rssi = dev.getRSSI();

  // iBeacon (ManufData 4C 00 02 15 ...)
  if (dev.haveManufacturerData()) {
    std::string m = toStd(dev.getManufacturerData());
    if (m.size() >= 25 && (uint8_t)m[0] == 0x4C && (uint8_t)m[1] == 0x00 &&
        (uint8_t)m[2] == 0x02 && (uint8_t)m[3] == 0x15) {
      e.type = IBEACON;
      memcpy(e.uuid, m.data() + 4, 16);
      e.major = ((uint16_t)(uint8_t)m[20] << 8) | (uint8_t)m[21];
      e.minor = ((uint16_t)(uint8_t)m[22] << 8) | (uint8_t)m[23];
      e.txp   = (int8_t)m[24];
      return true;
    }
  }
  // Eddystone (service data 0xFEAA)
#if defined(BOARD_TAB5)
  static UuidT EDDY(std::string("feaa"));   // C6BLE::getServiceDataUUID returns lowercase "feaa"
#else
  static UuidT EDDY((uint16_t)0xFEAA);
#endif
  int n = dev.getServiceDataCount();
  for (int i = 0; i < n; i++) {
    if (!dev.getServiceDataUUID(i).equals(EDDY)) continue;
    std::string sd = toStd(dev.getServiceData(i));
    if (sd.size() < 1) break;
    uint8_t ft = (uint8_t)sd[0];
    const uint8_t* d = (const uint8_t*)sd.data();
    int len = sd.size();
    if (ft == 0x00 && len >= 18) {            // UID
      e.type = UID; memcpy(e.ns, d + 2, 10); memcpy(e.inst, d + 12, 6);
      e.txp = (int8_t)d[1]; return true;
    } else if (ft == 0x10 && len >= 3) {       // URL
      e.type = URL; e.txp = (int8_t)d[1];
      urlDecode(d + 2, len - 2, e.url, sizeof(e.url)); return true;
    } else if (ft == 0x20 && len >= 14) {      // TLM
      e.type = TLM;
      e.battmv = ((uint16_t)d[2] << 8) | d[3];
      e.tempC  = (float)((int16_t)(((uint16_t)d[4] << 8) | d[5])) / 256.0f;
      e.advcnt = ((uint32_t)d[6] << 24) | ((uint32_t)d[7] << 16) | ((uint32_t)d[8] << 8) | d[9];
      return true;
    } else if (ft == 0x30 && len >= 10) {      // EID
      e.type = EID; e.txp = (int8_t)d[1]; memcpy(e.inst, d + 2, 6); return true;
    }
    break;
  }
  return false;
}

class ScanCB : public
#if defined(BOARD_TAB5)
    C6BLE::ScanCallbacks
#else
    BLEAdvertisedDeviceCallbacks
#endif
{
 public:
#if defined(BOARD_TAB5)
  void onResult(AdvDev& dev) override {
#else
  void onResult(BLEAdvertisedDevice dev) override {
#endif
    if (!s_active) return;
    Entry e;
    if (!decode(dev, e)) return;
    e.lastSeen = millis();
    portENTER_CRITICAL(&s_mux);
    if (!s_list) { portEXIT_CRITICAL(&s_mux); return; }   // lazy buffer down: bail safely
    int idx = findIdx(e.mac, e.type);
    if (idx < 0 && s_count < MAX) idx = s_count++;
    if (idx >= 0) s_list[idx] = e;
    portEXIT_CRITICAL(&s_mux);
  }
};
static ScanCB s_cb;
}  // namespace bcn

class BeaconScanModule : public Module {
 public:
  const char* name() const override { return "Beacon Scan"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 72; }  // BLE scan + list (no sprite: direct draw)

  bool enter(Context& ctx) override {
    // V1 used an 8bpp M5Canvas (~32K) for a flicker-free list. Allocate it BEFORE BLE: NimBLE
    // shatters the largest free block below 32K once up, so a buffer after it failed and the
    // list flickered on every 400ms redraw; on the clean menu heap (~37K block) it fits.
    buffered_ = ctx.display.beginBuffer(8);
    radio().acquire(Radio::BLE);
    bcn::s_list = (bcn::Entry*)calloc(bcn::MAX, sizeof(bcn::Entry));
    if (!bcn::s_list) { if (buffered_) ctx.display.endBuffer(); radio().release(); return false; }
    portENTER_CRITICAL(&bcn::s_mux); bcn::s_count = 0; portEXIT_CRITICAL(&bcn::s_mux);
    bcn::s_active = true;
#if defined(BOARD_TAB5)
    C6BLE::begin();
    C6BLE::setScanCallbacks(&bcn::s_cb);
    C6BLE::scanStart(true, 160, 160);   // active continuous scan on the C6 (itvl/win = V1)
#else
    scan_ = BLEDevice::getScan();
    scan_->stop();
    scan_->clearResults();
    scan_->setAdvertisedDeviceCallbacks(&bcn::s_cb, true);
    scan_->setActiveScan(true);
    scan_->setInterval(160);
    scan_->setWindow(160);
    scan_->start(0, nullptr, false);   // continuous, callback-driven (V1)
#endif
    sel_ = 0; top_ = 0; detail_ = false; lastDraw_ = 0;
    /* scroll list: direct draw, no sprite buffer (heap safety) */       // V1 used a 240x135 8bpp M5Canvas (~32KB); flicker-free
    return true;
  }

  Tick loop(Context& ctx) override {
    if (detail_) {
      // V1 bcn_detail exits on BKSP or ENTER; footer reads "BKSP=back". On the
      // Cardputer the physical Backspace is delivered as ctx.key=='\b' (not
      // Nav::BACK), so honour it too, keeping Nav::BACK/SELECT for ESC/ENTER and
      // button-only boards.
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT || ctx.key == '\b') { detail_ = false; lastDraw_ = 0; }
      return Tick::CONTINUE;
    }
    // V1 list exits on BKSP (footer "BKSP=exit"); mirror it via ctx.key=='\b'.
    if (ctx.nav == Nav::BACK || ctx.key == '\b') return Tick::DONE;
    int cnt; portENTER_CRITICAL(&bcn::s_mux); cnt = bcn::s_count; portEXIT_CRITICAL(&bcn::s_mux);
    if (ctx.nav == Nav::DOWN && cnt > 0)      { sel_ = (sel_ + 1) % cnt; lastDraw_ = 0; }
    else if (ctx.nav == Nav::UP && cnt > 0)   { sel_ = (sel_ - 1 + cnt) % cnt; lastDraw_ = 0; }
    if (ctx.nav == Nav::SELECT && cnt > 0)    { drawDetail(ctx); detail_ = true; return Tick::CONTINUE; }
    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + 9) top_ = sel_ - 8;
    uint32_t now = millis();
    if (now - lastDraw_ > 400) { lastDraw_ = now; drawList(ctx); }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    bcn::s_active = false;
#if defined(BOARD_TAB5)
    C6BLE::scanStop();
    C6BLE::setScanCallbacks(nullptr);
#else
    if (scan_) {
      scan_->stop();
      scan_->setAdvertisedDeviceCallbacks(nullptr);
      scan_->clearResults();
    }
#endif
    delay(20);   // let any in-flight callback finish before teardown
    portENTER_CRITICAL(&bcn::s_mux); bcn::Entry* tmp = bcn::s_list; bcn::s_list = nullptr; bcn::s_count = 0; portEXIT_CRITICAL(&bcn::s_mux);
    free(tmp);
    radio().release();
    if (buffered_) { ctx.display.endBuffer(); buffered_ = false; }   // back to direct for the exit msg
    // V1 ends with waitAndReturnToMenu("Beacon Scan stopped"): clear, centered
    // message in menuTextUnfoc at textSize 1.5, then a 1500 ms hold before the
    // Kernel redraws the menu. charWidth 10 for layout (matches V1).
    Display& d = ctx.display;
    const char* msg = "Beacon Scan stopped";
    int sx = (d.width() - (int)strlen(msg) * lay::px(d, 10)) / 2;
    int sy = (d.height() - lay::px(d, 12)) / 2;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(sx, sy, msg);
    d.flush();
    uint32_t t0 = millis();
    while (millis() - t0 < 1500) delay(50);
  }

 private:
  static constexpr Color CYAN = 0x065B;  // V1 color565(0,200,220)
  static constexpr Color HBAR = 0x0841;  // header/footer bar
  static constexpr Color FOOT = 0x5AEB;  // footer text

  void drawList(Context& ctx) {
    using namespace bcn;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    Entry snap[MAX]; int cnt;
    portENTER_CRITICAL(&s_mux);
    cnt = s_count; for (int i = 0; i < cnt; i++) snap[i] = s_list[i];
    portEXIT_CRITICAL(&s_mux);

    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 16), HBAR);
    d.drawFastHLine(0, lay::px(d, 16), W, CYAN);
    char hdr[24]; snprintf(hdr, sizeof(hdr), "Beacon Scan  %d", cnt);
    d.setText(CYAN, HBAR, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 2), hdr);

    int y = lay::px(d, 20); const int maxVis = 9;
    for (int oi = top_; oi < cnt && oi < top_ + maxVis; oi++) {
      Entry& b = snap[oi];
      bool s_ = (oi == sel_);
      if (s_) d.fillRect(0, y, W, lay::px(d, 12), theme().menuSelBg);
      char info[40];
      if (b.type == IBEACON)
        snprintf(info, sizeof(info), "%02X%02X..%02X%02X M%u m%u",
                 b.uuid[0], b.uuid[1], b.uuid[14], b.uuid[15], b.major, b.minor);
      else if (b.type == URL)
        snprintf(info, sizeof(info), "%.30s", b.url);
      else if (b.type == UID)
        snprintf(info, sizeof(info), "%02X%02X%02X%02X%02X..%02X%02X",
                 b.ns[0], b.ns[1], b.ns[2], b.ns[3], b.ns[4], b.inst[4], b.inst[5]);
      else if (b.type == TLM)
        snprintf(info, sizeof(info), "%umV %.1fC #%lu", b.battmv, (double)b.tempC, (unsigned long)b.advcnt);
      else
        snprintf(info, sizeof(info), "%02X%02X%02X%02X%02X%02X",
                 b.inst[0], b.inst[1], b.inst[2], b.inst[3], b.inst[4], b.inst[5]);
      char line[64];
      snprintf(line, sizeof(line), "%s %4d %s", typeStr(b.type), b.rssi, info);
      d.setText(s_ ? color::White : CYAN, s_ ? theme().menuSelBg : color::Black, lay::body(d));
      d.text(lay::px(d, 2), y + lay::px(d, 2), line);
      y += lay::px(d, 12);
    }
    if (cnt == 0) { d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 60), "Scanning beacons..."); }  // V1 draws this at textSize 1
    d.fillRect(0, H - lay::px(d, 12), W, lay::px(d, 12), HBAR);
    d.setText(FOOT, HBAR, lay::body(d)); d.text(lay::px(d, 2), H - lay::px(d, 10), d.width() < 240 ? "det ;/.sel BKSP=exit" : "ENTER=detail  ;/. select  BKSP=exit");
    d.flush();
  }

  void drawDetail(Context& ctx) {
    using namespace bcn;
    Entry b; bool ok = false;
    portENTER_CRITICAL(&s_mux);
    if (sel_ >= 0 && sel_ < s_count) { b = s_list[sel_]; ok = true; }
    portEXIT_CRITICAL(&s_mux);
    if (!ok) return;
    Display& d = ctx.display;
    d.clear(color::Black);
    char t[24]; snprintf(t, sizeof(t), "%s beacon", typeStr(b.type));
    d.setText(CYAN, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 2), t);
    d.setText(color::White, color::Black, lay::body(d));
    int y = lay::px(d, 22); char l[48];
    snprintf(l, sizeof(l), "MAC %02X:%02X:%02X:%02X:%02X:%02X  %ddBm",
             b.mac[0], b.mac[1], b.mac[2], b.mac[3], b.mac[4], b.mac[5], b.rssi);
    d.text(lay::px(d, 4), y, l); y += lay::px(d, 13);
    if (b.type == IBEACON) {
      d.text(lay::px(d, 4), y, "UUID:"); y += lay::px(d, 11);
      char u[40]; for (int i = 0; i < 16; i++) snprintf(u + i * 2, 3, "%02X", b.uuid[i]);
      char half[20]; snprintf(half, sizeof(half), "%.16s", u);       d.text(lay::px(d, 8), y, half); y += lay::px(d, 11);
      snprintf(half, sizeof(half), "%.16s", u + 16);                  d.text(lay::px(d, 8), y, half); y += lay::px(d, 13);
      snprintf(l, sizeof(l), "major %u  minor %u  txp %d", b.major, b.minor, b.txp); d.text(lay::px(d, 4), y, l);
    } else if (b.type == URL) {
      d.text(lay::px(d, 4), y, "URL:"); y += lay::px(d, 11);
      snprintf(l, sizeof(l), "%.36s", b.url); d.text(lay::px(d, 8), y, l);
    } else if (b.type == UID) {
      d.text(lay::px(d, 4), y, "Namespace:"); y += lay::px(d, 11);
      char ns[24]; for (int i = 0; i < 10; i++) snprintf(ns + i * 2, 3, "%02X", b.ns[i]);
      d.text(lay::px(d, 8), y, ns); y += lay::px(d, 13);
      d.text(lay::px(d, 4), y, "Instance:"); y += lay::px(d, 11);
      char in[16]; for (int i = 0; i < 6; i++) snprintf(in + i * 2, 3, "%02X", b.inst[i]);
      d.text(lay::px(d, 8), y, in);
    } else if (b.type == TLM) {
      snprintf(l, sizeof(l), "Battery: %u mV", b.battmv); d.text(lay::px(d, 4), y, l); y += lay::px(d, 13);
      snprintf(l, sizeof(l), "Temp: %.1f C", (double)b.tempC); d.text(lay::px(d, 4), y, l); y += lay::px(d, 13);
      snprintf(l, sizeof(l), "Adv count: %lu", (unsigned long)b.advcnt); d.text(lay::px(d, 4), y, l);
    } else {
      d.text(lay::px(d, 4), y, "Ephemeral ID (rotating):"); y += lay::px(d, 11);
      char in[16]; for (int i = 0; i < 6; i++) snprintf(in + i * 2, 3, "%02X", b.inst[i]);
      d.text(lay::px(d, 8), y, in);
    }
    d.setText(FOOT, color::Black, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 11), "BKSP=back");
    d.flush();
  }

#if !defined(BOARD_TAB5)
  BLEScan* scan_ = nullptr;
#endif
  bool     buffered_ = false;
  int      sel_ = 0, top_ = 0;
  bool     detail_ = false;
  uint32_t lastDraw_ = 0;
};

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class BeaconScanModule : public Module {
 public:
  const char* name() const override { return "Beacon Scan"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
