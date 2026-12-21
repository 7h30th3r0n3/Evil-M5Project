#pragma once
// Full module when BLE is available: native NimBLE off Tab5, or the ESP32-C6 (via C6BLE) on the
// Tab5 (host NimBLE off = EVIL_BLE_DISABLED, but the C6 runs the BLE stack). Stubbed only on
// boards with neither (classic-ESP32 Core2: Bluedroid gated out for the 128K IRAM budget).
#if !defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)
// Apple BLE Sniff - FAITHFUL port of V1 appleContinuityMenu() + ac_draw_list /
// ac_draw_detail / AcScanCallbacks (passive Apple Continuity decoder, company
// 0x004C). Pixel-exact: 0x0841 header bar + violet hairline, "Apple <filter>"
// + "n/total", 7-row list (type-coloured label + L/R/C battery or activity or
// hotspot + rssi), ENTER opens a live prev/next detail screen with AirPods
// battery bars, Nearby Info state, hotspot/AirPlay, presence badges. Decodes
// TLV messages 0x07 Proximity Pairing, 0x10 Nearby Info, 0x0E Tethering, 0x09
// AirPlay, 0x0C Handoff, and 0x05/0x08/0x0F/0x12 presence. NimBLE on arduino-
// esp32 3.x. Device-agnostic: Display/Nav + arbiter.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <string>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // Tab5: scan + ADV parse on the C6 (AdvDevice is a BLEAdvertisedDevice work-alike)
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#endif
#include "../../core/module.h"
#include "../../core/str_compat.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

namespace ac {

// Per-backend type alias: the onResult body below is identical across backends because
// C6BLE::AdvDevice mirrors BLEAdvertisedDevice's getter surface.
#if defined(BOARD_TAB5)
using AdvDev = C6BLE::AdvDevice;
#else
using AdvDev = BLEAdvertisedDevice;
#endif

struct AcModel { uint16_t id; const char* name; bool single; };
static const AcModel MODELS[] = {
  { 0x0220, "AirPods 1",           false },
  { 0x0F20, "AirPods 2",           false },
  { 0x1320, "AirPods 3",           false },
  { 0x1920, "AirPods 4",           false },
  { 0x1B20, "AirPods 4 ANC",       false },
  { 0x0E20, "AirPods Pro",         false },
  { 0x1420, "AirPods Pro 2",       false },
  { 0x2420, "AirPods Pro 2 USB-C", false },
  { 0x2720, "AirPods Pro 3",       false },
  { 0x0A20, "AirPods Max",         true  },
  { 0x1F20, "AirPods Max USB-C",   true  },
  { 0x0520, "BeatsX",              true  },
  { 0x1020, "Beats Flex",          false },
  { 0x0620, "Beats Solo3",         true  },
  { 0x0920, "Beats Studio3",       true  },
  { 0x0320, "Powerbeats3",         true  },
  { 0x0B20, "Powerbeats Pro",      false },
};
static const int MODELS_COUNT = sizeof(MODELS) / sizeof(MODELS[0]);

inline int modelIdx(uint16_t id) {
  for (int i = 0; i < MODELS_COUNT; i++) if (MODELS[i].id == id) return i;
  return -1;
}

static constexpr int MAX = 30;
struct AcDev {
  uint8_t  mac[6];
  int      rssi;
  uint32_t lastSeen;
  bool     hasPods; uint16_t podModel;
  uint8_t  battL, battR, battC;
  bool     chgL, chgR, chgC;
  uint8_t  lid;
  bool     hasNearby; uint8_t action; uint8_t dataFlags; uint8_t statusFlags;
  bool     hasHotspot; uint8_t hsBatt; uint8_t hsBars; uint16_t hsCell;
  bool     hasAirplay; uint8_t ip[4];
  bool     hasHandoff; uint16_t handoffSeq;
  bool     hasAirdrop, hasSiri, hasNearbyAction, hasFindMy;
  char     name[24];
};

// calloc in enter(), free in exit() (was ~2.1K of permanent .bss); the scan
// callback bails under s_mux while it is null.
static AcDev*        s_devs = nullptr;   // [MAX]
static volatile int  s_count = 0;
static portMUX_TYPE  s_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool s_active = false;

inline int findIdx(const uint8_t* mac) {
  for (int i = 0; i < s_count; i++) if (memcmp(s_devs[i].mac, mac, 6) == 0) return i;
  return -1;
}

// ---- decode helpers (verbatim from V1) ----
inline int battPct(uint8_t nib) { if (nib == 0x0F || nib > 10) return -1; return nib * 10; }

inline const char* activity(uint8_t a) {
  switch (a) {
    case 0x01: return "reporting off";
    case 0x03: return "locked/idle";
    case 0x05: return "audio (locked)";
    case 0x07: return "active";
    case 0x09: return "video";
    case 0x0A: return "watch unlocked";
    case 0x0B: return "in use";
    case 0x0D: return "driving";
    case 0x0E: return "call";
    default:   return "unknown";
  }
}

inline const char* devType(bool hasPods, uint16_t podModel, bool hasHotspot,
                           bool hasAirplay, uint8_t dataFlags, bool hasNearby) {
  if (hasPods) { int m = modelIdx(podModel); return (m >= 0) ? MODELS[m].name : "AirPods (?)"; }
  if (hasHotspot)        return "iPhone (hotspot)";
  if (hasAirplay)        return "AirPlay / TV";
  if (dataFlags & 0x20)  return "Apple Watch";
  if (hasNearby)         return "iPhone/iPad/Mac";
  return "Apple device";
}

inline const char* cell(uint16_t t) {
  switch (t) {
    case 0: return "GSM"; case 1: return "1xRTT"; case 2: return "GPRS";
    case 3: return "EDGE"; case 4: return "EV-DO"; case 5: return "3G";
    case 6: return "4G"; case 7: return "LTE"; default: return "?";
  }
}

static constexpr int FILTERS = 7;
inline const char* filterName(int f) {
  static const char* n[FILTERS] =
    { "All", "AirPods", "iPhone/iPad/Mac", "Watch", "Hotspot", "AirPlay", "Named" };
  return (f >= 0 && f < FILTERS) ? n[f] : "All";
}

inline bool match(int filter, bool hasPods, bool hasNearby, bool hasHotspot,
                  bool hasAirplay, uint8_t dataFlags, bool named) {
  switch (filter) {
    case 0: return true;
    case 1: return hasPods;
    case 2: return (hasNearby || hasHotspot) && !hasPods && !(dataFlags & 0x20);
    case 3: return (dataFlags & 0x20);
    case 4: return hasHotspot;
    case 5: return hasAirplay;
    case 6: return named;
    default: return true;
  }
}

inline int buildFilter(int filter, int* out) {
  int k = 0;
  portENTER_CRITICAL(&s_mux);
  int n = s_devs ? s_count : 0;
  for (int i = 0; i < n; i++) {
    AcDev& d = s_devs[i];
    if (match(filter, d.hasPods, d.hasNearby, d.hasHotspot,
              d.hasAirplay, d.dataFlags, d.name[0] != 0)) out[k++] = i;
  }
  portEXIT_CRITICAL(&s_mux);
  return k;
}

class ScanCb : public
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
    std::string md = toStd(dev.getManufacturerData());
    const uint8_t* p = (const uint8_t*)md.data();
    size_t n = md.size();
    if (n < 4 || p[0] != 0x4C || p[1] != 0x00) return;   // not Apple Continuity

    uint8_t mac[6];
    memcpy(mac, dev.getAddress().getNative(), 6);
    int rssi = dev.getRSSI();

    portENTER_CRITICAL(&s_mux);
    if (!s_devs) { portEXIT_CRITICAL(&s_mux); return; }   // buffer down: bail safely
    int idx = findIdx(mac);
    if (idx < 0 && s_count < MAX) { idx = s_count++; memset(&s_devs[idx], 0, sizeof(AcDev)); memcpy(s_devs[idx].mac, mac, 6); }
    if (idx < 0) { portEXIT_CRITICAL(&s_mux); return; }
    AcDev& d = s_devs[idx];
    d.rssi = rssi; d.lastSeen = millis();

    std::string nm = toStd(dev.getName());
    if (!nm.empty()) { strncpy(d.name, nm.c_str(), sizeof(d.name) - 1); d.name[sizeof(d.name) - 1] = 0; }

    size_t i = 2;
    while (i + 2 <= n) {
      uint8_t type = p[i];
      uint8_t len  = p[i + 1];
      const uint8_t* v = p + i + 2;
      if (i + 2 + len > n) break;

      switch (type) {
        case 0x07:                                // Proximity Pairing (AirPods)
          if (len >= 8) {
            d.hasPods = true;
            d.podModel = ((uint16_t)v[1] << 8) | v[2];
            uint8_t status = v[3];
            bool flip = ((status & 0x20) == 0);
            uint8_t bb = v[4];
            uint8_t loN = bb & 0x0F, hiN = (bb >> 4) & 0x0F;
            d.battL = flip ? hiN : loN;
            d.battR = flip ? loN : hiN;
            uint8_t b5 = v[5];
            d.battC = b5 & 0x0F;
            uint8_t chg = (b5 >> 4) & 0x0F;
            bool cL = chg & 0x01, cR = chg & 0x02;
            d.chgL = flip ? cR : cL;
            d.chgR = flip ? cL : cR;
            d.chgC = chg & 0x04;
            d.lid = v[6];
          }
          break;
        case 0x10:                                // Nearby Info
          if (len >= 2) {
            d.hasNearby = true;
            d.statusFlags = (v[0] >> 4) & 0x0F;
            d.action = v[0] & 0x0F;
            d.dataFlags = v[1];
          }
          break;
        case 0x0E:                                // Tethering Source (hotspot)
          if (len >= 6) {
            d.hasHotspot = true;
            d.hsBatt = v[2];
            d.hsCell = ((uint16_t)v[3] << 8) | v[4];
            d.hsBars = v[5];
          }
          break;
        case 0x09:                                // AirPlay Target
          if (len >= 6) { d.hasAirplay = true; memcpy(d.ip, v + 2, 4); }
          break;
        case 0x0C:                                // Handoff
          if (len >= 3) { d.hasHandoff = true; d.handoffSeq = ((uint16_t)v[1] << 8) | v[2]; }
          break;
        case 0x05: d.hasAirdrop = true; break;
        case 0x08: d.hasSiri = true; break;
        case 0x0F: d.hasNearbyAction = true; break;
        case 0x12: d.hasFindMy = true; break;
        default: break;
      }
      i += 2 + len;
    }
    portEXIT_CRITICAL(&s_mux);
  }
};

static ScanCb s_cb;

}  // namespace ac

class AppleSniffModule : public Module {
 public:
  const char* name() const override { return "Apple BLE Sniff"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 48; }  // ~32K 8bpp canvas + BLE

  bool enter(Context& ctx) override {
    // Double-buffer BEFORE BLE: the 8bpp canvas (32K) needs one contiguous block that NimBLE
    // shatters below 32K once up; on the clean menu heap it fits (~37K) -> flicker-free list.
    // (V1 appleContinuityMenu allocated an 8bpp M5Canvas; this mirrors it, fitting reliably now.)
    buffered_ = ctx.display.beginBuffer(8);
    radio().acquire(Radio::BLE);
    ac::s_devs = (ac::AcDev*)calloc(ac::MAX, sizeof(ac::AcDev));
    if (!ac::s_devs) { if (buffered_) { ctx.display.endBuffer(); buffered_ = false; } radio().release(); return false; }
    portENTER_CRITICAL(&ac::s_mux); ac::s_count = 0; portEXIT_CRITICAL(&ac::s_mux);
    ac::s_active = true;
#if defined(BOARD_TAB5)
    C6BLE::begin();
    C6BLE::setScanCallbacks(&ac::s_cb);
    C6BLE::scanStart(true, 160, 160);   // active continuous scan on the C6 (itvl/win = V1)
#else
    scan_ = BLEDevice::getScan();
    scan_->stop();
    scan_->clearResults();
    scan_->setAdvertisedDeviceCallbacks(&ac::s_cb, true);
    scan_->setActiveScan(true);   // active: also pull scan-response local name
    scan_->setInterval(160);
    scan_->setWindow(160);
    scan_->start(0, nullptr, false);
#endif
    sel_ = 0; top_ = 0; filter_ = 0; detail_ = false; lastDraw_ = 0;
    return true;   // double-buffer set up at the top (before BLE), see above
  }

  Tick loop(Context& ctx) override {
    int fidx[ac::MAX];
    if (detail_) {
      int fcount = ac::buildFilter(filter_, fidx);
      if (fcount == 0) { detail_ = false; lastDraw_ = 0; return Tick::CONTINUE; }
      if (sel_ >= fcount) sel_ = fcount - 1;
      if (sel_ < 0) sel_ = 0;
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) { detail_ = false; lastDraw_ = 0; }
      else if (ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % fcount; lastDraw_ = 0; }
      else if (ctx.nav == Nav::UP)   { sel_ = (sel_ - 1 + fcount) % fcount; lastDraw_ = 0; }
      uint32_t now = millis();
      if (now - lastDraw_ > 400) { lastDraw_ = now; drawDetail(ctx, fidx[sel_], sel_, fcount); }
      return Tick::CONTINUE;
    }

    if (ctx.nav == Nav::BACK) return Tick::DONE;
    int fcount = ac::buildFilter(filter_, fidx);
    if (sel_ >= fcount) sel_ = (fcount > 0) ? fcount - 1 : 0;

    // Filter cycle: LEFT/RIGHT where present, plus 'f' (in the stick PICKSET) so the 2-button
    // StickS3 (no LEFT/RIGHT; UP/DOWN=list, SELECT=detail) can still change it via the key-picker.
    if (ctx.nav == Nav::RIGHT || ctx.key == 'f' || ctx.key == 'F') { filter_ = (filter_ + 1) % ac::FILTERS; sel_ = 0; top_ = 0; lastDraw_ = 0; }
    else if (ctx.nav == Nav::LEFT)  { filter_ = (filter_ - 1 + ac::FILTERS) % ac::FILTERS; sel_ = 0; top_ = 0; lastDraw_ = 0; }
    else if (ctx.nav == Nav::DOWN && fcount > 0) { sel_ = (sel_ + 1) % fcount; lastDraw_ = 0; }
    else if (ctx.nav == Nav::UP && fcount > 0)   { sel_ = (sel_ - 1 + fcount) % fcount; lastDraw_ = 0; }

    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + kMaxVis) top_ = sel_ - kMaxVis + 1;

    if (ctx.nav == Nav::SELECT && fcount > 0) {
      drawDetail(ctx, fidx[sel_], sel_, fcount); detail_ = true; return Tick::CONTINUE;
    }

    uint32_t now = millis();
    if (now - lastDraw_ > 500) { lastDraw_ = now; drawList(ctx, fidx, fcount); }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    ac::s_active = false;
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
    portENTER_CRITICAL(&ac::s_mux); ac::AcDev* tmp = ac::s_devs; ac::s_devs = nullptr; ac::s_count = 0; portEXIT_CRITICAL(&ac::s_mux);
    free(tmp);
    if (buffered_) { ctx.display.endBuffer(); buffered_ = false; }
    radio().release();

    // V1 ended via waitAndReturnToMenu("Apple sniff stopped"): clear, print the
    // message centered at textSize 1.5 in menuTextUnFocusedColor, hold ~1500ms,
    // then the menu is redrawn (kernel calls drawMenu() after exit()).
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    const char* msg = "Apple sniff stopped";
    int tw = d.textWidth(msg);
    int x = (d.width() - tw) / 2;  if (x < 0) x = 0;
    int y = (d.height() - d.fontHeight()) / 2;  if (y < 0) y = 0;
    d.text(x, y, msg);
    d.flush();
    delay(1500);
  }

 private:
  static constexpr int    kMaxVis = 7;
  static constexpr Color  BAR    = 0x0841;   // dark-navy header/footer bar
  static constexpr Color  VIOLET = 0x901A;   // V1 color565(148,0,211)
  static constexpr Color  GREY   = 0x7BEF;
  static constexpr Color  LGREY  = 0xCE79;
  static constexpr Color  FOOT   = 0x5AEB;

  void drawList(Context& ctx, int* fidx, int fcount) {
    using namespace ac;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    int total; portENTER_CRITICAL(&s_mux); total = s_count; portEXIT_CRITICAL(&s_mux);

    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 16), BAR);
    d.drawFastHLine(0, lay::px(d, 16), W, VIOLET);
    d.setText(VIOLET, BAR, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 3), "Apple");
    char fb[28]; snprintf(fb, sizeof(fb), "<%s>", filterName(filter_));
    d.setText(color::Yellow, BAR, lay::body(d)); d.text(lay::px(d, 44), lay::px(d, 3), fb);
    char cb[12]; snprintf(cb, sizeof(cb), "%d/%d", fcount, total);
    d.setText(color::White, BAR, lay::body(d)); d.text(W - lay::px(d, 42), lay::px(d, 3), cb);

    if (fcount == 0) {
      d.setText(GREY, color::Black, lay::body(d));
      d.text(lay::px(d, 10), lay::px(d, 54), total == 0 ? "Sniffing Continuity (0x004C)" : "No device for this filter");
      d.setText(FOOT, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 68), ",/. change filter");
    }

    const int lineH = lay::px(d, 13), listY = lay::px(d, 20);
    for (int i = top_; i < top_ + kMaxVis && i < fcount; i++) {
      AcDev dv; portENTER_CRITICAL(&s_mux); dv = s_devs[fidx[i]]; portEXIT_CRITICAL(&s_mux);

      Color col;
      if (dv.hasPods)               col = color::Cyan;
      else if (dv.hasHotspot)       col = color::Green;
      else if (dv.dataFlags & 0x20) col = VIOLET;
      else if (dv.hasAirplay)       col = color::Orange;
      else                          col = color::White;

      const char* type = devType(dv.hasPods, dv.podModel, dv.hasHotspot,
                                 dv.hasAirplay, dv.dataFlags, dv.hasNearby);
      char info[24];
      if (dv.hasPods) {
        int l = battPct(dv.battL), r = battPct(dv.battR), c = battPct(dv.battC);
        snprintf(info, sizeof(info), "L%d R%d C%d", l < 0 ? 0 : l, r < 0 ? 0 : r, c < 0 ? 0 : c);
      } else if (dv.hasHotspot) {
        snprintf(info, sizeof(info), "batt %d%% %db", dv.hsBatt, dv.hsBars);
      } else if (dv.hasNearby) {
        snprintf(info, sizeof(info), "%s", activity(dv.action));
      } else { info[0] = 0; }

      int y = listY + (i - top_) * lineH;
      Color bg = color::Black;
      if (i == sel_) {
        bg = theme().menuSelBg;
        d.fillRect(0, y, W, lineH, bg);
        d.drawFastVLine(0, y, lineH, VIOLET);
        d.drawFastVLine(1, y, lineH, VIOLET);
      }
      const char* label = dv.name[0] ? dv.name : type;
      d.setText(col, bg, lay::body(d)); d.text(lay::px(d, 4), y + lay::px(d, 3), label);
      d.setText(i == sel_ ? color::White : LGREY, bg, lay::body(d)); d.text(lay::rx(d, 120), y + lay::px(d, 3), info);
      char rb[10]; snprintf(rb, sizeof(rb), "%ddB", dv.rssi);
      d.setText(col, bg, lay::body(d)); d.text(W - lay::px(d, 34), y + lay::px(d, 3), rb);
    }

    d.setText(VIOLET, color::Black, lay::body(d));
    if (top_ > 0)                     d.text(W - lay::px(d, 8), listY, "^");
    if (top_ + kMaxVis < fcount)      d.text(W - lay::px(d, 8), H - lay::px(d, 24), "v");

    d.fillRect(0, H - lay::px(d, 13), W, lay::px(d, 13), BAR);
    if (d.width() < 240) {   // AWOK Mini: the 3-part footer overruns/overlaps 128px -> one compact hint
      d.setText(color::Green, BAR, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 11), "ENT ,/.filt BACK");
    } else {
      d.setText(color::Green, BAR, lay::body(d));  d.text(lay::px(d, 4), H - lay::px(d, 11), "ENTER info");
      d.setText(color::Yellow, BAR, lay::body(d)); d.text(lay::px(d, 84), H - lay::px(d, 11), ",/. filter");
      d.setText(FOOT, BAR, lay::body(d));          d.text(W - lay::px(d, 72), H - lay::px(d, 11), ";/. BACK");
    }
    d.flush();
  }

  void battBar(Display& d, int x, int y, const char* lbl, int pct, bool chg) {
    d.setText(color::White, color::Black, lay::body(d)); d.text(x, y + lay::px(d, 1), lbl);
    int bx = x + lay::px(d, 16), bw = lay::px(d, 46), bh = lay::px(d, 9);
    d.drawRect(bx, y, bw, bh, GREY);
    if (pct >= 0) {
      int fw = (bw - lay::px(d, 2)) * pct / 100;
      Color c = pct <= 20 ? color::Red : (pct <= 50 ? color::Orange : color::Green);
      d.fillRect(bx + lay::px(d, 1), y + lay::px(d, 1), fw, bh - lay::px(d, 2), c);
      char t[12]; snprintf(t, sizeof(t), "%d%%%s", pct, chg ? " +" : "");
      d.setText(color::White, color::Black, lay::body(d)); d.text(bx + bw + lay::px(d, 4), y + lay::px(d, 1), t);
    } else {
      d.setText(GREY, color::Black, lay::body(d)); d.text(bx + bw + lay::px(d, 4), y + lay::px(d, 1), "--");
    }
  }

  void drawDetail(Context& ctx, int devIndex, int pos, int fcount) {
    using namespace ac;
    AcDev dv; bool ok = false;
    portENTER_CRITICAL(&s_mux);
    if (devIndex >= 0 && devIndex < s_count) { dv = s_devs[devIndex]; ok = true; }
    portEXIT_CRITICAL(&s_mux);
    if (!ok) return;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();

    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 16), BAR);
    d.drawFastHLine(0, lay::px(d, 16), W, VIOLET);
    d.setText(VIOLET, BAR, lay::title(d));
    d.text(lay::px(d, 6), lay::px(d, 2), dv.name[0] ? dv.name
           : devType(dv.hasPods, dv.podModel, dv.hasHotspot, dv.hasAirplay, dv.dataFlags, dv.hasNearby));
    char pb[12]; snprintf(pb, sizeof(pb), "%d/%d", pos + 1, fcount);
    d.setText(color::White, BAR, lay::body(d)); d.text(W - lay::px(d, 38), lay::px(d, 4), pb);

    int y = lay::px(d, 20); char l[52];
    if (dv.name[0]) {
      snprintf(l, sizeof(l), "type: %s",
               devType(dv.hasPods, dv.podModel, dv.hasHotspot, dv.hasAirplay, dv.dataFlags, dv.hasNearby));
      d.setText(FOOT, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l); y += lay::px(d, 11);
    }
    snprintf(l, sizeof(l), "%02X:%02X:%02X:%02X:%02X:%02X  %ddB",
             dv.mac[0], dv.mac[1], dv.mac[2], dv.mac[3], dv.mac[4], dv.mac[5], dv.rssi);
    d.setText(LGREY, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l); y += lay::px(d, 12);

    if (dv.hasPods) {
      battBar(d, lay::px(d, 4), y, "L", battPct(dv.battL), dv.chgL); y += lay::px(d, 11);
      battBar(d, lay::px(d, 4), y, "R", battPct(dv.battR), dv.chgR); y += lay::px(d, 11);
      battBar(d, lay::px(d, 4), y, "C", battPct(dv.battC), dv.chgC); y += lay::px(d, 11);
      snprintf(l, sizeof(l), "model 0x%04X  lid#%d", dv.podModel, dv.lid);
      d.setText(FOOT, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l); y += lay::px(d, 12);
    }
    if (dv.hasNearby) {
      snprintf(l, sizeof(l), "state: %s", activity(dv.action));
      d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l); y += lay::px(d, 11);
      snprintf(l, sizeof(l), "wifi:%s airdrop-rx:%s watch:%s",
               (dv.dataFlags & 0x04) ? "on" : "off",
               (dv.statusFlags & 0x04) ? "yes" : "no",
               (dv.dataFlags & 0x20) ? "lock" : "-");
      d.setText(LGREY, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l); y += lay::px(d, 12);
    }
    if (dv.hasHotspot) {
      snprintf(l, sizeof(l), "hotspot %d%% %s %d bars", dv.hsBatt, cell(dv.hsCell), dv.hsBars);
      d.setText(color::Orange, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l); y += lay::px(d, 12);
    }
    if (dv.hasAirplay) {
      snprintf(l, sizeof(l), "AirPlay %d.%d.%d.%d", dv.ip[0], dv.ip[1], dv.ip[2], dv.ip[3]);
      d.setText(color::Orange, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l); y += lay::px(d, 12);
    }
    if (dv.hasAirdrop || dv.hasHandoff || dv.hasSiri || dv.hasNearbyAction || dv.hasFindMy) {
      snprintf(l, sizeof(l), "%s%s%s%s%s",
               dv.hasAirdrop ? "AirDrop " : "", dv.hasHandoff ? "Handoff " : "",
               dv.hasSiri ? "Siri " : "", dv.hasNearbyAction ? "Action " : "",
               dv.hasFindMy ? "FindMy" : "");
      d.setText(FOOT, color::Black, lay::body(d)); d.text(lay::px(d, 4), y, l);
    }

    d.fillRect(0, H - lay::px(d, 13), W, lay::px(d, 13), BAR);
    d.setText(color::Yellow, BAR, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 11), ";/. prev/next");
    d.setText(color::Green, BAR, lay::body(d));  d.text(W - lay::px(d, 56), H - lay::px(d, 11), "BACK");
    d.flush();
  }

#if !defined(BOARD_TAB5)
  BLEScan* scan_ = nullptr;
#endif
  int sel_ = 0, top_ = 0, filter_ = 0;
  bool detail_ = false;
  bool buffered_ = false;
  uint32_t lastDraw_ = 0;
};

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class AppleSniffModule : public Module {
 public:
  const char* name() const override { return "Apple BLE Sniff"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
