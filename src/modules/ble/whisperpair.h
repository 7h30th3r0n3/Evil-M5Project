#pragma once
// Full module when BLE is available: native NimBLE off Tab5, or the ESP32-C6 (via C6BLE) on the
// Tab5 (host NimBLE off = EVIL_BLE_DISABLED, but the C6 runs the BLE stack). Stubbed only on
// boards with neither (classic-ESP32 Core2: Bluedroid gated out to fit the 128K IRAM budget).
#if !defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)
// WhisperPair - faithful port of V1 whisperPairMenu() (ino:42867-43275).
// BLE-only scanner/identifier for Google Fast Pair devices in the WhisperPair
// research set (KU Leuven COSIC, 2025). The ESP32-S3 has BLE only (no BR/EDR),
// so we scan for Fast Pair service 0xFE2C, read the 3-byte Model ID from the
// advertisement service-data when the target is discoverable, and classify it
// against the published table. Passive recon + identification only: the BR/EDR
// audio capture/replay portion of the research is out of scope and impossible
// on this chip. Use only on devices you own or are authorized to test.
//
// Pixel-exact replica of wp_draw_list / wp_show_detail. GATT read is kept
// DISABLED exactly as V1 (getService() triggers full discovery that overflows
// the precompiled Bluedroid/NimBLE BTU task stack on large-GATT phones): a
// non-discoverable device stays "hidden" rather than crashing. Device-agnostic:
// Display/Nav/key/radio only. Direct draw (a scroll list does not flicker).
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
namespace wp {
// Per-backend type aliases: the onResult body below is identical across backends because
// C6BLE::AdvDevice mirrors BLEAdvertisedDevice's getter surface.
#if defined(BOARD_TAB5)
using AdvDev = C6BLE::AdvDevice;
using UuidT  = C6BLE::Uuid;
#else
using AdvDev = BLEAdvertisedDevice;
using UuidT  = BLEUUID;
#endif

#if defined(BOARD_TAB5)
static UuidT WP_SVC_UUID(std::string("fe2c"));   // C6BLE::getServiceDataUUID returns lowercase "fe2c"
#else
static UuidT WP_SVC_UUID((uint16_t)0xFE2C);
#endif

enum WpNonce : uint8_t { WP_N_NO = 0, WP_N_SESSION = 1, WP_N_YES = 2 };

struct WpKnown {
  uint32_t    modelId;
  const char* name;
  bool        affected;
  uint8_t     nonce;
  const char* hijack;
};

// Published WhisperPair results table (25 tested devices) - verbatim from V1.
static const WpKnown WP_DB[] = {
  {  6980580, "Beats Solo Buds",        false, WP_N_YES,     "-"     },
  { 12934265, "Pixel Buds Pro 2",       true,  WP_N_NO,      "6.89s" },
  {  3778746, "Jabra Elite 8 Active",   true,  WP_N_NO,      "32.0s" },
  {  3293323, "JBL Tune Beam",          true,  WP_N_SESSION, "6.91s" },
  { 15473012, "Marshall MOTIF II ANC",  true,  WP_N_YES,     "9.49s" },
  {  8625818, "Nothing Ear (a)",        true,  WP_N_SESSION, "38.8s" },
  { 13394952, "OnePlus Nord BudsPro3",  true,  WP_N_SESSION, "10.2s" },
  { 15984097, "HP Poly VFree 60",       false, WP_N_NO,      "-"     },
  { 11155060, "Redmi Buds 5 Pro",       true,  WP_N_SESSION, "8.32s" },
  {  5409858, "Soundcore Liberty 4NC",  true,  WP_N_YES,     "15.3s" },
  { 12499626, "Sony WF-1000XM5",        true,  WP_N_YES,     "9.43s" },
  { 13285048, "Audio-Tech ATH-M20xBT",  false, WP_N_SESSION, "-"     },
  {  5723549, "Bose QC Ultra",          false, WP_N_NO,      "-"     },
  { 14502233, "JBL Live 775 NC",        true,  WP_N_SESSION, "7.62s" },
  { 12915160, "Marshall Major V",       true,  WP_N_SESSION, "11.7s" },
  {  7340495, "Sonos Ace V",            false, WP_N_NO,      "-"     },
  { 13386638, "Sony WH-1000XM4",        true,  WP_N_YES,     "9.69s" },
  { 13911719, "Sony WH-1000XM5",        true,  WP_N_YES,     "12.4s" },
  {  6360443, "Sony WH-1000XM6",        true,  WP_N_SESSION, "12.9s" },
  { 16003068, "Sony WH-CH720N",         true,  WP_N_YES,     "7.46s" },
  {  2431472, "B&O Beosound A1",        false, WP_N_NO,      "-"     },
  {  9888885, "Jabra Speak2 55 UC",     false, WP_N_NO,      "-"     },
  {  1917389, "JBL Clip 5",             true,  WP_N_YES,     "36.2s" },
  {  7278954, "JBL Flip 6",             false, WP_N_NO,      "-"     },
  { 11575855, "Logitech Wonderboom 4",  true,  WP_N_SESSION, "11.9s" },
};
static const int WP_DB_COUNT = sizeof(WP_DB) / sizeof(WP_DB[0]);

inline int wp_lookup(uint32_t modelId) {
  for (int i = 0; i < WP_DB_COUNT; i++)
    if (WP_DB[i].modelId == modelId) return i;
  return -1;
}

static const int WP_MAX_RESULTS = 30;
struct WpResult {
  uint8_t  mac[6];
  int      rssi;
  uint32_t modelId;    // 0 when unknown / hidden
  bool     hasModelId;
  uint32_t lastSeen;
};

// calloc in enter(), free in exit() (was 720 B of permanent .bss); the scan
// callback bails under s_mux while it is null.
static WpResult*    s_results = nullptr;   // [WP_MAX_RESULTS]
static volatile int s_count = 0;
static volatile bool s_active = false;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

inline int wp_find(const uint8_t* mac) {
  for (int i = 0; i < s_count; i++)
    if (memcmp(s_results[i].mac, mac, 6) == 0) return i;
  return -1;
}

class WpScanCallbacks : public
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
    // Fast Pair publishes 0xFE2C in the Service Data (AD 0x16), which
    // isAdvertisingService() does not test, so detect via service data too.
    // Discoverable mode: service data == 3-byte big-endian Model ID.
    // Non-discoverable: an account-key filter (other size) -> Model ID hidden.
    uint32_t mid = 0;
    bool has = false;
    // C6BLE::isAdvertisingService takes a std::string (no BLEUUID overload), so pass the
    // short-UUID string on Tab5; native BLEAdvertisedDevice takes the BLEUUID directly.
#if defined(BOARD_TAB5)
    bool isFastPair = dev.isAdvertisingService(WP_SVC_UUID.toString());
#else
    bool isFastPair = dev.isAdvertisingService(WP_SVC_UUID);
#endif
    int n = dev.getServiceDataCount();
    for (int i = 0; i < n; i++) {
      if (dev.getServiceDataUUID(i).equals(WP_SVC_UUID)) {
        isFastPair = true;
        std::string sd = toStd(dev.getServiceData(i));
        if (sd.size() == 3) {
          mid = ((uint32_t)(uint8_t)sd[0] << 16) |
                ((uint32_t)(uint8_t)sd[1] << 8)  |
                 (uint32_t)(uint8_t)sd[2];
          has = true;
        }
        break;
      }
    }
    if (!isFastPair) return;

    uint8_t mac[6];
    memcpy(mac, dev.getAddress().getNative(), 6);
    int rssi = dev.getRSSI();

    portENTER_CRITICAL(&s_mux);
    if (!s_results) { portEXIT_CRITICAL(&s_mux); return; }   // buffer down: bail safely
    int idx = wp_find(mac);
    if (idx < 0 && s_count < WP_MAX_RESULTS) {
      idx = s_count++;
      memcpy(s_results[idx].mac, mac, 6);
      s_results[idx].modelId = 0;
      s_results[idx].hasModelId = false;
    }
    if (idx >= 0) {
      s_results[idx].rssi = rssi;
      s_results[idx].lastSeen = millis();
      if (has) { s_results[idx].modelId = mid; s_results[idx].hasModelId = true; }
    }
    portEXIT_CRITICAL(&s_mux);
  }
};
static WpScanCallbacks s_cb;

}  // namespace wp

class WhisperPairModule : public Module {
 public:
  const char* name() const override { return "WhisperPair"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    (void)ctx;
    wp::s_results = (wp::WpResult*)calloc(wp::WP_MAX_RESULTS, sizeof(wp::WpResult));   // before BLE: nothing to undo
    if (!wp::s_results) return false;
    radio().acquire(Radio::BLE);
    portENTER_CRITICAL(&wp::s_mux); wp::s_count = 0; portEXIT_CRITICAL(&wp::s_mux);
    wp::s_active = true;
#if defined(BOARD_TAB5)
    C6BLE::begin();
    C6BLE::setScanCallbacks(&wp::s_cb);
    C6BLE::scanStart(true, 160, 160);   // active continuous scan on the C6 (itvl/win = V1)
#else
    scan_ = BLEDevice::getScan();
    scan_->stop();
    scan_->clearResults();
    scan_->setAdvertisedDeviceCallbacks(&wp::s_cb, true);
    scan_->setActiveScan(true);
    scan_->setInterval(160);
    scan_->setWindow(160);
    scan_->start(0, nullptr, false);   // continuous, callback-driven (V1)
#endif
    sel_ = 0; top_ = 0; detail_ = false; lastDraw_ = 0;
    return true;
  }

  Tick loop(Context& ctx) override {
    if (detail_) {
      // V1 wp_show_detail waits for ENTER / BACKSPACE / i (ino:43211). On the
      // Cardputer the del/backspace key emits '\b', not Nav::BACK, so accept it
      // to leave the detail view exactly as V1's KEY_BACKSPACE does.
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT ||
          ctx.key == '\b' || ctx.key == 'i' || ctx.key == 'I') {
        detail_ = false; lastDraw_ = 0;
      }
      return Tick::CONTINUE;
    }
    // V1 whisperPairMenu exits the list on KEY_BACKSPACE (ino:43252), then paints
    // "WhisperPair stopped" via waitAndReturnToMenu (ino:43294). The footer hint
    // ";/. BACK" refers to that backspace key, which on Cardputer is '\b' (not
    // Nav::BACK); Nav::BACK is also honored for other boards / serial.
    if (ctx.nav == Nav::BACK || ctx.key == '\b') { waitReturn(ctx, "WhisperPair stopped"); return Tick::DONE; }
    int cnt; portENTER_CRITICAL(&wp::s_mux); cnt = wp::s_count; portEXIT_CRITICAL(&wp::s_mux);

    if (ctx.nav == Nav::DOWN && cnt > 0)    { sel_ = (sel_ + 1) % cnt; lastDraw_ = 0; }
    else if (ctx.nav == Nav::UP && cnt > 0) { sel_ = (sel_ - 1 + cnt) % cnt; lastDraw_ = 0; }
    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + kMaxVis) top_ = sel_ - kMaxVis + 1;

    // V1: 'i' opens detail; ENTER opens detail too (GATT read stays disabled).
    if (((ctx.key == 'i' || ctx.key == 'I') || ctx.nav == Nav::SELECT) && cnt > 0) {
      drawDetail(ctx); detail_ = true; return Tick::CONTINUE;
    }

    uint32_t now = millis();
    if (now - lastDraw_ > 400) { lastDraw_ = now; drawList(ctx); }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    wp::s_active = false;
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
    portENTER_CRITICAL(&wp::s_mux); wp::WpResult* tmp = wp::s_results; wp::s_results = nullptr; wp::s_count = 0; portEXIT_CRITICAL(&wp::s_mux);
    free(tmp);
    radio().release();
  }

 private:
  // V1 waitAndReturnToMenu (ino:7988): centered, word-wrapped, size 1.5, in the
  // unfocused menu text color, held ~1.5s before the Kernel repaints the menu.
  // "WhisperPair stopped" is a single line (<24 chars) so it centers as-is.
  void waitReturn(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int charWidth = lay::px(d, 10);
    int sw = d.width(), sh = d.height();
    int lineWidth = (int)strlen(msg) * charWidth;
    int startX = (sw - lineWidth) / 2; if (startX < 0) startX = 0;
    int startY = (sh - lay::px(d, 12)) / 2; if (startY < 0) startY = 0;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);
  }

  static constexpr int kMaxVis = 7;
  // Palette (RGB565) matching V1 exactly.
  static constexpr Color BAR    = 0x0841;            // dark-navy header/footer
  static constexpr Color VIOLET = 0x901A;            // color565(148,0,211)
  static constexpr Color MUTED  = 0x7BEF;            // dim grey
  static constexpr Color HINT   = 0x5AEB;            // footer hint grey-blue
  static constexpr Color LABELU = 0xCE79;            // unselected label grey

  void drawList(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    int cnt; portENTER_CRITICAL(&wp::s_mux); cnt = wp::s_count; portEXIT_CRITICAL(&wp::s_mux);
    d.clear(color::Black);

    d.fillRect(0, 0, W, lay::px(d, 16), BAR);
    d.drawFastHLine(0, lay::px(d, 16), W, VIOLET);
    d.setText(VIOLET, BAR, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 2), d.width() < 240 ? "Whisper" : "WhisperPair");
    char hdr[20]; snprintf(hdr, sizeof(hdr), "targets:%d", cnt);
    d.setText(color::White, BAR, lay::body(d)); d.text(d.width() < 240 ? d.width() - d.textWidth(hdr) - lay::px(d, 2) : lay::rx(d, 150), lay::px(d, 4), hdr);   // Mini: right-anchor so it clears the shortened title

    if (cnt == 0) {
      d.setText(MUTED, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 54), "Sniffing Fast Pair (0xFE2C)");
      d.setText(HINT, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 68), "Bring a BT device near");
    }

    const int lineH = lay::px(d, 13), listY = lay::px(d, 20);
    d.setText(color::White, color::Black, lay::body(d));
    for (int i = top_; i < top_ + kMaxVis && i < cnt; i++) {
      wp::WpResult r;
      portENTER_CRITICAL(&wp::s_mux); r = wp::s_results[i]; portEXIT_CRITICAL(&wp::s_mux);
      int ki = r.hasModelId ? wp::wp_lookup(r.modelId) : -1;
      const wp::WpKnown* k = (ki >= 0) ? &wp::WP_DB[ki] : nullptr;

      Color col; const char* tag; const char* label;
      if (k) {
        col = k->affected ? color::Red : color::Green;
        tag = k->affected ? "VULN" : "SAFE";
        label = k->name;
      } else if (r.hasModelId) {
        col = color::Yellow; tag = " ?  "; label = "Fast Pair (untested)";
      } else {
        col = MUTED; tag = "hid "; label = "Fast Pair (hidden)";
      }

      int y = listY + (i - top_) * lineH;
      Color bg = color::Black;
      if (i == sel_) {
        bg = theme().menuSelBg;
        d.fillRect(0, y, W, lineH, bg);
        d.drawFastVLine(0, y, lineH, VIOLET);
        d.drawFastVLine(1, y, lineH, VIOLET);
      }
      char t[6]; snprintf(t, sizeof(t), "%-4s", tag);
      d.setText(col, bg, lay::body(d)); d.text(lay::px(d, 5), y + lay::px(d, 3), t);
      d.setText((i == sel_) ? color::White : LABELU, bg, lay::body(d)); d.text(lay::px(d, 36), y + lay::px(d, 3), label);
      char rs[10]; snprintf(rs, sizeof(rs), "%ddB", r.rssi);
      d.setText(col, bg, lay::body(d)); d.text(W - lay::px(d, 34), y + lay::px(d, 3), rs);
    }

    d.setText(VIOLET, color::Black, lay::body(d));
    if (top_ > 0)                   d.text(W - lay::px(d, 8), listY, "^");
    if (top_ + kMaxVis < cnt)       d.text(W - lay::px(d, 8), H - lay::px(d, 24), "v");

    d.fillRect(0, H - lay::px(d, 13), W, lay::px(d, 13), BAR);
    d.setText(color::Green, BAR, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 11), "ENTER read");
    d.setText(HINT, BAR, lay::body(d)); d.text(lay::px(d, 92), H - lay::px(d, 11), "i:info"); d.text(lay::rx(d, 150), H - lay::px(d, 11), ";/. BACK");
  }

  void drawDetail(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    wp::WpResult r;
    portENTER_CRITICAL(&wp::s_mux);
    if (sel_ < 0 || sel_ >= wp::s_count) { portEXIT_CRITICAL(&wp::s_mux); return; }
    r = wp::s_results[sel_];
    portEXIT_CRITICAL(&wp::s_mux);
    int ki = r.hasModelId ? wp::wp_lookup(r.modelId) : -1;
    const wp::WpKnown* k = (ki >= 0) ? &wp::WP_DB[ki] : nullptr;

    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 16), BAR);
    d.drawFastHLine(0, lay::px(d, 16), W, VIOLET);
    d.setText(VIOLET, BAR, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 2), "Target Detail");

    d.setText(color::White, color::Black, lay::body(d));
    int y = lay::px(d, 22); char l[48];
    snprintf(l, sizeof(l), "MAC  %02X:%02X:%02X:%02X:%02X:%02X",
             r.mac[0], r.mac[1], r.mac[2], r.mac[3], r.mac[4], r.mac[5]);
    d.text(lay::px(d, 6), y, l); y += lay::px(d, 12);
    snprintf(l, sizeof(l), "RSSI %d dBm", r.rssi); d.text(lay::px(d, 6), y, l); y += lay::px(d, 12);
    if (r.hasModelId) { snprintf(l, sizeof(l), "Model %lu", (unsigned long)r.modelId); d.text(lay::px(d, 6), y, l); }
    else              d.text(lay::px(d, 6), y, "Model hidden  (ENTER = read)");
    y += lay::px(d, 14);

    if (k) {
      d.setText(color::Cyan, color::Black, lay::body(d)); d.text(lay::px(d, 6), y, k->name); y += lay::px(d, 13);
      Color sc = k->affected ? color::Red : color::Green;
      d.fillRect(lay::px(d, 4), y, W - lay::px(d, 8), lay::px(d, 15), sc);
      d.setText(color::Black, sc, lay::title(d));
      d.text(lay::px(d, 10), y + lay::px(d, 2), k->affected ? "VULNERABLE - WhisperPair" : "NOT VULNERABLE");
      y += lay::px(d, 19);
      const char* nn = (k->nonce == wp::WP_N_YES) ? "yes"
                     : (k->nonce == wp::WP_N_SESSION) ? "session" : "no";
      d.setText(LABELU, color::Black, lay::body(d));
      snprintf(l, sizeof(l), "Nonce reuse: %s", nn); d.text(lay::px(d, 6), y, l); y += lay::px(d, 11);
      snprintf(l, sizeof(l), "Paper hijack time: %s", k->hijack); d.text(lay::px(d, 6), y, l); y += lay::px(d, 11);
    } else if (r.hasModelId) {
      d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 6), y, "Fast Pair device (untested)"); y += lay::px(d, 12);
    } else {
      d.setText(MUTED, color::Black, lay::body(d)); d.text(lay::px(d, 6), y, "Not in discoverable mode"); y += lay::px(d, 12);
    }

    d.fillRect(0, H - lay::px(d, 13), W, lay::px(d, 13), BAR);
    d.setText(HINT, BAR, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 11), "BR/EDR replay N/A on S3");
    d.setText(color::Green, BAR, lay::body(d)); d.text(lay::rx(d, 168), H - lay::px(d, 11), "BACK");
  }

#if !defined(BOARD_TAB5)
  BLEScan* scan_ = nullptr;
#endif
  int sel_ = 0, top_ = 0;
  bool detail_ = false;
  uint32_t lastDraw_ = 0;
};

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class WhisperPairModule : public Module {
 public:
  const char* name() const override { return "WhisperPair"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
