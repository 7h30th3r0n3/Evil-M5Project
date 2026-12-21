#pragma once
// Full module when BLE is available: native NimBLE off Tab5, or the ESP32-C6 (via C6BLE) on the
// Tab5 (host NimBLE off = EVIL_BLE_DISABLED, but the C6 runs the BLE stack). Stubbed only on
// boards with neither (classic-ESP32 Core2: Bluedroid gated out for the 128K IRAM budget).
#if !defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)
// Skimmer Detector - FAITHFUL port of V1 skimmerDetection() + its
// SkimmerAdvertisedDeviceCallbacks (ino:16250-16400). V1 is NOT a scrolling
// list: it shows "Scanning for Skimmers..." (text size 2), then every 500ms
// repaints the LATEST scanned device as a big multi-line read-out
// (Device / RSSI / Skimmer: No|Probable), white normally, RED when the device
// matches a known skimmer BT module by exact name (HC-03/05/06/08, BT04-A,
// BT05) or MAC prefix (00:11:22 / 00:18:E4 / 20:16:04). On the first match it
// freezes on that red read-out, beeps, and waits for a key. Pixel-exact:
// fillScreen + size 2 + cursor(5,5) + the exact displayMessage string.
//
// Device-agnostic: Display/Nav/radio only. NimBLE on arduino-esp32 3.x
// (BLEScan continuous callback; getName()/getAddress().toString() -> String).
// Note: the HC-xx modules are Bluetooth Classic (SPP); the ESP32-S3 has no
// Classic radio, so only BLE advertisers matching these names/prefixes (e.g.
// the BLE BT04/BT05 clones) are actually visible here - the same inherent
// limitation V1 had running this BLE-only scan on the S3 Cardputer.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // Tab5: scan + ADV parse on the C6 (AdvDevice is a BLEAdvertisedDevice work-alike)
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#endif
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (scale==1.0 on the 135px Cardputer)

namespace evil {

namespace skm {

// Per-backend type alias: C6BLE::AdvDevice mirrors BLEAdvertisedDevice's getter surface
// (getName()/getAddress().toString()/getRSSI()), so the onResult body is identical across backends.
#if defined(BOARD_TAB5)
using AdvDev = C6BLE::AdvDevice;
#else
using AdvDev = BLEAdvertisedDevice;
#endif

// V1 detection tables, verbatim.
static const char* kBadNames[] = {"HC-03", "HC-05", "HC-06", "HC-08", "BT04-A", "BT05"};
static const int   kBadNamesN  = sizeof(kBadNames) / sizeof(kBadNames[0]);
static const char* kBadMacPfx[] = {"00:11:22", "00:18:E4", "20:16:04"};
static const int   kBadMacPfxN  = sizeof(kBadMacPfx) / sizeof(kBadMacPfx[0]);

// State shared between the NimBLE scan callback and loop(). POD only, under a
// critical section, so no String crosses tasks.
static portMUX_TYPE  s_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool s_active   = false;
static volatile bool s_dirty    = false;   // a new device was seen since last draw
static char          s_name[33] = {0};
static char          s_addr[20] = {0};
static int           s_rssi     = 0;
static bool          s_hit      = false;    // latest device matches
static volatile bool s_latched  = false;    // a skimmer has been detected
static char          s_lName[33] = {0};
static char          s_lAddr[20] = {0};
static int           s_lRssi     = 0;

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
    String addr = dev.getAddress().toString().c_str();
    String name = dev.getName().c_str();
    int    rssi = dev.getRSSI();

    bool hit = false;
    for (int i = 0; i < kBadNamesN; i++)
      if (name == kBadNames[i]) { hit = true; break; }
    for (int i = 0; i < kBadMacPfxN && !hit; i++)
      if (addr.startsWith(kBadMacPfx[i])) { hit = true; break; }

    portENTER_CRITICAL(&s_mux);
    strncpy(s_name, name.c_str(), sizeof(s_name) - 1); s_name[sizeof(s_name) - 1] = 0;
    strncpy(s_addr, addr.c_str(), sizeof(s_addr) - 1); s_addr[sizeof(s_addr) - 1] = 0;
    s_rssi = rssi;
    s_hit  = hit;
    s_dirty = true;
    if (hit && !s_latched) {
      strncpy(s_lName, s_name, sizeof(s_lName) - 1); s_lName[sizeof(s_lName) - 1] = 0;
      strncpy(s_lAddr, s_addr, sizeof(s_lAddr) - 1); s_lAddr[sizeof(s_lAddr) - 1] = 0;
      s_lRssi  = rssi;
      s_latched = true;
    }
    portEXIT_CRITICAL(&s_mux);
  }
};
static ScanCB s_cb;

// Build the exact V1 displayMessage for a device.
inline void buildMsg(char* out, int outsz, const char* name, const char* addr, int rssi, bool hit) {
  const char* who = (name && name[0]) ? name : addr;
  snprintf(out, outsz,
           "___________________\n\nDevice: \n%s\n\nRSSI: %d\nSkimmer: %s\n___________________",
           who, rssi, hit ? "Probable" : "No");
}

}  // namespace skm

class SkimmerModule : public Module {
 public:
  const char* name() const override { return "Skimmer Detector"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    ctx.display.beginBuffer(8);   // flicker-free live redraw (off-screen canvas)
    using namespace skm;
    radio().acquire(Radio::BLE);
    portENTER_CRITICAL(&s_mux);
    s_dirty = false; s_hit = false; s_latched = false;
    s_name[0] = 0; s_addr[0] = 0; s_rssi = 0;
    portEXIT_CRITICAL(&s_mux);
    s_active = true;

#if defined(BOARD_TAB5)
    C6BLE::begin();
    C6BLE::setScanCallbacks(&s_cb);
    C6BLE::scanStart(true, 1349, 449);   // active continuous scan on the C6 (itvl/win = V1 values)
#else
    scan_ = BLEDevice::getScan();
    scan_->stop();
    scan_->clearResults();
    scan_->setAdvertisedDeviceCallbacks(&s_cb);   // V1: single-arg -> wantDuplicates=false (onResult once per newly-seen device)
    scan_->setActiveScan(true);
    scan_->setInterval(1349);   // V1 values
    scan_->setWindow(449);
    scan_->start(0, nullptr, false);   // continuous, callback-driven (V1)
#endif

    lastDraw_   = 0;
    alertShown_ = false;
    // V1 initial screen (ino:16355-16359): fillScreen(menuBackgroundColor) +
    // size 2 + setTextColor(menuTextUnFocusedColor) + "Scanning for Skimmers..."
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::big(d));
    d.text(lay::px(d, 5), lay::px(d, 5), "Scanning for Skimmers...");
    d.flush();
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace skm;
    bool latched;
    portENTER_CRITICAL(&s_mux); latched = s_latched; portEXIT_CRITICAL(&s_mux);

    if (latched) {
      if (!alertShown_) { drawAlert(ctx); boardBeep(1000, 500); alertShown_ = true; }  // V1 tone
      // V1 (ino:16395-16404): on the detected alert screen ONLY ENTER exits;
      // BACKSPACE/BACK does nothing. On exit V1 shows waitAndReturnToMenu(
      // "Skimmer Detected - Caution") before returning to the menu (ino:16399).
      if (ctx.nav == Nav::SELECT) { waitMsg(ctx, "Skimmer Detected - Caution"); return Tick::DONE; }
      return Tick::CONTINUE;
    }

    // While scanning, V1 stops on ENTER or BACKSPACE, then shows
    // waitAndReturnToMenu("Scan Stopped") before returning (ino:16372-16378).
    if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) { waitMsg(ctx, "Scan Stopped"); return Tick::DONE; }

    // V1 repaint cadence: refreshInterval 500ms, latest device read-out.
    uint32_t now = millis();
    if (now - lastDraw_ >= 500) {
      lastDraw_ = now;
      bool dirty;
      portENTER_CRITICAL(&s_mux); dirty = s_dirty; portEXIT_CRITICAL(&s_mux);
      if (dirty) drawLatest(ctx);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    ctx.display.endBuffer();
    using namespace skm;
    (void)ctx;
    s_active = false;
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
    delay(20);   // let any in-flight callback finish before release
    radio().release();
  }

 private:
  void drawLatest(Context& ctx) {
    using namespace skm;
    char nm[33], ad[20]; int rs; bool hit;
    portENTER_CRITICAL(&s_mux);
    strncpy(nm, s_name, sizeof(nm)); nm[sizeof(nm)-1]=0;
    strncpy(ad, s_addr, sizeof(ad)); ad[sizeof(ad)-1]=0;
    rs = s_rssi; hit = s_hit;
    s_dirty = false;
    portEXIT_CRITICAL(&s_mux);

    char msg[160];
    buildMsg(msg, sizeof(msg), nm, ad, rs, hit);
    // V1 repaint (ino:16319-16323): fillScreen(TFT_BLACK), size 2,
    // setTextColor(isSkimmerDetected ? TFT_RED : menuTextUnFocusedColor).
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(hit ? color::Red : theme().menuTextUnfoc, color::Black, d.width() < 240 ? lay::body(d) : 2.0f * lay::scale(d));
    d.text(lay::px(d, 5), lay::px(d, 5), msg);
    d.flush();
  }

  void drawAlert(Context& ctx) {
    using namespace skm;
    char nm[33], ad[20]; int rs;
    portENTER_CRITICAL(&s_mux);
    strncpy(nm, s_lName, sizeof(nm)); nm[sizeof(nm)-1]=0;
    strncpy(ad, s_lAddr, sizeof(ad)); ad[sizeof(ad)-1]=0;
    rs = s_lRssi;
    portEXIT_CRITICAL(&s_mux);

    char msg[160];
    buildMsg(msg, sizeof(msg), nm, ad, rs, true);
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::Red, color::Black, d.width() < 240 ? lay::body(d) : 2.0f * lay::scale(d));
    d.text(lay::px(d, 5), lay::px(d, 5), msg);
    d.flush();
    // V1 also sounded M5.Speaker.tone(1000,500) here; the Display facade has no
    // audio hook (board has CAP_SPEAKER) - flagged, same gap other modules note.
  }

  // V1 waitAndReturnToMenu() (ino:7988-8045): clear, size 1.5, menuTextUnFocused,
  // word-wrap to screenWidth/charWidth(=10) chars/line, centered both axes, held
  // a fixed 1500ms, then drawMenu(). Reproduced on the Display facade so the same
  // "Scan Stopped" / "Skimmer Detected - Caution" transition shows on any screen.
  void waitMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    const int charWidth = lay::px(d, 10);          // V1 charWidth
    const int maxCharsPerLine = W / charWidth;     // V1 maxCharsPerLine
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));

    // V1 greedy word-wrap, verbatim logic.
    String lines[8]; int nLines = 0;
    String cur = "";
    for (int i = 0; msg[i] && nLines < 7; i++) {
      char c = msg[i];
      if (c == ' ' && (int)cur.length() >= maxCharsPerLine) { lines[nLines++] = cur; cur = ""; }
      cur += c;
      if ((int)cur.length() >= maxCharsPerLine && nLines < 7) {
        int lastSpace = cur.lastIndexOf(' ');
        if (lastSpace != -1) { lines[nLines++] = cur.substring(0, lastSpace); cur = cur.substring(lastSpace + 1); }
        else                 { lines[nLines++] = cur; cur = ""; }
      }
    }
    if (cur.length() > 0 && nLines < 8) lines[nLines++] = cur;

    int totalTextHeight = nLines * lay::px(d, 12);  // V1: 12px per line
    int startY = (H - totalTextHeight) / 2;
    for (int i = 0; i < nLines; i++) {
      int startX = (W - (int)lines[i].length() * charWidth) / 2;
      if (startX < 0) startX = 0;
      d.text(startX, startY + i * lay::px(d, 12), lines[i].c_str());
    }
    d.flush();
    delay(1500);                                   // V1: 1.5s hold then return to menu
  }

#if !defined(BOARD_TAB5)
  BLEScan* scan_ = nullptr;
#endif
  uint32_t lastDraw_ = 0;
  bool     alertShown_ = false;
};

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class SkimmerModule : public Module {
 public:
  const char* name() const override { return "Skimmer Detector"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
