#pragma once
// WiFi Scan: faithful mirror of V1 scanWifiNetworks() (ino L4394-4423, menu
// index 0). This feature is SCAN-ONLY: it scans, stores the results in the
// shared NetStore (V1 storeScanResults), Serial-prints them, shows a 1.5s
// "Scan Completed" popup (V1 waitAndReturnToMenu) and then auto-returns to the
// menu. It renders NO network list and reads NO keys -- the navigable list is a
// separate menu item (V1 index 1 showWifiList -> V2 SelectNetworkModule).
// Uses the abstract Display + the RadioArbiter (acquire WiFi in enter, release
// in exit). No board-specific code, so it runs on every board with CAP_WIFI.
#include <Arduino.h>
#include <WiFi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/netstore.h"
#include "../../core/c5_scan.h"   // merge a wired C5's 5GHz APs into the store (dual-band, opt-in)
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

class WifiScanModule : public Module {
 public:
  const char* name() const override { return "Scan WiFi"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 40; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    WiFi.disconnect();          // V1 L4396: drop any active STA link before scanning
    startScan();
    drawProgress(ctx);          // V1 L4400-4406: "Scan in progress..." screen
    return true;
  }

  Tick loop(Context& ctx) override {
    if (scanning_) {
      int r = WiFi.scanComplete();
      // V1 guards the blocking scan with a 5000ms cap (ino L4399); mirror it on
      // the async poll so a stuck scan still completes and auto-returns.
#if defined(EVIL_DUALBAND)
      const uint32_t scanCap = 13000;   // native C5 scans BOTH bands (~38 ch @300ms ~ 11s): don't abort before 5GHz is swept
#else
      const uint32_t scanCap = 6000;
#endif
      if (r < 0 && (millis() - scanStart_) < scanCap) return Tick::CONTINUE;
      n_ = (r >= 0) ? r : 0;
      scanning_ = false;
      netStore().populateFromScan(n_);        // V1 storeScanResults(n)
      int c5n = c5scan::mergeC5Scan();         // + wired C5 dual-band APs (5GHz the host can't see)
      if (c5n > 0) n_ = netStore().count();
      Serial.println(F("-------------------"));
      Serial.println(F("Near Wifi Network : "));
      for (int i = 0; i < n_; ++i) {
        Serial.print(i); Serial.print(F(": ")); Serial.println(WiFi.SSID(i));
      }
      Serial.println(F("-------------------"));
      Serial.println(F("WiFi Scan Completed "));
      Serial.println(F("-------------------"));
      drawCompleted(ctx);                      // V1 waitAndReturnToMenu("Scan Completed")
      doneAt_ = millis();
      return Tick::CONTINUE;
    }
    // Hold the "Scan Completed" popup 1500ms then auto-return (V1 L8041-8044).
    if (millis() - doneAt_ >= 1500) return Tick::DONE;
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    WiFi.scanDelete();
    radio().release();   // WiFi stack freed on exit
  }

 private:
  void startScan() {
    WiFi.scanDelete();
    // More thorough scan: show_hidden + 300ms/channel dwell (vs the default short active scan) so
    // hidden SSIDs and weaker/distant APs are surfaced. ~14 chans x 300ms = ~4.2s, under the 6s cap.
    WiFi.scanNetworks(true /*async*/, true /*show_hidden*/, false /*active*/, 300 /*ms per channel*/);
    scanning_  = true;
    scanStart_ = millis();
    n_ = 0;
  }

  // V1 L4400-4406: full clear, bottom 20px black bar, "Scan in progress... " at
  // cursor (12, height/2). V1 sets no text size here (inherits the menu's 1.5).
  void drawProgress(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width();
    const int H = d.height();
    d.clear(color::Black);
    d.fillRect(0, H - lay::px(d, 20), W, lay::px(d, 20), color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 12), H / 2, "Scan in progress... ");
    Serial.println(F("-------------------"));        // V1 L4404
    Serial.println(F("WiFi Scan in progress... "));  // V1 L4405
    d.flush();
  }

  // V1 waitAndReturnToMenu (L7988-8040): clear, size 1.5, menuTextUnFocusedColor,
  // message centered horizontally and vertically on the screen.
  void drawCompleted(Context& ctx) {
    Display& d = ctx.display;
    const char* msg = "Scan Completed";
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int x = (d.width()  - d.textWidth(msg)) / 2;
    int y = (d.height() - d.fontHeight())   / 2;
    d.text(x, y, msg);
    d.flush();
  }

  bool          scanning_  = false;
  int           n_         = 0;
  unsigned long scanStart_ = 0;
  unsigned long doneAt_    = 0;
};

}  // namespace evil
