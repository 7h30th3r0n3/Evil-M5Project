#pragma once
// WiFi Deep Scan: a longer, more exhaustive sweep than "Scan WiFi". A CONFIG screen lets the user vary
// the scan before it runs (number of passes, per-channel dwell, hidden SSIDs, passive/active), then it
// runs that many full sweeps and ACCUMULATES the results across passes (dedup by BSSID, strongest RSSI
// wins) into the shared NetStore -- so intermittent, hidden or weak/distant APs that a single short scan
// misses are surfaced. Device-agnostic (CAP_WIFI). Shares NetStore with Select Network / Clone & Details.
//
// Controls: UP/DOWN pick a field, LEFT/RIGHT adjust it (SELECT also steps it forward, so 3-button boards
// with no LEFT/RIGHT still work), SELECT on "Start scan" begins, BACK exits.
#include <Arduino.h>
#include <WiFi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/netstore.h"
#include "../../core/c5_scan.h"   // merge wired C5 dual-band (5GHz) APs into the store
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

class WifiScanDeepModule : public Module {
 public:
  const char* name() const override { return "Scan WiFi Deep"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 44; }

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    st_ = CONFIG; sel_ = 0; dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    if (st_ == CONFIG) return loopConfig(ctx);
    if (st_ == SCANNING) return loopScan(ctx);
    // DONE: hold the summary until the user leaves
    if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) return Tick::DONE;
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; WiFi.scanDelete(); radio().release(); }

 private:
  enum St { CONFIG, SCANNING, DONE };
  enum Field { F_PASSES, F_DWELL, F_HIDDEN, F_MODE, F_START, F_COUNT };
  St  st_ = CONFIG;
  int sel_ = 0;
  bool dirty_ = true;
  // tunables
  int  passes_ = 3;        // 1..10 full sweeps
  int  dwell_  = 500;      // 100..1500 ms per channel
  bool hidden_ = true;     // show_hidden
  bool active_ = false;    // false = passive (listens for beacons: catches more); true = active probes
  // scan run state
  int  pass_ = 0; bool scanBusy_ = false; unsigned long passStart_ = 0; int found_ = 0; int lastPassNew_ = 0;

  // ---- CONFIG -------------------------------------------------------------------------------------
  Tick loopConfig(Context& ctx) {
    switch (ctx.nav) {
      case Nav::BACK:   return Tick::DONE;
      case Nav::UP:     sel_ = (sel_ - 1 + F_COUNT) % F_COUNT; dirty_ = true; break;
      case Nav::DOWN:   sel_ = (sel_ + 1) % F_COUNT;           dirty_ = true; break;
      case Nav::LEFT:   adjust(-1); dirty_ = true; break;
      case Nav::RIGHT:  adjust(+1); dirty_ = true; break;
      case Nav::SELECT:
        if (sel_ == F_START) { startDeep(); return Tick::CONTINUE; }
        adjust(+1); dirty_ = true; break;   // SELECT steps the field forward (fallback for no-L/R boards)
      default: break;
    }
    if (dirty_) { drawConfig(ctx); dirty_ = false; }
    return Tick::CONTINUE;
  }

  void adjust(int d) {
    switch (sel_) {
      case F_PASSES: passes_ = clampi(passes_ + d, 1, 10); break;
      case F_DWELL:  dwell_  = clampi(dwell_ + d * 100, 100, 1500); break;
      case F_HIDDEN: hidden_ = !hidden_; break;
      case F_MODE:   active_ = !active_; break;
      default: break;
    }
  }
  static int clampi(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }

  void drawConfig(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    const float s = (H < 150) ? 1.0f : (H < 230 ? 1.4f : 1.7f);
    const float fine = W < 480 ? 1.0f : s;   // small print: grows only where the line still fits
    const int hb = (int)(16 * s), pad = (int)(5 * s), rh = (int)(15 * s);
    d.clear(color::Black);
    d.fillRect(0, 0, W, hb, theme().taskbarBg);
    d.fillRect(0, hb, W, (int)(2 * s), color::Orange);
    d.setText(color::White, theme().taskbarBg, s); d.text(pad, (hb - (int)(8 * s)) / 2, "Scan WiFi Deep");

    char v[40]; const char* labels[F_COUNT] = { "Passes", "Dwell/chan", "Hidden SSIDs", "Mode", "" };
    int top = hb + pad;
    for (int i = 0; i < F_COUNT; i++) {
      int y = top + i * rh;
      bool on = (i == sel_);
      if (on) d.fillRoundRect(pad - 2, y - 1, W - pad * 2 + 4, rh, (int)(3 * s), 0x2124);
      if (i == F_START) {
        d.setText(on ? color::Black : color::Green, on ? color::Green : color::Black, s);
        const char* st = "  > Start scan <";
        d.text((W - d.textWidth(st)) / 2, y + (int)(3 * s), "> Start scan <");
        continue;
      }
      d.setText(on ? color::Yellow : color::White, on ? 0x2124 : color::Black, s);
      d.text(pad + 2, y + (int)(3 * s), labels[i]);
      switch (i) {
        case F_PASSES: snprintf(v, sizeof v, "%d", passes_); break;
        case F_DWELL:  snprintf(v, sizeof v, "%d ms", dwell_); break;
        case F_HIDDEN: snprintf(v, sizeof v, "%s", hidden_ ? "ON" : "off"); break;
        case F_MODE:   snprintf(v, sizeof v, "%s", active_ ? "Active" : "Passive"); break;
        default: v[0] = 0;
      }
      d.setText(on ? color::Cyan : color::DarkGray, on ? 0x2124 : color::Black, s);
      d.text(W - d.textWidth(v) - pad - 2, y + (int)(3 * s), v);
    }
    // footer: estimated duration (~ passes * ~14 channels * dwell)
    float est = passes_ * 14 * dwell_ / 1000.0f;
    snprintf(v, sizeof v, "~%.0fs  UP/DN pick  L/R adjust", est);
    d.setText(color::DarkGray, color::Black, fine); d.text(pad, H - (int)(12 * s), v);
    d.flush();
  }

  // ---- SCAN ---------------------------------------------------------------------------------------
  void startDeep() {
    netStore().clear();
    WiFi.disconnect();
    st_ = SCANNING; pass_ = 0; found_ = 0; lastPassNew_ = 0;
    beginPass();
    dirty_ = true;
  }
  void beginPass() {
    pass_++;
    WiFi.scanDelete();
    WiFi.scanNetworks(true /*async*/, hidden_, active_, (uint32_t)dwell_);
    scanBusy_ = true; passStart_ = millis();
  }

  Tick loopScan(Context& ctx) {
    if (ctx.nav == Nav::BACK) return Tick::DONE;    // cancel keeps whatever was accumulated so far
    if (scanBusy_) {
      int r = WiFi.scanComplete();
#if defined(EVIL_DUALBAND)
      unsigned long cap = (unsigned long)dwell_ * 40 + 4000;   // dual-band C5: ~38 channels (2.4+5GHz) per pass
#else
      unsigned long cap = (unsigned long)dwell_ * 16 + 4000;   // generous safety per pass
#endif
      if (r < 0 && (millis() - passStart_) < cap) { drawScan(ctx); return Tick::CONTINUE; }
      int newThisPass = mergeResults(r >= 0 ? r : 0);
      lastPassNew_ = newThisPass; found_ = netStore().count();
      scanBusy_ = false;
    } else {
      if (pass_ < passes_) {
        // Give the WiFi driver a brief breath between async sweeps: firing scanNetworks() back-to-back
        // with no gap can wedge the scan state machine after several passes.
        delay(40); yield();
        beginPass();
      } else {
        c5scan::mergeC5Scan();   // + wired C5 dual-band (5GHz) APs before finishing
        found_ = netStore().count();
        st_ = DONE; drawDone(ctx); logSummary(); return Tick::CONTINUE;   // draw DONE first, then log
      }
    }
    drawScan(ctx);
    return Tick::CONTINUE;
  }

  int mergeResults(int n) {
    int added = 0;
    for (int i = 0; i < n; i++) {
      NetEntry e;
      e.ssid = WiFi.SSID(i); e.rssi = WiFi.RSSI(i); e.channel = WiFi.channel(i);
      e.enc = (uint8_t)WiFi.encryptionType(i);
      const uint8_t* b = WiFi.BSSID(i); if (b) memcpy(e.bssid, b, 6); else memset(e.bssid, 0, 6);
      if (netStore().addOrUpdate(e)) added++;
    }
    return added;
  }

  void logSummary() {
    // CRITICAL: on USB-CDC boards (Cardputer/S3) a Serial.printf BLOCKS forever once the TX buffer
    // fills if no host is draining the port. A deep scan finds MANY networks, so dumping them all here
    // froze the DONE transition (BACK never ran). Bail if the CDC link is not actually connected, and
    // cap the per-network dump so even a connected-but-slow host can never wedge the UI.
    if (!Serial) return;
    Serial.println(F("------- Deep Scan Completed -------"));
    Serial.printf("passes=%d dwell=%dms %s hidden=%d -> %d networks\n",
                  passes_, dwell_, active_ ? "active" : "passive", hidden_ ? 1 : 0, netStore().count());
    int n = netStore().count(); if (n > 64) n = 64;   // bound output; full list lives in Select Network
    for (int i = 0; i < n; i++) {
      const NetEntry& e = netStore().at(i);
      Serial.printf("%2d ch%-3d %4ddBm %s\n", i, (int)e.channel, (int)e.rssi,
                    e.ssid.length() ? e.ssid.c_str() : "<hidden>");
    }
    Serial.println(F("-----------------------------------"));
  }

  void drawScan(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    const float s = (H < 150) ? 1.0f : (H < 230 ? 1.4f : 1.7f);
    const float fine = W < 480 ? 1.0f : s;   // small print: grows only where the line still fits
    const int hb = (int)(16 * s), pad = (int)(5 * s);
    d.clear(color::Black);
    d.fillRect(0, 0, W, hb, theme().taskbarBg);
    d.fillRect(0, hb, W, (int)(2 * s), color::Orange);
    d.setText(color::White, theme().taskbarBg, s); d.text(pad, (hb - (int)(8 * s)) / 2, "Deep Scan");

    // pass progress bar
    int by = hb + pad * 2, bw = W - pad * 2, bh = (int)(13 * s);
    int pct = passes_ ? ((pass_ - (scanBusy_ ? 1 : 0)) * 100 / passes_) : 100; if (pct < 0) pct = 0; if (pct > 100) pct = 100;
    d.fillRoundRect(pad, by, bw, bh, bh / 2, 0x4208);
    int fw = (bw - 2) * pct / 100; if (fw > 2) d.fillRoundRect(pad + 1, by + 1, fw, bh - 2, (bh - 2) / 2, color::Green);
    char l[48];
    snprintf(l, sizeof l, "Pass %d/%d", pass_ > passes_ ? passes_ : pass_, passes_);
    d.setText(color::White, 0x4208, W >= 480 ? s : s < 1.3f ? 1.0f : 1.2f); d.text((W - d.textWidth(l)) / 2, by + (bh - (int)(8 * s)) / 2, l);

    d.setText(color::Cyan, color::Black, s);
    snprintf(l, sizeof l, "Found: %d networks", found_); d.text(pad, by + bh + pad, l);
    d.setText(color::DarkGray, color::Black, W >= 480 ? s : s < 1.3f ? 1.0f : 1.2f);
    snprintf(l, sizeof l, "+%d new last pass", lastPassNew_); d.text(pad, by + bh + pad + (int)(14 * s), l);
    d.setText(color::DarkGray, color::Black, fine); d.text(pad, H - (int)(12 * s), scanBusy_ ? "scanning...  BACK cancels" : "BACK cancels");
    d.flush();
  }

  void drawDone(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    const float s = (H < 150) ? 1.0f : (H < 230 ? 1.4f : 1.7f);
    const float fine = W < 480 ? 1.0f : s;   // small print: grows only where the line still fits
    const int hb = (int)(16 * s), pad = (int)(5 * s);
    d.clear(color::Black);
    d.fillRect(0, 0, W, hb, theme().taskbarBg);
    d.fillRect(0, hb, W, (int)(2 * s), color::Orange);
    d.setText(color::White, theme().taskbarBg, s); d.text(pad, (hb - (int)(8 * s)) / 2, "Deep Scan");
    int cx = W / 2, cy = hb + (int)(22 * s);
    d.fillCircle(cx, cy, (int)(11 * s), color::Green);
    d.setText(color::Black, color::Green, s * 1.1f); d.text(cx - (int)(3 * s), cy - (int)(6 * s), "v");
    char l[48]; snprintf(l, sizeof l, "%d networks found", found_);
    d.setText(color::White, color::Black, s); d.text((W - d.textWidth(l)) / 2, cy + (int)(18 * s), l);
    d.setText(color::DarkGray, color::Black, W >= 480 ? s : s < 1.3f ? 1.0f : 1.2f);
    d.text((W - d.textWidth("in Select Network")) / 2, cy + (int)(32 * s), "in Select Network");
    d.setText(color::DarkGray, color::Black, fine); d.text(pad, H - (int)(12 * s), "SELECT / BACK to exit");
    d.flush();
  }
};

}  // namespace evil
