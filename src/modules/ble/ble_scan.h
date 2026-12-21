#pragma once
// Full BLE module when BLE is available: native NimBLE off Tab5, or the custom ESP32-C6 (via
// C6BLE) on the Tab5 where host NimBLE is off (EVIL_BLE_DISABLED) but the C6 runs the BLE stack.
// Stubbed only on boards with neither (classic-ESP32 Core2: Bluedroid gated out for IRAM).
#if !defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)
#include <Arduino.h>
#include <cstdio>
#include <vector>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // Tab5: BLE scan runs on the C6
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#endif
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/board.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

class BleScanModule : public Module {
 public:
  const char* name() const override { return "BLE Scan"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::BLE);
#if defined(BOARD_TAB5)
    C6BLE::begin(); coll_.out = &rows_;
#else
    scan_ = BLEDevice::getScan();
    scan_->setActiveScan(true);
    scan_->setInterval(100);
    scan_->setWindow(80);
#endif
    needScan_ = true; n_ = 0;
    drawHeader(ctx, "BLE scan...");
    return true;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (needScan_) {
      needScan_ = false;
#if defined(BOARD_TAB5)
      rows_.clear();
      C6BLE::setScanCallbacks(&coll_);
      C6BLE::scanStart(true);
      uint32_t t0 = millis();
      while (millis() - t0 < 3000) { if (board().input) { board().input->update(); if (board().input->next() == Nav::BACK) break; } delay(20); }
      C6BLE::scanStop();
      n_ = (int)rows_.size();
      drawRows(ctx);
#else
      BLEScanResults& r = *scan_->start(3 /*s*/, false);
      n_ = r.getCount();
      draw(ctx, r);   // draw BEFORE clearing; results are cleared in exit()
#endif
      Serial.printf("[ble_scan] %d devices\n", n_);
      return Tick::CONTINUE;
    }
    if (ctx.nav == Nav::SELECT) { needScan_ = true; drawHeader(ctx, "BLE scan..."); }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
#if defined(BOARD_TAB5)
    C6BLE::scanStop();
    C6BLE::setScanCallbacks(nullptr);
#else
    if (scan_) scan_->clearResults();
#endif
    radio().release();   // BLE controller freed on exit (deinit(false))
  }

 private:
  void drawHeader(Context& ctx, const char* title) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(color::White, color::Purple, lay::title(d));
    d.fillRect(0, 0, d.width(), d.fontHeight() + lay::px(d, 8), color::Purple);
    d.text(lay::px(d, 4), lay::px(d, 4), title);
    d.flush();
  }

  void drawRow(Display& d, int& y, int rh, const char* nm, int rssi) {
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    char line[48]; snprintf(line, sizeof(line), "%s %d", nm, rssi);
    d.text(lay::px(d, 4), y, line); y += rh;
  }

#if defined(BOARD_TAB5)
  struct Row { String nm; int rssi; };
  struct Collector : public C6BLE::ScanCallbacks {
    std::vector<Row>* out = nullptr;
    void onResult(C6BLE::AdvDevice& d) override {
      if (!out || out->size() >= 60) return;
      String nm = d.haveName() ? String(d.getName().c_str()) : String(d.getAddress().toString().c_str());
      out->push_back({nm, d.getRSSI()});
    }
  };
  Collector coll_;
  std::vector<Row> rows_;
  void drawRows(Context& ctx) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(color::White, color::Purple, lay::title(d));
    const int hb = d.fontHeight() + lay::px(d, 8);
    d.fillRect(0, 0, d.width(), hb, color::Purple);
    char hdr[24]; snprintf(hdr, sizeof(hdr), "BLE: %d dev", n_);
    d.text(lay::px(d, 4), lay::px(d, 4), hdr);
    int rh = d.fontHeight() + lay::px(d, 4), y = hb + lay::px(d, 2);
    for (int i = 0; i < n_ && y < d.height() - rh; ++i) drawRow(d, y, rh, rows_[i].nm.c_str(), rows_[i].rssi);
    d.flush();
  }
#else
  void draw(Context& ctx, BLEScanResults& r) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(color::White, color::Purple, lay::title(d));
    const int hb = d.fontHeight() + lay::px(d, 8);
    d.fillRect(0, 0, d.width(), hb, color::Purple);
    char hdr[24]; snprintf(hdr, sizeof(hdr), "BLE: %d dev", n_);
    d.text(lay::px(d, 4), lay::px(d, 4), hdr);
    int rh = d.fontHeight() + lay::px(d, 4), y = hb + lay::px(d, 2);
    for (int i = 0; i < n_ && y < d.height() - rh; ++i) {
      BLEAdvertisedDevice dev = r.getDevice(i);
      String nm = dev.haveName() ? String(dev.getName().c_str()) : String(dev.getAddress().toString().c_str());
      drawRow(d, y, rh, nm.c_str(), dev.getRSSI());
    }
    d.flush();
  }
  BLEScan* scan_ = nullptr;
#endif
  bool needScan_ = false;
  int  n_ = 0;
};

}  // namespace evil

#else  // ---- neither native NimBLE nor Tab5-C6: stub (classic-ESP32 Core2, IRAM budget) ----
#include "../../core/module.h"
namespace evil {
class BleScanModule : public Module {
 public:
  const char* name() const override { return "BLE Scan"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif
