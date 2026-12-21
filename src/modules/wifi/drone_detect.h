#pragma once
// Drone Detector (passive WiFi + BLE Remote ID / OpenDroneID) - faithful port of
// V1 src/drone_detect.h. Receive only, no TX.
//   - WiFi: promiscuous capture of beacons/probe-resp carrying the ODID vendor
//     IE (OUI FA:0B:BC, vendor type 0x0D).
//   - BLE:  advertisement scan for ODID service data (16-bit UUID 0xFFFA, app
//     code 0x0D).
// Parses Basic ID (serial) and Location (lat/lon) and shows a live list with
// RSSI and age. The two radios are used one at a time through the V2 arbiter
// (WIFI XOR BLE): a 3-item mode menu (WiFi / BLE / About) picks which stack to
// bring up. Header, list and menu are pixel-exact replicas of V1.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <WiFi.h>
#include <esp_wifi.h>
#ifndef EVIL_BLE_DISABLED   // BLE RemoteID path; gated out on Core2 (no Bluedroid BT, IRAM budget)
#if defined(BOARD_TAB5)
#include <cstring>
#include "../../core/c6_ble.h"   // Tab5 (ESP32-P4): no native BLE; the RemoteID scan runs on the C6
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>
#endif
#endif
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/wifi_bands.h"   // dual-band hop: drones (DJI DroneID) also broadcast on 5GHz

namespace evil {
namespace drone_detail {

static constexpr int DRONE_MAX = 16;

struct DroneRec {
  uint8_t  mac[6];
  char     id[21];      // UAS serial / Basic ID (ASCII)
  double   lat, lon;
  int16_t  rssi;
  uint8_t  src;         // 0 = WiFi, 1 = BLE
  bool     has_id, has_loc;
  uint32_t last_ms;
};

static DroneRec*     g_dr = nullptr;     // lazy-alloc'd while running (0 boot RAM)
static int           g_dr_count = 0;
static volatile bool g_wifi_active = false;

static bool dr_alloc() { if (!g_dr) g_dr = (DroneRec*)calloc(DRONE_MAX, sizeof(DroneRec)); g_dr_count = 0; return g_dr != nullptr; }
static void dr_free()  { if (g_dr) { free(g_dr); g_dr = nullptr; } g_dr_count = 0; }

static int dr_find(const uint8_t* mac) {
  if (!g_dr) return -1;
  for (int i = 0; i < g_dr_count; i++) if (memcmp(g_dr[i].mac, mac, 6) == 0) return i;
  return -1;
}
static int dr_upsert(const uint8_t* mac, int rssi, uint8_t src) {
  if (!g_dr) return -1;
  int i = dr_find(mac);
  if (i < 0) {
    if (g_dr_count >= DRONE_MAX) {           // evict oldest
      int oldest = 0; for (int k = 1; k < g_dr_count; k++) if (g_dr[k].last_ms < g_dr[oldest].last_ms) oldest = k;
      i = oldest;
    } else i = g_dr_count++;
    memset(&g_dr[i], 0, sizeof(DroneRec));
    memcpy(g_dr[i].mac, mac, 6);
  }
  g_dr[i].rssi = (int16_t)rssi; g_dr[i].src = src; g_dr[i].last_ms = millis();
  return i;
}

// ---- parse one 25-byte ODID message into a record -------------------------
static void odid_apply_message(int idx, const uint8_t* m, size_t avail) {
  if (avail < 25) return;
  uint8_t type = (m[0] >> 4) & 0x0F;
  if (type == 0x0) {                            // Basic ID: serial in bytes 2..21
    memcpy(g_dr[idx].id, &m[2], 20); g_dr[idx].id[20] = 0;
    for (int k = 19; k >= 0 && (g_dr[idx].id[k] == ' ' || g_dr[idx].id[k] == 0); k--) g_dr[idx].id[k] = 0;
    if (g_dr[idx].id[0]) g_dr[idx].has_id = true;
  } else if (type == 0x1) {                      // Location/Vector
    int32_t lat = (int32_t)((uint32_t)m[5] | ((uint32_t)m[6] << 8) | ((uint32_t)m[7] << 16) | ((uint32_t)m[8] << 24));
    int32_t lon = (int32_t)((uint32_t)m[9] | ((uint32_t)m[10] << 8) | ((uint32_t)m[11] << 16) | ((uint32_t)m[12] << 24));
    if (lat != 0 || lon != 0) { g_dr[idx].lat = lat / 1e7; g_dr[idx].lon = lon / 1e7; g_dr[idx].has_loc = true; }
  }
}
// Parse an ODID payload that may be a single message or a Message Pack (type 0xF).
static void odid_apply_payload(int idx, const uint8_t* p, size_t n) {
  if (n < 1) return;
  uint8_t type = (p[0] >> 4) & 0x0F;
  if (type == 0xF) {                             // Message Pack: [0]=0xF.,[1]=msgSize,[2]=qty,then qty*msgSize
    if (n < 3) return;
    uint8_t msz = p[1] ? p[1] : 25, qty = p[2];
    size_t off = 3;
    for (uint8_t q = 0; q < qty && off + msz <= n; q++, off += msz) odid_apply_message(idx, &p[off], msz);
  } else {
    odid_apply_message(idx, p, n);
  }
}

// ---- WiFi promiscuous path ------------------------------------------------
static void wifi_cb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (!g_wifi_active) return;
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t* ppkt = (wifi_promiscuous_pkt_t*)buf;
  const uint8_t* pl = ppkt->payload; int len = ppkt->rx_ctrl.sig_len;
  if (len < 36) return;
  uint8_t ftype = (pl[0] >> 2) & 0x3, fsub = (pl[0] >> 4) & 0xF;
  if (ftype != 0) return;                        // management only
  if (fsub != 8 && fsub != 5) return;            // beacon or probe-resp carry the IE
  const uint8_t* sa = pl + 10;                   // source address
  int i = 36;                                    // after 24-byte hdr + 12 fixed beacon fields
  while (i + 2 <= len) {
    uint8_t tid = pl[i], tlen = pl[i + 1]; const uint8_t* td = pl + i + 2;
    if (i + 2 + tlen > len) break;
    if (tid == 0xDD && tlen >= 5 && td[0] == 0xFA && td[1] == 0x0B && td[2] == 0xBC && td[3] == 0x0D) {
      int idx = dr_upsert(sa, ppkt->rx_ctrl.rssi, 0);
      if (idx >= 0) odid_apply_payload(idx, td + 5, tlen - 5);
    }
    i += 2 + tlen;
  }
}

#ifndef EVIL_BLE_DISABLED
// ---- BLE path (parse one advertisement's raw AD structures) ---------------
static void ble_parse_adv(const uint8_t* mac, int rssi, const uint8_t* adv, size_t n) {
  size_t i = 0;
  while (i + 1 < n) {
    uint8_t fl = adv[i]; if (fl == 0) break;
    if (i + 1 + fl > n) break;
    uint8_t adtype = adv[i + 1];
    const uint8_t* ad = adv + i + 2; int adlen = fl - 1;
    if (adtype == 0x16 && adlen >= 3 && ad[0] == 0xFA && ad[1] == 0xFF && ad[2] == 0x0D) {
      int idx = dr_upsert(mac, rssi, 1);
      if (idx >= 0 && adlen >= 4) odid_apply_payload(idx, ad + 4, adlen - 4);
    }
    i += 1 + fl;
  }
}

#if defined(BOARD_TAB5)
class DroneBLECB : public C6BLE::ScanCallbacks {
  void onResult(C6BLE::AdvDevice& dev) override {
    uint8_t mac[6]; memcpy(mac, dev.getAddress().getNative(), 6);   // getNative() points into a temporary: copy now
    const uint8_t* pl = dev.getPayload(); size_t n = dev.getPayloadLength();
    if (pl && n) ble_parse_adv(mac, dev.getRSSI(), pl, n);
  }
};
#else
class DroneBLECB : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice dev) override {
    uint8_t* mac = (uint8_t*)dev.getAddress().getNative();
    uint8_t* pl  = dev.getPayload(); size_t n = dev.getPayloadLength();
    if (mac && pl && n) ble_parse_adv(mac, dev.getRSSI(), pl, n);
  }
};
#endif
#endif  // !EVIL_BLE_DISABLED

}  // namespace drone_detail

class DroneDetectModule : public Module {
 public:
  const char* name() const override { return "Drone Detector"; }
#ifdef EVIL_BLE_DISABLED
  uint32_t    caps() const override { return CAP_WIFI; }           // BLE RemoteID gated out on this board
#else
  uint32_t    caps() const override { return CAP_WIFI | CAP_BLE; }
#endif
  uint16_t    heapBudgetK() const override { return 45; }   // BLE (NimBLE) path

  bool enter(Context& ctx) override {
    ctx.display.beginBuffer(8);   // flicker-free live redraw (off-screen canvas)
    (void)ctx;
    state_ = MENU; sel_ = 0; top_ = 0; dirty_ = true;
    lastDraw_ = 0; lastHop_ = 0; lastClear_ = 0; ch_ = 6; ci_ = 0;
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    switch (state_) {
      case MENU:   return loopMenu(ctx, d);
      case WIFI_RUN: return loopWifi(ctx, d);
      case BLE_RUN:  return loopBle(ctx, d);
      case ABOUT:  return loopAbout(ctx, d);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    ctx.display.endBuffer(); (void)ctx; stopActive(); }

 private:
  enum State { MENU, WIFI_RUN, BLE_RUN, ABOUT };
#if defined(EVIL_DUALBAND)
  // C5 Mini: sweep 2.4 + the 5GHz UNII bands DJI OcuSync / Remote-ID use (5.15-5.25 + 5.725-5.85).
  static constexpr uint8_t kHops[] = {6, 1, 11, 3, 8, 149, 153, 157, 161, 165, 36, 44, 100, 112};
#else
  static constexpr uint8_t kHops[5] = {6, 1, 11, 3, 8};
#endif
  static constexpr int kHopN = (int)(sizeof(kHops) / sizeof(kHops[0]));

  State    state_ = MENU;
  int      sel_ = 0, top_ = 0;
  bool     dirty_ = true;
  uint32_t lastDraw_ = 0, lastHop_ = 0, lastClear_ = 0;
  uint8_t  ch_ = 6, ci_ = 0;
#ifndef EVIL_BLE_DISABLED
#if !defined(BOARD_TAB5)
  BLEScan* scan_ = nullptr;   // native NimBLE scan handle (Tab5 scans on the C6, no handle)
#endif
#endif

  // ---- mode transitions --------------------------------------------------
  void startWifi() {
    using namespace drone_detail;
    if (!dr_alloc()) { state_ = MENU; dirty_ = true; return; }
    radio().acquire(Radio::WIFI);
    WiFi.mode(WIFI_STA); WiFi.disconnect();
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(&wifi_cb);
    esp_wifi_set_promiscuous(true);
    g_wifi_active = true;
    bands::ensureDualBand();   // C5 Mini: enable 5GHz so the kHops 5GHz sweep below tunes
    ci_ = 0; ch_ = kHops[0]; esp_wifi_set_channel(ch_, WIFI_SECOND_CHAN_NONE);
    top_ = 0; lastHop_ = millis(); lastDraw_ = 0;
    state_ = WIFI_RUN;
  }

#ifndef EVIL_BLE_DISABLED
  void startBle() {
    using namespace drone_detail;
    if (!dr_alloc()) { state_ = MENU; dirty_ = true; return; }
    radio().acquire(Radio::BLE);
    static DroneBLECB cb;
#if defined(BOARD_TAB5)
    C6BLE::setScanCallbacks(&cb);
    C6BLE::scanStart(false, 100, 99);   // passive continuous scan on the C6 (V1 interval/window)
#else
    scan_ = BLEDevice::getScan();
    scan_->stop();
    scan_->clearResults();
    scan_->setAdvertisedDeviceCallbacks(&cb, true);
    scan_->setActiveScan(false);        // passive RX, like V1
    scan_->setInterval(100);
    scan_->setWindow(99);
    scan_->start(0, nullptr, false);    // continuous, callback-driven
#endif
    top_ = 0; lastClear_ = millis(); lastDraw_ = 0;
    state_ = BLE_RUN;
  }
#else
  // Core2: BLE/BT is gated out (IRAM budget). The menu item is inert; stay on the menu.
  void startBle() { state_ = MENU; dirty_ = true; }
#endif

  // Tears down whatever radio/activity is currently up and frees records.
  void stopActive() {
    using namespace drone_detail;
    if (state_ == WIFI_RUN) {
      g_wifi_active = false;
      esp_wifi_set_promiscuous(false);
      esp_wifi_set_promiscuous_rx_cb(NULL);
      dr_free();
      radio().release();
    } else if (state_ == BLE_RUN) {
#ifndef EVIL_BLE_DISABLED
#if defined(BOARD_TAB5)
      C6BLE::scanStop();
      C6BLE::setScanCallbacks(nullptr);
#else
      if (scan_) { scan_->stop(); scan_->setAdvertisedDeviceCallbacks(nullptr); scan_->clearResults(); }
      scan_ = nullptr;
#endif
      dr_free();
      radio().release();
#endif
    }
  }

  // ---- per-state loops ---------------------------------------------------
  Tick loopMenu(Context& ctx, Display& d) {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::UP)   { sel_ = (sel_ + 2) % 3; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % 3; dirty_ = true; }
    if (ctx.nav == Nav::SELECT) {
      if (sel_ == 0) startWifi();
      else if (sel_ == 1) startBle();
      else { state_ = ABOUT; dirty_ = true; }
    }
    if (dirty_ && state_ == MENU) { drawMenu(d); dirty_ = false; }
    return Tick::CONTINUE;
  }

  Tick loopWifi(Context& ctx, Display& d) {
    using namespace drone_detail;
    // V1 run_wifi exits the scan on BACK or ENTER.
    if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) { stopActive(); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP)   { if (top_ > 0) top_--; }
    if (ctx.nav == Nav::DOWN) { if (top_ + 1 < g_dr_count) top_++; }
    uint32_t now = millis();
    if (now - lastHop_ > 350) { lastHop_ = now; ci_ = (ci_ + 1) % kHopN; ch_ = kHops[ci_]; esp_wifi_set_channel(ch_, WIFI_SECOND_CHAN_NONE); }
    if (now - lastDraw_ > 500) { lastDraw_ = now; drawList(d, "Drone WiFi", ch_); }
    return Tick::CONTINUE;
  }

#ifndef EVIL_BLE_DISABLED
  Tick loopBle(Context& ctx, Display& d) {
    using namespace drone_detail;
    // V1 run_ble exits the scan on BACK or ENTER.
    if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) { stopActive(); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP)   { if (top_ > 0) top_--; }
    if (ctx.nav == Nav::DOWN) { if (top_ + 1 < g_dr_count) top_++; }
    uint32_t now = millis();
#if defined(BOARD_TAB5)
    (void)now;   // C6 scan keeps no results cache to clear; dedup lives in dr_upsert
#else
    if (now - lastClear_ > 5000) { lastClear_ = now; if (scan_) scan_->clearResults(); }
#endif
    if (now - lastDraw_ > 500) { lastDraw_ = now; drawList(d, "Drone BLE", -1); }
    return Tick::CONTINUE;
  }
#else
  Tick loopBle(Context&, Display&) { return Tick::CONTINUE; }   // BLE gated out on this board
#endif

  Tick loopAbout(Context& ctx, Display& d) {
    if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (dirty_) { drawAbout(d); dirty_ = false; }
    return Tick::CONTINUE;
  }

  // ---- rendering (pixel-exact replicas of V1) ----------------------------
  void drawHeader(Display& d, const char* title, int ch) {
    d.clear(theme().menuBg);
    d.fillRect(0, 0, d.width(), lay::px(d, 14), 0x0841);   // V1 dr_header: hardcoded dark-gray bar
    d.drawFastHLine(0, lay::px(d, 14), d.width(), color::Green);
    char hd[32];
    if (ch >= 0) snprintf(hd, sizeof hd, "%s ch%d  %d", title, ch, drone_detail::g_dr_count);
    else         snprintf(hd, sizeof hd, "%s  %d", title, drone_detail::g_dr_count);
    int tw = (int)(strlen(hd) * lay::px(d, 9)); int tx = (d.width() - tw) / 2; if (tx < 0) tx = 0;
    d.setText(theme().taskbarText, 0x0841, lay::title(d));
    d.text(tx, 0, hd);
  }

  void drawList(Display& d, const char* title, int ch) {
    using namespace drone_detail;
    drawHeader(d, title, ch);
    if (g_dr_count == 0) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));   // V1 dr_draw_list setTextSize(1)
      d.text(lay::px(d, 5), lay::px(d, 40), "scanning for RemoteID...");
    } else {
      const int rowH = lay::px(d, 20), headerY = lay::px(d, 18), vis = 5;
      int top = top_; if (top > g_dr_count - 1) top = g_dr_count - 1; if (top < 0) top = 0;
      for (int i = 0; i < vis; i++) {
        int idx = top + i; if (idx >= g_dr_count) break;
        int y = headerY + i * rowH;
        DroneRec& dr = g_dr[idx];
        uint32_t age = (millis() - dr.last_ms) / 1000;
        char line1[40];
        if (dr.has_id && dr.id[0]) snprintf(line1, sizeof line1, "%s", dr.id);
        else snprintf(line1, sizeof line1, "%02X:%02X:%02X:%02X:%02X:%02X", dr.mac[0],dr.mac[1],dr.mac[2],dr.mac[3],dr.mac[4],dr.mac[5]);
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        d.text(lay::px(d, 5), y, line1);
        char line2[48];
        if (dr.has_loc) snprintf(line2, sizeof line2, "%c %.5f,%.5f %ddBm %lus", dr.src ? 'B' : 'W', dr.lat, dr.lon, dr.rssi, (unsigned long)age);
        else            snprintf(line2, sizeof line2, "%c (no GPS) %ddBm %lus", dr.src ? 'B' : 'W', dr.rssi, (unsigned long)age);
        d.setText(0x5AEB, theme().menuBg, lay::body(d));
        d.text(lay::px(d, 5), y + lay::px(d, 9), line2);
      }
    }
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    d.text(lay::px(d, 5), d.height() - lay::px(d, 13), ";/. scroll  BACK stop");
    d.flush();
  }

  void drawMenu(Display& d) {
    drawHeader(d, "Drone Detector", -1);
    const char* items[] = { "WiFi RemoteID", "BLE RemoteID", "About" };
    for (int i = 0; i < 3; i++) {
      int y = lay::px(d, 24) + i * lay::px(d, 20);
      if (i == sel_) {
        d.fillRect(0, y - lay::px(d, 1), d.width(), lay::px(d, 18), theme().menuSelBg);
        d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d));
      } else {
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
      }
      d.text(lay::px(d, 8), y, items[i]);
    }
    d.flush();
  }

  void drawAbout(Display& d) {
    drawHeader(d, "Drone Detector", -1);
    d.setText(0x5AEB, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 6), lay::px(d, 30), "OpenDroneID / ASTM");
    d.text(lay::px(d, 6), lay::px(d, 54), "F3411 passive RX");
    d.text(lay::px(d, 6), lay::px(d, 78), "WiFi + BLE, no TX");
    d.flush();
  }
};

}  // namespace evil
