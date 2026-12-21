#pragma once
// Open WiFi Finder - faithful port of V1 openWifiDashboardLoop() (ino:36862),
// pixel-for-pixel and feature-complete. V1 drove two 16bpp M5Canvas sprites
// (ow_listSpr 170xH on the left, ow_panelSpr 70x135 on the right, ~58K total);
// here the whole frame is redrawn into the Display facade's off-screen
// double-buffer (beginBuffer(16)) each dirty UI tick and blitted in one flush,
// so the composited pixels are identical to V1's two-sprite output with no
// flicker, and it degrades to direct draw if heap is too low.
//
// Behaviour kept verbatim: async rescan every 6s, OPEN+WEP tracking with TTL
// purge, per-SSID internet test (http://clients3.google.com/generate_204 ->
// 204) on an adaptive retest schedule (OK 30s / FAIL 5s / UNKNOWN 1s), RSSI
// gate (-80), the 4-colour sorted list (green OPEN+Internet by RSSI desc, white
// OPEN untested, red OPEN no-internet, yellow WEP), the 4-box stats panel
// (Seen/Open/NetOK/Beep), and the 'S' beep toggle. BACK aborts an in-flight
// connect test exactly like V1's kp(KEY_BACKSPACE).
#include <Arduino.h>
#include <vector>
#include <WiFi.h>
#include <HTTPClient.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/board.h"   // board().input, to poll BACK during a blocking test
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive layout helpers (lay::px/body/title)

namespace evil {

// WiFi STA disconnect. On the Tab5 (C6 over ESP-Hosted SDIO) a full power-off
// (disconnect(true)) tears down the SDIO transport; re-init then fails to recreate the
// DMA mempool on fragmented internal RAM and crashes (sdio_mempool_create). Keep it
// resident there (disconnect(false)); classic ESP32 keeps the full reset.
static inline void owWifiDisc() {
#if defined(BOARD_TAB5)
  WiFi.disconnect(false);
#else
  WiFi.disconnect(true);
#endif
}

class OpenWifiModule : public Module {
 public:
  const char* name() const override { return "Open Wifi Checker"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 72; }  // 64K canvas + arrays

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    count_ = 0;
    scanRunning_ = false;
    lastScanKick_ = lastTestKick_ = lastUi_ = 0;
    testCursor_ = 0;
    beepEnabled_ = false;
    lastSToggle_ = 0;
    lastTotalSeen_ = lastOpenSeen_ = 0;
    dirty_ = true;
    Serial.println(F("[OW] Dashboard start"));   // V1 openWifiDashboardLoop
    WiFi.mode(WIFI_STA);
    owWifiDisc();
    ctx.display.beginBuffer(16);   // off-screen frame; falls back to direct if low heap
    drawAll(ctx.display);
    return true;
  }

  Tick loop(Context& ctx) override {
    uint32_t now = millis();

    if (ctx.nav == Nav::BACK) { Serial.println(F("[OW] Exit")); waitBackToMenu(ctx.display); return Tick::DONE; }

    // 'S'/'s' toggles the OPEN+Internet beep (debounced), like V1.
    if ((ctx.key == 'S' || ctx.key == 's') && (now - lastSToggle_) > kSDebounce) {
      lastSToggle_ = now;
      beepEnabled_ = !beepEnabled_;
      Serial.print(F("[OW] Beep toggle: "));   // V1
      Serial.println(beepEnabled_ ? F("ON") : F("OFF"));
      dirty_ = true;
    }

    // Kick an async scan periodically (never while one is running).
    if (!scanRunning_ && (now - lastScanKick_) > kScanInterval) {
      WiFi.mode(WIFI_STA);
      owWifiDisc();
      delay(40);                       // V1 ow_startAsyncScan: settle before scan
      int ret = WiFi.scanNetworks(true, true);   // async + include hidden
      scanRunning_ = true;
      lastScanKick_ = now;
      Serial.print(F("[OW] Async scan start ret="));   // V1 ow_startAsyncScan
      Serial.println(ret);
    }
    processScanResults();
    purgeOld();

    // Test one scheduled OPEN network (never while scanning). Blocking like V1,
    // with in-test BACK abort; stays off while a scan is in flight.
    if (!scanRunning_ && (now - lastTestKick_) > kTestInterval) {
      testOneUnknownOpen();
      lastTestKick_ = now;
    }

    // Repaint only when something changed and the UI interval elapsed (V1).
    if ((now - lastUi_ > kUiInterval) && dirty_) {
      drawAll(ctx.display);
      dirty_ = false;
      lastUi_ = now;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    ctx.display.endBuffer();
    WiFi.scanDelete();
    owWifiDisc();
    radio().release();
  }

 private:
  // --- V1 constants (ino:36244+) ---
  static constexpr int      kMax          = 25;
  static constexpr uint32_t kWifiTtl      = 15000UL;
  static constexpr uint32_t kScanInterval = 6000UL;
  static constexpr uint32_t kUiInterval   = 180UL;
  static constexpr uint32_t kTestInterval = 380UL;
  static constexpr uint32_t kWifiTimeout  = 4500UL;
  static constexpr uint32_t kSDebounce    = 220UL;
  static constexpr int      kMinRssiTest  = -80;
  static constexpr uint32_t kRetestOk     = 30000UL;
  static constexpr uint32_t kRetestFail   = 5000UL;
  static constexpr uint32_t kRetestUnk    = 1000UL;
  // status
  static constexpr uint8_t  ST_UNKNOWN = 0, ST_NO_INET = 1, ST_INET = 2;
  // type
  static constexpr uint8_t  TY_OPEN = 0, TY_WEP = 1;
  // geometry (ino:36266+), responsive: every value is derived from the live screen,
  // so the Cardputer (240x135) keeps the exact V1 pixel layout (panelW 70, panelX 170,
  // listW 170, taskbarH 14, listY 16, listH 119, lineH 12 = fontHeight at size 1.5)
  // and a wider/taller panel (Core2) scales and keeps the stats panel on the right edge.
  int panelW(Display& d)   { return d.width() < 240 ? lay::px(d, 44) : lay::px(d, 70); }   // AWOK Mini: narrower stats panel (moves it right) so it doesn't eat the list or overlap the header
  int panelX(Display& d)   { return d.width() - panelW(d); }   // right-anchored stats panel
  int listW(Display& d)    { return panelX(d); }
  int taskbarH(Display& d) { return lay::px(d, 14); }
  int listY(Display& d)    { return taskbarH(d) + lay::px(d, 2); }
  int listH(Display& d)    { return d.height() - listY(d); }

  // --- tracked networks ---
  String   ssid_[kMax];
  int32_t  rssi_[kMax];
  uint8_t  type_[kMax];
  uint8_t  status_[kMax];
  uint32_t lastSeen_[kMax];
  uint32_t nextTestAt_[kMax];
  int      count_ = 0;

  bool     scanRunning_ = false;
  uint32_t lastScanKick_ = 0, lastTestKick_ = 0, lastUi_ = 0;
  int      testCursor_ = 0;
  bool     beepEnabled_ = false;
  uint32_t lastSToggle_ = 0;
  int      lastTotalSeen_ = 0, lastOpenSeen_ = 0;
  bool     dirty_ = true;

  // ---- tracking (ino:36482 ow_upsertNetwork) ----
  void upsert(const String& ssid, int32_t rssi, uint8_t type, uint32_t now) {
    for (int j = 0; j < count_; j++) {
      if (ssid_[j] == ssid) {
        if (rssi_[j] != rssi || type_[j] != type) dirty_ = true;
        rssi_[j] = rssi; lastSeen_[j] = now;
        if (type_[j] != type) {
          type_[j] = type; status_[j] = ST_UNKNOWN;
          nextTestAt_[j] = now + kRetestUnk; dirty_ = true;
        }
        return;
      }
    }
    if (count_ < kMax) {
      ssid_[count_] = ssid; rssi_[count_] = rssi; type_[count_] = type;
      status_[count_] = ST_UNKNOWN; lastSeen_[count_] = now;
      nextTestAt_[count_] = now + kRetestUnk;
      count_++; dirty_ = true;
    }
  }

  void processScanResults() {
    if (!scanRunning_) return;
    int n = WiFi.scanComplete();
    if (n == WIFI_SCAN_RUNNING) return;
    uint32_t now = millis();
    if (n < 0) { WiFi.scanDelete(); scanRunning_ = false; return; }
    lastTotalSeen_ = n;
    lastOpenSeen_  = 0;
    for (int i = 0; i < n; i++) {
      wifi_auth_mode_t e = WiFi.encryptionType(i);
      if (e == WIFI_AUTH_OPEN) { lastOpenSeen_++; upsert(WiFi.SSID(i), WiFi.RSSI(i), TY_OPEN, now); }
      else if (e == WIFI_AUTH_WEP) { upsert(WiFi.SSID(i), WiFi.RSSI(i), TY_WEP, now); }
    }
    WiFi.scanDelete();
    scanRunning_ = false;
    dirty_ = true;
    Serial.print(F("[OW] Scan done total="));   // V1 ow_processScanResults
    Serial.print(n);
    Serial.print(F(" openSeen="));
    Serial.print(lastOpenSeen_);
    Serial.print(F(" tracked="));
    Serial.println(count_);
  }

  void purgeOld() {
    uint32_t now = millis();
    for (int i = 0; i < count_; i++) {
      if (now - lastSeen_[i] > kWifiTtl) {
        Serial.print(F("[OW] Purge SSID: "));   // V1 ow_purgeOld
        Serial.println(ssid_[i]);
        for (int j = i; j < count_ - 1; j++) {
          ssid_[j] = ssid_[j + 1]; rssi_[j] = rssi_[j + 1]; type_[j] = type_[j + 1];
          status_[j] = status_[j + 1]; lastSeen_[j] = lastSeen_[j + 1];
          nextTestAt_[j] = nextTestAt_[j + 1];
        }
        count_--; i--; dirty_ = true;
      }
    }
  }

  // ---- internet test (ino:36435 ow_checkInternet / 36448 ow_testOpenNetwork) ----
  bool checkInternet() {
    if (WiFi.status() != WL_CONNECTED) return false;
    HTTPClient http;
    http.setTimeout(2000);
    http.begin("http://clients3.google.com/generate_204");
    int code = http.GET();
    http.end();
    return (code == 204);
  }

  // Returns ST_INET / ST_NO_INET. Polls input so BACK aborts mid-connect (V1).
  uint8_t testOpenNetwork(const String& ssid) {
    Serial.println(F("[OW] Test open network..."));   // V1 ow_testOpenNetwork
    Serial.print(F("[OW] SSID: "));
    Serial.println(ssid);
    owWifiDisc();
    WiFi.mode(WIFI_STA);
    WiFi.begin(ssid.c_str());
    uint32_t start = millis();
    Input* in = board().input;
    while (WiFi.status() != WL_CONNECTED && (millis() - start) < kWifiTimeout) {
      if (in) { in->update(); if (in->next() == Nav::BACK) { Serial.println(F("[OW] Abort by user")); owWifiDisc(); return ST_NO_INET; } }
      delay(60);
    }
    if (WiFi.status() != WL_CONNECTED) { Serial.println(F("[OW] Connect failed/timeout")); owWifiDisc(); return ST_NO_INET; }
    bool ok = checkInternet();
    Serial.print(F("[OW] Internet: "));
    Serial.println(ok ? F("OK") : F("NO"));
    owWifiDisc();
    return ok ? ST_INET : ST_NO_INET;
  }

  // ---- test one scheduled OPEN (ino:36816 ow_testOneUnknownOpen) ----
  void testOneUnknownOpen() {
    if (count_ <= 0) return;
    uint32_t now = millis();
    for (int k = 0; k < count_; k++) {
      int i = (testCursor_ + k) % count_;
      if (type_[i] != TY_OPEN) continue;
      if (rssi_[i] < kMinRssiTest) continue;
      if (now < nextTestAt_[i]) continue;
      testCursor_ = (i + 1) % count_;
      uint8_t prev = status_[i];
      status_[i] = testOpenNetwork(ssid_[i]);
      nextTestAt_[i] = now + (status_[i] == ST_INET ? kRetestOk : kRetestFail);
      if (prev != ST_INET && status_[i] == ST_INET && beepEnabled_) {
        boardBeep(2200, 60);   // V1 ow_beepFoundInternet(): M5.Speaker.tone(2200,60)
      }
      if (status_[i] != prev) dirty_ = true;
      return;
    }
  }

  // ---- SSID clip to pixel width (ino:36352, approx 9px/char at size 1.5) ----
  static String clipSSID(const String& s, int maxPixelW, int approxCharW) {
    if (maxPixelW <= 0) return String("");
    int maxChars = maxPixelW / approxCharW;
    if (maxChars <= 0) return String("");
    if (maxChars > 32) maxChars = 32;
    int len = (int)s.length();
    if (len <= maxChars) return s;
    if (maxChars == 1) return String(".");
    String out = s.substring(0, maxChars - 1);
    out += ".";
    return out;
  }

  int findBestGreen(bool* used) {
    int best = -1; int bestRssi = -999;
    for (int i = 0; i < count_; i++) {
      if (type_[i] != TY_OPEN || status_[i] != ST_INET || used[i]) continue;
      if (rssi_[i] > bestRssi) { bestRssi = rssi_[i]; best = i; }
    }
    return best;
  }

  // ---- exit screen: V1 BACK -> waitAndReturnToMenu("Back to Menu") (ino:36902-36910,7988-8045) ----
  // clear, size 1.5, menuTextUnFocusedColor, word-wrap (charWidth 10 -> 24 cols on
  // 240px), centered both ways, held ~1500ms, then drop back to the menu (no key).
  void waitBackToMenu(Display& d) {
    const int screenW = d.width(), screenH = d.height(), charWidth = lay::px(d, 10), maxCols = screenW / charWidth;
    const char* msg = "Back to Menu";
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    const int lineSp = d.fontHeight();   // V1 12px line pitch at size 1.5
    std::vector<String> lines; String cur = "";
    for (int i = 0; msg[i]; i++) {
      char ch = msg[i];
      if (ch == ' ' && (int)cur.length() >= maxCols) { lines.push_back(cur); cur = ""; }
      cur += ch;
      if ((int)cur.length() >= maxCols) {
        int ls = cur.lastIndexOf(' ');
        if (ls != -1) { lines.push_back(cur.substring(0, ls)); cur = cur.substring(ls + 1); }
        else { lines.push_back(cur); cur = ""; }
      }
    }
    if (cur.length() > 0) lines.push_back(cur);
    int totalH = (int)lines.size() * lineSp;
    int startY = (screenH - totalH) / 2;
    for (int i = 0; i < (int)lines.size(); i++) {
      int lw = (int)lines[i].length() * charWidth;
      int sx = (screenW - lw) / 2;
      d.text(sx, startY + i * lineSp, lines[i].c_str());
    }
    d.flush();
    delay(1500);   // V1 holds the message ~1500ms before returning
  }

  // ---- full composited frame (V1 ow_drawFrame + ow_drawWifiList + ow_drawStatsPanel) ----
  void drawAll(Display& d) {
    const int pnlX = panelX(d), pnlW = panelW(d), lstW = listW(d), tbH = taskbarH(d);
    d.clear(theme().menuBg);
    // vertical divider + right-panel 4 boxes (ino:36611 ow_drawFrame)
    d.drawFastVLine(pnlX, 0, d.height(), theme().taskbarDivider);   // V1 taskbarDividerColor
    const int pad = lay::px(d, 2), gap = lay::px(d, 2);
    const int innerY = pad, innerH = d.height() - pad * 2;
    const int boxH = (innerH - gap * 3) / 4;
    const int remH = innerH - boxH * 4 - gap * 3;
    int boxY[4], boxHh[4];
    { int y = innerY;
      for (int b = 0; b < 4; b++) { int h = boxH; if (b == 3) h += remH; boxY[b] = y; boxHh[b] = h;
        d.drawRect(pnlX + lay::px(d, 2), y, pnlW - lay::px(d, 4), h, theme().taskbarDivider); y += h + gap; } }   // V1 taskbarDividerColor

    // left taskbar
    d.fillRect(0, 0, lstW, tbH, theme().taskbarBg);
    d.fillRect(0, tbH, lstW, lay::px(d, 2), theme().taskbarDivider);   // V1 taskbarDividerColor
    d.setText(theme().taskbarText, theme().taskbarBg, lay::body(d));   // taskbarTextColor
    d.text(lay::px(d, 5), lay::px(d, 3), d.width() < 240 ? "Open WiFi" : "Open WiFi Finder");

    // ---- left list (ino:36738), 4 colour groups, right-aligned RSSI ----
    drawList(d);

    // ---- right stats panel (ino:36648) ----
    int netOK = 0;
    for (int i = 0; i < count_; i++) if (type_[i] == TY_OPEN && status_[i] == ST_INET) netOK++;
    // V1 ow_drawStatsPanel: Seen/Open values menuTextUnFocusedColor, NetOK value menuTextFocusedColor
    drawStatBox(d, boxY[0], boxHh[0], "Seen",  lastTotalSeen_, theme().menuTextUnfoc);
    drawStatBox(d, boxY[1], boxHh[1], "Open",  lastOpenSeen_,  theme().menuTextUnfoc);
    drawStatBox(d, boxY[2], boxHh[2], "NetOK", netOK,          theme().menuTextFocus);
    // beep box: label (V1 menuTextUnFocusedColor) + ON/OFF
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    d.text(pnlX + lay::px(d, 6), boxY[3] + lay::px(d, 4), "Beep");
    d.setText(beepEnabled_ ? color::Green : color::Red, theme().menuBg, lay::title(d));
    d.text(pnlX + lay::px(d, 6), boxY[3] + (boxHh[3] / 2) - lay::px(d, 2), beepEnabled_ ? "ON" : "OFF");

    d.flush();
  }

  void drawStatBox(Display& d, int y, int h, const char* label, int value, Color vcol) {
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));   // V1 label menuTextUnFocusedColor
    d.text(panelX(d) + lay::px(d, 6), y + lay::px(d, 4), label);
    char vb[12]; snprintf(vb, sizeof(vb), "%d", value);
    d.setText(vcol, theme().menuBg, lay::title(d));
    d.text(panelX(d) + lay::px(d, 6), y + (h / 2) - lay::px(d, 2), vb);
  }

  void drawRow(Display& d, const String& ssid, int32_t rssi, Color col, int screenY) {
    const int ssidLeftX = lay::px(d, 2), rssiRightPad = lay::px(d, 2), gapPx = lay::px(d, 6);
    const int rssiRightX = listW(d) - rssiRightPad;
    char rbuf[12]; snprintf(rbuf, sizeof(rbuf), "%ld", (long)rssi);
    d.setText(col, theme().menuBg, lay::title(d));
    int rssiW = d.textWidth(rbuf);
    int rssiX = rssiRightX - rssiW;
    int ssidMaxW = (rssiX - gapPx) - ssidLeftX; if (ssidMaxW < 0) ssidMaxW = 0;
    String clipped = clipSSID(ssid, ssidMaxW, lay::px(d, 9));
    d.text(ssidLeftX, screenY, clipped.c_str());
    d.text(rssiX, screenY, rbuf);
  }

  void drawList(Display& d) {
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const int lineH = d.fontHeight();   // V1 LINE_H 12 at size 1.5
    const int ly = listY(d), lh = listH(d);
    int yIn = lay::px(d, 2);
    bool used[kMax]; for (int i = 0; i < kMax; i++) used[i] = false;
    // 1) OPEN + INTERNET (green), sorted by RSSI desc
    while (true) {
      int idx = findBestGreen(used);
      if (idx < 0) break;
      drawRow(d, ssid_[idx], rssi_[idx], color::Green, ly + yIn);
      used[idx] = true; yIn += lineH;
      if (yIn > (lh - lineH)) break;
    }
    // 2) OPEN UNKNOWN (white)
    for (int i = 0; i < count_ && yIn <= (lh - lineH); i++) {
      if (type_[i] != TY_OPEN || status_[i] != ST_UNKNOWN) continue;
      drawRow(d, ssid_[i], rssi_[i], color::White, ly + yIn); yIn += lineH;
    }
    // 3) OPEN NO INTERNET (red)
    for (int i = 0; i < count_ && yIn <= (lh - lineH); i++) {
      if (type_[i] != TY_OPEN || status_[i] != ST_NO_INET) continue;
      drawRow(d, ssid_[i], rssi_[i], color::Red, ly + yIn); yIn += lineH;
    }
    // 4) WEP (yellow)
    for (int i = 0; i < count_ && yIn <= (lh - lineH); i++) {
      if (type_[i] != TY_WEP) continue;
      drawRow(d, ssid_[i], rssi_[i], color::Yellow, ly + yIn); yIn += lineH;
    }
  }
};

}  // namespace evil
