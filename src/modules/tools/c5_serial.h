#pragma once
// ESP32C5 Serial - faithful port of V1 startESP32C5SerialMenu(): UART link to an
// ESP32-C5 slave (Cardputer RX GPIO1 / TX GPIO2 @ 115200). On entry it checks the
// slave is present (STOP/HELP, 3 tries) and mirrors its real state (INFO parse)
// into the UI flags. The menu is the full V1 30-item command set with a status
// header (DEA/WAR/SNF/LED chips + band + AP count + MODE line + RX blink). Scans
// parse the slave's pipe-delimited AP dump into a 50-entry table and open a
// multi-select AP list that sends TARGET INDEX. Toggles (Deauth/Ward/Sniff/LED)
// are stateful ON/OFF with slave-exclusivity; value commands prompt for input;
// Start/Chan LIST/Info/Config/Help open the raw monitor, everything else shows a
// feedback popup. A full-screen off-screen buffer (V1 M5Canvas) gives flicker-free
// redraw and falls back to direct draw on low heap.
//
// Control mapping (V2 Nav abstraction == V1 Cardputer keys): ';' UP / '.' DOWN /
// ENTER SELECT / '`' or del BACK. In the AP list '/' (Nav::RIGHT) toggles select.
#include <Arduino.h>
#include <cstring>
#include <cctype>
#include <esp_task_wdt.h>
#include "../../core/module.h"
#include "../../core/board.h"
#include "../../core/storage.h"   // storage().cfgInt for the c5_rx/c5_tx/c5_rst overrides
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive layout helpers (lay::)

namespace evil {

class C5SerialModule : public Module {
 public:
  const char* name() const override { return "ESP32C5 Serial"; }
  uint32_t    caps() const override { return CAP_HAT_BUS; }
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    Display& d = ctx.display;
    // V1 c5_uartBegin: Cardputer RX1/TX2, Cardputer-ADV RX13/TX15 (Grove UART shared w/ GNSS).
    // Pin priority (low->high): Grove default 1/2 -> board HAT pins (legacy shared wiring) ->
    // board DEDICATED C5 UART (PINGEQUA ADV rev, separate UART1) -> config c5_rx/c5_tx override.
    rxPin_ = 1; txPin_ = 2;
    if (board().pins.hat_a >= 0 && board().pins.hat_b >= 0) { rxPin_ = board().pins.hat_a; txPin_ = board().pins.hat_b; }
    if (board().pins.c5_rx >= 0 && board().pins.c5_tx >= 0) { rxPin_ = board().pins.c5_rx; txPin_ = board().pins.c5_tx; }
    bool explicitPins_ = false;
    { int r = storage().cfgInt("c5_rx", -1); if (r >= 0) { rxPin_ = r; explicitPins_ = true; }
      int t = storage().cfgInt("c5_tx", -1); if (t >= 0) txPin_ = t; }
    // Optional open-drain C5 reset (board c5_rst / config "c5_rst"): leave RELEASED (high-Z via
    // the board's external pull-up) so we never hold the C5 in reset. The C5 TX pin (GPIO7) is a
    // strap with a 10k pull-up: our rxPin_ is a UART input (never driven low), so the C5 straps
    // high and boots cleanly. No special handling needed beyond not driving rxPin_.
    { int rst = board().pins.c5_rst; int rc = storage().cfgInt("c5_rst", -1); if (rc >= 0) rst = rc;
      if (rst >= 0) {
        // c5_rst_hi (PINGEQUA Scout Cap): active-HIGH open-drain MOSFET reset -> drive the gate
        // LOW to keep the C5 RELEASED (MOSFET off). Default 0 = active-LOW wiring straight to EN,
        // where high-Z + the board pull-up holds EN released (stock behaviour, unchanged).
        if (storage().cfgInt("c5_rst_hi", 0)) { pinMode(rst, OUTPUT); digitalWrite(rst, LOW); }
        else                                  { pinMode(rst, INPUT); }   // high-Z = released
      } }
    Serial1.setRxBufferSize(4096);
    Serial1.begin(115200, SERIAL_8N1, rxPin_, txPin_);
    started_ = true;
    // V1 persistent defaults (g_c5_* module-wide; here per-session members).
    deauth_on_ = true; ward_on_ = false; sniff_on_ = false; led_on_ = true;
    strncpy(band_, "ALL", sizeof(band_)); band_[sizeof(band_) - 1] = 0;
    apCount_ = 0; apCursor_ = 0; index_ = 0; rxpos_ = 0;
    lastRxBlink_ = 0; blinkShown_ = false; done_ = false; dirty_ = true;

    buffered_ = d.beginBuffer(16);   // V1 full-screen M5Canvas (16bpp), falls back

    // V1: "Checking" screen, 1 s settle, then present-check; on failure an error
    // screen for 2.5 s; then align the UI to the slave's real state via INFO.
    uiHeader(d, "Checking ESP32C5"); footer(d, "sending STOP / HELP");
    delay(1000);
    bool present = checkDevicePresent();
    // PINGEQUA auto-detect: if the C5 did not answer on the resolved pins AND the user did not pin them
    // down with a c5_rx config, sweep the known wired-C5 pin pairs (Scout Cap G6/G5, ADV Grove both
    // orientations) before giving up. Additive: never runs when a C5 already answered or when c5_rx is
    // set explicitly, so a configured setup is untouched. Adopts the first pair that replies.
    if (!present && !explicitPins_) {
      static const struct { int rx, tx; } kProbe[] = { {6, 5}, {13, 15}, {15, 13} };
      for (auto& p : kProbe) {
        if (p.rx == rxPin_ && p.tx == txPin_) continue;   // already tried
        uiHeader(d, "Auto-detect C5");
        char pr[28]; snprintf(pr, sizeof(pr), "probing RX%d TX%d", p.rx, p.tx);
        footer(d, pr);
        Serial1.end();
        Serial1.setRxBufferSize(4096);
        Serial1.begin(115200, SERIAL_8N1, p.rx, p.tx);
        if (checkDevicePresent()) { rxPin_ = p.rx; txPin_ = p.tx; present = true; break; }
      }
    }
    if (!present) {
      int y = uiHeader(d, "ESP32C5 ERROR");
      d.setText(color::Red, theme().menuBg, lay::body(d)); d.text(0, y, d.width() < 240 ? "TX ok, no RX." : "TX ok but no RX from C5.");
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      // PINGEQUA: print the pins actually tried so a wiring/pin mismatch is obvious at the error screen.
      char pinl[40];
      { int rst = board().pins.c5_rst; int rc = storage().cfgInt("c5_rst", -1); if (rc >= 0) rst = rc;
        if (rst >= 0) snprintf(pinl, sizeof(pinl), "Tried RX%d TX%d RST%d", rxPin_, txPin_, rst);
        else          snprintf(pinl, sizeof(pinl), "Tried RX%d TX%d", rxPin_, txPin_); }
      d.text(0, y + lay::px(d, 10), pinl);
      d.text(0, y + lay::px(d, 20), "Check GND, C5 TX->RX,");   // device-agnostic (CoreS3/Core2/...)
      d.text(0, y + lay::px(d, 30), d.width() < 240 ? "C5 power. (cfg c5_rx)" : "C5 power. (c5_rx/c5_tx cfg)");
      footer(d, "BACKSPACE");
      delay(2500);
    }
    present_ = present;   // remember for the restore-on-exit (PINGEQUA): entry sent STOP to the C5
    flushInput();
    if (present) syncStateFromInfo(d);
    dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    // Menu shows no RX text; drain to drive the RX-activity blink (V1 c5_poll_uart).
    bool rx = false;
    while (started_ && Serial1.available()) { Serial1.read(); rx = true; }
    if (rx) lastRxBlink_ = millis();

    if (ctx.nav == Nav::BACK || ctx.key == '\b') return Tick::DONE;   // V1 BACKSPACE exits menu
    if (ctx.nav == Nav::UP)   { index_ = (index_ + kN - 1) % kN; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) { index_ = (index_ + 1) % kN; dirty_ = true; }
    if (ctx.nav == Nav::SELECT) { doAction(d, index_); dirty_ = true; if (done_) return Tick::DONE; }

    bool blinkNow = (millis() - lastRxBlink_ < 120);
    if (blinkNow != blinkShown_) dirty_ = true;      // repaint to clear/set the dot
    if (dirty_) { drawMenu(d); dirty_ = false; }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    Display& d = ctx.display;
    if (buffered_) { d.endBuffer(); buffered_ = false; }
    if (started_) {
      // PINGEQUA: entering this module sends STOP to the C5 (checkDevicePresent), which stock
      // slave_unified_C5 persists to NVS -> the C5 then stays SILENT across power cycles and looks
      // dead (0 APs in Wardriving Master). Restore scanning on the way out unless the user explicitly
      // hit Stop/Factory here, then send QUIET so the C5 drops its TX (GPIO7) back to Hi-Z immediately
      // (QUIET is ignored safely on stock C5 firmware). Gated on a C5 actually being present, so a
      // board with nothing wired to the UART is unchanged.
      if (present_ && !userStopped_) { Serial1.print("START\n"); delay(30); }
      Serial1.print("QUIET\n"); delay(30);
      Serial1.end(); started_ = false;
    }
  }

 private:
  // ===================== AP cache (fixed, no heap; V1 C5AP[50]) =====================
  struct C5AP { uint16_t idx; uint8_t ch; int8_t rssi; char auth[16]; char bssid[18]; char ssid[33]; };
  static constexpr int kN = 30;
  static constexpr int kMaxAp = 50;
  static constexpr Color kChipOn  = 0x262B;  // color565(34,197,94)  green
  static constexpr Color kChipOff = 0x2987;  // color565(40,48,61)   slate
  static constexpr Color kDarkGreen = 0x03E0; // TFT_DARKGREEN (AP-list selected bg)
  static const char* const kItems[];

  // ===================== Utils =====================
  void flushInput() { uint32_t t = millis(); while (millis() - t < 50) { while (Serial1.available()) Serial1.read(); delay(1); } }

  static void trimInplace(char* s) {
    if (!s) return;
    char* p = s; while (*p == ' ' || *p == '\t') p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    int n = (int)strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) { s[n - 1] = 0; n--; }
  }
  static bool isUint(const char* s) { if (!s || !*s) return false; for (int i = 0; s[i]; ++i) if (s[i] < '0' || s[i] > '9') return false; return true; }

  void storeAp(uint16_t idx, uint8_t ch, int8_t rssi, const char* auth, const char* bssid, const char* ssid) {
    if (apCount_ >= kMaxAp) return;
    C5AP* a = &ap_[apCount_++];
    a->idx = idx; a->ch = ch; a->rssi = rssi;
    strncpy(a->auth, auth ? auth : "", sizeof(a->auth) - 1); a->auth[sizeof(a->auth) - 1] = 0;
    strncpy(a->bssid, bssid ? bssid : "", sizeof(a->bssid) - 1); a->bssid[sizeof(a->bssid) - 1] = 0;
    strncpy(a->ssid, ssid ? ssid : "", sizeof(a->ssid) - 1); a->ssid[sizeof(a->ssid) - 1] = 0;
  }

  // V1 c5_parse_script_apline: "idx|ch|rssi|auth|bssid|ssid".
  void parseApLine(const char* line) {
    if (!line || !line[0]) return;
    if (!strchr(line, '|')) return;
    char buf[244]; strncpy(buf, line, sizeof(buf) - 1); buf[sizeof(buf) - 1] = 0;
    char* tok[10]; int nt = 0; char* p = buf;
    while (p && nt < 10) { tok[nt++] = p; char* bar = strchr(p, '|'); if (!bar) break; *bar = 0; p = bar + 1; }
    if (nt < 6) return;
    for (int i = 0; i < nt; ++i) trimInplace(tok[i]);
    if (!strcmp(tok[0], "idx") && !strcmp(tok[1], "ch")) { seenHeader_ = true; return; }
    if (!isUint(tok[0])) return;
    int idx = atoi(tok[0]), ch = atoi(tok[1]), rssi = atoi(tok[2]);
    if (idx < 0 || idx > 9999) return;
    if (ch < 0 || ch > 255) return;
    storeAp((uint16_t)idx, (uint8_t)ch, (int8_t)rssi, tok[3], tok[4], tok[5]);
    lastUsefulRx_ = millis();
  }

  const char* modeStr() {
    if (ward_on_) return "MODE: WARDRIVING";
    if (sniff_on_ && !deauth_on_) return "MODE: SNIFF";
    if (deauth_on_) return "MODE: DEAUTH+SCAN";
    return "MODE: SCAN";
  }

  // ===================== UI helpers =====================
  void drawChip(Display& d, int x, int y, const char* label, bool on) {
    // Width is the Cardputer 32px on any panel >=240 wide (byte-identical); on the 128px AWOK Mini
    // four chips can't fit at 32px each, so shrink each to a quarter of the width.
    const int w = (d.width() >= 240) ? lay::px(d, 32) : (d.width() / 4 - lay::px(d, 1));
    const int h = lay::px(d, 13);
    Color bg = on ? kChipOn : kChipOff;
    Color fg = on ? color::Black : theme().menuTextUnfoc;
    d.fillRoundRect(x, y, w, h, lay::px(d, 3), bg);
    d.setText(fg, bg, lay::body(d));
    d.text(x + lay::px(d, 2), y + lay::px(d, 3), label);
  }

  // Draw the 4 status chips on row y. >=240: original fixed X (2/38/74/110); narrow: evenly spaced
  // across the live width so all four stay on screen.
  void drawChips(Display& d, int y) {
    struct { const char* l; bool on; } c[4] = {
      {"DEA", deauth_on_}, {"WAR", ward_on_}, {"SNF", sniff_on_}, {"LED", led_on_} };
    if (d.width() >= 240) {
      const int xs[4] = { 2, 38, 74, 110 };
      for (int i = 0; i < 4; ++i) drawChip(d, lay::px(d, xs[i]), y, c[i].l, c[i].on);
    } else {
      const int step = d.width() / 4;
      for (int i = 0; i < 4; ++i) drawChip(d, i * step, y, c[i].l, c[i].on);
    }
  }

  void footer(Display& d, const char* hint) {
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    d.text(0, d.height() - lay::px(d, 10), hint);
    d.flush();
  }

  // V1 c5_uiHeader: big status header + optional subtitle; returns the next y.
  int uiHeader(Display& d, const char* subtitle) {
    int W = d.width();
    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 16), theme().menuSelBg);
    d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); d.text(lay::px(d, 3), lay::px(d, 1), "ESP32C5");
    d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d));
    char bb[20]; snprintf(bb, sizeof(bb), "Band:%s", band_); d.text(W - lay::px(d, 52), lay::px(d, 4), bb);
    const int cy = lay::px(d, 20);
    drawChips(d, cy);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    char ap[12]; snprintf(ap, sizeof(ap), "AP:%u", (unsigned)apCount_); d.text(lay::rx(d, 150), cy + lay::px(d, 3), ap);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 36), modeStr());
    int y = lay::px(d, 48);
    if (subtitle && subtitle[0]) { d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); d.text(lay::px(d, 2), y, subtitle); y += lay::px(d, 12); }
    return y;
  }

  void drawMenu(Display& d) {
    int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 14), theme().menuSelBg);
    d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); d.text(lay::px(d, 3), lay::px(d, 3), d.width() < 240 ? "ESP32C5" : "ESP32C5 Toolkit");   // narrow: short title so it clears the RX/TX readout
    char rt[16]; snprintf(rt, sizeof(rt), "RX%d TX%d", rxPin_, txPin_); d.text(W - lay::px(d, 66), lay::px(d, 3), rt);
    drawChips(d, lay::px(d, 16));
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    char ba[20]; snprintf(ba, sizeof(ba), "%s AP:%u", band_, (unsigned)apCount_); d.text(lay::rx(d, 148), lay::px(d, 19), ba);
    d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 31), modeStr());

    const int startY = lay::px(d, 44), lineH = lay::px(d, 14);
    int maxLines = (H - startY - lay::px(d, 12)) / lineH;
    int winLines = maxLines < 4 ? 4 : maxLines;
    int top = index_ - winLines / 2;
    if (top < 0) top = 0;
    if (top > kN - winLines) top = (kN - winLines < 0) ? 0 : (kN - winLines);
    for (int i = 0; i < winLines; ++i) {
      int it = top + i; if (it >= kN) break;
      int y = startY + i * lineH;
      if (it == index_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
      else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
      d.text(lay::px(d, 4), y, kItems[it]);
    }
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    d.text(0, H - lay::px(d, 10), d.width() < 240 ? ";/. nav ENT BK" : ";/. nav  ENTER  BACKSPACE");

    blinkShown_ = (millis() - lastRxBlink_ < 120);   // V1 c5_drawRxBlink (dot, 120ms)
    d.fillCircle(W - lay::px(d, 6), lay::px(d, 25), lay::px(d, 2), blinkShown_ ? color::Green : theme().menuBg);
    d.flush();
  }

  // ===================== Present check + state sync =====================
  bool checkDevicePresent() {
    for (int attempt = 0; attempt < 3; ++attempt) {
      flushInput();
      Serial1.print("STOP\n"); delay(80); Serial1.print("HELP\n");
      uint32_t t0 = millis();
      while (millis() - t0 < 1200) {
        evilWdtFeed();
        if (Serial1.available()) { while (Serial1.available()) Serial1.read(); lastRxBlink_ = millis(); return true; }
        delay(5);
      }
    }
    return false;
  }

  void applyInfoLine(const char* l) {
    if (!l || !l[0]) return;
    if      (!strncmp(l, "deauthEnabled:", 14)) deauth_on_ = (strstr(l, "ON") != nullptr);
    else if (!strncmp(l, "wardEnabled:",   12)) ward_on_   = (strstr(l, "ON") != nullptr);
    else if (!strncmp(l, "sniffEnabled:",  13)) sniff_on_  = (strstr(l, "ON") != nullptr);
    else if (!strncmp(l, "ledEnabled:",    11)) led_on_    = (strstr(l, "ON") != nullptr);
    else if (!strncmp(l, "bandMode:",       9)) {
      if      (strstr(l, "2G")) strncpy(band_, "2G",  sizeof(band_) - 1);
      else if (strstr(l, "5G")) strncpy(band_, "5G",  sizeof(band_) - 1);
      else                      strncpy(band_, "ALL", sizeof(band_) - 1);
      band_[sizeof(band_) - 1] = 0;
    }
  }

  void syncStateFromInfo(Display& d) {
    uiHeader(d, "Syncing state"); footer(d, "Reading C5 config...");
    flushInput();
    Serial1.print("INFO\n");
    char line[80]; uint16_t pos = 0; uint32_t t0 = millis(), last = millis();
    while (millis() - t0 < 1500) {
      evilWdtFeed();
      while (Serial1.available()) {
        char c = Serial1.read(); last = millis();
        if (c == '\r') continue;
        if (c == '\n') { line[pos] = 0; if (pos > 0) applyInfoLine(line); pos = 0; }
        else if (isprint((uint8_t)c)) { if (pos + 1 < sizeof(line)) line[pos++] = c; else pos = 0; }
      }
      if (pos == 0 && millis() - last > 300) break;
      delay(3);
    }
    if (ward_on_) { deauth_on_ = false; sniff_on_ = false; }   // slave exclusivity
  }

  // ===================== Scan/List capture =====================
  void runScriptListCommand(Display& d, const char* cmd) {
    apCount_ = 0; apCursor_ = 0; memset(apSel_, 0, sizeof(apSel_));
    seenHeader_ = false; lastUsefulRx_ = 0;
    flushInput();
    uiHeader(d, cmd); footer(d, d.width() < 240 ? "Running... BK" : "Running... BACKSPACE cancel");
    Serial1.print(cmd); Serial1.print("\n");
    rxpos_ = 0;
    Input* in = board().input;
    uint32_t t0 = millis(), lastUi = 0;
    while (millis() - t0 < 12000) {   // C5_GLOBAL_TIMEOUT_MS
      evilWdtFeed(); in->update();
      while (Serial1.available()) {
        char c = Serial1.read();
        if (c == '\r') continue;
        if (c == '\n') { rxline_[rxpos_] = 0; if (rxpos_ > 0) parseApLine(rxline_); rxpos_ = 0; lastRxBlink_ = millis(); }
        else if (isprint((uint8_t)c) || c == '\t') { if (rxpos_ + 1 < sizeof(rxline_)) rxline_[rxpos_++] = c; else rxpos_ = 0; }
      }
      Nav n = in->next(); char k = in->nextChar();
      if (n == Nav::BACK || k == '\b') break;
      if (millis() - lastUi > 200) {
        lastUi = millis();
        int yy = uiHeader(d, cmd);
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        char l[24]; snprintf(l, sizeof(l), "AP:%u", (unsigned)apCount_); d.text(0, yy, l);
        d.text(0, yy + lay::px(d, 10), seenHeader_ ? "Parsing: OK" : "Parsing: ...");
        footer(d, "Wait end... BACKSPACE");
      }
      if (apCount_ > 0 && lastUsefulRx_ > 0 && millis() - lastUsefulRx_ > 700) break;  // C5_IDLE_DONE_MS
      delay(5);
    }
    int yy = uiHeader(d, "DONE");
    d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d));
    char l[24]; snprintf(l, sizeof(l), "AP received: %u", (unsigned)apCount_); d.text(0, yy, l);
    footer(d, d.width() < 240 ? "ENT list  BK menu" : "ENTER: view list  BACKSPACE: menu");
    while (true) {
      evilWdtFeed(); in->update();
      Nav n = in->next(); char k = in->nextChar();
      if (n == Nav::SELECT) return;
      if (n == Nav::BACK || k == '\b') return;
      delay(10);
    }
  }

  // ===================== AP list UI + TARGET INDEX =====================
  void viewApList(Display& d) {
    bool need = true;
    Input* in = board().input;
    while (true) {
      evilWdtFeed(); in->update();
      while (Serial1.available()) { Serial1.read(); lastRxBlink_ = millis(); }
      if (need) {
        d.clear(color::Black);
        d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d)); d.text(0, 0, "AP LIST");
        const int startY = lay::px(d, 14), lineH = lay::px(d, 14);
        int maxLines = (d.height() - startY - lay::px(d, 10)) / lineH;
        int top = apCursor_ - (maxLines / 2);
        if (top < 0) top = 0;
        if (top > (int)apCount_ - maxLines) top = ((int)apCount_ - maxLines > 0) ? ((int)apCount_ - maxLines) : 0;
        for (int i = 0; i < maxLines; ++i) {
          int idx = top + i; if (idx >= (int)apCount_) break;
          int y = startY + i * lineH;
          bool sel = apSel_[idx], cur = (idx == apCursor_);
          Color bg = cur ? theme().menuSelBg : theme().menuBg;
          Color fg = cur ? theme().menuTextFocus : theme().menuTextUnfoc;
          if (sel) { bg = kDarkGreen; fg = color::White; }
          if (cur && sel) { bg = color::Green; fg = color::Black; }
          d.fillRect(0, y, d.width(), lineH, bg);
          d.setText(fg, bg, lay::title(d));
          char row[96];
          // ssid precision: original 20 on any panel >=240 wide; on the 128px Mini clamp so the whole
          // row (prefix + ssid) stays within d.width()/6 chars.
          int ssidMax = (d.width() >= 240) ? 20 : (d.width() / 6 - 14 > 4 ? d.width() / 6 - 14 : 4);
          snprintf(row, sizeof(row), "%c%u CH%u %ddB %.*s",
                   sel ? '*' : ' ', (unsigned)ap_[idx].idx, (unsigned)ap_[idx].ch, (int)ap_[idx].rssi,
                   ssidMax, ap_[idx].ssid[0] ? ap_[idx].ssid : "(hidden)");
          d.text(0, y, row);
        }
        footer(d, d.width() < 240 ? ";/. /=sel ENT BK" : ";/.:move  /=select  ENTER=send  BK");
        need = false;
      }
      Nav n = in->next(); char k = in->nextChar();
      if (n == Nav::UP)   { if (apCursor_ > 0) apCursor_--; need = true; }
      if (n == Nav::DOWN) { if (apCursor_ + 1 < (int)apCount_) apCursor_++; need = true; }
      if (n == Nav::RIGHT || k == 'x' || k == 'X') { apSel_[apCursor_] = !apSel_[apCursor_]; need = true; }   // '/' or 'x' (PICKSET) toggle-select; StickS3 has no RIGHT
      if (n == Nav::BACK || k == '\b') return;
      if (n == Nav::SELECT) {
        char payload[120]; payload[0] = 0; bool first = true;
        for (int i = 0; i < (int)apCount_; ++i) {
          if (apSel_[i]) {
            char tmp[12]; snprintf(tmp, sizeof(tmp), "%s%u", first ? "" : ",", (unsigned)ap_[i].idx);
            strncat(payload, tmp, sizeof(payload) - strlen(payload) - 1); first = false;
          }
        }
        if (first) snprintf(payload, sizeof(payload), "%u", (unsigned)ap_[apCursor_].idx);   // fallback: cursor
        char cmd[160]; snprintf(cmd, sizeof(cmd), "TARGET INDEX %s", payload);
        int y = uiHeader(d, "TARGET INDEX");
        d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); d.text(0, y, cmd);
        footer(d, "Sending...");
        Serial1.print(cmd); Serial1.print("\n");
        delay(400); need = true;
      }
      delay(5);
    }
  }

  // ===================== Raw monitor (V1 c5_rawMonitor) =====================
  void rawMonitor(Display& d) {
    const int HEADER_H = lay::px(d, 16), LINE_H = lay::px(d, 8);
    // Buffer dimensions. >=240 wide keeps the V1 41x15; on the 128px Mini shrink both to what the
    // live screen fits (cols=d.width()/6, rows between header and bottom) so text never runs off.
    const bool narrow = d.width() < 240;
    const int MAX_LINES = narrow ? ((d.height() - HEADER_H) / (LINE_H > 0 ? LINE_H : 1)) : 15;
    const int LINE_LEN  = narrow ? (d.width() / 6 + 1) : 41;
    char lines[MAX_LINES][LINE_LEN]; uint8_t head = 0;
    for (int i = 0; i < MAX_LINES; ++i) lines[i][0] = 0;
    rxpos_ = 0;
    int W = d.width();
    uint32_t lastDraw = 0; bool dirty = true;
    Input* in = board().input;
    while (true) {
      evilWdtFeed(); in->update();
      while (Serial1.available()) {
        char c = Serial1.read();
        if (c == '\r') continue;
        if (c == '\n') {
          rxline_[rxpos_] = 0;
          if (rxpos_ > 0) { strncpy(lines[head], rxline_, LINE_LEN - 1); lines[head][LINE_LEN - 1] = 0; head = (head + 1) % MAX_LINES; dirty = true; }
          rxpos_ = 0;
        } else if (isprint((uint8_t)c) || c == '\t') {
          if (rxpos_ + 1 < sizeof(rxline_)) rxline_[rxpos_++] = c; else rxpos_ = 0;
        }
      }
      Nav n = in->next(); char k = in->nextChar();
      if (n == Nav::BACK || k == '`' || k == '\b') return;
      if (dirty && millis() - lastDraw > 60) {
        lastDraw = millis(); dirty = false;
        d.clear(theme().menuBg);
        d.fillRect(0, 0, W, HEADER_H, theme().menuSelBg);
        d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 4), "C5 RAW MONITOR");
        d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d)); d.text(W - lay::px(d, 80), lay::px(d, 4), "`/BK exit");
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        int y = HEADER_H + lay::px(d, 1);
        for (int i = 0; i < MAX_LINES; ++i) {
          uint8_t idx = (head + i) % MAX_LINES;
          if (lines[idx][0]) { d.text(0, y, lines[idx]); y += LINE_H; }
        }
        d.flush();
      }
      delay(3);
    }
  }

  // ===================== Text prompt (V1 promptInput) =====================
  String promptInput(Display& d, const char* title) {
    String input = "";
    Input* in = board().input; in->setTextMode(true);
    d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 5), title);
    bool pd = true;
    while (true) {
      evilWdtFeed(); in->update();
      char c = in->nextChar();
      while (c) {
        if (c == '\b') { if (input.length()) input.remove(input.length() - 1); }
        else if (c >= 32 && c < 127) input += c;
        pd = true; c = in->nextChar();
      }
      Nav n = in->next();
      if (n == Nav::SELECT) { in->setTextMode(false); return input; }     // ENTER confirms (even empty)
      if (n == Nav::BACK)   { in->setTextMode(false); return String(""); } // cancel
      if (pd) { d.fillRect(0, lay::px(d, 30), d.width(), lay::px(d, 16), color::Black); d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 30), input.c_str()); d.flush(); pd = false; }
      delay(20);
    }
  }

  void promptAndSend(Display& d, const char* title, const char* prefix) {
    String v = promptInput(d, title); v.trim();
    if (!v.length()) return;
    char cmd[180]; snprintf(cmd, sizeof(cmd), "%s %s", prefix, v.c_str());
    Serial1.print(cmd); Serial1.print("\n");
  }

  // ===================== Feedback popup =====================
  void feedback(Display& d, const char* title, const char* msg) {
    int y = uiHeader(d, title);
    d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); d.text(0, y, msg);
    footer(d, "BACKSPACE");
    Input* in = board().input;
    while (true) {
      evilWdtFeed(); in->update();
      while (Serial1.available()) { Serial1.read(); lastRxBlink_ = millis(); }   // keep draining (V1 polls uart)
      Nav n = in->next(); char k = in->nextChar();
      if (n == Nav::BACK || k == '\b') return;
      delay(10);
    }
  }

  // ===================== Action dispatch (V1 switch) =====================
  void doAction(Display& d, int index) {
    switch (index) {
      case 0: userStopped_ = false; Serial1.print("START\n"); rawMonitor(d); break;   // user started: restore-on-exit stays enabled
      case 1: userStopped_ = true;  Serial1.print("STOP\n"); feedback(d, "STOP", "Attack stopped"); break;   // explicit stop: honour it on exit
      case 2: runScriptListCommand(d, "SCAN ALL"); if (apCount_) viewApList(d); break;
      case 3: runScriptListCommand(d, "SCAN"); if (apCount_) viewApList(d); break;
      case 4: runScriptListCommand(d, "LIST"); if (apCount_) viewApList(d); break;
      case 5: {
        int b = chooseBandMenu(d);
        if (b >= 0) {
          const char* m = (b == 0) ? "ALL" : (b == 1) ? "2G" : "5G";
          char cmd[16]; snprintf(cmd, sizeof(cmd), "BAND %s", m);
          Serial1.print(cmd); Serial1.print("\n");
          strncpy(band_, m, sizeof(band_) - 1); band_[sizeof(band_) - 1] = 0;
          feedback(d, "BAND", m);
        }
      } break;
      case 6:
        deauth_on_ = !deauth_on_;
        Serial1.print(deauth_on_ ? "DEAUTH ON\n" : "DEAUTH OFF\n");
        if (deauth_on_) ward_on_ = false;
        feedback(d, "DEAUTH", deauth_on_ ? "Enabled" : "Disabled");
        break;
      case 7:
        ward_on_ = !ward_on_;
        Serial1.print(ward_on_ ? "WARD ON\n" : "WARD OFF\n");
        if (ward_on_) { deauth_on_ = false; sniff_on_ = false; }
        feedback(d, "WARD", ward_on_ ? "Enabled" : "Disabled");
        break;
      case 8:  promptAndSend(d, "WARD HISTORY ms", "WARD HISTORY"); break;
      case 9:
        sniff_on_ = !sniff_on_;
        Serial1.print(sniff_on_ ? "SNIFF ON\n" : "SNIFF OFF\n");
        if (sniff_on_) ward_on_ = false;
        feedback(d, "SNIFF", sniff_on_ ? "Enabled" : "Disabled");
        break;
      case 10: promptAndSend(d, "SNIFF_TIMEOUT ms", "SNIFF_TIMEOUT"); break;
      case 11: promptAndSend(d, "TARGET SSID", "TARGET SSID"); break;
      case 12: promptAndSend(d, "TARGET BSSID", "TARGET BSSID"); break;
      case 13: promptAndSend(d, "TARGET INDEX", "TARGET INDEX"); break;
      case 14: Serial1.print("TARGET CLEAR\n"); feedback(d, "TARGET", "Cleared"); break;
      case 15: promptAndSend(d, "CHAN SET", "CHAN SET"); break;
      case 16: promptAndSend(d, "CHAN ADD", "CHAN ADD"); break;
      case 17: Serial1.print("CHAN RESET\n"); feedback(d, "CHANNELS", "Reset"); break;
      case 18: Serial1.print("CHAN CLEAR\n"); feedback(d, "CHANNELS", "Cleared"); break;
      case 19: Serial1.print("CHAN LIST\n"); rawMonitor(d); break;
      case 20: promptAndSend(d, "INTERVAL ms", "INTERVAL"); break;
      case 21: promptAndSend(d, "HISTORY ms", "HISTORY"); break;
      case 22: Serial1.print("INFO\n"); rawMonitor(d); break;
      case 23: Serial1.print("CONFIG\n"); rawMonitor(d); break;
      case 24: Serial1.print("HELP\n"); rawMonitor(d); break;
      case 25: promptAndSend(d, "Custom CMD", ""); break;
      case 26: rawMonitor(d); break;
      case 27:
        led_on_ = !led_on_;
        Serial1.print(led_on_ ? "LED ON\n" : "LED OFF\n");
        feedback(d, "LED", led_on_ ? "On" : "Off");
        break;
      case 28:
        userStopped_ = true;   // factory reset: do not auto-START on exit
        Serial1.print("FACTORY\n");
        feedback(d, "FACTORY", "Slave reset to defaults");
        syncStateFromInfo(d);
        break;
      case 29: done_ = true; break;   // Back to menu
    }
  }

  // ===================== Band chooser (V1 c5_chooseBandMenu) =====================
  int chooseBandMenu(Display& d) {
    const char* items[] = { "ALL", "2G", "5G" };
    const int n = 3;
    int idx = 0;
    if (!strcmp(band_, "2G")) idx = 1;
    if (!strcmp(band_, "5G")) idx = 2;
    bool need = true;
    Input* in = board().input;
    while (true) {
      evilWdtFeed(); in->update();
      if (need) {
        d.clear(theme().menuBg);
        d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));
        d.text(0, 0, "ESP32C5 - BAND"); d.text(0, lay::px(d, 12), "----------------");
        for (int i = 0; i < n; ++i) {
          int y = lay::px(d, 30) + i * lay::px(d, 16);
          if (i == idx) { d.fillRect(0, y, d.width(), lay::px(d, 16), theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
          else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
          d.text(lay::px(d, 6), y, items[i]);
        }
        footer(d, d.width() < 240 ? ";/. ENT BK" : "^/v ;/.  ENTER  BACKSPACE");
        need = false;
      }
      Nav nav = in->next(); char k = in->nextChar();
      if (nav == Nav::UP)   { idx = (idx - 1 + n) % n; need = true; }
      if (nav == Nav::DOWN) { idx = (idx + 1) % n; need = true; }
      if (nav == Nav::SELECT) return idx;
      if (nav == Nav::BACK || k == '\b') return -1;
      delay(10);
    }
  }

  // ===================== State =====================
  int    rxPin_ = 1, txPin_ = 2;
  int    index_ = 0;
  bool   started_ = false, dirty_ = true, done_ = false;
  bool   buffered_ = false;
  bool   present_ = false;       // a C5 answered at entry (gates the restore-on-exit)
  bool   userStopped_ = false;   // user explicitly hit Stop/Factory this session -> don't auto-START on exit
  bool   deauth_on_ = true, ward_on_ = false, sniff_on_ = false, led_on_ = true;
  char   band_[6] = "ALL";
  bool   blinkShown_ = false;
  uint32_t lastRxBlink_ = 0, lastUsefulRx_ = 0;
  bool   seenHeader_ = false;

  C5AP     ap_[kMaxAp];
  bool     apSel_[kMaxAp];
  uint8_t  apCount_ = 0;
  int16_t  apCursor_ = 0;

  char     rxline_[244];
  uint16_t rxpos_ = 0;
};

inline const char* const C5SerialModule::kItems[] = {
  "Start", "Stop", "Scan ALL", "Scan (single)", "List",
  "Band (ALL/2G/5G)", "Deauth toggle",
  "Ward toggle", "Ward history (ms)",
  "Sniff toggle", "Sniff timeout (ms)",
  "Target SSID", "Target BSSID", "Target INDEX (manual)", "Target clear",
  "Chan SET", "Chan ADD", "Chan RESET", "Chan CLEAR", "Chan LIST",
  "Interval (ms)", "History (ms)", "Info", "Config", "Help",
  "Send custom CMD", "Raw monitor",
  "LED toggle", "Factory reset", "Back to menu"
};

}  // namespace evil
