#pragma once
// Probe Sniff - FAITHFUL port of V1 probeSniffing() + the karma sniffer UX
// (packetSnifferKarma / updateDisplayWithSSIDKarma / drawStopButtonKarma /
// stopScanKarma save path). Pixel-exact: bottom red "Stop Sniff" bar, live
// numbered SSID list (last 9, "%d.%s" truncated to 22), top-right count badge
// (<=9 darkgreen small, 10-99 darkgreen med, 100 red "MAX"), channel hop
// {1,6,11,12,13} @ 333ms, and the "Save N SSIDs?" confirm -> /evil/probes.txt
// (deduped). Device-agnostic: Display/Nav/Storage/radio only.
//
// Capture runs in the Wi-Fi promiscuous callback (static self-ptr); drawing is
// deferred to loop() on the main task - same pixels as V1, without drawing from
// the RX callback.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <esp_wifi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/wifi_bands.h"   // dual-band hop (5GHz on C5; 2.4-only elsewhere)
#include "../../core/storage.h"
#include "../../core/board.h"
#include "../../core/theme.h"
#include "../../core/layout.h"     // responsive layout helpers (lay::px/body/title)

namespace evil {

class ProbeSniffModule : public Module {
 public:
  const char* name() const override { return "Probe Sniffing"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 20; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    count_ = 0; drawn_ = -1; chanIdx_ = 0; lastHop_ = millis();
    state_ = SNIFF;
    loadWhitelist();   // V1 startScanKarma: readConfigFile("/evil/config/config.txt")
    s_active = this;
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&rxCb);
    bands::ensureDualBand();   // let set_channel accept 5GHz on the C5 (no-op elsewhere)
    esp_wifi_set_channel(kChannels[0], WIFI_SECOND_CHAN_NONE);
    drawFrame(ctx);          // stop bar + "Waiting for probe..."
    Serial.println("[probe] start");
    return true;
  }

  Tick loop(Context& ctx) override {
    if (stopReq_) { stopSniff(); return Tick::DONE; }   // V1 serial stop_probe_sniffing
    if (state_ == SNIFF) {
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) {
        stopSniff();
        // V1 stopScanKarma: hold the captured list on screen (delay(1500)) before
        // the save confirm popup. Non-blocking here: linger in PRECONFIRM 1500ms.
        if (count_ > 0) { preAt_ = millis(); state_ = PRECONFIRM; }
        else            { return Tick::DONE; }
        return Tick::CONTINUE;
      }
      uint32_t now = millis();
      if (now - lastHop_ >= 333) {
#if defined(EVIL_DUALBAND)
        chanIdx_ = (uint8_t)((chanIdx_ + 1) % bands::kHopCount);   // 2.4 + 5GHz on the C5
        esp_wifi_set_channel(bands::at(chanIdx_), WIFI_SECOND_CHAN_NONE);
#else
        chanIdx_ = (chanIdx_ + 1) % (sizeof(kChannels) / sizeof(kChannels[0]));
        esp_wifi_set_channel(kChannels[chanIdx_], WIFI_SECOND_CHAN_NONE);
#endif
        lastHop_ = now;
      }
      int c = count_;                 // snapshot (callback may bump it)
      if (c != drawn_) { drawList(ctx, c); drawn_ = c; }
      return Tick::CONTINUE;
    }

    if (state_ == PRECONFIRM) {
      if (millis() - preAt_ >= 1500) { askYes_ = true; state_ = CONFIRM; drawAsk(ctx); }
      return Tick::CONTINUE;
    }

    if (state_ == CONFIRM) {
      // V1 confirmPopup: direct 'y' = save, 'n' = no (no selection cursor). On a
      // keyboardless board the logical SELECT/BACK stand in for y/n.
      bool yes = (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::SELECT);
      bool no  = (ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::BACK);
      if (yes) { showMsg(ctx, "Saving SSIDs on SD..");   // V1 intermediate screen
                 int n = saveProbes();
                 showMsg(ctx, String(n) + " SSIDs saved on SD.");
                 doneAt_ = millis(); state_ = RESULT; }
      else if (no) { showMsg(ctx, "  No SSID saved.");
                 doneAt_ = millis(); state_ = RESULT; }
      return Tick::CONTINUE;
    }

    // RESULT: hold ~1s like V1, then exit.
    if (millis() - doneAt_ >= 1000) return Tick::DONE;
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    stopSniff();
    s_active = nullptr;
    Serial.printf("[probe] stop, %d SSIDs\n", count_);
    radio().release();
  }

  // V1 serial verb stop_probe_sniffing (ino ~4172). Reachable only while this
  // module is the active one (V2 one-module model: the kernel routes unrecognised
  // serial lines to the running module's onSerial). V1 prints this block
  // unconditionally and ends the sniff loop; stopReq_ drives loop() to stop the
  // promiscuous capture and exit the module. No capture logic is duplicated.
  bool onSerial(const char* line) override {
    String a(line); a.trim();
    if (a == "stop_probe_sniffing") {
      Serial.println(F("-------------------"));
      Serial.println(F("Stopping probe sniffing via serial..."));
      Serial.println(F("-------------------"));
      stopReq_ = true;
      return true;
    }
    return false;
  }

 private:
  enum State { SNIFF, PRECONFIRM, CONFIRM, RESULT };
  static constexpr int MAX = 100;     // MAX_SSIDS_Karma
  static constexpr int STOP_H = 27;   // bottom red bar
  static constexpr int ROW_H = 12;
  static constexpr Color DarkGreen = 0x03E0;  // TFT_DARKGREEN

  // V1 uses the runtime global maxMenuDisplay (clamped 3..12). Fit the list area
  // to the actual screen: (H-STOP_H)/ROW_H clamped 3..12 (==9 on Cardputer).
  // Responsive: the stop bar and row pitch scale with the screen, so on the
  // Cardputer this is (135-27)/12 == 9, and it grows on a taller panel.
  static int visibleRows(Display& d) {
    int v = (d.height() - lay::px(d, STOP_H)) / lay::px(d, ROW_H);
    if (v < 3) v = 3;
    if (v > 12) v = 12;
    return v;
  }

  void stopSniff() {
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    esp_wifi_set_promiscuous(false);
  }

  // ---- promiscuous RX callback: parse probe requests, dedup, append ----
  static void rxCb(void* buf, wifi_promiscuous_pkt_type_t type) {
    ProbeSniffModule* self = s_active;
    if (!self || type != WIFI_PKT_MGMT) return;
    const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
    const uint8_t* f = pkt->payload;
    if (f[0] != 0x40) return;                       // Probe Request
    if (pkt->rx_ctrl.sig_len < 27) return;          // too short for SSID IE
    uint8_t len = f[25];
    if (len < 1 || len > 32) return;
    if (pkt->rx_ctrl.sig_len < (uint16_t)(26 + len)) return;
    char ssid[33]; memcpy(ssid, &f[26], len); ssid[len] = '\0';
    if (ssid[0] == '\0' || strspn(ssid, " ") == (size_t)strlen(ssid)) return;  // empty / all-spaces
    if (self->isWhitelistedLocal(ssid)) return;  // V1 isSSIDWhitelisted: skip config whitelist SSIDs
    for (int i = 0; i < self->count_; ++i)
      if (strcmp(self->ssids_[i], ssid) == 0) return;   // dedup
    if (self->count_ >= MAX) return;
    strncpy(self->ssids_[self->count_], ssid, 32);
    self->ssids_[self->count_][32] = '\0';
    self->count_++;                                  // publish last (loop reads count_)
    boardLedBlink(255, 0, 0, 50);                    // V1: flash NeoPixel RED on each NEW SSID (ledOn-gated, 50ms)
  }

  // ---- drawing (V1 pixel layout) ----
  void drawStopBar(Display& d) {
    const int W = d.width(), H = d.height();
    const int stopH = lay::px(d, STOP_H);
    d.fillRect(0, H - stopH, W, stopH, color::Red);
    d.setText(color::White, color::Red, lay::title(d));
    d.text(W / 2 - lay::px(d, 60), H - lay::px(d, 20), "Stop Sniff");
  }

  void drawFrame(Context& ctx) {   // full screen: stop bar + waiting line
    Display& d = ctx.display;
    d.clear(color::Black);
    drawStopBar(d);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 8), d.height() / 2 - lay::px(d, 10), "Waiting for probe...");
    d.flush();
  }

  // V1 updateDisplayWithSSIDKarma: clear list area, show last VISIBLE, badge.
  void drawList(Context& ctx, int count) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (count == 0) { drawFrame(ctx); return; }
    d.fillRect(0, 0, W, H - lay::px(d, STOP_H), theme().menuBg);  // V1: menuBackgroundColor
    int start = count - visibleRows(d); if (start < 0) start = 0;
    d.setText(color::White, color::Black, lay::title(d));
    const int rowH = d.fontHeight();   // V1 ROW_H 12 at size 1.5
    for (int i = start; i < count && i < MAX; ++i) {
      int row = i - start;
      char line[40], trunc[23];
      if (strlen(ssids_[i]) > 22) { memcpy(trunc, ssids_[i], 22); trunc[22] = '\0';
                                    snprintf(line, sizeof(line), "%d.%s", i + 1, trunc); }
      else                        { snprintf(line, sizeof(line), "%d.%s", i + 1, ssids_[i]); }
      d.text(lay::px(d, 5), row * rowH, line);
    }
    drawBadge(d, count);
    d.flush();
  }

  // V1 count badge (same expressions: 15*1.5/2 etc. truncated to int).
  void drawBadge(Display& d, int count) {
    const int W = d.width();
    const int bh = lay::px(d, 15);   // V1 badge height 15
    char num[6];
    if (count == MAX) snprintf(num, sizeof(num), "MAX");
    else              snprintf(num, sizeof(num), "%d", count);
    if (count <= 9) {
      int bw = lay::px(d, 11);                      // V1 (int)(15*1.5/2)
      d.fillRect(W - bw, 0, bw, bh, DarkGreen);
      d.setText(color::White, DarkGreen, lay::title(d));
      d.text(W - lay::px(d, 9), lay::px(d, 3), num);    // V1 (int)(13*1.5/2)
    } else if (count >= 10 && count <= 99) {
      int bw = lay::px(d, 22);                      // V1 (int)(30*1.5/2)
      d.fillRect(W - bw, 0, bw, bh, DarkGreen);
      d.setText(color::White, DarkGreen, lay::title(d));
      d.text(W - lay::px(d, 20), lay::px(d, 3), num);   // V1 (int)(27*1.5/2)
    } else {  // count == MAX (the V1 100..<70 orange branch is dead; red "MAX")
      int bw = lay::px(d, 33);                      // V1 (int)(45*1.5/2)
      d.fillRect(W - bw, 0, bw, bh, color::Red);
      d.setText(color::White, color::Red, lay::title(d));
      d.text(W - lay::px(d, 31), lay::px(d, 3), num);   // V1 (int)(42*1.5/2)
    }
  }

  // FAITHFUL V1 confirmPopup("   Save N SSIDs?"): centered msg, Y green (60,110),
  // N red (w-60,110), size 1.5. Keyboard y/n -> LEFT/RIGHT highlight + SELECT.
  void drawAsk(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(color::Black);
    char msg[32]; snprintf(msg, sizeof(msg), "   Save %d SSIDs?", count_);
    int startX = (W - (int)strlen(msg) * lay::px(d, 9)) / 2; if (startX < 0) startX = 0;
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));  // V1: menuTextUnFocusedColor on black
    d.text(startX, H / 2, msg);
    // V1 confirmPopup draws Y/N statically with NO highlight box / no selection cursor.
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 60), lay::px(d, 110), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(W - lay::px(d, 60), lay::px(d, 110), "N");
    d.flush();
  }

  void showMsg(Context& ctx, const String& m) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height() / 2, m.c_str());
    d.flush();
  }

  // V1 saveSSIDToFile: append each new SSID to /evil/probes.txt (deduped).
  int saveProbes() {
    static const char* kPath = "/evil/probes.txt";
    int saved = 0;
    for (int i = 0; i < count_; ++i) {
      bool exists = false;
      storage().forEachLine(kPath, [&](const String& l) {
        if (l == ssids_[i]) { exists = true; return false; }
        return true;
      });
      if (!exists && storage().appendLine(kPath, ssids_[i])) ++saved;
    }
    return count_;  // V1 reports the captured count, not the newly-written count
  }

  // ---- V1 KarmaAutoWhitelist (config.txt): parse + match, local to this module ----
  // V1 startScanKarma reads /evil/config/config.txt into the `whitelist` global and
  // packetSnifferKarma drops SSIDs matching it. Same source key as the Karma module.
  void loadWhitelist() {
    wlCount_ = 0;
    String wl = storage().cfgStr("KarmaAutoWhitelist", "");
    int start = 0;
    while (start < (int)wl.length() && wlCount_ < 16) {
      int comma = wl.indexOf(',', start);
      if (comma < 0) comma = wl.length();
      String s = wl.substring(start, comma);
      strncpy(wl_[wlCount_], s.c_str(), 32);
      wl_[wlCount_][32] = '\0';
      wlCount_++;
      start = comma + 1;
    }
  }
  // V1 wildcardMatchCI: '*' matches any run, case-insensitive (V1 probe path, no '?').
  static bool wlMatch(const char* pat, const char* s) {
    const char* star = nullptr; const char* ss = nullptr;
    while (*s) {
      char pc = *pat, sc = *s;
      if (pc >= 'A' && pc <= 'Z') pc += 32;
      if (sc >= 'A' && sc <= 'Z') sc += 32;
      if (*pat == '*')      { star = pat++; ss = s; }
      else if (*pat && pc == sc) { pat++; s++; }
      else if (star)        { pat = star + 1; s = ++ss; }
      else return false;
    }
    while (*pat == '*') pat++;
    return *pat == '\0';
  }
  bool isWhitelistedLocal(const char* ssid) const {
    for (int i = 0; i < wlCount_; ++i) if (wlMatch(wl_[i], ssid)) return true;
    return false;
  }

  static const uint8_t kChannels[5];
  static ProbeSniffModule* s_active;

  State    state_ = SNIFF;
  bool     askYes_ = true;
  volatile int count_ = 0;   // written by rxCb, read by loop
  int      drawn_ = -1;
  uint8_t  chanIdx_ = 0;
  uint32_t lastHop_ = 0;
  uint32_t doneAt_ = 0;
  uint32_t preAt_ = 0;   // V1 delay(1500) hold before confirm popup
  char     ssids_[MAX][33];
  char     wl_[16][33];      // V1 whitelist patterns from KarmaAutoWhitelist=
  int      wlCount_ = 0;
  bool     stopReq_ = false; // set by onSerial(stop_probe_sniffing), consumed by loop()
};

inline const uint8_t ProbeSniffModule::kChannels[5] = {1, 6, 11, 12, 13};
inline ProbeSniffModule* ProbeSniffModule::s_active = nullptr;

}  // namespace evil
