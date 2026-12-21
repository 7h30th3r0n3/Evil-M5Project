#pragma once
// Beacon Spam - FAITHFUL port of V1 beaconAttack()/beaconSpamList(), pixel-exact
// + complete: the "Use custom beacons?" confirm popup (Y green / N red, immediate
// y/n, no cancel), the SD custom list (CustomBeacons= line via Storage), random-SSID
// fallback, the bottom red "Stop" bar + "Beacon Spam running.." screen, prepareBeacon
// byte layout (MAC at 10/16, SSID padded to 32 at 38, channel at 82), 3x TX per SSID
// with delay(1) between frames, channel hop at the START of every SSID (V1 calls
// nextChannel() per beaconSpamList() = per SSID), delay(10) per run iteration, and
// the "Beacon Spam Stopped.." 1.5s hold on exit. Device-agnostic: Display/Nav/Storage/radio.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <vector>
#include <esp_wifi.h>
#include <esp_timer.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/wifi_raw.h"   // raw 802.11 TX enabler (shared)
#include "../../core/layout.h"     // responsive lay::px / lay::title
#include "../../core/wifi_bands.h" // dual-band support (ensureDualBand, no-op off EVIL_DUALBAND)

namespace evil {

class BeaconSpamModule : public Module {
 public:
  const char* name() const override { return "Beacon Spam"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 20; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);   // WIFI_IF_STA up, needed by esp_wifi_80211_tx
    bands::ensureDualBand();        // let esp_wifi_set_channel accept 5GHz on the C5 (no-op elsewhere)
    memcpy(pkt_, kTemplate, sizeof(pkt_));
    custom_.clear();
    // V1 readCustomBeacons: the single "CustomBeacons=SSID1,SSID2,..." config line,
    // split on commas. (Reading every config.txt line pushed keys like
    // "brightness=200" as beacon SSIDs - that was a bug.)
    String beacons = storage().cfgStr("CustomBeacons", "");
    int bstart = 0;
    while (bstart < (int)beacons.length() && custom_.size() < 256) {
      int comma = beacons.indexOf(',', bstart);
      if (comma < 0) comma = beacons.length();
      String s = beacons.substring(bstart, comma);  // V1: no per-entry trim (SSID keeps surrounding spaces)
      if (s.length()) custom_.push_back(s);
      bstart = comma + 1;
    }
    sent_ = 0; seq_ = 0; chanIdx_ = 0;
    state_ = ASK;
    drawAsk(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (state_ == ASK) {
      // BACK = safe escape back to the menu (both answers START spamming, so BACK must
      // NOT answer "no" or it would fire an outward RF action; it also unblocks StickS3,
      // which otherwise had no way out of this gate). SELECT=Yes(custom) reaches the floor;
      // 'n'/RIGHT = No(random). 'y'/'n' keyboard + LEFT/RIGHT stay as bonus.
      if (ctx.nav == Nav::BACK) return Tick::DONE;
      bool yes = false, decided = false;
      if (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::LEFT  || ctx.nav == Nav::SELECT) { yes = true;  decided = true; }
      else if (ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::RIGHT) { yes = false; decided = true; }
      if (decided) {
        useCustom_ = yes && !custom_.empty();
        Serial.println("[beacon] start");
        state_ = RUN;
        drawRun(ctx);
      }
      return Tick::CONTINUE;
    }

    // RUN: V1 stops on ENTER (KEY_ENTER) or BACKSPACE -> show "Stopped" 1.5s.
    if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) { drawStopped(ctx); return Tick::DONE; }

    // V1 outer run iteration: custom mode sends the ENTIRE custom list, random
    // mode sends one random SSID; then delay(10) per iteration.
    if (useCustom_ && !custom_.empty()) {
      for (const String& s : custom_) txSsid(s.c_str(), s.length());
    } else {
      char ssid[33];
      int len = randomSSID(ssid);
      txSsid(ssid, len);
    }
    delay(10);                               // V1: delay(10) per run iteration
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    Serial.printf("[beacon] stop, sent %lu frames\n", (unsigned long)sent_);
    radio().release();
  }

 private:
  enum State { ASK, RUN };
  static constexpr size_t kSize = 89;

  // V1 randomSSID() charset (full, incl. specials), length 8..32.
  int randomSSID(char* out) {
    static const char* cs =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-!@#$%^&*()[]{}<>+=.,?;:'\"|/~`\\";
    int len = random(8, 33);
    int n = (int)strlen(cs);
    for (int i = 0; i < len; ++i) out[i] = cs[random() % n];
    out[len] = '\0';
    return len;
  }
  void randomMac(uint8_t* mac) {
    mac[0] = 0x02;
    for (int i = 1; i < 6; ++i) mac[i] = (uint8_t)random(0, 255);  // V1: random(0,255), bytes 1..5 never 0xFF
  }
  void nextChannel() {
#if defined(EVIL_DUALBAND)
    chan_ = bands::next(chan_);     // dual-band C5: broadcast across 2.4 + 5GHz
#else
    chan_ = kChannels[chanIdx_];    // 2.4-only boards: unchanged V1 sweep
    chanIdx_ = (chanIdx_ + 1) % (sizeof(kChannels) / sizeof(kChannels[0]));
#endif
    esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE);
  }
  void prepare(const char* ssid, uint8_t len, const uint8_t* mac) {
    memcpy(&pkt_[10], mac, 6);
    memcpy(&pkt_[16], mac, 6);
    uint64_t ts = esp_timer_get_time();
    memcpy(&pkt_[24], &ts, sizeof(ts));
    seq_ = (seq_ + 0x10) & 0xFFF0;
    pkt_[22] = seq_ & 0xFF;
    pkt_[23] = (seq_ >> 8) & 0xFF;
    pkt_[82] = chan_;
    memset(&pkt_[38], 0x20, 32);
    if (len > 32) len = 32;
    memcpy(&pkt_[38], ssid, len);
  }
  // V1 beaconSpamList() for a single SSID: nextChannel() at the START of every
  // call (so the channel hops per SSID), random MAC, 3x TX with delay(1) between
  // frames. burst is local and resets each call; it only reaches 3 for a single
  // SSID so the burst%9 slow-down+hop path never fires (kept for V1 fidelity).
  void txSsid(const char* ssid, uint8_t len) {
    uint16_t burst = 0;
    nextChannel();                           // V1: canal initial, per call = per SSID
    uint8_t mac[6]; randomMac(mac);
    prepare(ssid, len, mac);
    for (int k = 0; k < 3; ++k) {            // V1: envoyer 3 fois
      esp_wifi_80211_tx(WIFI_IF_STA, pkt_, kSize, false);
      delay(1);                              // V1: delay(1) between the 3 frames
      ++sent_; ++burst;
    }
    if (burst % 9 == 0) {                     // V1: never true for a single SSID (burst==3)
      delay(80);
      nextChannel();
    }
  }

  // FAITHFUL V1 confirmPopup("Use custom beacons?"): clear, size 1.5, message in
  // menuTextUnfoc centered (length*9) at H/2, "Y" green at (60,110), "N" red at
  // (w-60,110). No highlight box: V1 reacts to an immediate y/n keypress, not a
  // toggle. TODO: lift to a shared ui::confirm() for an identical popup everywhere.
  void drawAsk(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    const char* msg = "Use custom beacons?";
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    // AWOK Mini: center from the real pixel width so the prompt never clips either side (mod-49 class);
    // >=240 panels keep the original strlen*9 estimate byte-for-byte.
    int startX = (d.width() < 240) ? (W - d.textWidth(msg)) / 2 : (W - (int)strlen(msg) * lay::px(d, 9)) / 2;
    if (startX < 0) startX = 0;
    d.text(startX, H / 2, msg);
    d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 60), H - lay::px(d, 25), "Y");
    d.setText(color::Red, theme().menuBg, lay::title(d));   d.text(W - lay::px(d, 60), H - lay::px(d, 25), "N");
    d.flush();
  }

  // FAITHFUL V1 waitAndReturnToMenu("Beacon Spam Stopped.."): clear, size 1.5,
  // menuTextUnfoc, single line centered (charWidth=10) at (H-12)/2, held 1500ms
  // before the Kernel redraws the menu.
  void drawStopped(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const char* msg = "Beacon Spam Stopped..";
    int startX = (d.width() < 240) ? (W - d.textWidth(msg)) / 2 : (W - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10; Mini: textWidth-centered + clamp
    if (startX < 0) startX = 0;
    int startY = (H - lay::px(d, 12)) / 2;                       // V1: one line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                     // V1: 1.5s hold
  }

  // FAITHFUL V1 run screen: bottom red "Stop" bar + "Beacon Spam running..".
  void drawRun(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.fillRect(0, H - lay::px(d, 30), W, lay::px(d, 30), color::Red);
    d.setText(color::White, color::Red, lay::title(d));
    d.text(W / 2 - lay::px(d, 24), H - lay::px(d, 20), "Stop");
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 10), lay::px(d, 18), d.width() < 240 ? "Beacon Spam run.." : "Beacon Spam running..");
    d.flush();
  }

  static const uint8_t kTemplate[96];
  static const uint8_t kChannels[8];

  State    state_ = ASK;
  bool     useCustom_ = false;
  std::vector<String> custom_;
  uint8_t  pkt_[96];
  uint16_t seq_ = 0;
  uint8_t  chan_ = 1;
  uint8_t  chanIdx_ = 0;
  uint32_t sent_ = 0;
};

inline const uint8_t BeaconSpamModule::kChannels[8] = {1, 2, 3, 6, 9, 11, 12, 13};

inline const uint8_t BeaconSpamModule::kTemplate[96] = {
    0x80, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x64, 0x00,
    0x21, 0x04,
    0x00, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c,
    0x03, 0x01, 0x01,
    0x05, 0x04, 0x00, 0x01, 0x00, 0x00};

}  // namespace evil
