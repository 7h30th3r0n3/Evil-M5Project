#pragma once
// Select Network - FAITHFUL pilot port of V1 showWifiList(), pixel-for-pixel:
// RSSI bars + lock icon on the left, SSID (text size 1.3, truncated with "..."),
// "chN -XXdBm" meta right-aligned, navy selection bar / green focused text,
// right-edge scrollbar. This is the quality standard for every faithful port.
#include <Arduino.h>
#include <WiFi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/netstore.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/marquee.h"   // scroll the focused SSID like the main menu (unified AP-list marquee)

namespace evil {

class SelectNetworkModule : public Module {
 public:
  const char* name() const override { return "Select Network"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 40; }

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    // V1 showWifiList reuses the shared ssidList from the boot scan / "Scan WiFi";
    // it never scans itself. V2 mirrors that: read the shared store, no scan here.
    fillFromStore();
    // V1 showWifiList keeps the selection across invocations via the global
    // currentListIndex, resetting only when it falls outside [0, numSsid) (ino L4498).
    if (sel_ < 0 || sel_ >= n_) sel_ = 0;
    st_  = LIST;
    dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    switch (st_) {
      case CONF_CONNECT: { // V1 confirmPopup("Connect to saved net?"): 'y'/'n', plus
        // SELECT=Yes / BACK=No so the keyless 3-button boards (StickS3/StickC+/Core2)
        // can answer and escape this popup, matching probe_mgmt/probe_sniff house rule.
        bool yes = (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::SELECT || ctx.nav == Nav::LEFT);  // LEFT=Y (V1 Y-left), RIGHT/other=N
        bool no  = (ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::BACK);
        if (yes) {
          // V1: WiFi.disconnect(true) if already up, then connectToWiFi(sel, password).
          String pass = storage().cfgStr("wifi_pass", "");
          if (WiFi.localIP() != IPAddress(0, 0, 0, 0)) WiFi.disconnect(true);
          bool ok = connectToWiFi(ctx, ssid_[sel_], pass);
          showMsg(ctx, (ok ? "Connected to WiFi: " : "Failed to connect: ") + ssid_[sel_]);
          st_ = MSG; msgT_ = millis();
        } else if (no) {                       // V1: waitAndReturnToMenu(sel + " selected")
          showMsg(ctx, ssid_[sel_] + " selected");
          st_ = MSG; msgT_ = millis();
        }
        return Tick::CONTINUE;
      }
      case MSG:            // V1 waitAndReturnToMenu: hold ~1.5 s, then back to menu
        if (millis() - msgT_ >= 1500) return Tick::DONE;
        return Tick::CONTINUE;
      case LIST:
      default: break;
    }
    switch (ctx.nav) {
      case Nav::BACK:   return Tick::DONE;
      case Nav::UP:     if (n_) { sel_ = (sel_ - 1 + n_) % n_; dirty_ = true; } break;
      case Nav::DOWN:   if (n_) { sel_ = (sel_ + 1) % n_;      dirty_ = true; } break;
      case Nav::SELECT:
        if (n_) {
          // V2 architecture: hand the picked target to the separate Connect module.
          storage().cfgSetStr("selected_ssid", ssid_[sel_]);
          // V1 ENTER: Serial banner, then if the pick == the saved net, offer reconnect.
          Serial.println("SSID " + ssid_[sel_] + " selected");
          String saved = storage().cfgStr("wifi_ssid", "");
          if (saved == ssid_[sel_]) {                     // saved network in the list
            drawPopup(ctx, "Connect to saved net?");
            st_ = CONF_CONNECT;
          } else {                                        // V1: waitAndReturnToMenu(sel + " selected")
            showMsg(ctx, ssid_[sel_] + " selected");
            st_ = MSG; msgT_ = millis();
          }
        }
        break;
      default: break;
    }
    if (dirty_) { drawList(ctx); dirty_ = false; }
    else if (mq_.advance(ctx.display, focW_, focSz_)) dirty_ = true;   // scroll the focused SSID via a normal redraw
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; WiFi.scanDelete(); radio().release(); }

 private:
  static constexpr int kMax = 30;
  // V1 layout metrics (Cardputer-tuned), now derived live so they grow on a taller
  // screen. At scale 1.0 (135px) these reduce to the V1 literals 13/2/28/4.
  int rowH(Display& d)    { return d.width() < 240 ? lay::px(d, 24) : lay::px(d, 13); }   // small panels: 2 lines/AP
  int leftPad(Display& d) { return lay::px(d, 2); }
  int iconW(Display& d)   { return lay::px(d, 28); }
  int scrollW(Display& d) { return lay::px(d, 4); }

  // Copy the shared store (populated by the boot scan or a manual Scan WiFi).
  void fillFromStore() {
    n_ = netStore().count(); if (n_ > kMax) n_ = kMax;
    for (int i = 0; i < n_; ++i) {
      const NetEntry& e = netStore().at(i);
      ssid_[i] = e.ssid; rssi_[i] = e.rssi; chan_[i] = (uint8_t)e.channel;
      locked_[i] = e.enc != 0; enc_[i] = e.enc;
    }
  }

  // FAITHFUL V1 confirmPopup(): centered message size 1.5, Y green @60,110 / N red @w-60,110.
  void drawPopup(Context& ctx, const String& message) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int w = (int)message.length() * lay::px(d, 9);  // V1: messageWidth = len * 9
    int sx = (d.width() - w) / 2; if (sx < 0) sx = 0;
    d.text(sx, d.height() / 2, message.c_str());
    d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 60), d.height() - lay::px(d, 25), "Y");
    d.setText(color::Red, theme().menuBg, lay::title(d));   d.text(d.width() - lay::px(d, 60), d.height() - lay::px(d, 25), "N");
    d.flush();
  }

  // FAITHFUL V1 connectToWiFi(): "Connecting to WiFi..." -> 10 s -> Connected!/IP or Failed.
  bool connectToWiFi(Context& ctx, const String& s, const String& p) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 10), "Connecting to WiFi...");
    d.flush();
    wifiJoin(s.c_str(), p.c_str());
    int timeout = 10;                               // V1: 10 s timeout
    while (WiFi.status() != WL_CONNECTED && timeout > 0) { delay(1000); timeout--; }
    d.clear(color::Black);
    if (WiFi.status() == WL_CONNECTED) {
      d.text(lay::px(d, 5), lay::px(d, 10), "Connected!");
      d.text(lay::px(d, 5), lay::px(d, 30), ("IP: " + WiFi.localIP().toString()).c_str());
      d.flush();
      delay(2000);
      return true;
    }
    d.text(lay::px(d, 5), lay::px(d, 10), "Failed to connect.");
    d.text(lay::px(d, 5), lay::px(d, 30), "Please try again.");
    d.flush();
    delay(2000);
    return false;
  }

  // V1 waitAndReturnToMenu(): centered message size 1.5 (held ~1.5 s by the MSG state).
  void showMsg(Context& ctx, const String& m) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int w = (int)m.length() * lay::px(d, 10);       // V1: charWidth = 10
    int sx = (d.width() - w) / 2; if (sx < 0) sx = 0;
    d.text(sx, d.height() / 2 - lay::px(d, 6), m.c_str());
    d.flush();
  }

  // anchorH = the band height the bars sit at the bottom of (full rowH on 1-line boards;
  // the first line's height on the 2-line small-panel layout, so the bars ride up to line 1).
  void drawRssiBars(Display& d, int x, int y, int32_t rssi, int anchorH, Color fg) {
    int lvl = rssi > -65 ? 4 : rssi > -75 ? 3 : rssi > -85 ? 2 : rssi > -95 ? 1 : 0;
    const int bw = lay::px(d, 2), gap = lay::px(d, 1), h0 = lay::px(d, 3);
    for (int i = 0; i < 4; ++i) {
      int h = h0 + i * lay::px(d, 2);
      int bx = x + i * (bw + gap);
      int by = y + (anchorH - lay::px(d, 2)) - h;
      // V1 uses TFT_GREEN for active bars and menuTextUnFocusedColor for inactive (ino L4458).
      lay::signalBar(d, bx, by, bw, h, i < lvl, theme().menuTextUnfoc, fg);
    }
  }

  void drawLockIcon(Display& d, int x, int y, bool locked, Color fg) {
    if (!locked) return;
    const Color c = lay::rowInk(color::White, fg);
    d.drawRoundRect(x, y + lay::px(d, 2), lay::px(d, 8), lay::px(d, 6), lay::px(d, 1), c);
    d.drawLine(x + lay::px(d, 2), y + lay::px(d, 2), x + lay::px(d, 2), y, c);
    d.drawLine(x + lay::px(d, 5), y + lay::px(d, 2), x + lay::px(d, 5), y, c);
    d.drawLine(x + lay::px(d, 2), y, x + lay::px(d, 5), y, c);
  }

  String truncateToWidth(Display& d, String s, int maxW) {
    if (maxW <= 0) return String("");
    // Hard cut at the last char that fits, no "..." ellipsis (user preference): the 1.5 SSID is
    // wider, so the ellipsis ate real characters; a clean cut shows one more printable letter.
    while (s.length() > 0 && d.textWidth(s.c_str()) > maxW) s.remove(s.length() - 1);
    return s;
  }

  void drawScrollbar(Display& d, int startIndex, int visible, int total) {
    int H = d.height();
    int x = d.width() - scrollW(d);
    d.fillRect(x, 0, scrollW(d), H, theme().menuBg);
    if (total <= visible) return;
    int thumbH = (H * visible) / total; if (thumbH < lay::px(d, 8)) thumbH = lay::px(d, 8);
    int maxStart = total - visible; if (maxStart < 1) maxStart = 1;
    int thumbY = (H - thumbH) * startIndex / maxStart;
    // V1 draws the scrollbar thumb with menuTextUnFocusedColor (ino L4481).
    d.fillRect(x + lay::px(d, 1), thumbY, scrollW(d) - lay::px(d, 2), thumbH, theme().menuTextUnfoc);
  }

  void drawList(Context& ctx) {
    Display& d = ctx.display;
    const int listW = d.width() - scrollW(d);
    const int listH = d.height();
    const int lines = listH / rowH(d);
    int start = sel_ - lines / 2;
    if (start < 0) start = 0;
    int maxStart = n_ - lines; if (maxStart < 0) maxStart = 0;
    if (start > maxStart) start = maxStart;

    d.fillRect(0, 0, listW, listH, theme().menuBg);
    if (n_ == 0) {   // S6: don't leave an all-black screen with no feedback (user: inconsistent vs "No probes"/"No creds")
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      lay::centered(d, "No networks.", listH / 2 - lay::px(d, 10), theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      lay::centered(d, "Run Scan WiFi first.", listH / 2 + lay::px(d, 4), theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      drawScrollbar(d, 0, 1, 1);
      d.flush();
      return;
    }
    for (int row = 0; row < lines; ++row) {
      int i = start + row;
      if (i >= n_) break;
      int y = row * rowH(d);
      bool focused = (i == sel_);
      Color fg = focused ? theme().menuTextFocus : theme().menuTextUnfoc;
      Color bg = focused ? theme().menuSelBg : theme().menuBg;
      if (focused) d.fillRect(0, y, listW, rowH(d), theme().menuSelBg);

      int iconX = leftPad(d);
      drawRssiBars(d, iconX, y, rssi_[i], d.width() < 240 ? lay::px(d, 12) : rowH(d), fg);   // small panels: bars ride on line 1
      drawLockIcon(d, iconX + lay::px(d, 12), y + lay::px(d, 1), locked_[i], fg);
      int textX = leftPad(d) + iconW(d);
      // SSID size. On the Cardputer (scale 1.0) keep the 1.5 title size that matches the main menu
      // (reference device, byte-for-byte unchanged). On taller screens (scale > 1) drop to body size.
      float ssidSz = (lay::scale(d) > 1.05f) ? lay::body(d) : lay::title(d);

      if (d.width() < 240) {
        // Small panels (AWOK Mini): TWO lines per AP. Line 1 = the SSID at FULL width (so
        // "Livebox-1CD0" vs "Livebox-9C90" are distinguishable, long names marquee when focused);
        // line 2 (full width, under the bars) = "chN  <ENC>  -XXdBm". Each row is 2x tall (rowH()).
        int availW = listW - textX - lay::px(d, 2); if (availW < 0) availW = 0;
        if (focused) {
          mq_.setFocus((uint32_t)i, ssid_[i].c_str());
          char vbuf[64]; mq_.visible(d, vbuf, sizeof vbuf, availW, ssidSz);
          d.setText(fg, bg, ssidSz); d.text(textX, y + lay::px(d, 1), vbuf);
          focW_ = availW; focSz_ = ssidSz;
        } else {
          d.setText(fg, bg, ssidSz);
          String line = truncateToWidth(d, ssid_[i], availW);
          d.text(textX, y + lay::px(d, 1), line.c_str());
        }
        char meta[32];
        snprintf(meta, sizeof meta, "ch%d  %s  %ddBm", chan_[i] ? chan_[i] : 0, encLabel(enc_[i]), (int)rssi_[i]);
        d.setText(focused ? fg : color::Gray, bg, lay::body(d));
        d.text(leftPad(d), y + lay::px(d, 12), meta);   // full width under the bars
      } else {
        // >=240px: single-line row — SSID left, "chN -XXdBm" right-aligned (unchanged layout).
        char meta[24];
        snprintf(meta, sizeof(meta), "ch%d %ddBm", chan_[i] ? chan_[i] : 0, (int)rssi_[i]);
        d.setText(fg, bg, lay::body(d));
        int metaW = d.textWidth(meta);
        int metaX = listW - metaW - lay::px(d, 2);
        if (metaX < textX + lay::px(d, 6)) metaX = textX + lay::px(d, 6);
        int maxTextW = metaX - textX - lay::px(d, 2); if (maxTextW < 0) maxTextW = 0;
        if (focused) {
          mq_.setFocus((uint32_t)i, ssid_[i].c_str());
          char vbuf[64]; mq_.visible(d, vbuf, sizeof vbuf, maxTextW, ssidSz);
          d.setText(fg, bg, ssidSz); d.text(textX, y + lay::px(d, 1), vbuf);
          focW_ = maxTextW; focSz_ = ssidSz;
        } else {
          d.setText(fg, bg, ssidSz);
          String line = truncateToWidth(d, ssid_[i], maxTextW);
          d.text(textX, y + lay::px(d, 1), line.c_str());
        }
        d.setText(fg, bg, lay::body(d));
        d.text(metaX, y + lay::px(d, 1), meta);
      }
    }
    drawScrollbar(d, start, lines, n_);
    d.flush();
  }

  enum St { LIST, CONF_CONNECT, MSG };
  St       st_ = LIST;
  uint32_t msgT_ = 0;
  int n_ = 0, sel_ = 0;
  bool dirty_ = true;
  Marquee mq_;   // focused-SSID horizontal scroll (shared with the other AP lists)
  int   focW_ = 0;     // focused row's SSID width budget + size, for mq_.advance()
  float focSz_ = 1.0f;
  String  ssid_[kMax];
  int32_t rssi_[kMax];
  uint8_t chan_[kMax];
  bool    locked_[kMax];
  uint8_t enc_[kMax] = {0};   // wifi_auth_mode_t per AP (for the WEP/WPA/WPA2/WPA3 label)

  // Short encryption label from a wifi_auth_mode_t (ESP-IDF order).
  static const char* encLabel(uint8_t e) {
    switch (e) {
      case 0:  return "OPEN";   // WIFI_AUTH_OPEN
      case 1:  return "WEP";
      case 2:  return "WPA";
      case 3:  return "WPA2";
      case 4:  return "WPA2";   // WPA_WPA2_PSK
      case 5:  return "WPA2E";  // enterprise
      case 6:  return "WPA3";
      case 7:  return "WPA3";   // WPA2_WPA3_PSK
      case 8:  return "WAPI";
      case 9:  return "OWE";
      default: return "SEC";
    }
  }
};

}  // namespace evil
