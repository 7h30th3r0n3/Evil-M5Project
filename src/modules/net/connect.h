#pragma once
// Connect to network - faithful port of V1 connectWifi()/connectToWiFi().
// V2 modules hold no shared ssidList/currentListIndex, so this scans and picks
// its own target (the modular equivalent), then runs V1's exact connect logic:
// open -> connect directly; secured -> if the saved creds match, retry the
// saved password first, else prompt (ctx.key); on success offer to save
// (wifi_ssid/wifi_pass via Storage; V2 key name). Confirm popups ("You want to
// disconnect ?", "Save this network?") mirror V1 confirmPopup (centered, Y/N,
// keys 'y'/'n'). Screens/timing match V1 ("Connecting to WiFi...", "Connected!"
// + IP, "Failed to connect." held 2s, then "Connected to WiFi: <ssid>").
#include <Arduino.h>
#include <WiFi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/netstore.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/board.h"   // board().input: text mode so a WiFi password can contain '.' ',' '/'
#include "../../core/list_view.h"   // shared themed card list

namespace evil {

class ConnectModule : public Module {
 public:
  const char* name() const override { return "Connect to network"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 20; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    if (WiFi.localIP().toString() != "0.0.0.0") {
      // V1 connectWifi: confirmPopup("You want to disconnect ?") (ino:14721).
      st_ = DISCONNECT_ASK;
      drawConfirm(ctx, "You want to disconnect ?");
      return true;
    }
    // V1 flow: Connect uses the network already chosen in Select Network. If one
    // was selected, connect to it directly (open -> connect, secured -> password)
    // instead of forcing a re-pick.
    String sel = storage().cfgStr("selected_ssid", "");
    if (sel.length()) {
      bool open = false;
      for (int i = 0; i < netStore().count(); ++i)
        if (netStore().at(i).ssid == sel) { open = (netStore().at(i).enc == 0); break; }
      ssid_[0] = sel; open_[0] = open; n_ = 1; sel_ = 0;
      if (open) connectOpen(ctx);
      else      connectSecured(ctx);
      return true;
    }
    scan(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    // Text mode only while typing the password; the network LIST uses ';'/'.' nav.
    board().input->setTextMode(st_ == PASSWORD);
    switch (st_) {
      case DISCONNECT_ASK:   // V1 confirmPopup keys 'y'/'n' (ino:7367-7372)
        if (ctx.key == 'y' || ctx.nav == Nav::SELECT) { WiFi.disconnect(true); return msg(ctx, "Disconnected"); }  // SELECT=yes (nav floor)
        if (ctx.key == 'n' || ctx.nav == Nav::BACK)   { return msg(ctx, "Stay connected..."); }                    // BACK=no
        break;
      case LIST:
        if (ctx.nav == Nav::BACK)  return Tick::DONE;
        if (ctx.nav == Nav::UP)   { if (n_) { sel_ = (sel_ - 1 + n_) % n_; draw(ctx); } }
        if (ctx.nav == Nav::DOWN) { if (n_) { sel_ = (sel_ + 1) % n_;      draw(ctx); } }
        if (ctx.nav == Nav::SELECT && n_) {
          if (open_[sel_]) connectOpen(ctx);
          else             connectSecured(ctx);
        }
        break;
      case PASSWORD:
        if (ctx.nav == Nav::BACK) { st_ = LIST; draw(ctx); break; }
        if (ctx.nav == Nav::SELECT) {   // V1: connectToWiFi(nameSSID, typedPassword) (ino:14774)
          if (doConnect(ctx, ssid_[sel_], pass_)) askSave(ctx);
          else                                    finishFail(ctx);
          break;
        }
        if (ctx.key == '\b') { if (pass_.length()) pass_.remove(pass_.length() - 1); draw(ctx); }
        else if (ctx.key >= ' ' && ctx.key < 127) { pass_ += ctx.key; draw(ctx); }
        break;
      case SAVE_ASK:   // V1 confirmPopup("Save this network?") keys 'y'/'n' (ino:14776)
        if (ctx.key == 'y' || ctx.nav == Nav::SELECT) {   // SELECT=yes (nav floor)
          storage().cfgSetStr("wifi_ssid", ssid_[sel_]);
          storage().cfgSetStr("wifi_pass", pass_);
          return finishOk(ctx);
        }
        if (ctx.key == 'n' || ctx.nav == Nav::BACK) return finishOk(ctx);   // BACK=no; V1 shows "Connected to WiFi:" whether or not saved
        break;
      case DONE_MSG:
        if (ctx.nav != Nav::NONE) return Tick::DONE;
        break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; board().input->setTextMode(false); radio().release(); }

 private:
  enum St { DISCONNECT_ASK, LIST, PASSWORD, SAVE_ASK, DONE_MSG };
  static constexpr int kMax = 30;

  void scan(Context& ctx) {
    Display& d = ctx.display;
    if (!netStore().empty()) {   // reuse the shared scan (boot / Select Network / Scan WiFi)
      n_ = netStore().count(); if (n_ > kMax) n_ = kMax;
      for (int i = 0; i < n_; ++i) { ssid_[i] = netStore().at(i).ssid; open_[i] = (netStore().at(i).enc == 0); }
      sel_ = 0; st_ = LIST; draw(ctx);
      return;
    }
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d,5), d.height() / 2, "Scanning...");
    d.flush();
    WiFi.mode(WIFI_STA); WiFi.disconnect();
    n_ = WiFi.scanNetworks();
    if (n_ < 0) n_ = 0; if (n_ > kMax) n_ = kMax;
    for (int i = 0; i < n_; ++i) {
      ssid_[i] = WiFi.SSID(i);
      open_[i] = WiFi.encryptionType(i) == WIFI_AUTH_OPEN;
    }
    netStore().populateFromScan(n_);   // keep the shared store fresh
    sel_ = 0; st_ = LIST; draw(ctx);
  }

  // V1 connectToWiFi(): transient "Connecting..." then "Connected!"+IP or
  // "Failed to connect."/"Please try again.", each held delay(2000) (ino:14675-14713).
  // Returns the connection result; the caller decides the next screen.
  bool doConnect(Context& ctx, const String& s, const String& p) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d,5), lay::px(d,10), "Connecting to WiFi...");
    d.flush();
    wifiJoin(s.c_str(), p.c_str());
    int t = 10;
    while (WiFi.status() != WL_CONNECTED && t > 0) { delay(1000); t--; }
    d.clear(color::Black);
    if (WiFi.status() == WL_CONNECTED) {
      d.text(lay::px(d,5), lay::px(d,10), "Connected!");
      String ip = "IP: " + WiFi.localIP().toString();
      d.text(lay::px(d,5), lay::px(d,30), ip.c_str());
      d.flush();
      delay(2000);
      return true;
    }
    d.text(lay::px(d,5), lay::px(d,10), "Failed to connect.");
    d.text(lay::px(d,5), lay::px(d,30), "Please try again.");
    d.flush();
    delay(2000);
    return false;
  }

  // Open network: connect, then offer to save (V1 ino:14739-14751).
  void connectOpen(Context& ctx) {
    pass_ = "";
    if (doConnect(ctx, ssid_[sel_], "")) askSave(ctx);
    else                                 finishFail(ctx);
  }

  // Secured network: if this SSID matches the saved creds, try the saved
  // password first and skip the prompt on success (V1 ino:14756-14764);
  // otherwise ask for the password.
  void connectSecured(Context& ctx) {
    const String s = ssid_[sel_];
    if (storage().cfgStr("wifi_ssid", "") == s) {
      String savedPass = storage().cfgStr("wifi_pass", "");
      if (doConnect(ctx, s, savedPass)) { pass_ = savedPass; finishOk(ctx); return; }
    }
    pass_ = ""; st_ = PASSWORD; draw(ctx);
  }

  Tick askSave(Context& ctx) { st_ = SAVE_ASK; drawConfirm(ctx, "Save this network?"); return Tick::CONTINUE; }
  Tick finishOk(Context& ctx)   { return msg(ctx, "Connected to WiFi: " + ssid_[sel_]); }
  Tick finishFail(Context& ctx) { return msg(ctx, "Failed to connect to WiFi: " + ssid_[sel_]); }

  // V1 waitAndReturnToMenu: show the message, then any key returns to the menu.
  Tick msg(Context& ctx, const String& m) {
    if (m.length()) {
      Display& d = ctx.display;
      d.clear(color::Black);
      d.setText(color::Green, color::Black, lay::title(d));
      d.text(lay::px(d,5), d.height() / 2, m.c_str());
      d.flush();
    }
    st_ = DONE_MSG;
    return Tick::CONTINUE;
  }

  // V1 confirmPopup(): centered message size 1.5, "Y" green at (60,110),
  // "N" red at (w-60,110); physical keys 'y'/'n' (ino:7338-7377).
  void drawConfirm(Context& ctx, const String& message) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int messageWidth = message.length() * lay::px(d,9);
    int startX = (d.width() - messageWidth) / 2;
    if (startX < 0) startX = 0;
    d.text(startX, d.height() / 2, message.c_str());
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d,60), d.height() - lay::px(d,25), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(d.width() - lay::px(d,60), d.height() - lay::px(d,25), "N");
    d.flush();
  }

  void draw(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    if (st_ == PASSWORD) {
      // V1: "Enter Password for <ssid> :" at (5,10); getUserInput(false,true)
      // echoes the input in CLEARTEXT at (5,30), size 1.5 (ino:14767-14772, 12301-12328).
      d.setText(color::White, color::Black, lay::title(d));
      d.text(lay::px(d,5), lay::px(d,10), ("Enter Password for " + ssid_[sel_] + " :").c_str());
      d.text(lay::px(d,5), lay::px(d,30), pass_.c_str());
      d.flush(); return;
    }
    // LIST (themed card list; "* " marks a secured network)
    evil::drawCardList(d, "Connect to network", n_, sel_,
                       [this](int i) { return String(open_[i] ? "  " : "* ") + ssid_[i]; });
  }

  St st_ = LIST;
  int n_ = 0, sel_ = 0;
  String ssid_[kMax];
  bool   open_[kMax];
  String pass_;
};

}  // namespace evil
