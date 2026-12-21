#pragma once
// Reverse TCP Tunnel - faithful port of V1 reverseTCPTunnel() + handleDataTransfer()
// (ino 18828/18919). This is an inverse HTTP tunnel, NOT a serial bridge:
//   1. bring up the captive portal (local web server on :80), like V1
//      createCaptivePortal();
//   2. dial out to tcp_host:tcp_port (config), retrying every 5s;
//   3. once the remote server pushes an HTTP request down the socket, open a
//      local connection to 127.0.0.1:80, replay the request (rewriting the Host
//      header to "127.0.0.1:80"), stream the portal's response back out the
//      socket. The portal is reachable from the internet via the relay.
// Status screens match V1 ("Attempting to connect..." / "TCP tunnel Connected." /
// "Connection closed."). Device-agnostic: Display/Nav/Storage/radio only.
#include <Arduino.h>
#include <WiFi.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/board.h"    // board().input for mid-transfer BACK (V1 isBackspacePressed)
#include "../../core/theme.h"    // theme() colors (V1 menuTextUnFocusedColor/menuBackgroundColor)
#include "../../core/layout.h"   // responsive lay:: helpers (byte-for-byte on the Cardputer)
#include "../portal/captive_portal.h"   // portal_run_detail:: shared portal

namespace evil {

class ReverseTcpModule : public Module {
 public:
  const char* name() const override { return "Reverse TCP Tunnel"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    host_ = storage().cfgStr("tcp_host", "");
    port_ = storage().cfgInt("tcp_port", 4444);
    phase_ = JOIN; t0_ = millis(); portalUp_ = false;
    joinSta();
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;

    // RETURN: V1 waitAndReturnToMenu holds the centered message ~1500ms while it
    // keeps pumping the DNS/portal, then returns to the menu.
    if (phase_ == RETURN) {
      if (portalUp_) portal_run_detail::pumpPortal();
      return (millis() - retStart_ >= 1500) ? Tick::DONE : Tick::CONTINUE;
    }

    if (phase_ == JOIN) {
      if (ctx.nav == Nav::BACK) { beginReturn(d, "Return to menu."); return Tick::CONTINUE; }
      if (WiFi.status() == WL_CONNECTED) {
        // V1 guard ORDER: Wi-Fi first, THEN tcp_host (ino:18830/18835), before the
        // portal is created. V1 wording: "Error check tcp_host in config file".
        if (host_.length() == 0) { beginReturn(d, "Error check tcp_host in config file"); return Tick::CONTINUE; }
        portal_run_detail::startPortalShared();   // V1 createCaptivePortal()
        portalUp_ = true;
        phase_ = CONNECT; lastTry_ = 0;
        drawStatus(d, lay::px(d, 20), "Attempting to connect...");   // V1 (20,h/2), per outer cycle
      } else if (millis() - t0_ > 15000) { beginReturn(d, "Not connected..."); }
      return Tick::CONTINUE;
    }
    if (phase_ == CONNECT) {
      // V1 backspace in the connect-retry loop: draw "Returning to menu..." then
      // fall out to waitAndReturnToMenu("Return to menu.") (ino:18864/18916).
      if (ctx.nav == Nav::BACK) { drawStatus(d, lay::px(d, 20), "Returning to menu..."); beginReturn(d, "Return to menu."); return Tick::CONTINUE; }
      portal_run_detail::pumpPortal();            // keep portal + DNS alive
      if (millis() - lastTry_ >= 5000) { lastTry_ = millis();
        if (client_.connect(host_.c_str(), (uint16_t)port_)) {
          // V1 draws "Connection established." (20,h/2) on connect, then
          // "TCP tunnel Connected." (30,h/2) before servicing the tunnel.
          drawStatus(d, lay::px(d, 20), "Connection established.");
          phase_ = TUNNEL; drawStatus(d, lay::px(d, 30), "TCP tunnel Connected.");
        } else { if (WiFi.status() != WL_CONNECTED) joinSta(); drawStatus(d, lay::px(d, 20), "Trying to connect..."); } }
      return Tick::CONTINUE;
    }
    // TUNNEL: service the portal, and proxy any inbound HTTP request to 127.0.0.1:80
    // V1 backspace in the connected loop falls through to client.stop() +
    // "Connection closed." (delay 1000) and then waitAndReturnToMenu (ino:18904).
    if (ctx.nav == Nav::BACK) {
      client_.stop(); drawStatus(d, lay::px(d, 20), "Connection closed."); delay(1000);
      beginReturn(d, "Return to menu."); return Tick::CONTINUE;
    }
    portal_run_detail::pumpPortal();
    if (!client_.connected()) {
      // Remote dropped: V1 shows "Connection closed." then loops back to the outer
      // cycle, re-drawing "Attempting to connect..." before the next retry.
      client_.stop(); drawStatus(d, lay::px(d, 20), "Connection closed."); delay(1000);
      phase_ = CONNECT; lastTry_ = 0; drawStatus(d, lay::px(d, 20), "Attempting to connect...");
      return Tick::CONTINUE;
    }
    if (client_.available()) handleDataTransfer(client_);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; client_.stop();
    if (portalUp_) portal_run_detail::stopPortalShared();
    radio().release(); }   // keep the user's STA link; the arbiter decides teardown

 private:
  enum Phase { JOIN, CONNECT, TUNNEL, RETURN };

  // V1 isBackspacePressed() inside a blocking loop: refresh input and report a
  // BACK press so an in-flight transfer can be aborted (ino:18941/18986/19032).
  bool backPressed() {
    Input* in = board().input;
    if (!in) return false;
    in->update();
    return in->next() == Nav::BACK;
  }

  void joinSta() {
    String s = storage().cfgStr("wifi_ssid", ""), p = storage().cfgStr("wifi_pass", "");
    if (s.length()) { wifiJoin(s.c_str(), p.c_str()); }
  }

  // Faithful port of V1 handleDataTransfer(): replay the inbound HTTP request to
  // the local portal web server (127.0.0.1:80) with a rewritten Host header, then
  // stream the response back out the tunnel socket. Blocks within the transfer,
  // exactly like V1; bounded by the same timeouts.
  void handleDataTransfer(WiFiClient& client) {
    WiFiClient local;
    if (!local.connect("127.0.0.1", 80)) return;

    String request;
    uint32_t reqTimeout = millis();
    const int bufSize = 1024;
    // Hard ceiling on accumulated header bytes. reqTimeout is an INACTIVITY timer
    // (reset on every chunk), so a dribbling remote client with no blank-line
    // terminator would otherwise grow `request` without bound -> OOM on a <100KB
    // heap. A legit HTTP request header block is well under this. RAM-neutral: a
    // length check, not a new buffer. (Body loop below is bounded by Content-Length.)
    const int reqHeaderMax = 8192;
    char buf[bufSize + 1];
    bool headers = false;
    int contentLength = 0;

    // Read request headers from the tunnel.
    while (client.connected() && (millis() - reqTimeout < 20000)) {
      portal_run_detail::pumpPortal();
      if (backPressed()) { client.stop(); local.stop(); return; }   // V1 ino:18941
      int len = client.available();
      if (len > 0) {
        if (len > bufSize) len = bufSize;
        int r = client.readBytes(buf, len); buf[r] = '\0';
        request += buf; reqTimeout = millis();
        if ((int)request.length() > reqHeaderMax) { client.stop(); local.stop(); return; }
        if (request.indexOf("\r\n\r\n") != -1) { headers = true; break; }
      }
      delay(1);
    }
    if (!headers) { client.stop(); local.stop(); return; }

    // Optional request body, bounded by Content-Length.
    int cl = request.indexOf("Content-Length: ");
    if (cl != -1) { int eol = request.indexOf("\r\n", cl);
      contentLength = request.substring(cl + 16, eol).toInt(); }
    int bodyStart = request.indexOf("\r\n\r\n") + 4;
    int bodyRead = request.length() - bodyStart;
    while (bodyRead < contentLength && (millis() - reqTimeout < 20000)) {
      portal_run_detail::pumpPortal();
      if (backPressed()) { client.stop(); local.stop(); return; }   // V1 ino:18986
      int len = client.available();
      if (len > 0) { if (len > bufSize) len = bufSize;
        int r = client.readBytes(buf, len); buf[r] = '\0'; request += buf; bodyRead += r; reqTimeout = millis(); }
      delay(1);
    }
    if (bodyRead < contentLength) { client.stop(); local.stop(); return; }

    // Rewrite the Host header to the local server (V1).
    int h = request.indexOf("Host: ");
    if (h != -1) { int eoh = request.indexOf("\r\n", h);
      if (eoh != -1) request = request.substring(0, h) + "Host: 127.0.0.1:80" + request.substring(eoh); }

    local.print(request);

    // Stream the local response back out the tunnel.
    uint32_t respTimeout = millis();
    const int respSize = 1024;
    uint8_t resp[respSize];
    while (local.connected() || local.available()) {
      portal_run_detail::pumpPortal();
      if (backPressed()) { client.stop(); local.stop(); return; }   // V1 ino:19032
      int len = local.available();
      if (len > 0) { if (len > respSize) len = respSize;
        int r = local.read(resp, len); client.write(resp, r); respTimeout = millis(); }
      else if (millis() - respTimeout > 2000) break;
      delay(1);
    }
    local.stop();
  }

  // V1 in-loop status line: M5.Display.setCursor(x, h/2) + println, ONE uniform
  // color (menuTextUnFocusedColor on menuBackgroundColor), ambient size 1.5.
  void drawStatus(Display& d, int x, const char* s) {
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    d.text(x, d.height() / 2, s);
    d.flush();
  }

  // V1 waitAndReturnToMenu(message): clear, size 1.5, menuTextUnFocusedColor,
  // word-wrap to the screen width, center the block H+V, then hold ~1500ms while
  // pumping DNS before returning to the menu. Device-agnostic centering (real
  // width/fontHeight instead of V1's fixed 240x135 / 10px char box).
  void beginReturn(Display& d, const char* s) {
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    std::vector<String> lines; String line, word; String m = String(s) + ' ';
    for (int i = 0; i < (int)m.length(); i++) { char c = m.charAt(i);
      if (c == ' ') { String cand = line.length() ? line + " " + word : word;
        if (word.length() && d.textWidth(cand.c_str()) > d.width() && line.length()) { lines.push_back(line); line = word; }
        else line = cand; word = ""; }
      else word += c; }
    if (line.length()) lines.push_back(line);
    if (lines.empty()) lines.push_back(String(s));
    int fh = d.fontHeight();
    int y = (d.height() - (int)lines.size() * fh) / 2; if (y < 0) y = 0;
    for (size_t i = 0; i < lines.size(); i++) {
      int x = (d.width() - d.textWidth(lines[i].c_str())) / 2; if (x < 0) x = 0;
      d.text(x, y + (int)i * fh, lines[i].c_str());
    }
    d.flush();
    phase_ = RETURN; retStart_ = millis();
  }

  WiFiClient client_;
  String host_; int port_ = 4444;
  Phase phase_ = JOIN;
  bool portalUp_ = false;
  uint32_t t0_ = 0, lastTry_ = 0, retStart_ = 0;
};

}  // namespace evil
