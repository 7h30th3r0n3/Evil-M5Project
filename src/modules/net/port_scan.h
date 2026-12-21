#pragma once
// Scan IP Ports - faithful port of V1 scanIpPort()/scanPorts(). Requires a live
// STA connection (use "Connect to network" first). Prompts for a target IP
// (ctx.key entry, empty by default like V1 getUserInput), then TCP-connects the
// exact V1 port set and prints the open ones comma-separated ("*" for closed),
// ending on "Finished!". V1 shows a centered "Return to menu" screen (1500 ms)
// on every exit path, then auto-returns to the menu.
#include <Arduino.h>
#include <WiFi.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/board.h"   // board().input: text mode so an IP can contain '.'
#include "../../core/theme.h"   // menuTextUnFocusedColor parity for centered screens
#include "../../core/kernel.h"  // kernelLaunchArg(): V1 afterScanOptions -> scanPorts(host)
#include "../../core/layout.h"

namespace evil {

class PortScanModule : public Module {
 public:
  const char* name() const override { return "Scan IP Ports"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    if (WiFi.localIP().toString() == "0.0.0.0") {
      st_ = NOCONN; drawCentered(ctx, "Not connected..."); return true;
    }
    // V1 afterScanOptions -> scanPorts(host): when launched with a target host
    // (Scan Hosts action menu), scan it directly instead of prompting for an IP.
    const char* larg = kernelLaunchArg();
    if (larg && larg[0]) {
      ip_ = larg;
      IPAddress ip;
      if (ip.fromString(ip_)) { runScan(ctx, ip); return true; }   // -> st_ = RESULT
    }
    ip_ = "";                 // V1 getUserInput() starts empty (type full IP)
    st_ = ENTER_IP; draw(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    board().input->setTextMode(st_ == ENTER_IP);   // '.' comes through as a char
    if (st_ == NOCONN) {               // V1 waitAndReturnToMenu auto-returns
      delay(1500); return Tick::DONE;
    }
    if (st_ == RESULT) {               // scrollable results; ENTER exits (V1)
      int rows = ctx.display.height() / lay::px(ctx.display, 12);
      if (ctx.nav == Nav::SELECT) { returnToMenu(ctx); return Tick::DONE; }
      if (ctx.nav == Nav::UP && top_ > 0) { top_--; drawResult(ctx); }
      if (ctx.nav == Nav::DOWN) {
        if (top_ + rows < (int)lines_.size()) { top_++; drawResult(ctx); }
        else { top_ = 0; drawResult(ctx); }   // StickS3 (no UP): DOWN past the bottom wraps to top
      }
      return Tick::CONTINUE;
    }
    // ENTER_IP
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::SELECT) {
      IPAddress ip;
      if (ip.fromString(ip_)) {
        runScan(ctx, ip);              // -> st_ = RESULT
      } else {
        Display& d = ctx.display;      // V1: "Invalid IP Address" then exit to menu
        d.clear(color::Black);
        d.setText(color::White, color::Black, lay::title(d));
        d.text(lay::px(d, 5), lay::px(d, 10), "Invalid IP Address");
        d.flush(); delay(1000);
        returnToMenu(ctx);
        return Tick::DONE;
      }
      return Tick::CONTINUE;
    }
    if (ctx.key == '\b') { if (ip_.length()) ip_.remove(ip_.length() - 1); draw(ctx); }
    else if (ctx.key >= ' ' && ctx.key < 127) { ip_ += ctx.key; draw(ctx); }  // V1: any char
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; board().input->setTextMode(false); radio().release(); }

 private:
  enum St { NOCONN, ENTER_IP, RESULT };

  static const char* svc(int p) {
    switch (p) { case 20: return "FTP-D"; case 21: return "FTP"; case 22: return "SSH";
      case 23: return "Telnet"; case 25: return "SMTP"; case 80: return "HTTP";
      case 137: case 139: return "NetBIOS"; case 443: return "HTTPS"; case 445: return "SMB";
      case 3306: return "MySQL"; case 3389: return "RDP"; case 8080: return "HTTP-Alt";
      case 8443: return "HTTPS-Alt"; case 9090: return "HTTP-Adm"; default: return ""; }
  }
  static bool isPlainHttp(int p) { return p == 80 || p == 8080 || p == 9090; }
  static bool isTls(int p)       { return p == 443 || p == 8443; }

  // Read a short service banner from an open port. Plaintext HTTP ports get a
  // HEAD probe to elicit the Server line; SSH/FTP/SMTP/POP3/Telnet volunteer a
  // banner on connect; TLS ports are skipped (handshake bytes aren't printable).
  String grabBanner(IPAddress host, int port) {
    if (isTls(port)) return "";
    WiFiClient c;
    if (!c.connect(host, port, 250)) return "";
    if (isPlainHttp(port)) c.print("HEAD / HTTP/1.0\r\n\r\n");
    String b; uint32_t t0 = millis();
    while (millis() - t0 < 350 && (int)b.length() < 48) {
      while (c.available() && (int)b.length() < 48) {
        char ch = c.read();
        if (ch == '\r' || ch == '\n') { if (b.length()) { t0 = 0; break; } }
        else if (ch >= ' ' && ch < 127) b += ch;
      }
      if (t0 == 0) break;
      if (!c.connected() && !c.available()) break;
      delay(5);
    }
    c.stop();
    b.trim();
    return b;
  }

  void runScan(Context& ctx, IPAddress host) {
    Display& d = ctx.display;
    static const int ports[] = {20,21,22,23,25,80,137,139,443,445,3306,3389,8080,8443,9090};
    const int n = sizeof(ports) / sizeof(ports[0]);
    lines_.clear(); top_ = 0;
    // Fast pass: explicit short connect timeout so filtered ports don't stall the
    // whole scan (default WiFiClient timeout hangs for seconds per firewalled port).
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 20), ("Host: " + host.toString()).c_str());
    d.text(lay::px(d, 5), lay::px(d, 34), "Ports Open: ");
    int lh = d.fontHeight();
    int x = 0, y = lay::px(d, 58);
    std::vector<int> open;
    WiFiClient client;
    for (int i = 0; i < n; ++i) {
      char cell[12];
      if (client.connect(host, ports[i], 250)) {   // 250 ms LAN timeout
        snprintf(cell, sizeof(cell), "%d, ", ports[i]);
        Serial.println("Port " + String(ports[i]) + " Open");
        open.push_back(ports[i]);
        client.stop();
      } else {
        snprintf(cell, sizeof(cell), "*, ");
      }
      int w = d.textWidth(cell);
      if (x + w > d.width()) { x = 0; y += lh; }
      d.text(x, y, cell); x += w; d.flush();
    }
    // Banner-grab pass over the open ports; build the scrollable detail view.
    lines_.push_back("Host: " + host.toString());
    lines_.push_back(String((int)open.size()) + " open port(s)");
    lines_.push_back("------------------------");
    for (size_t i = 0; i < open.size(); ++i) {
      int p = open[i];
      d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
      d.text(lay::px(d, 5), d.height()/2, ("Banner " + String((int)i + 1) + "/" + String((int)open.size())).c_str());
      d.flush();
      String name = svc(p);
      String head = String(p) + (name.length() ? (" " + name) : "");
      String ban = grabBanner(host, p);
      lines_.push_back(head);
      if (ban.length()) lines_.push_back("  " + ban);
    }
    lines_.push_back("------------------------");
    lines_.push_back("Finished! (ENT=back)");
    st_ = RESULT; drawResult(ctx);
  }

  void drawResult(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    const int lh = lay::px(d, 12);
    int rows = d.height() / lh;
    for (int i = 0; i < rows && (top_ + i) < (int)lines_.size(); ++i)
      d.text(lay::px(d, 5), i * lh, lines_[top_ + i].c_str());
    d.flush();
  }

  void draw(Context& ctx) {            // ENTER_IP screen (V1 scanIpPort + getUserInput)
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 10), "Enter IP Address:");
    d.text(lay::px(d, 5), lay::px(d, 30), ip_.c_str());        // echo, no cursor glyph
    d.text(lay::px(d, 5), d.height() - lay::px(d, 20), ("Current IP:" + WiFi.localIP().toString()).c_str());
    d.flush();
  }

  // V1 waitAndReturnToMenu(): centered, size 1.5, menuTextUnFocusedColor.
  void drawCentered(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int tw = d.textWidth(msg);
    int x = (d.width() - tw) / 2;        if (x < 0) x = 0;
    int y = (d.height() - d.fontHeight()) / 2; if (y < 0) y = 0;
    d.text(x, y, msg);
    d.flush();
  }

  void returnToMenu(Context& ctx) {    // V1 waitAndReturnToMenu("Return to menu")
    drawCentered(ctx, "Return to menu");
    delay(1500);
  }

  St st_ = ENTER_IP;
  String ip_;
  std::vector<String> lines_;   // scrollable result/banner lines
  int top_ = 0;
};

}  // namespace evil
