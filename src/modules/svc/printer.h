#pragma once
// Printer suite - faithful port of V1 detectPrinter() / printFile() /
// checkPrinterStatus() (3 separate menu items, 3 module classes here).
//   Detect: prompt for a /24 base IP (or "ok" = our own), scan for open :9100
//   Print : spool /evil/Printer/File-To-Print.txt to each printer on :9100
//   Status: SNMPv1 GET on :161 for device / status / uptime, scrollable list
// Device-agnostic: Display/Nav/key/Storage + plain WiFiClient/WiFiUDP. The
// module acquires WIFI (STA already joined by the user via the config) only to
// talk to the LAN; IR/BLE are untouched.
#include <Arduino.h>
#include <vector>
#include <WiFi.h>
#include <WiFiUdp.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // board().input, for the Cardputer text-entry mode
#include "../../core/layout.h"  // responsive lay:: helpers (byte-identical on the Cardputer)

// --- shared narrow-panel text clamp (defined once per TU) --------------------------
// On >=240px panels returns the string unchanged (byte-identical on Cardputer/Core2/...);
// only on a narrower panel (AWOK Mini 128) is it truncated to fit [x .. width-margin].
#ifndef EVIL_UI_FIT_HELPERS
#define EVIL_UI_FIT_HELPERS
namespace evil { namespace uifit {
inline String clampX(Display& d, String s, int x, int margin = 2) {
  if (d.width() >= 240) return s;
  int avail = d.width() - x - margin;
  while (s.length() && d.textWidth(s.c_str()) > avail) s.remove(s.length() - 1);
  return s;
}
}}  // namespace evil::uifit
#endif

namespace evil {
namespace svcprint {

// Shared across the three printer modules in this TU (the V1 detectedPrinters).
inline std::vector<uint32_t>& detected() { static std::vector<uint32_t> v; return v; }

inline bool staUp() { return WiFi.localIP() != IPAddress(0,0,0,0); }

// Faithful port of V1 waitAndReturnToMenu(): word-wrap the message (charWidth 10
// -> ~24 cols on a 240px screen), center it both horizontally and vertically at
// size 1.5 in the menu's unfocused (White) colour. Draws one frame; the caller's
// timed MsgSeq holds it (V1 auto-returns after 1500ms, no keypress).
inline void drawWrapped(Context& ctx, const String& message) {
  Display& d = ctx.display;
  const int screenW = d.width(), screenH = d.height();
  const int charWidth = lay::px(d, 10), maxCols = screenW / charWidth;
  d.clear(color::Black);
  d.setText(color::White, color::Black, lay::title(d));
  std::vector<String> lines; String cur = "";
  for (int i = 0; i < (int)message.length(); i++) {
    char ch = message.charAt(i);
    if (ch == ' ' && (int)cur.length() >= maxCols) { lines.push_back(cur); cur = ""; }
    cur += ch;
    if ((int)cur.length() >= maxCols) {
      int ls = cur.lastIndexOf(' ');
      if (ls != -1) { lines.push_back(cur.substring(0, ls)); cur = cur.substring(ls + 1); }
      else { lines.push_back(cur); cur = ""; }
    }
  }
  if (cur.length() > 0) lines.push_back(cur);
  int totalH = (int)lines.size() * lay::px(d, 12);
  int startY = (screenH - totalH) / 2;
  for (int i = 0; i < (int)lines.size(); i++) {
    int lw = (int)lines[i].length() * charWidth;
    int sx = (screenW - lw) / 2;
    d.text(sx, startY + i * lay::px(d, 12), lines[i].c_str());
  }
  d.flush();
}

// A timed, non-blocking message screen that mirrors V1's "draw a message, hold,
// (optionally draw a second 'return to menu' message, hold), then drop back to
// the menu" idiom. start() draws phase a; tick() advances through the holds and
// returns true once the sequence is finished (caller returns Tick::DONE). No
// keypress: V1 waitAndReturnToMenu() auto-returns after a fixed delay.
struct MsgSeq {
  String a, b; uint32_t aMs = 0, bMs = 0, t0 = 0; int phase = 0;
  void start(Context& ctx, const String& a_, uint32_t aMs_,
             const String& b_ = String(), uint32_t bMs_ = 0) {
    a = a_; b = b_; aMs = aMs_; bMs = bMs_; phase = 0; t0 = millis();
    drawWrapped(ctx, a);
  }
  bool tick(Context& ctx) {
    uint32_t now = millis();
    if (phase == 0) {
      if (now - t0 >= aMs) { if (b.length()) { phase = 1; t0 = now; drawWrapped(ctx, b); return false; } return true; }
      return false;
    }
    return (now - t0 >= bMs);
  }
};

// Inline text entry (V1 getUserInput) via ctx.key. reset() also puts the board
// input into text mode so the Cardputer arrow-cluster punctuation ('.' etc) is
// delivered as characters (needed to type the dots in a base IP) instead of nav;
// endEdit() restores nav. Returns done on SELECT; empty + BACK aborts.
struct TextEntry {
  String buf;
  bool   done = false;
  bool   abort = false;
  void reset() { buf = ""; done = abort = false; if (board().input) board().input->setTextMode(true); }
  void endEdit() { if (board().input) board().input->setTextMode(false); }
  void draw(Context& ctx, const char* prompt) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 5), prompt);
    d.setText(color::Green, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 50), (buf + "_").c_str());
    d.flush();
  }
  // feed one frame; returns true when a redraw is needed
  bool feed(Context& ctx) {
    if (ctx.nav == Nav::SELECT) { done = true; return false; }
    if (ctx.nav == Nav::BACK)   { if (buf.length()) { buf.remove(buf.length()-1); return true; } abort = true; return false; }
    char c = ctx.key;
    if (c == '\b') { if (buf.length()) buf.remove(buf.length()-1); return true; }
    if (c >= ' ' && c < 127) { if (buf.length() < 40) buf += c; return true; }
    return false;
  }
};

}  // namespace svcprint

// ----------------------------- Detect Printer ------------------------------
class PrinterDetectModule : public Module {
 public:
  const char* name() const override { return "Detect Printer"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    if (!svcprint::staUp()) { msg_.start(ctx, "Not connected to a network.", 1500); st_ = MSG; return true; }
    // V1 getNetworkBase(): ALWAYS prompt the user for the /24 base to scan.
    entry_.reset(); st_ = PROMPT; entry_.draw(ctx, promptStr(ctx));
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace svcprint;
    switch (st_) {
      case PROMPT: {
        if (entry_.feed(ctx)) { entry_.draw(ctx, promptStr(ctx)); break; }
        if (entry_.abort) { entry_.endEdit(); return Tick::DONE; }
        if (entry_.done) {
          entry_.done = false;
          String in = entry_.buf; in.trim();
          if (in == "ok") { IPAddress ip = WiFi.localIP(); char t[16]; sprintf(t, "%d.%d.%d", ip[0], ip[1], ip[2]); base_ = t; startScan(ctx); }
          else if (parseBaseIP(in, base_)) { startScan(ctx); }
          else { retryT0_ = millis(); st_ = RETRY; drawRetry(ctx); }
        }
        break;
      }
      case RETRY:
        if (millis() - retryT0_ >= 2000) { entry_.reset(); st_ = PROMPT; entry_.draw(ctx, promptStr(ctx)); }
        break;
      case SCAN: {
        // Scan a few IPs per frame to keep the Kernel responsive; V1's whole-
        // subnet blocking loop (no mid-scan cancel) is otherwise reproduced.
        for (int k = 0; k < 6 && next_ <= 254; ++k, ++next_) {
          IPAddress ip; sscanf(base_.c_str(), "%hhu.%hhu.%hhu", &ip[0], &ip[1], &ip[2]); ip[3] = next_;
          if (isPrinter(ip, 100)) detected().push_back((uint32_t)ip);
        }
        drawScan(ctx);
        if (next_ > 254) { resultT0_ = millis(); st_ = RESULT; drawResult(ctx); }
        break;
      }
      case RESULT:
        if (millis() - resultT0_ >= 2000) { msg_.start(ctx, "return to menu", 1500); st_ = MSG; }
        break;
      case MSG:
        if (msg_.tick(ctx)) return Tick::DONE;
        break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; entry_.endEdit(); radio().release(); }

 private:
  enum St { PROMPT, RETRY, SCAN, RESULT, MSG };
  St st_ = PROMPT;
  svcprint::TextEntry entry_;
  svcprint::MsgSeq msg_;
  String base_;
  int next_ = 1;
  uint32_t retryT0_ = 0, resultT0_ = 0;

  // The full V1 prompt ("Enter base IP (192.168.1):", 26 chars) runs off a 128px panel;
  // use a shorter form there. >=240px keeps the exact V1 string.
  static const char* promptStr(Context& ctx) {
    return ctx.display.width() < 240 ? "Base IP (192.168.1):" : "Enter base IP (192.168.1):";
  }
  // Accept a /24 base "A.B.C" OR a full host IP "A.B.C.D" (the 4th octet is ignored;
  // the sweep always covers .1-.254). Each octet must be 0-255. On success base3 is
  // normalized to the first three octets "A.B.C" for the scan and display.
  static bool parseBaseIP(const String& s, String& base3) {
    int oct[4] = {0, 0, 0, 0}, n = 0, cur = 0; bool any = false;
    for (int i = 0; i <= (int)s.length(); i++) {
      char c = (i < (int)s.length()) ? s.charAt(i) : '.';
      if (c >= '0' && c <= '9') { cur = cur * 10 + (c - '0'); if (cur > 255) return false; any = true; }
      else if (c == '.') { if (!any || n >= 4) return false; oct[n++] = cur; cur = 0; any = false; }
      else return false;
    }
    if (n != 3 && n != 4) return false;
    char t[16]; snprintf(t, sizeof t, "%d.%d.%d", oct[0], oct[1], oct[2]); base3 = t;
    return true;
  }
  static bool isPrinter(IPAddress ip, uint32_t to) { WiFiClient c; c.setTimeout(to); bool ok = c.connect(ip, 9100, to); c.stop(); return ok; }

  void startScan(Context& ctx) {
    entry_.endEdit();
    svcprint::detected().clear(); next_ = 1; st_ = SCAN;
    drawScan(ctx);
  }

  // V1: "Scanning for printers..." at (5,20), progress "Scanned %d/254 IPs..."
  // at (5,40) in default white, refreshed only every 10th IP, no found-count.
  void drawScan(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 20), "Scanning for printers...");
    int done = next_ - 1; int mult = (done / 10) * 10;
    if (mult >= 10) { char l[32]; snprintf(l, sizeof l, "Scanned %d/254 IPs...", mult); d.text(lay::px(d, 5), lay::px(d, 40), l); }
    d.flush();
  }

  // V1 final screen: either two lines "No printers detected." / "Returning to
  // menu...", or "Printers found:" + every IP via println (white, auto-advance,
  // no clamp). Shown for 2s, then waitAndReturnToMenu("return to menu").
  void drawResult(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    int pitch = d.fontHeight();
    auto& v = svcprint::detected();
    if (v.empty()) {
      int y = lay::px(d, 20); d.text(lay::px(d, 5), y, uifit::clampX(d, "No printers detected.", lay::px(d, 5)).c_str()); y += pitch; d.text(lay::px(d, 5), y, "Returning to menu...");
    } else {
      int y = lay::px(d, 20); d.text(lay::px(d, 5), y, "Printers found:"); y += pitch;
      for (auto u : v) { IPAddress ip(u); d.text(lay::px(d, 5), y, ip.toString().c_str()); y += pitch; }
    }
    d.flush();
  }

  void drawRetry(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 5), promptStr(ctx));
    d.setText(color::Green, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 50), (entry_.buf + "_").c_str());
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 80), "Invalid format! Retry.");
    d.flush();
  }
};

// ------------------------------- File Print --------------------------------
class PrinterPrintModule : public Module {
 public:
  const char* name() const override { return "File Print"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    if (!svcprint::staUp()) { msg_.start(ctx, "Not connected to a network.", 1500); st_ = MSG; return true; }
    // V1 order: check the file to print FIRST, then the printer list.
    if (!storage().exists("/evil/Printer/File-To-Print.txt")) {
      msg_.start(ctx, "File not found: /evil/Printer/File-To-Print.txt", 1500); st_ = MSG; return true;
    }
    ips_.clear();
    storage().forEachLine("/evil/Printer/PrinterIp.txt", [&](const String& l) {
      IPAddress ip; String t = l; t.trim(); if (t.length() && ip.fromString(t)) ips_.push_back((uint32_t)ip); return true;
    });
    if (ips_.empty()) ips_ = svcprint::detected();
    if (ips_.empty()) {
      msg_.start(ctx, "No printers detected or configured. Returning to menu...", 2000, "return to menu", 1500);
      st_ = MSG; return true;
    }
    st_ = CONFIRM; drawConfirm(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    switch (st_) {
      case CONFIRM:
        // V1 confirmPopup: physical 'y' confirms, 'n' cancels. No nav, no toggle.
        if (ctx.key == 'y' || ctx.nav == Nav::SELECT) { st_ = SEND; idx_ = 0; }   // SELECT=yes (nav floor)
        else if (ctx.key == 'n' || ctx.nav == Nav::BACK) { msg_.start(ctx, "Operation cancelled by user.", 2000, "return to menu", 1500); st_ = MSG; }   // BACK=no
        break;
      case SEND: {
        if (idx_ < ips_.size()) { sendOne(ctx, (IPAddress)ips_[idx_]); idx_++; }
        else { msg_.start(ctx, "Print job completed on all printers!", 2000, "return to menu", 1500); st_ = MSG; }
        break;
      }
      case MSG: if (msg_.tick(ctx)) return Tick::DONE; break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; radio().release(); }

 private:
  enum St { CONFIRM, SEND, MSG };
  St st_ = CONFIRM; size_t idx_ = 0;
  std::vector<uint32_t> ips_;
  svcprint::MsgSeq msg_;

  // V1: connect FIRST; on failure `continue` BEFORE drawing anything, so only
  // reachable printers ever show "Printing to:" + IP (+ a 200ms hold).
  void sendOne(Context& ctx, IPAddress ip) {
    WiFiClient c; if (!c.connect(ip, 9100, 1500)) return;
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 20), "Printing to:");
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 20) + d.fontHeight(), ip.toString().c_str());
    d.flush();
    delay(200);
    fs::File f = storage().open("/evil/Printer/File-To-Print.txt", "r", false);
    if (f) { while (f.available()) { String ln = f.readStringUntil('\n'); c.println(ln); } f.close(); }
    c.stop();
  }
  // V1 confirmPopup: message centered at (startX, H/2) in White, "Y" green at
  // (60,110), "N" red at (W-60,110). NO selection rectangle.
  void drawConfirm(Context& ctx) {
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    d.clear(color::Black);
    char m[32]; snprintf(m, sizeof m, "Attack %u printers?", (unsigned)ips_.size());
    d.setText(color::White, color::Black, lay::title(d));
    // 128px: the V1 strlen*9 center estimate can push startX negative on a narrow
    // panel; measure the real text width and clamp >=0 there. >=240px keeps V1 exactly.
    int sx; if (d.width() < 240) { int mw = d.textWidth(m); sx = (W - mw) / 2; if (sx < 0) sx = 0; }
    else sx = (W - (int)strlen(m) * lay::px(d, 9)) / 2;
    d.text(sx, H / 2, m);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 60), d.height() - lay::px(d, 25), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(W - lay::px(d, 60), d.height() - lay::px(d, 25), "N");
    d.flush();
  }
};

// ---------------------------- Printer Status (SNMP) ------------------------
class PrinterStatusModule : public Module {
 public:
  const char* name() const override { return "Check printer status"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 14; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    if (!svcprint::staUp()) { msg_.start(ctx, "Not connected...", 1500); st_ = MSG; return true; }
    std::vector<uint32_t> ips;
    storage().forEachLine("/evil/Printer/PrinterIp.txt", [&](const String& l){ IPAddress ip; String t=l; t.trim(); if (t.length()&&ip.fromString(t)) ips.push_back((uint32_t)ip); return true; });
    if (ips.empty()) ips = svcprint::detected();
    lines_.clear();
    // 128px fit: derive the rule width from the screen (fit keeps the V1 23-dash
    // line byte-identical on any >=240px panel, shrinks it only on the AWOK Mini).
    int sepN = lay::fit(23, ctx.display.width() / 6); String sep; for (int i = 0; i < sepN; i++) sep += '-';
    const char* devOid = "1.3.6.1.2.1.25.3.2.1.3.1";
    const char* stOid  = "1.3.6.1.2.1.25.3.2.1.5.1";
    const char* upOid  = "1.3.6.1.2.1.1.3.0";
    for (auto u : ips) {
      IPAddress ip(u);
      lines_.push_back(sep);
      lines_.push_back(ip.toString());
      lines_.push_back(sep);
      // V1: on a failed fetch push the LABELLED "<field>: Error" line.
      String dev; if (snmpGet(ip, devOid, dev)) lines_.push_back(dev); else lines_.push_back("Device: Error");
      String s;   if (snmpGet(ip, stOid,  s))   lines_.push_back(statusText(s)); else lines_.push_back("Status: Error");
      String up;  if (snmpGet(ip, upOid,  up))  lines_.push_back(uptimeText(up)); else lines_.push_back("Uptime: Error");
    }
    lines_.push_back(sep);
    lines_.push_back("Scan Terminated.");
    lines_.push_back(sep);
    top_ = 0; st_ = VIEW; draw(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (st_ == MSG) { if (msg_.tick(ctx)) return Tick::DONE; return Tick::CONTINUE; }
    // V1 handleScrolling: ';' up / '.' down (= Nav::UP/DOWN); exit ONLY on ENTER.
    if (ctx.nav == Nav::SELECT) { msg_.start(ctx, "return to menu", 1500); st_ = MSG; return Tick::CONTINUE; }
    int rows = ctx.display.height() / lay::px(ctx.display, 12);
    if (ctx.nav == Nav::UP && top_ > 0) { top_--; draw(ctx); }
    if (ctx.nav == Nav::DOWN) { int maxTop = (int)lines_.size() - rows; if (maxTop < 0) maxTop = 0;
      if (top_ < maxTop) { top_++; draw(ctx); }
      else { top_ = 0; draw(ctx); } }   // StickS3 (no UP): DOWN past the bottom wraps to top
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; radio().release(); }

 private:
  enum St { VIEW, MSG };
  St st_ = VIEW; int top_ = 0;
  std::vector<String> lines_;
  svcprint::MsgSeq msg_;

  static String statusText(const String& s) {
    if (s=="1") return "Unknown"; if (s=="2") return "Running"; if (s=="3") return "Warning";
    if (s=="4") return "Testing"; if (s=="5") return "Down"; return "Other";
  }
  // V1: a TimeTicks value comes back as "<n> (raw ticks)"; convert to
  // "%ud %02u:%02u:%02u" (ticks/100 = seconds).
  static String uptimeText(const String& up) {
    if (up.endsWith("(raw ticks)")) {
      int sp = up.indexOf(' ');
      if (sp > 0) {
        uint32_t ticks = (uint32_t)up.substring(0, sp).toInt();
        uint32_t tot = ticks / 100;
        uint32_t days = tot / 86400, hours = (tot % 86400) / 3600, minutes = (tot % 3600) / 60, seconds = tot % 60;
        char buff[64]; snprintf(buff, sizeof buff, "%ud %02u:%02u:%02u", days, hours, minutes, seconds);
        return String(buff);
      }
    }
    return up;
  }
  // Minimal SNMPv1 GET (community "public") for a single OID -> value string.
  static int encodeOID(const char* oid, uint8_t* out, size_t cap) {
    int parts[32], n = 0; char tmp[80]; strncpy(tmp, oid, sizeof tmp - 1); tmp[sizeof tmp - 1] = 0;
    for (char* t = strtok(tmp, "."); t && n < 32; t = strtok(nullptr, ".")) parts[n++] = atoi(t);
    if (n < 2) return -1; int p = 0; out[p++] = (uint8_t)(parts[0]*40 + parts[1]);
    for (int i = 2; i < n; i++) { int v = parts[i]; if (v < 128) { if (p >= (int)cap) return -1; out[p++] = (uint8_t)v; } else { uint8_t st[5]; int si=0; st[si++]=v&0x7F; v>>=7; while (v){ st[si++]=(v&0x7F)|0x80; v>>=7; } while (si--) { if (p>=(int)cap) return -1; out[p++]=st[si]; } } }
    return p;
  }
  bool snmpGet(IPAddress ip, const char* oid, String& outVal) {
    uint8_t oidb[48]; int ol = encodeOID(oid, oidb, sizeof oidb); if (ol < 0) return false;
    uint8_t pkt[128]; int p = 0;
    // varbind: SEQ { OID, NULL }
    uint8_t vb[64]; int v = 0; vb[v++]=0x06; vb[v++]=(uint8_t)ol; memcpy(vb+v, oidb, ol); v+=ol; vb[v++]=0x05; vb[v++]=0x00;
    uint8_t vbl[66]; int vl=0; vbl[vl++]=0x30; vbl[vl++]=(uint8_t)v; memcpy(vbl+vl, vb, v); vl+=v;
    uint8_t vblist[68]; int vll=0; vblist[vll++]=0x30; vblist[vll++]=(uint8_t)vl; memcpy(vblist+vll, vbl, vl); vll+=vl;
    // PDU GetRequest 0xA0 { reqid=1, err=0, erridx=0, vblist }
    uint8_t pdu[80]; int pd=0; pdu[pd++]=0x02;pdu[pd++]=0x01;pdu[pd++]=0x01; pdu[pd++]=0x02;pdu[pd++]=0x01;pdu[pd++]=0x00; pdu[pd++]=0x02;pdu[pd++]=0x01;pdu[pd++]=0x00; memcpy(pdu+pd, vblist, vll); pd+=vll;
    // message SEQ { ver=0, community "public", pdu(0xA0) }
    const char* com = "public"; int cl = 6;
    p = 0; uint8_t body[110]; int b=0;
    body[b++]=0x02;body[b++]=0x01;body[b++]=0x00;                 // version 0
    body[b++]=0x04;body[b++]=(uint8_t)cl; memcpy(body+b, com, cl); b+=cl;  // community
    body[b++]=0xA0;body[b++]=(uint8_t)pd; memcpy(body+b, pdu, pd); b+=pd;  // pdu
    pkt[p++]=0x30; pkt[p++]=(uint8_t)b; memcpy(pkt+p, body, b); p+=b;
    WiFiUDP udp; if (!udp.begin(0)) return false;
    udp.beginPacket(ip, 161); udp.write(pkt, p); udp.endPacket();
    uint32_t t0 = millis(); int sz = 0;
    while (millis() - t0 < 1000) { sz = udp.parsePacket(); if (sz > 0) break; delay(5); }
    if (sz <= 0) { udp.stop(); return false; }
    uint8_t rx[256]; int n = udp.read(rx, sizeof rx); udp.stop(); if (n <= 0) return false;
    return parseVal(rx, n, outVal);
  }
  // Walk the response to the varbind value (OCTET STRING / INTEGER / TimeTicks).
  static bool parseVal(const uint8_t* b, int n, String& out) {
    int i = 0; auto len = [&](void)->int { if (i >= n) return 0; int first = b[i++]; if (!(first & 0x80)) return first; int c = first & 0x7F; if (c > 4) c = 4; uint32_t l = 0; while (c-- && i < n) l = (l << 8) | b[i++]; uint32_t rem = (uint32_t)(n - i); if (l > rem) l = rem; return (int)l; };
    if (i>=n||b[i++]!=0x30) return false; len();
    if (i>=n||b[i++]!=0x02) return false; i += len();            // version
    if (i>=n||b[i++]!=0x04) return false; i += len();            // community
    if (i>=n||b[i++]!=0xA2) return false; len();                 // GetResponse
    if (i>=n||b[i++]!=0x02) return false; i += len();            // reqid
    if (i>=n||b[i++]!=0x02) return false; i += len();            // err
    if (i>=n||b[i++]!=0x02) return false; i += len();            // erridx
    if (i>=n||b[i++]!=0x30) return false; len();                 // vblist
    if (i>=n||b[i++]!=0x30) return false; len();                 // vb
    if (i>=n||b[i++]!=0x06) return false; i += len();            // oid
    if (i>=n) return false; uint8_t tag = b[i++]; int vl = len();
    if (i + vl > n) vl = n - i;
    if (tag == 0x04) { char t[128]; int m = vl < 127 ? vl : 127; memcpy(t, b+i, m); t[m]=0; out = t; return true; }
    if (tag == 0x02 || tag == 0x43) { long v = 0; for (int k=0;k<vl;k++) v = (v<<8)|b[i+k]; out = String(v) + (tag==0x43?" (raw ticks)":""); return true; }
    out = "[Unhandled data type]"; return true;
  }

  // V1 displayResults: clear, cursor(5,5), println each line; lineHeight 12 and
  // maxLines = height/12 (~11 lines on a 135px screen), inherited size/colour.
  void draw(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    int rows = d.height() / lay::px(d, 12);
    for (int r = 0; r < rows && top_ + r < (int)lines_.size(); ++r) d.text(lay::px(d, 5), lay::px(d, 5) + r * lay::px(d, 12), uifit::clampX(d, lines_[top_ + r], lay::px(d, 5)).c_str());
    d.flush();
  }
};

}  // namespace evil
