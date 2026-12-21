#pragma once
// SSH Shell - port of V1 sshConnect/sshConnectTask/sshTask (ino:14846-15200).
// Faithful flow: require an existing STA link (V1 only CHECKS localIP, it never
// connects WiFi itself -> "Not connected..." if offline) -> (use stored details?
// y/n popup) -> enter User@Host:Port -> enter Password (shown in plaintext, as V1)
// -> connect -> line-buffered terminal with a "> " prompt and local echo, sending
// the whole command on Enter (as V1 sshTask). Remote output is shown ANSI-stripped.
// The real session runs on libssh (LibSSH-ESP32), confined to ssh_backend.cpp so
// its POSIX headers never clash with M5GFX here; this module only drives the UI
// and shuttles bytes through the backend rings. Device-agnostic UI
// (ctx.display/nav/key/storage). Creds are RESTORED from the V1 keys ssh_user /
// ssh_host / ssh_port / ssh_password but, like V1, never written back here.
#include <Arduino.h>
#include <WiFi.h>
#include <string.h>
#include "ssh_backend.h"
#include "../../core/module.h"
#include "../../core/kernel.h"  // kernelLaunchArg(): V1 afterScanOptions launches SSH on a picked host
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"   // theme().menuTextUnfoc: V1 confirmPopup message color
#include "../../core/board.h"   // board().input: text mode so host/IP and shell commands can contain '.' '/'
#include "../../core/layout.h"

namespace evil {

class SshShellModule : public Module {
 public:
  const char* name() const override { return "SSH Shell"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 60; }  // ~40K task stack + libssh/mbedTLS

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    // V1 sshConnect never connects WiFi; it only checks an existing STA link and
    // aborts with "Not connected..." when offline (the separate "Connect to
    // network" item is responsible for the link). Mirror that exactly.
    user_ = storage().cfgStr("ssh_user", "");
    host_ = storage().cfgStr("ssh_host", "");
    pass_ = storage().cfgStr("ssh_password", "");
    port_ = storage().cfgStr("ssh_port", "22");
    if (WiFi.localIP().toString() == "0.0.0.0") { st_ = MSG; msg_ = "Not connected..."; draw(ctx); return true; }
    // V1 afterScanOptions -> sshConnect(host): when launched with a target host it
    // sets ssh_host, clears the password, and prompts for the user (then password)
    // instead of asking for the host. Mirror that: the launch arg wins over both the
    // combined User@Host:Port prompt and the "use stored details?" popup.
    const char* larg = kernelLaunchArg();
    if (larg && larg[0]) { host_ = larg; pass_ = ""; launched_ = true; st_ = ENTER_HP; input_ = ""; }
    else if (user_.length() && host_.length() && pass_.length()) st_ = ASK_STORED;
    else { st_ = ENTER_HP; input_ = ""; }
    draw(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    // Text mode while typing User@Host:Port, the password, or shell commands in
    // the terminal (all need '.' '/'); the ASK_STORED popup reads the 'y'/'n' keys.
    board().input->setTextMode(st_ == ENTER_HP || st_ == ENTER_PORT || st_ == ENTER_PW || st_ == SHELL);
    switch (st_) {
      case MSG: if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE; break;
      case ASK_STORED:
        // V1 confirmPopup: driven by the 'y'/'n' keys only (no highlight, no nav).
        if (ctx.nav == Nav::BACK) return Tick::DONE;
        else if (ctx.key == 'y' || ctx.nav == Nav::SELECT) startSession(ctx);   // SELECT=yes (nav floor)
        else if (ctx.key == 'n') { user_ = host_ = pass_ = ""; st_ = ENTER_HP; input_ = ""; draw(ctx); }
        break;
      case ENTER_HP: case ENTER_PORT: case ENTER_PW:
        if (ctx.nav == Nav::BACK) return Tick::DONE;
        if (ctx.key == '\b') { if (input_.length()) { input_.remove(input_.length() - 1); draw(ctx); } }
        else if (ctx.key && ctx.key >= ' ') { input_ += ctx.key; draw(ctx); }
        else if (ctx.nav == Nav::SELECT) {
          // V1 restores these keys at boot but never writes them back during
          // sshConnect: entered creds live only in RAM for the session.
          if (st_ == ENTER_HP) {
            // V1 host branch (launched from afterScanOptions) prompts User THEN Port (ino:14942-14950),
            // the host already being the picked target; the normal branch parses the combined line.
            if (launched_) { user_ = input_; st_ = ENTER_PORT; input_ = port_; draw(ctx); }  // prompt the port next
            else { parseUserHostPort(input_); st_ = ENTER_PW; input_ = ""; draw(ctx); }
          } else if (st_ == ENTER_PORT) {
            if (input_.length()) port_ = input_;   // V1 "Enter SSH Port:" (default stays if blank)
            st_ = ENTER_PW; input_ = ""; draw(ctx);
          } else {
            pass_ = input_;
            if (!user_.length() || !host_.length() || !pass_.length()) { st_ = MSG; msg_ = "Invalid input."; draw(ctx); }
            else startSession(ctx);
          }
        }
        break;
      case SHELL: {
        // V1 sshTask is line-buffered with local echo: a "> " prompt, typed chars
        // echoed and accumulated locally, and the whole command sent (cmd + "\r")
        // on Enter. '`' (Nav::BACK) closes the session; DEL edits the local line.
        if (ctx.nav == Nav::BACK) return Tick::DONE;
        bool dirty = false;
        // V1 sshTask: CTRL+C sends a raw 0x03 (ssh_channel_write "\x03"), TAB sends a
        // '\t' to request remote completion. Neither echoes locally; the remote reply
        // comes back through the popOut() drain below. Exclusive chain so the normal
        // typing path never also appends the 'c' or the tab.
        if ((ctx.ctrl && ctx.key == 'c') || ctx.nav == Nav::LEFT) {   // LEFT = picker-reachable Ctrl+C (0x03); keyboard arrows are chars in text mode so this never fires there
          sshbe::pushKey(0x03);
        } else if (ctx.key == '\t') {
          sshbe::pushKey('\t');
        } else if (ctx.key == '\b') {
          if (cmd_.length()) { cmd_.remove(cmd_.length() - 1); if (termLen_ > 0) { termLen_--; term_[termLen_] = 0; } dirty = true; }
        } else if (ctx.key && ctx.key >= ' ' && ctx.key <= '~') {
          cmd_ += ctx.key; termAppend(ctx.key); dirty = true;
        }
        if (ctx.nav == Nav::SELECT) {
          termAppend('\n');
          String m = cmd_ + "\r";
          for (uint16_t i = 0; i < m.length(); ++i) sshbe::pushKey(m[i]);
          cmd_ = ""; termAppend('>'); termAppend(' '); dirty = true;
        }
        int ch, got = 0;
        while ((ch = sshbe::popOut()) >= 0) { feedTerm((char)ch); if (++got > 1024) break; }
        int ph = sshbe::phase();
        // V1 prints the first "> " prompt when the shell task starts (post-connect).
        if (ph == sshbe::READY && !prompted_) { prompted_ = true; termAppend('>'); termAppend(' '); dirty = true; }
        if (got || dirty || ph != lastPhase_) { drawTerm(ctx, ph); lastPhase_ = ph; }
        break;
      }
    }
    return Tick::CONTINUE;
  }

  // V1 leaves WiFi connected after the session so other features reuse the STA
  // link; do not tear it down here.
  void exit(Context& ctx) override { (void)ctx; board().input->setTextMode(false); sshbe::stop(); radio().release(); }

 private:
  enum St { MSG, ASK_STORED, ENTER_HP, ENTER_PORT, ENTER_PW, SHELL };

  void startSession(Context& ctx) {
    term_[0] = 0; termLen_ = 0; ansi_ = false; lastPhase_ = -1; prompted_ = false; cmd_ = "";
    st_ = SHELL;
    // Free the 32K display canvas before spawning the SSH task: libssh+mbedTLS need
    // a ~40K contiguous stack and V2's heap is too fragmented to hold both. The
    // terminal below draws straight to the panel (fine for a scrolling shell).
    ctx.display.setAutoBuffer(false); ctx.display.endBuffer();
    sshbe::start(host_.c_str(), user_.c_str(), pass_.c_str(), port_.toInt() ? port_.toInt() : 22);
    drawTerm(ctx, sshbe::CONNECTING);
  }

  // Append one char to the scrollback with the same overflow trim as feedTerm.
  void termAppend(char c) {
    if (termLen_ >= (int)sizeof(term_) - 1) {
      int drop = sizeof(term_) / 4;
      memmove(term_, term_ + drop, termLen_ - drop); termLen_ -= drop;
    }
    term_[termLen_++] = c; term_[termLen_] = 0;
  }

  void parseUserHostPort(const String& s) {
    String t = s; int at = t.indexOf('@');
    if (at >= 0) { user_ = t.substring(0, at); t = t.substring(at + 1); }
    int cp = t.indexOf(':');
    if (cp >= 0) { host_ = t.substring(0, cp); port_ = t.substring(cp + 1); }
    else host_ = t;
    if (!port_.length()) port_ = "22";
  }

  void feedTerm(char c) {
    if (ansi_) { if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) ansi_ = false; return; }
    if (c == 0x1b) { ansi_ = true; return; }
    if (c == '\r') return;
    if (c == '\b') { if (termLen_ > 0) termLen_--; return; }
    if (c != '\n' && (c < ' ' || c > '~')) return;
    termAppend(c);
  }

  void drawTerm(Context& ctx, int phase) {
    Display& d = ctx.display; d.clear(color::Black);
    // V1 sshTask: setTextSize(1) with inherited White on Black (ino:15090).
    d.setText(color::White, color::Black, lay::body(d));
    const int gx = lay::px(d, 6);   // per-glyph advance for the body font (6px on Cardputer)
    const int lh = d.fontHeight() + lay::px(d, 1), rows = (d.height() - lay::px(d, 2)) / lh;
    int start = 0, nl = 0;
    for (int i = termLen_ - 1; i >= 0; --i) { if (term_[i] == '\n') { if (++nl >= rows) { start = i + 1; break; } } }
    int x = lay::px(d, 2), y = lay::px(d, 1);
    for (int i = start; i < termLen_; ++i) {
      char c = term_[i];
      if (c == '\n') { x = lay::px(d, 2); y += lh; if (y > d.height() - lh) break; continue; }
      char s[2] = { c, 0 }; d.text(x, y, s); x += gx;
      if (x > d.width() - gx) { x = lay::px(d, 2); y += lh; if (y > d.height() - lh) break; }
    }
    const char* st = phase == sshbe::CONNECTING ? "connecting..." :
                     phase == sshbe::FAILED ? sshbe::err() :
                     phase == sshbe::CLOSED ? "session closed" : "";
    if (st && st[0]) { d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 2), d.height() - lay::px(d, 10), st); }
    d.flush();
  }

  void draw(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    switch (st_) {
      case MSG: d.text(lay::px(d, 5), d.height() / 2, msg_.c_str()); break;
      case ASK_STORED: {
        // V1 confirmPopup: message in menuTextUnFocusedColor (no highlight box),
        // centered at H/2 (startX = (W - len*9)/2), Y/N letters at (60,110)/(W-60,110).
        const int W = d.width(), H = d.height();
        const char* m = "Use stored SSH details?";
        d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
        d.text((W - d.textWidth(m)) / 2, H / 2, m);
        d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 60), H - lay::px(d, 25), "Y");
        d.setText(color::Red,   color::Black, lay::title(d)); d.text(W - lay::px(d, 60), H - lay::px(d, 25), "N");
        break; }
      case ENTER_HP:
        // V1 host branch prompts "Enter SSH User:" (host already picked); the normal
        // branch prompts for the combined "Enter SSH User@Host:Port:".
        d.text(lay::px(d, 5), lay::px(d, 10), launched_ ? "Enter SSH User:" : "Enter SSH User@Host:Port:");
        // V1 getUserInput prints the typed input at (5,30) in White 1.5 (ino:12303-12328).
        d.text(lay::px(d, 5), lay::px(d, 30), input_.c_str()); break;
      case ENTER_PORT:
        d.text(lay::px(d, 5), lay::px(d, 10), "Enter SSH Port:");
        d.text(lay::px(d, 5), lay::px(d, 30), input_.c_str()); break;
      case ENTER_PW:
        // V1 getUserInput ignores its isPassword flag: the password is echoed in
        // plaintext, so show the typed characters, not '*'.
        d.text(lay::px(d, 5), lay::px(d, 10), "Enter SSH Password:");
        // V1 getUserInput prints the typed input at (5,30) in White 1.5 (ino:12303-12328).
        d.text(lay::px(d, 5), lay::px(d, 30), input_.c_str()); break;
      default: break;
    }
    d.flush();
  }

  St st_ = MSG; bool ansi_ = false, prompted_ = false, launched_ = false;
  int lastPhase_ = -1, termLen_ = 0;
  char term_[2048];
  String user_, host_, pass_, port_, input_, msg_, cmd_;
};

}  // namespace evil
