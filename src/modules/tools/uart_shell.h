#pragma once
// UART Shell - faithful port of V1 startUARTShell() (uartSelectPins + selectBaudMenu
// + detectBaud + renderScreen loop). Pin picker (presets + CUSTOM GPIO entry + RX
// only), baud menu with an AUTO-SCAN entry (detectBaud: measures printable ratio
// per baud, live rx/ok%, skip/cancel), then a live UART bridge. Scrollback is
// colored per source (RX green / TX cyan / SYS grey) and scrollable; the header
// carries live RX/TX byte counters, the EOL mode and the HEX/PAUSE flags.
//
// Control mapping (V1 faithful, now that Context exposes ctx.fn): the terminal
// uses the Fn modifier exactly like V1's startUARTShell loop. With Fn held,
//   Fn+h = hex, Fn+e = EOL cycle (none/CR/LF/CRLF), Fn+p = pause, Fn+c = clear,
//   Fn+;/Fn+. = scroll up/down (V1 kp(';')/kp('.') guarded by kp(KEY_FN)).
// Without Fn, every printable key -- h/e/p/c/;/. included -- is typed as TX data
// (V1 appends word chars only while !fnNow), so the control letters are no longer
// stolen from the TX line. ENTER sends, BACK steps back in the pin/baud pickers
// and, in the terminal, quits to the menu (V1 backtick behaviour). Boards without
// an Fn key (tilt/encoder) still scroll through the abstract Nav::UP/DOWN path.
// Pin presets are Cardputer-oriented but any GPIO can be entered via CUSTOM.
#include <Arduino.h>
#include <vector>
#include <cctype>
#include <cstring>
#include <esp_task_wdt.h>
#include "../../core/module.h"
#include "../../core/board.h"
#include "../../core/layout.h"   // responsive lay:: helpers (byte-for-byte on the Cardputer)

namespace evil {

class UartShellModule : public Module {
 public:
  const char* name() const override { return "UART Shell"; }
  uint32_t    caps() const override { return CAP_HAT_BUS; }
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    (void)ctx;
    phase_ = PINS; pinSel_ = 0; baudSel_ = 0; dirty_ = true;
    rx_ = 1; tx_ = 2; rxOnly_ = false; entry_ = "";
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    // Text mode only inside the live bridge, so typed data can contain the arrow
    // cluster '.' '/' ';' ',' (needed for commands/paths). COMPROMISE: while the
    // bridge is active, those keys no longer scroll the backlog (the ';'/'.' =
    // up/down shortcut is given up in favor of typing); auto-follow to the newest
    // line still works, BACK still exits and ENTER still sends. The pin/baud
    // pickers keep arrow-cluster nav (mode off); the GPIO entry is a text field
    // (mode on) so del erases the typed digits instead of exiting the field.
    board().input->setTextMode(phase_ == BRIDGE || phase_ == PIN_RX || phase_ == PIN_TX);
    switch (phase_) {
      case PINS:    tickPins(ctx, d);  break;
      case PIN_RX:  tickPinEntry(ctx, d, false); break;
      case PIN_TX:  tickPinEntry(ctx, d, true);  break;
      case BAUD:    tickBaud(ctx, d);  break;
      case BRIDGE:  runBridge(ctx);    break;
    }
    return done_ ? Tick::DONE : Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    board().input->setTextMode(false);
    if (buffered_) { board().display->endBuffer(); buffered_ = false; }
    if (started_) { Serial1.end(); started_ = false; }
  }

 private:
  enum Phase { PINS, PIN_RX, PIN_TX, BAUD, BRIDGE };
  struct Line { String s; uint8_t kind; };   // kind: 1=RX 2=TX 3=SYS

  struct PinPreset { const char* name; int rx; int tx; };  // rx<0 => custom entry
  static const PinPreset kPins[];
  static const uint32_t  kBaud[];
  static const char*     kEolName[];
  static const char*     kEolSeq[];
  static constexpr int kNPins = 6;
  static constexpr int kNBaud = 9;          // BAUD_LIST size (V1)
  static constexpr int kMenuBaud = kNBaud + 1;  // entry 0 = Auto-scan

  // --- exact V1 RGB565 colors ---
  static constexpr Color kHdrBg  = 0x2987;  // (40,48,61)
  static constexpr Color kHdrTxt = 0xB65F;  // (180,200,255)
  static constexpr Color kRx     = 0x7F2F;  // (120,230,120)
  static constexpr Color kTx     = 0x5E5F;  // (90,200,255)
  static constexpr Color kSys    = 0x94B2;  // (150,150,150)
  static constexpr Color kInpBg  = 0x10C3;  // (20,24,30)
  static constexpr Color kRoGrey = 0x7BCF;  // (120,120,120)

  // ===================== Pin picker =====================
  void tickPins(Context& ctx, Display& d) {
    if (ctx.nav == Nav::BACK) { done_ = true; return; }
    if (ctx.nav == Nav::UP)   { pinSel_ = (pinSel_ + kNPins - 1) % kNPins; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) { pinSel_ = (pinSel_ + 1) % kNPins; dirty_ = true; }
    if (ctx.nav == Nav::SELECT) {
      const PinPreset& p = kPins[pinSel_];
      if (p.rx == -2) { rxOnly_ = false; entry_ = ""; phase_ = PIN_RX; dirty_ = true; }   // Custom RX+TX
      else if (p.rx == -3) { rxOnly_ = true; entry_ = ""; phase_ = PIN_RX; dirty_ = true; } // RX only
      else { rx_ = p.rx; tx_ = p.tx; rxOnly_ = (p.tx < 0); baudSel_ = 0; phase_ = BAUD; dirty_ = true; }
      return;
    }
    if (dirty_) { drawPins(d); dirty_ = false; }
  }

  void drawPins(Display& d) {
    d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::body(d));
    d.text(lay::px(d, 4), lay::px(d, 4), "UART Terminal - pins:");
    for (int i = 0; i < kNPins; i++) {
      int y = lay::px(d, 24) + i * lay::px(d, 16);
      bool sel = i == pinSel_;
      if (sel) { d.fillRect(0, y - lay::px(d, 2), d.width(), lay::px(d, 14), color::Green); d.setText(color::Black, color::Green, lay::body(d)); }
      else d.setText(color::White, color::Black, lay::body(d));
      d.text(lay::px(d, 6), y, kPins[i].name);
    }
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 4), lay::px(d, 24) + kNPins * lay::px(d, 16) + lay::px(d, 6), d.width() < 240 ? ";/. ENT=ok `=ret" : ";/.=bouger ENT=ok `=retour");
    d.flush();
  }

  // ===================== Custom GPIO entry =====================
  void tickPinEntry(Context& ctx, Display& d, bool isTx) {
    if (ctx.nav == Nav::BACK) { phase_ = PINS; dirty_ = true; return; }
    // V1 promptInput() accepts ANY printable char with no length cap; toInt() on send.
    if (ctx.key == '\b') { if (entry_.length()) { entry_.remove(entry_.length() - 1); dirty_ = true; } }
    else if (ctx.key >= 0x20 && ctx.key < 127) { entry_ += ctx.key; dirty_ = true; }
    if (ctx.nav == Nav::SELECT) {
      int v = entry_.toInt();   // V1: empty -> toInt()==0 (rx=0 / tx=0); "-1" parses to -1
      if (!isTx) {
        rx_ = v; entry_ = "";
        if (rxOnly_) { tx_ = -1; baudSel_ = 0; phase_ = BAUD; }
        else         { phase_ = PIN_TX; }
      } else { tx_ = v; baudSel_ = 0; phase_ = BAUD; }
      dirty_ = true; return;
    }
    if (dirty_) { drawPinEntry(d, isTx); dirty_ = false; }
  }

  void drawPinEntry(Display& d, bool isTx) {
    // V1 promptInput(): size 1.5, prompt at (5,5), input at (5,30); NO footer, NO cursor glyph.
    d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 5), isTx ? "TX GPIO >" : "RX GPIO >");
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 30), entry_.c_str());
    d.flush();
  }

  // ===================== Baud menu (Auto-scan + list) =====================
  void tickBaud(Context& ctx, Display& d) {
    if (ctx.nav == Nav::BACK) { phase_ = PINS; dirty_ = true; return; }
    if (ctx.nav == Nav::UP)   { baudSel_ = (baudSel_ + kMenuBaud - 1) % kMenuBaud; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) { baudSel_ = (baudSel_ + 1) % kMenuBaud; dirty_ = true; }
    if (ctx.nav == Nav::SELECT) {
      if (baudSel_ == 0) {                       // Auto-scan
        int r = runAutoScan(ctx);
        if (r > 0) { autoBaud_ = r; startBridge(); phase_ = BRIDGE; }
        dirty_ = true;                           // -1/-2 -> stay in baud menu
      } else { autoBaud_ = kBaud[baudSel_ - 1]; startBridge(); phase_ = BRIDGE; dirty_ = true; }
      return;
    }
    if (dirty_) { drawBaud(d); dirty_ = false; }
  }

  void drawBaud(Display& d) {
    const int ROWS = 9;
    if (baudSel_ < baudTop_) baudTop_ = baudSel_;
    if (baudSel_ >= baudTop_ + ROWS) baudTop_ = baudSel_ - ROWS + 1;
    d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::body(d));
    d.text(lay::px(d, 4), lay::px(d, 3), "UART Terminal - baud:");
    for (int r = 0; r < ROWS; r++) {
      int i = baudTop_ + r; if (i >= kMenuBaud) break;
      int y = lay::px(d, 16) + r * lay::px(d, 12);
      bool sel = i == baudSel_;
      if (sel) { d.fillRect(0, y - lay::px(d, 1), d.width(), lay::px(d, 12), color::Green); d.setText(color::Black, color::Green, lay::body(d)); }
      else d.setText(color::White, color::Black, lay::body(d));
      if (i == 0) d.text(lay::px(d, 6), y, "Auto-scan");
      else { char b[16]; snprintf(b, sizeof(b), "%lu bps", (unsigned long)kBaud[i - 1]); d.text(lay::px(d, 6), y, b); }
    }
    // V1 selectBaudMenu footer: DarkGrey at (4, 16+ROWS*12+2) == (4, 126).
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 4), lay::px(d, 16) + ROWS * lay::px(d, 12) + lay::px(d, 2), d.width() < 240 ? ";/. ENT=ok `=pins" : ";/.=bouger ENT=ok `=pins");
    d.flush();
  }

  // V1 detectBaud(): blocking live scan, 1500 ms dwell/baud, printable ratio test.
  // Returns the detected baud, -1 (nothing found) or -2 (cancelled).
  int runAutoScan(Context& ctx) {
    Display& d = ctx.display;
    Input* in = board().input;
    const unsigned long DWELL = 1500;
    for (int i = 0; i < kNBaud; i++) {
      uint32_t rate = kBaud[i];
      d.clear(color::Black);
      d.setText(color::Green, color::Black, lay::body(d));
      char hd[24]; snprintf(hd, sizeof(hd), "Auto-scan  %d/%d", i + 1, kNBaud); d.text(lay::px(d, 4), lay::px(d, 4), hd);
      d.setText(color::White, color::Black, lay::big(d));
      char rb[16]; snprintf(rb, sizeof(rb), "%lu bps", (unsigned long)rate); d.text(lay::px(d, 6), lay::px(d, 26), rb);
      d.setText(color::DarkGray, color::Black, lay::body(d));
      d.text(lay::px(d, 4), d.height() - lay::px(d, 12), "`=stop  .=suivant");
      d.flush();

      Serial1.begin(rate, SERIAL_8N1, rx_, tx_);
      unsigned long t0 = millis();
      int total = 0, printable = 0, lastShown = -1;
      bool found = false, skip = false, cancel = false;
      while (millis() - t0 < DWELL) {
        evilWdtFeed();
        while (Serial1.available()) {
          char c = Serial1.read(); total++;
          if (isprint((uint8_t)c) || c == '\r' || c == '\n') printable++;
        }
        if (total != lastShown) {
          d.fillRect(0, lay::px(d, 60), d.width(), lay::px(d, 16), color::Black);
          d.setText(color::White, color::Black, lay::body(d));
          char ln[32]; snprintf(ln, sizeof(ln), "rx:%d  ok:%d%%", total, total ? (printable * 100 / total) : 0);
          d.text(lay::px(d, 6), lay::px(d, 62), ln); d.flush();
          lastShown = total;
        }
        if (total > 30 && printable * 100 / total > 60) { found = true; break; }
        in->update(); Nav n = in->next(); char k = in->nextChar();
        if (n == Nav::BACK) { cancel = true; break; }
        if (n == Nav::DOWN || k == ' ') { skip = true; break; }
        delay(4);
      }
      Serial1.end();
      if (cancel) return -2;
      if (found) {
        d.fillRect(0, lay::px(d, 88), d.width(), lay::px(d, 20), color::Black);
        d.setText(color::Green, color::Black, lay::body(d));
        char ln[24]; snprintf(ln, sizeof(ln), "-> %lu bps", (unsigned long)rate); d.text(lay::px(d, 6), lay::px(d, 90), ln); d.flush();
        delay(500);
        return (int)rate;
      }
      (void)skip;
    }
    // Nothing detected: V1 shows a message then returns to the baud menu.
    d.clear(color::Black);
    d.setText(color::Red, color::Black, lay::body(d));
    d.text(lay::px(d, 4), lay::px(d, 50), "No baud detected"); d.flush();
    delay(900);
    return -1;
  }

  // ===================== Live bridge =====================
  void startBridge() {
    if (autoBaud_ <= 0) autoBaud_ = 115200;
    Serial1.setRxBufferSize(4096);
    Serial1.begin(autoBaud_, SERIAL_8N1, rx_, tx_);
    started_ = true;
    lines_.clear(); cur_ = ""; input_ = "";
    hex_ = false; pause_ = false; eol_ = 2;
    rxBytes_ = txBytes_ = 0;
    viewTop_ = 0; followEnd_ = true;
    char ln[64];
    snprintf(ln, sizeof(ln), "UART @%lu bps  RX%d%s", (unsigned long)autoBaud_, rx_,
             tx_ < 0 ? "  (RX only)" : "");
    push(ln, 3);
    if (tx_ >= 0) { snprintf(ln, sizeof(ln), "  TX%d", tx_); lines_.back().s += ln; }
    push("Fn+;/.=scroll  Fn+h=hex e=eol p=pause c=clear  `=quit", 3);
    // V1 ut_cv: 8bpp off-screen double-buffer for flicker-free bridge output
    // (alloc at session start, falls back to direct mode on low heap).
    buffered_ = board().display->beginBuffer(8);
    dirty_ = true;
  }

  void push(const char* s, uint8_t kind) {
    lines_.push_back({String(s), kind});
    if (lines_.size() > 512) lines_.erase(lines_.begin());
  }

  void pushChar(uint8_t c) {
    if (hex_) {
      char b[4]; snprintf(b, sizeof(b), "%02X ", c); cur_ += b;
      if (cur_.length() >= 48) { push(cur_.c_str(), 1); cur_ = ""; }
      return;
    }
    if (c == '\r') return;
    if (c == '\n') { push(cur_.c_str(), 1); cur_ = ""; return; }
    if (c >= 0x20) cur_ += (char)c;
    else { char b[6]; snprintf(b, sizeof(b), "<%02X>", c); cur_ += b; }
  }

  void drainUART() {
    // V1 has NO pause guard here: RX keeps draining and rxBytes_ keeps counting
    // while paused; only the render is frozen (gated in runBridge).
    if (!started_) return;
    uint8_t buf[128];
    while (Serial1.available()) {
      int avail = Serial1.available();
      if (avail > (int)sizeof(buf)) avail = sizeof(buf);
      int got = Serial1.readBytes(buf, avail);
      rxBytes_ += got;
      for (int i = 0; i < got; ++i) pushChar(buf[i]);
      if (got) dirty_ = true;
    }
  }

  void runBridge(Context& ctx) {
    Display& d = ctx.display;
    // V1: backtick in the terminal breaks the loop and returns to the menu.
    if (ctx.nav == Nav::BACK) { if (started_) { Serial1.end(); started_ = false; } done_ = true; return; }

    // Abstract-Nav scroll for boards without an Fn key (tilt/encoder). On the
    // Cardputer the ';'/'.' cluster is text while the bridge is active, so
    // Nav::UP/DOWN never fires here; the Fn+;/. keyboard path is handled below.
    if (ctx.nav == Nav::UP)   { followEnd_ = false; if (viewTop_ > 0) viewTop_--; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) {
      int rows = scrollRows(d);
      int total = (int)lines_.size() + (cur_.length() ? 1 : 0);
      int maxTop = total > rows ? total - rows : 0;
      if (viewTop_ < maxTop) { viewTop_++; dirty_ = true; } else { followEnd_ = true; dirty_ = true; }
    }

    // Keyboard controls (V1 Fn+key combos, now that ctx.fn carries the modifier).
    // Backspace edits the TX line regardless of Fn (V1 backNow is independent).
    // With Fn: ';'/'.' scroll and h/e/p/c toggle. Without Fn: every printable key
    // -- h/e/p/c/;/. included -- is typed as TX data (V1 appends while !fnNow).
    if (ctx.key == '\b') {
      if (tx_ >= 0 && input_.length()) { input_.remove(input_.length() - 1); dirty_ = true; }
    } else if (ctx.fn) {
      if (ctx.key == ';') { followEnd_ = false; if (viewTop_ > 0) viewTop_--; dirty_ = true; }   // V1 Fn+;
      else if (ctx.key == '.') {                                                                 // V1 Fn+.
        int rows = scrollRows(d);
        int total = (int)lines_.size() + (cur_.length() ? 1 : 0);
        int maxTop = total > rows ? total - rows : 0;
        if (viewTop_ < maxTop) { viewTop_++; dirty_ = true; } else { followEnd_ = true; dirty_ = true; }
      }
      else if (ctx.key == 'h') { hex_ = !hex_; dirty_ = true; }                          // V1 Fn+h
      else if (ctx.key == 'e') { eol_ = (eol_ + 1) & 3; dirty_ = true; }                 // V1 Fn+e
      else if (ctx.key == 'p') { pause_ = !pause_; drawBridge(d); dirty_ = false; }       // V1 Fn+p: render once (frozen II)
      else if (ctx.key == 'c') { lines_.clear(); cur_ = ""; viewTop_ = 0; followEnd_ = true; dirty_ = true; }  // V1 Fn+c
    } else if (!(ctx.boardCaps & CAP_KEYBOARD) && input_.length() == 0 &&
               (ctx.key == 'h' || ctx.key == 'e' || ctx.key == 'p' || ctx.key == 'c')) {
      // Picker boards have no Fn: a bare control key on an empty TX line = the Fn+key toggle (otherwise unreachable).
      if      (ctx.key == 'h') { hex_ = !hex_; dirty_ = true; }
      else if (ctx.key == 'e') { eol_ = (eol_ + 1) & 3; dirty_ = true; }
      else if (ctx.key == 'p') { pause_ = !pause_; drawBridge(d); dirty_ = false; }
      else if (ctx.key == 'c') { lines_.clear(); cur_ = ""; viewTop_ = 0; followEnd_ = true; dirty_ = true; }
    } else if (ctx.key >= ' ' && ctx.key < 127) {
      if (tx_ >= 0) { input_ += ctx.key; dirty_ = true; }   // V1: typed as TX data while !fnNow
    }

    // send (V1 ENTER)
    if (ctx.nav == Nav::SELECT) {
      if (tx_ >= 0 && input_.length()) {
        Serial1.write((const uint8_t*)input_.c_str(), input_.length());
        const char* eol = kEolSeq[eol_]; size_t el = strlen(eol);
        if (el) Serial1.write((const uint8_t*)eol, el);
        txBytes_ += input_.length() + el;
        push((String("> ") + input_).c_str(), 2);
        input_ = ""; followEnd_ = true; dirty_ = true;
      }
    }

    drainUART();
    if (dirty_ && !pause_) { drawBridge(d); dirty_ = false; }  // V1: no render while paused
  }

  int scrollRows(Display& d) {
    const int lineH = lay::px(d, 10), top0 = lay::px(d, 14), footH = lay::px(d, 10), inpH = lay::px(d, 12);
    int rows = (d.height() - top0 - footH - inpH) / lineH;
    return rows < 1 ? 1 : rows;
  }

  // The backend's text() calls print(), which auto-wraps at the right edge: a line
  // wider than the screen spilled onto the NEXT row and overdrew it. The scroll
  // model is strictly 1 logical line = 1 physical row, so we clip each row to the
  // visible column count. clampCols keeps the head (scrollback is read L->R, '>'
  // marks the cut); clampTail keeps the tail (TX input: the caret end must show).
  static String clampCols(const String& s, int cols) {
    if (cols < 1) cols = 1;
    if ((int)s.length() <= cols) return s;
    return s.substring(0, cols - 1) + ">";
  }
  static String clampTail(const String& s, int cols) {
    if (cols < 1) cols = 1;
    if ((int)s.length() <= cols) return s;
    return s.substring(s.length() - cols);
  }

  void drawBridge(Display& d) {
    const int W = d.width(), H = d.height();
    d.clear(color::Black);

    // header
    d.fillRect(0, 0, W, lay::px(d, 12), kHdrBg);
    d.setText(kHdrTxt, kHdrBg, lay::body(d));
    char hdr[40];
    if (tx_ < 0) snprintf(hdr, sizeof(hdr), "UART RX%d @%lu", rx_, (unsigned long)autoBaud_);
    else         snprintf(hdr, sizeof(hdr), "UART RX%d TX%d @%lu", rx_, tx_, (unsigned long)autoBaud_);
    d.text(lay::px(d, 2), lay::px(d, 2), hdr);
    char rinfo[44];
    snprintf(rinfo, sizeof(rinfo), "R%lu T%lu %s%s%s",
             (unsigned long)rxBytes_, (unsigned long)txBytes_,
             kEolName[eol_], hex_ ? " HEX" : "", pause_ ? " II" : "");
    d.text(W - (int)strlen(rinfo) * lay::px(d, 6) - lay::px(d, 2), lay::px(d, 2), rinfo);

    // scrollback (RX green / TX cyan / SYS grey)
    const int lineH = lay::px(d, 10), top0 = lay::px(d, 14);
    int rows = scrollRows(d);
    int extra = cur_.length() ? 1 : 0;
    int total = (int)lines_.size() + extra;
    int maxTop = total > rows ? total - rows : 0;
    if (followEnd_) viewTop_ = maxTop;
    if (viewTop_ < 0) viewTop_ = 0; if (viewTop_ > maxTop) viewTop_ = maxTop;
    // Column budget from real glyph metrics (size 1.0 set by the header above),
    // so a long line is clipped to one row instead of wrapping onto the next.
    int charW = d.textWidth("X"); if (charW < 1) charW = 6;
    int maxCols = (W - lay::px(d, 2)) / charW; if (maxCols < 1) maxCols = 1;
    for (int r = 0; r < rows; ++r) {
      int idx = viewTop_ + r; if (idx >= total) break;
      const char* line; uint8_t kind;
      if (idx < (int)lines_.size()) { line = lines_[idx].s.c_str(); kind = lines_[idx].kind; }
      else { line = cur_.c_str(); kind = 1; }
      Color col = (kind == 2) ? kTx : (kind == 3) ? kSys : kRx;
      d.setText(col, color::Black, lay::body(d));
      d.text(lay::px(d, 2), top0 + r * lineH, clampCols(String(line), maxCols).c_str());
    }

    // input line
    int iy = H - lay::px(d, 10) - lay::px(d, 12) + lay::px(d, 1);
    d.fillRect(0, iy - lay::px(d, 1), W, lay::px(d, 12), kInpBg);
    if (tx_ < 0) { d.setText(kRoGrey, kInpBg, lay::body(d)); d.text(lay::px(d, 2), iy + lay::px(d, 1), "[RX only - pas de TX]"); }
    else {
      d.setText(color::White, kInpBg, lay::body(d));
      // V1 drew raw "> " + input assuming wrap-off; here print() wraps, so clip to
      // one row. Keep the TAIL so the end you are typing stays visible (never wraps
      // down over the footer).
      int cw = d.textWidth("X"); if (cw < 1) cw = 6;
      int inCols = (W - lay::px(d, 2)) / cw; if (inCols < 1) inCols = 1;
      String in = clampTail("> " + input_, inCols);
      d.text(lay::px(d, 2), iy + lay::px(d, 1), in.c_str());
    }

    // footer
    d.setText(kSys, color::Black, lay::body(d));
    d.text(lay::px(d, 2), H - lay::px(d, 10) + lay::px(d, 1), d.width() < 240 ? "ENT=send `=quit Fn+h/e/p/c" : "ENTER=send Fn;/.=scroll `=quit Fn+h/e/p/c");
    d.flush();
  }

  // --- state ---
  Phase  phase_ = PINS;
  bool   done_ = false;  // set by BACK at the pin picker; loop() then returns DONE
  int    pinSel_ = 0, baudSel_ = 0, baudTop_ = 0;
  int    rx_ = 1, tx_ = 2;
  bool   rxOnly_ = false;
  String entry_;
  uint32_t autoBaud_ = 115200;
  bool   started_ = false, hex_ = false, pause_ = false, dirty_ = true;
  bool   buffered_ = false;         // V1 ut_cv sprite active (8bpp double-buffer)
  uint8_t eol_ = 2;                 // 0=none 1=CR 2=LF 3=CRLF
  uint32_t rxBytes_ = 0, txBytes_ = 0;
  int    viewTop_ = 0; bool followEnd_ = true;
  std::vector<Line> lines_;
  String cur_, input_;
};

inline const UartShellModule::PinPreset UartShellModule::kPins[] = {
  {"Grove   RX1  TX2",   1,  2},
  {"EXT-ADV RX13 TX15",  13, 15},
  {"ADV-HW  RX15 TX13",  15, 13},   // PINGEQUA: physical Cardputer-ADV Grove UART wiring (RX15/TX13)
  {"Scout   RX6  TX5",    6,  5},   // PINGEQUA Scout Cap v1.0 dedicated C5 UART (G6/G5)
  {"Custom  (RX + TX)",  -2, -2},
  {"RX only (RX seul)",  -3, -3},
};
inline const uint32_t UartShellModule::kBaud[] = {115200, 57600, 38400, 19200, 9600, 4800, 2400, 1200, 300};
inline const char* UartShellModule::kEolName[] = {"NONE", "CR", "LF", "CRLF"};
inline const char* UartShellModule::kEolSeq[]  = {"", "\r", "\n", "\r\n"};

}  // namespace evil
