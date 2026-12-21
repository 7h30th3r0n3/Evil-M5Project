#pragma once
// Shared catalog base for the two Teno LoRa pentest launchers (PoisonMesh /
// PoisonCore). Faithful V2 port of the V1 poisonCatalog() + poisonInfoCard()
// UI: the green-accent header bar, rowH-12 / visible-10 list, and the wrapped
// info card are redrawn byte-for-byte through the device-agnostic Display.
//
// HAT gating: every tool entry needs the Cap LoRa-1262 (Semtech SX1262) on the
// shared HAT SPI bus (NSS=5). A fast RadioLib-free SPI probe fails cleanly when
// no HAT is attached (no 5-10s freeze). The per-tool Meshtastic/MeshCore
// protocol logic (V1 pm::/pc:: ui_* over poison_radio.h + poison_ed25519.h) IS
// ported: with the HAT present a tool does REAL TX (poison_mesh/poison_core
// toolEnter). The legacy "phase-2 card / no RF sent" branch below is now only a
// fallback for a tool whose toolEnter returns false. About entries carry no
// action and open the verbatim V1 info card.
#include <Arduino.h>
#include <SPI.h>
#include "../../core/module.h"
#include "../../core/theme.h"
#include "../../core/board.h"
#include "../../core/layout.h"
#include "../../core/evilpins.h"    // optional /evil/evilpins.conf LoRa pin override (same source as cap_lorawan/poison_radio)
#include "../portal/text_input.h"   // shared on-device text entry (V1 getUserInput)

// HAT default NSS=5; a board with an ONBOARD SX1262 (LilyGo T-Deck: NSS=9) overrides via
// -DEVIL_LORA_NSS in tools/build.sh. Mirror cap_lorawan.h/poison_radio.h so the probe targets the
// real chip-select on every board, not just the Cardputer HAT.
#ifndef EVIL_LORA_NSS
#define EVIL_LORA_NSS 5
#endif
#ifndef EVIL_LORA_IRQ
#define EVIL_LORA_IRQ 4
#endif
#ifndef EVIL_LORA_RST
#define EVIL_LORA_RST 3
#endif
#ifndef EVIL_LORA_BUSY
#define EVIL_LORA_BUSY 6
#endif

namespace evil {
namespace poison {

struct PEntry { const char* name; const char* detail; bool isTool; };

// Raw-SPI SX1262 presence probe (reg 0x0320 triple-read), identical in behaviour
// to lw::probe() in cap_lorawan.h but RadioLib-free so the launchers stand alone.
// NSS comes from EVIL_LORA_NSS (HAT=5, T-Deck onboard=9) + the /evil/evilpins.conf override, so the
// probe hits the real SX1262 chip-select; the global SPI bus is already begun on the SD/HAT pins
// (storage.cpp), which on the T-Deck are the same 40/41/38 the SX1262 sits on.
inline bool sx1262Present() {
  int NSS = EVIL_LORA_NSS, irq = EVIL_LORA_IRQ, rst = EVIL_LORA_RST, busy = EVIL_LORA_BUSY;
  evilpins::loadLora(NSS, irq, rst, busy);   // apply /evil/evilpins.conf override before probe
  pinMode(NSS, OUTPUT); digitalWrite(NSS, HIGH);
  auto rd = [&]() -> uint16_t {
    SPI.beginTransaction(SPISettings(2000000, MSBFIRST, SPI_MODE0));
    digitalWrite(NSS, LOW);
    SPI.transfer(0x1D); SPI.transfer(0x03); SPI.transfer(0x20);
    uint8_t m = SPI.transfer(0x00), l = SPI.transfer(0x00);
    digitalWrite(NSS, HIGH); SPI.endTransaction();
    return ((uint16_t)m << 8) | l;
  };
  uint16_t a = rd(), b = rd(), c = rd();
  if (a != b || b != c || a == 0x0000 || a == 0xFFFF) {
    Serial.printf("[POISON] no SX1262 (id=%04X/%04X/%04X)\n", a, b, c);
    return false;
  }
  return true;
}

}  // namespace poison

class PoisonCatalogModule : public Module {
 public:
  PoisonCatalogModule(const char* name, const char* title,
                      const poison::PEntry* entries, int count)
    : name_(name), title_(title), entries_(entries), count_(count) {}

  const char* name() const override { return name_; }
  uint32_t    caps() const override { return CAP_LORA | CAP_SD; }   // CAP_LORA = HAT LoRa-1262 cap OR onboard SX1262 (T-Deck); PoisonMesh/PoisonCore are LoRa modules
  uint16_t    heapBudgetK() const override { return 10; }

  bool enter(Context& ctx) override {
    sel_ = 0; top_ = 0; mode_ = LIST; hat_ = poison::sx1262Present();
    drawList(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (mode_ == RUN) {                        // live tool runner (real RF)
      if (toolLoop(ctx) == Tick::DONE) { toolExit(ctx); mode_ = LIST; drawList(ctx); }
      return Tick::CONTINUE;
    }
    if (mode_ != LIST) {                       // info / gate card: any key -> list
      if (ctx.nav != Nav::NONE || ctx.key) { mode_ = LIST; drawList(ctx); }
      return Tick::CONTINUE;
    }
    switch (ctx.nav) {
      case Nav::BACK:   return Tick::DONE;
      case Nav::UP:     sel_ = (sel_ - 1 + count_) % count_; drawList(ctx); break;
      case Nav::DOWN:   sel_ = (sel_ + 1) % count_;          drawList(ctx); break;
      case Nav::SELECT: openEntry(ctx); break;
      default: break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { if (mode_ == RUN) toolExit(ctx); }

 protected:
  enum Mode { LIST, INFO, GATE, RUN };

  // Live tool hooks. A subclass that has a real RF runner for `idx` acquires the
  // radio in toolEnter() and returns true (loop() then drives toolLoop() every
  // frame until it returns Tick::DONE, after which toolExit() releases the
  // radio). Returning false falls back to the honest "phase-2" card below, so
  // tools not yet ported keep the old, non-transmitting behaviour.
  virtual bool toolEnter(Context& ctx, int idx) { (void)ctx; (void)idx; return false; }
  virtual Tick toolLoop(Context& ctx) { (void)ctx; return Tick::DONE; }
  virtual void toolExit(Context& ctx) { (void)ctx; }

  void openEntry(Context& ctx) {
    const poison::PEntry& e = entries_[sel_];
    if (!e.isTool) {                          // About -> verbatim info card
      mode_ = INFO; drawCard(ctx, e.name, e.detail, 0x07E0);
    } else if (!hat_) {                       // tool, no HAT -> red gate
      mode_ = GATE;
      drawCard(ctx, "No SX1262 detected",
               "Attach the Cap LoRa-1262\n"
               "HAT (SX1262, 850-960 MHz)\n"
               "to run this tool.", 0xF800);
    } else if (toolEnter(ctx, sel_)) {        // tool + HAT + real runner -> RUN
      mode_ = RUN;
    } else {                                  // tool + HAT, not yet ported
      mode_ = GATE;
      drawCard(ctx, e.name,
               "SX1262 present. This tool's\n"
               "LoRa stack is not ported to\n"
               "the V2 frame model yet;\n"
               "no RF sent.", 0xFD20);
    }
  }

  // V1 poisonCatalog() list: green header bar + centred title, rowH 12 rows.
  void drawList(Context& ctx) {
    Display& d = ctx.display; const int W = d.width();
    const int rowH = lay::px(d, 12), headerY = lay::px(d, 15);
    const int visible = lay::fit(10, (d.height() - headerY) / (rowH > 0 ? rowH : 1));   // fit rows (no-op >=240)
    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + visible) top_ = sel_ - visible + 1;
    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 14), theme().taskbarBg);
    d.drawFastHLine(0, lay::px(d, 14), W, theme().taskbarDivider);
    d.setText(theme().taskbarText, theme().taskbarBg, lay::title(d));
    int tx = (W - d.textWidth(title_)) / 2; if (tx < 0) tx = 0;   // measured center clamp
    d.text(tx, 0, title_);
    for (int i = 0; i < visible; i++) {
      int idx = top_ + i; if (idx >= count_) break;
      int y = headerY + i * rowH;
      if (idx == sel_) {
        d.fillRect(0, y, W, rowH, theme().menuSelBg);    // selection bar
        d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d));      // focused (V1 poisonCatalog list = 1.5)
      } else {
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));      // unfocused (V1 poisonCatalog list = 1.5)
      }
      d.text(lay::px(d, 5), y + lay::px(d, 2), entries_[idx].name);
    }
    d.flush();
  }

  // -------------------------------------------------------------------------
  //  Shared blocking input helpers (V1 getUserInput / numInput / textInput /
  //  pmStatus parity). A ported interactive tool runs its whole V1 while-loop
  //  workflow inside toolEnter() through these, driven by board().input exactly
  //  like the Geofences module's blocking promptStr/blockingSelect. The Kernel
  //  simply sees one long frame; BACK ('`') cancels, SELECT (ENTER) confirms.
  //  Cardputer nav map: ';'=UP '.'=DOWN ','=LEFT '/'=RIGHT '`'=BACK enter=SELECT.
  // -------------------------------------------------------------------------

  // Swallow the keypress that opened the screen so it is not re-read instantly.
  void waitRelease(Input* in) {
    for (int g = 0; g < 200; ++g) {
      in->update();
      if (in->next() == Nav::NONE && in->nextChar() == 0) return;
      delay(5);
    }
  }

  // V1 pmStatus/pcStatus: show a card, hold until SELECT or BACK.
  void waitCard(Context& ctx, const char* title, const char* body, uint16_t col) {
    drawCard(ctx, title, body, col);
    Input* in = board().input; waitRelease(in);
    for (;;) {
      in->update();
      Nav n = in->next();
      if (n == Nav::SELECT || n == Nav::BACK) return;
      delay(15);
    }
  }

  // V1 numInput(): UP +1, DOWN -1, LEFT -10, RIGHT +10, SELECT ok, BACK = -1.
  int numInput(Context& ctx, const char* label, long def, long mn, long mx) {
    long val = def; bool redraw = true;
    Input* in = board().input; waitRelease(in);
    for (;;) {
      if (redraw) {
        redraw = false;
        Display& d = ctx.display; d.clear(color::Black);
        d.setText(theme().menuTextFocus, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 5), label);
        char vb[20]; snprintf(vb, sizeof(vb), "%ld", val);
        d.setText(theme().menuTextUnfoc, color::Black, lay::big(d)); d.text(lay::px(d, 5), lay::px(d, 40), vb);
        d.setText(0x5AEB, color::Black, lay::body(d));
        d.text(lay::px(d, 5), d.height() - lay::px(d, 22), d.width() < 240 ? "UP+1 DN-1 L-10 R+10" : "UP +1  DN -1  L -10  R +10");
        d.text(lay::px(d, 5), d.height() - lay::px(d, 11), "ENTER ok   ` cancel");
        d.flush();
      }
      in->update();
      switch (in->next()) {
        case Nav::BACK:   return -1;
        case Nav::SELECT: return (int)val;
        case Nav::UP:     if (val < mx) { val++; redraw = true; } break;
        case Nav::DOWN:   if (val > mn) { val--; redraw = true; } break;
        case Nav::LEFT:   { long nv = (val >= mn + 10) ? val - 10 : mn; if (nv != val) { val = nv; redraw = true; } } break;
        case Nav::RIGHT:  { long nv = (val <= mx - 10) ? val + 10 : mx; if (nv != val) { val = nv; redraw = true; } } break;
        default: break;
      }
      delay(40);
    }
  }

  // V1 textInput(): accumulate chars, SELECT ok, BACK cancel. buf preloaded.
  bool textInput(Context& ctx, const char* label, char* buf, size_t cap) {
    Input* in = board().input;
    portal_detail::TextInput ti; ti.reset();
    for (const char* p = buf; *p; ++p) ti.feed(*p);
    waitRelease(in);
    for (;;) {
      ti.draw(ctx.display, label, "ENTER ok   ` cancel");
      in->update();
      Nav n = in->next();
      if (n == Nav::SELECT) { strncpy(buf, ti.value().c_str(), cap - 1); buf[cap - 1] = 0; return true; }
      if (n == Nav::BACK)   return false;
      char c; while ((c = in->nextChar())) ti.feed(c);
      delay(20);
    }
  }

  // Blocking list selector over string rows (V1 hwSelect / destination picker).
  // Returns the chosen index, or -1 on BACK. onBack default cancels.
  int blockingSelect(Context& ctx, const char* title, const char* const* rows, int n) {
    if (n <= 0) return -1;
    Input* in = board().input; int sel = 0, top = 0; bool redraw = true;
    const int rowH = lay::px(ctx.display, 12), vis = 9, headerY = lay::px(ctx.display, 15);
    waitRelease(in);
    for (;;) {
      if (redraw) {
        redraw = false;
        Display& d = ctx.display; d.clear(color::Black);
        d.setText(theme().menuTextFocus, color::Black, lay::title(d)); d.text(lay::px(d, 5), 0, title);
        if (sel < top) top = sel; if (sel >= top + vis) top = sel - vis + 1;
        for (int i = 0; i < vis; i++) {
          int idx = top + i; if (idx >= n) break;
          int y = headerY + i * rowH;
          if (idx == sel) { d.fillRect(0, y, d.width(), rowH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
          else d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
          char line[42]; snprintf(line, sizeof(line), "%c %s", idx == sel ? '>' : ' ', rows[idx]);
          d.text(lay::px(d, 5), y + lay::px(d, 1), line);
        }
        d.flush();
      }
      in->update();
      Nav nv = in->next();
      if (nv == Nav::BACK)   return -1;
      if (nv == Nav::UP)     { if (sel > 0) sel--; redraw = true; }
      if (nv == Nav::DOWN)   { if (sel < n - 1) sel++; redraw = true; }
      if (nv == Nav::SELECT) return sel;
      delay(40);
    }
  }

  // V1 poisonInfoCard(): 1.5 title at (5,1), wrapped 39-col body, footer line.
  void drawCard(Context& ctx, const char* title, const char* body, uint16_t titleCol) {
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    d.clear(0x0000);
    d.setText(titleCol, 0x0000, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 1), title);
    d.setText(0xFFFF, 0x0000, lay::body(d));
    const int maxChars = lay::fit(39, (d.width() - lay::px(d, 5)) / 6); int y = lay::px(d, 20); char line[48]; int ll = 0;   // wrap width (no-op >=240)
    auto emit = [&]() { line[ll] = 0; d.text(lay::px(d, 5), y, line); y += lay::px(d, 10); ll = 0; };
    for (const char* p = body; *p; ++p) {
      if (*p == '\n') { emit(); continue; }
      if (ll < (int)sizeof(line) - 1) line[ll++] = *p;
      if (ll >= maxChars) {                   // wrap on last space
        int sp = -1; for (int i = ll - 1; i >= 0; --i) if (line[i] == ' ') { sp = i; break; }
        if (sp > 0) {
          char rest[48]; int rl = 0;
          for (int i = sp + 1; i < ll; ++i) rest[rl++] = line[i];
          ll = sp; emit();
          for (int i = 0; i < rl; ++i) line[ll++] = rest[i];
        } else { emit(); }
      }
    }
    if (ll > 0) emit();
    d.setText(0x5AEB, 0x0000, lay::body(d)); d.text(lay::px(d, 5), H - lay::px(d, 10), "BACK / ENTER = back");
    d.flush();
  }

  const char* name_;
  const char* title_;
  const poison::PEntry* entries_;
  int count_;
  int sel_ = 0, top_ = 0;
  Mode mode_ = LIST;
  bool hat_ = false;
};

}  // namespace evil
