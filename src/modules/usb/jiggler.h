#pragma once

// Per-board gating (additive, same mechanism as src/core/usb_ncm.cpp): this module
// is a native USB-OTG gadget (TinyUSB / USBHID*). Classic-ESP32 boards (Core2, CYD)
// have no USB-OTG peripheral, so <USB.h> and the HID/MSC classes do not exist there.
// On those SoCs the whole module is replaced by an inert stub so the firmware links;
// the kernel already refuses it at launch because the board lacks CAP_USB_HOST.
#include "soc/soc_caps.h"
#if defined(SOC_USB_OTG_SUPPORTED) && SOC_USB_OTG_SUPPORTED
// Mouse Jiggler - faithful port of V1 runMouseJiggler(). USB HID mouse gadget
// nudges the pointer back and forth so the host never idles. Pixel-faithful:
// "Jiggling..." at (70,50) size 1.5, "< Delay:Nms >" row at y0 + "^ Move:Npx v"
// row at y20, and the two-frame ASCII bunny at the bottom. LEFT/RIGHT tune the
// delay (V1 ','/'/'), UP/DOWN tune the move amount (V1 ';'/'.'), BACK stops.
#include <Arduino.h>
#include <cstring>
#include <USB.h>
#include <USBHIDMouse.h>
#include "../../core/module.h"
#include "../../core/theme.h"
#include "../../core/layout.h"   // responsive lay:: helpers (byte-for-byte on the Cardputer)

namespace evil {

// ONE USBHIDMouse for the whole session, like V1's global. The core registers only the
// FIRST instance ever constructed (static `initialized` + addDevice(this)). As a module
// member it was first built by the kernel's boot metadata scan and then deleted, leaving
// the HID table pointing at freed memory: every later USB.begin() (this module, BadUSB,
// SD on USB, Lockpicker...) served a HID descriptor through a dangling pointer and the
// device never enumerated / hung. A static object is built once and never destroyed.
static USBHIDMouse s_jigMouse;

class JigglerModule : public Module {
 public:
  const char* name() const override { return "Mouse Jiggler"; }
  uint32_t    caps() const override { return CAP_USB_HOST; }  // USB gadget
  uint16_t    heapBudgetK() const override { return 8; }

  bool enter(Context& ctx) override {
    USB.begin();
    mouse_.begin();
    // V1: bunnyFrame/moveDirection are run-local and DO reset each run; but
    // delayBetweenMoves/moveAmount/lastMoveTime are file-scope globals that are
    // NOT reset, so tuning (and the stale lastMoveTime) survive re-entry.
    dir_ = 1; frame_ = 0;
    randomSeed(micros());        // human-like motion wants a fresh seed each run
    nextDelay_ = delayMs_;
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));  // V1 menuTextUnFocusedColor
    { int jx = lay::px(d, 70), tw = d.textWidth("Jiggling...");       // V1 (70,50); keep on >=240, pull on-screen on 128
      if (jx + tw > d.width()) jx = d.width() - tw; if (jx < 0) jx = 0;
      d.text(jx, lay::px(d, 50), "Jiggling..."); }
    drawInfo(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    switch (ctx.nav) {
      case Nav::BACK:  return Tick::DONE;
      case Nav::LEFT:  delayMs_ = (delayMs_ >= 500) ? delayMs_ - 500 : 0; drawInfo(ctx); break;
      case Nav::RIGHT: delayMs_ = min(300000UL, delayMs_ + 500);          drawInfo(ctx); break;
      case Nav::UP:    moveAmt_ = min(100, moveAmt_ + 1);                 drawInfo(ctx); break;
      // DOWN=move (wraps 3<->100) and SELECT=delay (wraps) so the 2-button StickS3 (no LEFT/RIGHT, no UP)
      // can set BOTH params at the nav floor. LEFT/RIGHT/UP stay the fine controls on richer devices.
      case Nav::DOWN:  moveAmt_ = (moveAmt_ <= 3) ? 100 : moveAmt_ - 1;   drawInfo(ctx); break;
      case Nav::SELECT: delayMs_ = (delayMs_ >= 300000UL) ? 0 : delayMs_ + 500; drawInfo(ctx); break;
      default: break;
    }
    if (millis() - lastMove_ >= nextDelay_) {
      drawBunny(ctx, frame_);
      // Human-like jiggle: instead of one robotic fixed horizontal nudge, glide in a
      // few small randomized micro-steps with slight vertical wander and natural
      // inter-step timing. dir_ still flips each cycle so the net drift stays ~0 and
      // the pointer never walks off screen. moveAmt_ is the amplitude ceiling, delayMs_
      // the base cadence (both still tuned live with the arrows).
      int steps = 2 + (int)random(0, 3);                 // 2..4 micro-moves
      int amp   = moveAmt_ > 0 ? moveAmt_ : 1;
      for (int i = 0; i < steps; ++i) {
        int dx = (int)random(1, amp + 1) * dir_;         // forward glide this cycle
        int dy = (int)random(-amp, amp + 1) / 2;         // gentle vertical wander
        mouse_.move(dx, dy);
        delay(12 + (int)random(0, 20));                  // natural, slightly irregular
      }
      lastMove_ = millis();
      frame_ = 1 - frame_;
      dir_ = -dir_;                                      // net-zero horizontal drift
      // Vary the wait so it isn't metronomic; ~1 in 10 cycles takes a longer "human" pause.
      // BUT at delay==0 the user wants it to NEVER stop moving: no jitter, no human pause,
      // so it moves every tick continuously.
      if (delayMs_ == 0) {
        nextDelay_ = 0;
      } else {
        nextDelay_ = delayMs_ + (unsigned long)random(0, (long)(delayMs_ / 2 + 1))
                   + ((random(0, 10) == 0) ? 1500UL : 0UL);
      }
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    mouse_.end();
    // V1 runMouseJiggler() ends with waitAndReturnToMenu("Stopping MouseJiggler").
    waitMsg(ctx, "Stopping MouseJiggler");
  }

 private:
  // V1 waitAndReturnToMenu(): clear, size 1.5, menuTextUnfoc, message centered
  // horizontally (charWidth 10) and vertically, held a fixed 1500ms. The string
  // ("Stopping MouseJiggler", 21 chars) fits one line at the V1 24-char width.
  void waitMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (W - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10
    if (startX < 0) startX = 0;
    int startY = (H - lay::px(d, 12)) / 2;                        // V1: single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                      // V1: 1.5s hold then drawMenu()
  }
  void drawInfo(Context& ctx) {
    Display& d = ctx.display;
    char l[32];
    d.fillRect(0, 0, d.width(), lay::px(d, 24), color::Black);
    // V1 sets setTextSize(1.5) once and never resets it, so displayInfo renders
    // at 1.5 (it only re-sets the color, not the size).
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));  // V1 menuTextUnFocusedColor
    // V1 columns at x=50; keep them on >=240 but pull each row on-screen on the 128px Mini.
    auto row = [&](int x, int y, const char* s){ int tw = d.textWidth(s);
      if (x + tw > d.width()) x = d.width() - tw; if (x < 0) x = 0; d.text(x, y, s); };
    snprintf(l, sizeof(l), "< Delay:%lums >", (unsigned long)delayMs_);  row(lay::px(d, 50), 0, l);
    snprintf(l, sizeof(l), "^  Move:%dpx  v", moveAmt_);                 row(lay::px(d, 50), lay::px(d, 20), l);
  }
  void drawBunny(Context& ctx, int frame) {
    Display& d = ctx.display;
    // Anchor the bunny block to the bottom of the panel: by = height-35 == 100 on the 135px
    // Cardputer and == lay::px(d,100) on taller panels (ref-safe), but stays on-screen on 128.
    int by = d.height() - lay::px(d, 35);
    d.fillRect(0, by, d.width(), lay::px(d, 48), color::Black);
    // V1 inherits the never-reset setTextSize(1.5); drawBunny sets no size.
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));  // V1 menuTextUnFocusedColor
    auto bt = [&](int x, int y, const char* s){ int tw = d.textWidth(s);
      if (x + tw > d.width()) x = d.width() - tw; if (x < 0) x = 0; d.text(x, y, s); };
    if (frame == 1) {
      bt(lay::px(d, 40), by,                "()-() (\\__/)");
      bt(lay::px(d, 30), by + lay::px(d, 12), "  \\\"/  (o.o )");
      bt(lay::px(d, 30), by + lay::px(d, 24), "   `   <   <");
    } else {
      bt(lay::px(d, 80), by,                " (\\__/) ()-()");
      bt(lay::px(d, 70), by + lay::px(d, 12), "  ( o.o)  \\\"/");
      bt(lay::px(d, 70), by + lay::px(d, 24), "   >   >   ` ");
    }
  }
  USBHIDMouse& mouse_ = s_jigMouse;   // session-lifetime object (see s_jigMouse)
  // V1 file-scope globals (delayBetweenMoves/lastMoveTime/moveAmount): never
  // reset per run, so the tuned delay/move and the stale lastMoveTime survive
  // re-entry. Each entry is a fresh module instance, so these must be static to
  // persist like the V1 globals did.
  static inline unsigned long delayMs_   = 2000;
  static inline unsigned long lastMove_  = 0;
  static inline unsigned long nextDelay_ = 2000;   // randomized cadence (human-like)
  static inline int           moveAmt_   = 30;
  int                         dir_ = 1, frame_ = 0;  // V1 run-locals, reset per run
};

}  // namespace evil

#else  // ---- classic ESP32 (no USB-OTG): inert stub so every board links ----
#include "../../core/module.h"
namespace evil {
class JigglerModule : public Module {
 public:
  const char* name() const override { return "Mouse Jiggler"; }
  uint32_t    caps() const override { return CAP_USB_HOST; }
  bool enter(Context&) override { return false; }  // no native USB gadget on this SoC
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif
