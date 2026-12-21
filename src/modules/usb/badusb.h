#pragma once

// Per-board gating (additive, same mechanism as src/core/usb_ncm.cpp): this module
// is a native USB-OTG gadget (TinyUSB / USBHID*). Classic-ESP32 boards (Core2, CYD)
// have no USB-OTG peripheral, so <USB.h> and the HID/MSC classes do not exist there.
// On those SoCs the whole module is replaced by an inert stub so the firmware links;
// the kernel already refuses it at launch because the board lacks CAP_USB_HOST.
#include "soc/soc_caps.h"
#if defined(SOC_USB_OTG_SUPPORTED) && SOC_USB_OTG_SUPPORTED
// BadUSB - faithful port of V1 badUSB()/showScriptOptions()/runScript()/
// key_input(). USB HID keyboard gadget that replays DuckyScript payloads from
// /evil/BadUsbScript on the SD. Main menu (Script on SD / Keyboard Layout),
// 11-layout picker (chooseKb), script picker, and the full DuckyScript command
// set from key_input() ported (REPEAT, DELAY, STRING/STRINGLN, every modifier
// combo, arrows, F1-F12, named keys), including the "run unknown line as
// STRINGLN" fallback and the 7-line scrolling progress view.
#include <Arduino.h>
#include <vector>
#include <initializer_list>
#include <USB.h>
#include <USBHIDKeyboard.h>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"   // responsive lay:: helpers (byte-for-byte on the Cardputer)
#include "../../core/kernel.h"   // kernelLaunchArg() for web /run-badusb-script one-shot

namespace evil {

// ONE USBHIDKeyboard for the whole session, like V1's global. The core registers only the
// FIRST instance ever constructed (static `initialized` + addDevice(this)). As a module
// member it was first built by the kernel's boot metadata scan and then deleted, leaving
// the HID table pointing at freed memory: every later USB.begin() (this module, BadUSB,
// SD on USB, Lockpicker...) served a HID descriptor through a dangling pointer and the
// device never enumerated / hung. A static object is built once and never destroyed.
static USBHIDKeyboard s_badKb;

class BadUsbModule : public Module {
 public:
  const char* name() const override { return "BadUSB"; }
  uint32_t    caps() const override { return CAP_USB_HOST | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    (void)ctx;
    USB.begin();
    scripts_.clear();
    fs::File dir = storage().open("/evil/BadUsbScript", "r", false);
    if (dir) {
      for (fs::File e = dir.openNextFile(); e; e = dir.openNextFile()) {
        if (!e.isDirectory() && scripts_.size() < 64) {
          String n = e.name(); int sl = n.lastIndexOf('/'); if (sl >= 0) n = n.substring(sl + 1);
          scripts_.push_back(n);
        }
        e.close();
      }
      dir.close();
    }
    state_ = MENU; sel_ = 0; top_ = 0; kbChosen_ = false; dirty_ = true;
    // V1 /run-badusb-script: launched with a script name (kernelLaunchArg) runs it
    // directly with the default layout, skipping the picker, then returns to the menu.
    launchScript_ = kernelLaunchArg();
    return true;
  }

  Tick loop(Context& ctx) override {
    if (launchScript_.length()) {   // web-triggered one-shot run
      String s = launchScript_; launchScript_ = "";
      runScript(ctx, s);
      return Tick::DONE;
    }
    switch (state_) {
      case MENU:   return runMenu(ctx);
      case LAYOUT: return runLayout(ctx);
      case LIST:   return runList(ctx);
      case DONE_S: if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) return Tick::DONE; break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; kb_.releaseAll(); kb_.end(); }

 private:
  enum State { MENU, LAYOUT, LIST, DONE_S };
  static constexpr int VIS = 11;   // V1 loopOptions: maxVisibleLines 11 (row pitch is now lay::px(d,12))
  static constexpr int kDef = 50;       // DEF_DELAY (V1 "#define DEF_DELAY 50")
  static constexpr int kFailAll = 52;   // == the number of cmdFail++ checks below; keep in sync.
                                        // When every check misses, a plain line runs as STRINGLN.

  void drawList(Context& ctx, const char* title, const std::vector<String>& items) {
    (void)title;   // V1 loopOptions ignores the title/displayTitle args: no title bar is drawn.
    Display& d = ctx.display;
    const int ROW_H = lay::px(d, 12);   // V1 lineHeight 12, scaled for the screen
    d.clear(color::Black);   // V1: M5.Display.clear() -> black (not the theme bg)
    int n = (int)items.size();
    // VIS was 11 rows tuned for the 135px Cardputer; clamp to the rows this panel can show so the
    // 128px AWOK Mini does not scroll past its last visible line. fit() returns 11 on >=135px (ref-safe).
    const int vis = lay::fit(VIS, d.height() / (ROW_H > 0 ? ROW_H : 1));
    const int cols = d.width() / 6;   // 6px/char at size 1; clips a long name to the panel width
    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + vis) top_ = sel_ - vis + 1;
    for (int i = 0; i < vis && top_ + i < n; ++i) {
      int idx = top_ + i, y = i * ROW_H;   // V1: rows start at y=0, lineHeight 12
      bool f = (idx == sel_);
      if (f) d.fillRect(0, y, d.width(), ROW_H, theme().menuSelBg);
      d.setText(f ? theme().menuTextFocus : theme().menuTextUnfoc, f ? theme().menuSelBg : color::Black, lay::title(d));
      String it = items[idx];
      if ((int)it.length() > cols) it = it.substring(0, cols);   // >=240: cols>=40, so names are untouched
      d.text(lay::px(d, 5), y, it.c_str());    // V1 setCursor x = 5
    }
    if (n == 0) { d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); d.text(lay::px(d, 5), 0, "No script available."); }
    d.flush();
  }

  int navList(Context& ctx, int n) {   // selected index on SELECT, -2 on BACK, -1 otherwise
    switch (ctx.nav) {
      case Nav::UP:   if (n) { sel_ = (sel_ - 1 + n) % n; dirty_ = true; } break;
      case Nav::DOWN: if (n) { sel_ = (sel_ + 1) % n;     dirty_ = true; } break;
      case Nav::SELECT: return sel_;
      case Nav::BACK:   return -2;
      default: break;
    }
    return -1;
  }

  Tick runMenu(Context& ctx) {
    static const std::vector<String> items = {"Script on SD", "Keyboard Layout"};
    if (dirty_) { drawList(ctx, "Main Menu", items); dirty_ = false; }   // V1 loopOptions title "Main Menu" (never rendered)
    int r = navList(ctx, 2);
    if (r == -2) return Tick::DONE;
    if (r == 0) { state_ = LIST;   sel_ = 0; top_ = 0; dirty_ = true; }
    if (r == 1) { state_ = LAYOUT; sel_ = 0; top_ = 0; dirty_ = true; }
    return Tick::CONTINUE;
  }

  Tick runLayout(Context& ctx) {
    static const std::vector<String> names = {
      "US Inter","PT-BR ABNT2","PT-Portugal","AZERTY FR","es-Espanol","it-Italiano",
      "en-UK","de-DE","sv-SE","da-DK","hu-HU"};
    if (dirty_) { drawList(ctx, "Keyboard Layout", names); dirty_ = false; }
    int r = navList(ctx, (int)names.size());
    if (r == -2) { state_ = MENU; sel_ = 0; dirty_ = true; return Tick::CONTINUE; }
    if (r >= 0) { chooseKb(r); state_ = LIST; sel_ = 0; top_ = 0; dirty_ = true; }
    return Tick::CONTINUE;
  }

  Tick runList(Context& ctx) {
    if (dirty_) { drawList(ctx, "Choose Script", scripts_); dirty_ = false; }
    int r = navList(ctx, (int)scripts_.size());
    if (r == -2) { state_ = MENU; sel_ = 0; dirty_ = true; return Tick::CONTINUE; }
    if (r >= 0 && r < (int)scripts_.size()) {
      if (!kbChosen_) chooseKb(3);   // V1 default: AZERTY FR
      runScript(ctx, scripts_[r]);
      state_ = DONE_S;
    }
    return Tick::CONTINUE;
  }

  void chooseKb(int i) {
    const uint8_t* L[] = {
      KeyboardLayout_en_US, KeyboardLayout_pt_BR, KeyboardLayout_pt_PT, KeyboardLayout_fr_FR,
      KeyboardLayout_es_ES, KeyboardLayout_it_IT, KeyboardLayout_en_US, KeyboardLayout_de_DE,
      KeyboardLayout_sv_SE, KeyboardLayout_da_DK, KeyboardLayout_hu_HU};
    if (i < 0 || i > 10) i = 3;
    kb_.begin(L[i]); USB.begin(); kbChosen_ = true;
  }

  // Press modifiers; if the argument is a plain char, type it and release. If it
  // is a named key (ArgIsCmd), save Cmd and set Cmd=Argument, returning true so
  // the caller re-runs the command table (V1 "goto restart").
  bool pressMods(std::initializer_list<uint8_t> mods, bool argIsCmd, char argChar,
                 char* Cmd, char* OldCmd, const String& Argument) {
    for (uint8_t m : mods) kb_.press(m);
    if (!argIsCmd) { kb_.press(argChar); kb_.releaseAll(); return false; }
    strncpy(OldCmd, Cmd, 14); OldCmd[14] = '\0';
    strncpy(Cmd, Argument.c_str(), 14); Cmd[14] = '\0';
    return true;
  }

  void runScript(Context& ctx, const String& scriptName) {
    Display& d = ctx.display;
    // V1 runScript() always ensures a keyboard layout is begun (default AZERTY FR) before
    // running. The web one-shot path (launchScript_) calls runScript directly without going
    // through runList's picker, so without this guard kb_.begin()/USB.begin() never ran and
    // the HID keyboard stayed dead on web-triggered payloads.
    if (!kbChosen_) chooseKb(3);
    // V1 runScript(): fillScreen(menuBg) + "Preparing" (menuTextUnFocusedColor, size
    // left at 1.5 from loopOptions) then delay(200) before touching the file.
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 5), "Preparing"); d.flush();
    delay(200);
    String path = "/evil/BadUsbScript/" + scriptName;
    fs::File f = storage().open(path.c_str(), "r", false);
    // V1 open failure: nothing is drawn (the if(payloadFile) block is skipped),
    // just the trailing delay(1000)+releaseAll of key_input. Mirror that.
    if (!f) { delay(1000); kb_.releaseAll(); return; }
    kb_.releaseAll();
    // V1 key_input(): setTextSize(1), setCursor(5,5), fillScreen(menuBg), line=0.
    d.clear(theme().menuBg);
    int line = 0, yc = lay::px(d, 5);
    // V1 REPEAT re-runs the PREVIOUS command, so Cmd/Command/Argument must persist
    // across lines: a REPEAT line leaves them untouched, every non-REPEAT line fully
    // reassigns them in the else branch below. Declaring them per-line (as before)
    // left Cmd empty on a REPEAT line, so REPEAT emitted blank lines instead.
    String Command, Argument; char Cmd[15] = {0};
    while (f.available()) {
      String lineContent = f.readStringUntil('\n');
      if (lineContent.endsWith("\r")) lineContent.remove(lineContent.length() - 1);
      String RepeatTmp = lineContent.substring(0, lineContent.indexOf(' '));
      if (RepeatTmp == "REPEAT") {
        if (lineContent.indexOf(' ') > 0) { RepeatTmp = lineContent.substring(lineContent.indexOf(' ') + 1); if (RepeatTmp.toInt() == 0) { RepeatTmp = "1"; Serial.println(F("REPEAT argument NaN, repeating once")); } }
        else { RepeatTmp = "1"; Serial.println(F("REPEAT without argument, repeating once")); }   // V1 warnings
      } else {
        Command = lineContent.substring(0, lineContent.indexOf(' '));
        strncpy(Cmd, Command.c_str(), sizeof(Cmd) - 1);
        Argument = lineContent.substring(lineContent.indexOf(' ') + 1);
        RepeatTmp = "1";
      }
      for (uint16_t rep = 0; rep < (uint16_t)RepeatTmp.toInt(); ++rep) {
        char OldCmd[15] = {0};
        char argChar = Argument.charAt(0);
        bool argIsCmd = (Argument=="F1"||Argument=="F2"||Argument=="F3"||Argument=="F4"||Argument=="F5"||
                         Argument=="F6"||Argument=="F7"||Argument=="F8"||Argument=="F9"||Argument=="F10"||
                         Argument=="F11"||Argument=="F12"||Argument=="DELETE"||Argument=="TAB"||Argument=="ENTER");
        int cmdFail = 0;
        bool restart = true;
        while (restart) {
          restart = false;
          cmdFail = 0;
          if (!strcmp(Cmd,"REM")) { Serial.println(" // " + Argument); } else cmdFail++;   // V1: echo REM to serial
          if (!strcmp(Cmd,"DELAY")) delay(Argument.toInt()); else cmdFail++;
          if (!strcmp(Cmd,"DEFAULTDELAY")||!strcmp(Cmd,"DEFAULT_DELAY")) delay(kDef); else cmdFail++;
          if (!strcmp(Cmd,"STRING")) kb_.print(Argument); else cmdFail++;
          if (!strcmp(Cmd,"STRINGLN")) kb_.println(Argument); else cmdFail++;
          if (!strcmp(Cmd,"SHIFT")) { if (pressMods({KEY_LEFT_SHIFT}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"ALT")) { if (pressMods({KEY_LEFT_ALT}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"CTRL-ALT")) { if (pressMods({KEY_LEFT_ALT,KEY_LEFT_CTRL}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"CTRL-SHIFT")) { if (pressMods({KEY_LEFT_CTRL,KEY_LEFT_SHIFT}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"CTRL-GUI")) { if (pressMods({KEY_LEFT_CTRL,KEY_LEFT_GUI}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"ALT-SHIFT")) { if (pressMods({KEY_LEFT_ALT,KEY_LEFT_SHIFT}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"ALT-GUI")) { if (pressMods({KEY_LEFT_ALT,KEY_LEFT_GUI}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"GUI-SHIFT")) { if (pressMods({KEY_LEFT_GUI,KEY_LEFT_SHIFT}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"CTRL-ALT-SHIFT")) { if (pressMods({KEY_LEFT_ALT,KEY_LEFT_CTRL,KEY_LEFT_SHIFT}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"CTRL-ALT-GUI")) { if (pressMods({KEY_LEFT_ALT,KEY_LEFT_CTRL,KEY_LEFT_GUI}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"ALT-SHIFT-GUI")) { if (pressMods({KEY_LEFT_ALT,KEY_LEFT_SHIFT,KEY_LEFT_GUI}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"CTRL-SHIFT-GUI")) { if (pressMods({KEY_LEFT_CTRL,KEY_LEFT_SHIFT,KEY_LEFT_GUI}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"GUI")||!strcmp(Cmd,"WINDOWS")) { if (pressMods({KEY_LEFT_GUI}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"CTRL")||!strcmp(Cmd,"CONTROL")) { if (pressMods({KEY_LEFT_CTRL}, argIsCmd, argChar, Cmd, OldCmd, Argument)) { restart = true; continue; } } else cmdFail++;
          if (!strcmp(Cmd,"ESC")||!strcmp(Cmd,"ESCAPE")) { kb_.press(KEY_ESC); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"ENTER")) { kb_.press(KEY_RETURN); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"DOWNARROW")||!strcmp(Cmd,"DOWN")) { kb_.press(KEY_DOWN_ARROW); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"LEFTARROW")||!strcmp(Cmd,"LEFT")) { kb_.press(KEY_LEFT_ARROW); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"RIGHTARROW")||!strcmp(Cmd,"RIGHT")) { kb_.press(KEY_RIGHT_ARROW); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"UPARROW")||!strcmp(Cmd,"UP")) { kb_.press(KEY_UP_ARROW); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"BREAK")||!strcmp(Cmd,"PAUSE")) { kb_.press(KEY_PAUSE); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"CAPSLOCK")) { kb_.press(KEY_CAPS_LOCK); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"BACKSPACE")) { kb_.press(KEY_BACKSPACE); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"END")) { kb_.press(KEY_END); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"HOME")) { kb_.press(KEY_HOME); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"INSERT")) { kb_.press(KEY_INSERT); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"NUMLOCK")) { kb_.press(LED_NUMLOCK); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"PAGEUP")) { kb_.press(KEY_PAGE_UP); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"PAGEDOWN")) { kb_.press(KEY_PAGE_DOWN); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"PRINTSCREEN")) { kb_.press(KEY_PRINT_SCREEN); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"SCROLLOCK")) { kb_.press(KEY_SCROLL_LOCK); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"MENU")) { kb_.press(KEY_MENU); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F1")) { kb_.press(KEY_F1); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F2")) { kb_.press(KEY_F2); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F3")) { kb_.press(KEY_F3); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F4")) { kb_.press(KEY_F4); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F5")) { kb_.press(KEY_F5); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F6")) { kb_.press(KEY_F6); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F7")) { kb_.press(KEY_F7); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F8")) { kb_.press(KEY_F8); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F9")) { kb_.press(KEY_F9); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F10")) { kb_.press(KEY_F10); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F11")) { kb_.press(KEY_F11); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"F12")) { kb_.press(KEY_F12); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"TAB")) { kb_.press(KEY_TAB); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"DELETE")) { kb_.press(KEY_DELETE); kb_.releaseAll(); } else cmdFail++;
          if (!strcmp(Cmd,"SPACE")) { kb_.press(' '); kb_.releaseAll(); } else cmdFail++;
        }
        if (argIsCmd) { strncpy(Cmd, OldCmd, sizeof(Cmd) - 1); }
        kb_.releaseAll();

        // V1 scrolling progress view: size 1, 7 commands per screen, both the
        // Command line and the Argument line drawn each iteration (the Command is
        // in menuBg colour -> invisible unless the line was unsupported).
        if (line == 7) { d.clear(theme().menuBg); yc = lay::px(d, 5); line = 0; }
        line++;
        d.setText(theme().menuBg, theme().menuBg, lay::body(d));
        int lh = d.fontHeight();   // V1 println advances one font height (size 1)
        if (cmdFail == kFailAll) {   // unknown line -> run as STRINGLN (V1 behaviour)
          d.setText(color::Red, theme().menuBg, lay::body(d));
          d.text(lay::px(d, 5), yc, (Command + " -> Not Supported, running as STRINGLN").c_str()); yc += lh;
          if (Command != Argument) { kb_.print(Command); kb_.print(" "); kb_.println(Argument); }
          else kb_.println(Command);
        } else {
          d.text(lay::px(d, 5), yc, Command.c_str()); yc += lh;   // Command in menuBg colour = invisible
        }
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        d.text(lay::px(d, 5), yc, Argument.c_str()); yc += lh;
        d.flush();
        if (strcmp(Cmd, "REM") != 0) delay(kDef);
      }
    }
    f.close();
    Serial.println(F("Finished badusb payload execution..."));   // V1 end-of-payload serial marker
    // V1: key_input ends setTextSize(1.5); runScript prints "Payload Sent"
    // (menuTextUnFocusedColor) then delay(1000) + Kb.releaseAll().
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d)); d.text(lay::px(d, 5), yc, "Payload Sent"); d.flush();
    delay(1000);
    kb_.releaseAll();
  }

  USBHIDKeyboard& kb_ = s_badKb;   // session-lifetime object (see s_badKb)
  std::vector<String> scripts_;
  State  state_ = MENU;
  int    sel_ = 0, top_ = 0;
  bool   kbChosen_ = false, dirty_ = true;
  String launchScript_;   // non-empty when launched by web /run-badusb-script (run once, then DONE)
};

}  // namespace evil

#else  // ---- classic ESP32 (no USB-OTG): inert stub so every board links ----
#include "../../core/module.h"
namespace evil {
class BadUsbModule : public Module {
 public:
  const char* name() const override { return "BadUSB"; }
  uint32_t    caps() const override { return CAP_USB_HOST | CAP_SD; }
  bool enter(Context&) override { return false; }  // no native USB gadget on this SoC
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif
