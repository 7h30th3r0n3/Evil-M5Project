#pragma once
// Scan Network List - faithful port of V1 ListNetworkAnalysis() + listScanFiles()
// + displayFileList() (ino 18780). Lists the saved scan reports under
// /evil/NetworkScan (the V1 scanFolder, same folder Scan Network Full writes),
// and on SELECT opens one in a scrollable viewer. Pure SD reader, no network.
// Device-agnostic: Display/Nav/Storage only.
#include <Arduino.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/list_view.h"   // shared themed card list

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

class NetScanListModule : public Module {
 public:
  const char* name() const override { return "Scan Network List"; }
  uint32_t    caps() const override { return CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    files_.clear(); sel_ = 0; top_ = 0; vtop_ = 0; st_ = LIST;
    // V1 listScanFiles() creates scanFolder as a side effect (ino 18665-18667).
    if (!storage().exists("/evil/NetworkScan")) storage().mkdirs("/evil/NetworkScan");
    // V1 listScanFiles(): only .txt reports are listed (ino 18672).
    fs::File dir = storage().open("/evil/NetworkScan", "r", false);
    if (dir && dir.isDirectory()) {
      for (fs::File e = dir.openNextFile(); e; e = dir.openNextFile()) {
        if (!e.isDirectory()) { String n = e.name(); int s = n.lastIndexOf('/'); if (s >= 0) n = n.substring(s + 1);
          if (n.endsWith(".txt")) files_.push_back(n); }
        e.close();
      }
    }
    if (dir) dir.close();
    emptyT_ = millis();   // V1 empty path: show message, delay(2000), auto-return
    draw(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (st_ == LIST) {
      int n = (int)files_.size();
      // V1 ListNetworkAnalysis(): empty -> 2s message, then back to menu (ino 18800).
      if (n == 0) { if (millis() - emptyT_ >= 2000) return Tick::DONE; return Tick::CONTINUE; }
      // V1 displayFileList() exits on BACKSPACE via waitAndReturnToMenu() (ino 18729/18810).
      if (ctx.nav == Nav::BACK) { returnToMenu(ctx); return Tick::DONE; }
      int rows = listRows(ctx);
      // V1: clamp at the ends, no wrap (ino 18712/18719).
      if (ctx.nav == Nav::UP)   { sel_ = (sel_ > 0) ? sel_ - 1 : 0; if (sel_ < top_) top_ = (top_ > 0) ? top_ - 1 : 0; draw(ctx); }
      if (ctx.nav == Nav::DOWN) { sel_ = (sel_ < n - 1) ? sel_ + 1 : n - 1;
        if (sel_ >= top_ + rows) { int mx = n - rows; if (mx < 0) mx = 0; top_ = (top_ + 1 < mx) ? top_ + 1 : mx; } draw(ctx); }
      if (ctx.nav == Nav::SELECT) { openFile(ctx); }
    } else {  // VIEW (V1 viewFileContent, ino 18739)
      int rows = viewRows(ctx);
      // #39: ENTER or BACKSPACE both exit the viewer back to the list (V1 only
      // honoured ENTER; user asked for backspace-as-return like other lists).
      if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) { st_ = LIST; draw(ctx); }
      if (ctx.nav == Nav::UP)   { vtop_ = (vtop_ > 0) ? vtop_ - 1 : 0; draw(ctx); }
      if (ctx.nav == Nav::DOWN) { if ((int)view_.size() > rows && vtop_ < (int)view_.size() - rows) { vtop_++; draw(ctx); } }
    }
    return Tick::CONTINUE;
  }

 private:
  enum St { LIST, VIEW };
  // V1 line heights: list rows 12px (ino 18685), viewer rows 10px (ino 18759).
  int listRows(Context& ctx) const { int r = ctx.display.height() / lay::px(ctx.display, 12); return r > 0 ? r : 1; }
  int viewRows(Context& ctx) const { int r = ctx.display.height() / lay::px(ctx.display, 10); return r > 0 ? r : 1; }

  void openFile(Context& ctx) {
    view_.clear(); vtop_ = 0;
    fs::File f = storage().open((String("/evil/NetworkScan/") + files_[sel_]).c_str(), "r", false);
    if (f) { while (f.available() && view_.size() < 2000) { String l = f.readStringUntil('\n'); l.trim(); view_.push_back(l); } f.close(); }  // V1 unbounded; raised 400->2000 (heap, freed on exit)
    st_ = VIEW; draw(ctx);
  }

  // V1 waitAndReturnToMenu("Return to menu.") (ino 8041/18810): centered size 1.5,
  // menuTextUnFocusedColor on black, held 1500ms before the menu redraws.
  void returnToMenu(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    const char* msg = "Return to menu.";
    int tw = d.textWidth(msg);
    int x = (d.width() - tw) / 2; if (x < 0) x = 0;
    int y = (d.height() - lay::px(d, 12)) / 2; if (y < 0) y = 0;
    d.text(x, y, msg);
    d.flush();
    delay(1500);
  }

  void draw(Context& ctx) {
    Display& d = ctx.display;
    if (st_ == LIST) {
      if (files_.empty()) {
        d.clear(color::Black);
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
        d.text(0, 0, "No scan files found."); d.flush(); return;
      }
      evil::drawCardList(d, "Scan Network List", (int)files_.size(), sel_,
                         [this](int i) { return files_[i]; });
      return;   // drawCardList already cleared, drew and flushed
    } else {
      // V1 viewFileContent(): no taskbar, rows from y=0, lineHeight 10, size 1.3,
      // menuTextUnFocusedColor on black, full line (no truncation).
      d.clear(theme().menuBg);
      d.setText(theme().menuTextUnfoc, theme().menuBg, 1.3f * lay::scale(d));
      const int LH = lay::px(d, 10);
      int rows = viewRows(ctx);
      for (int i = 0; i < rows && (vtop_ + i) < (int)view_.size(); ++i)
        d.text(lay::px(d, 5), i * LH, uifit::clampX(d, view_[vtop_ + i], lay::px(d, 5)).c_str());
    }
    d.flush();
  }

  St st_ = LIST;
  int sel_ = 0, top_ = 0, vtop_ = 0;
  uint32_t emptyT_ = 0;
  std::vector<String> files_, view_;
};

}  // namespace evil
