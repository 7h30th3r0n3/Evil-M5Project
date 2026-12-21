#pragma once
// Probe management - faithful ports of V1 listProbes()/deleteProbe()/
// deleteAllProbes(). All read /evil/probes.txt into a scrollable list
// (textSize 1.5, lineHeight 15).
// - Select Probe (V1 listProbes): wrap-around window, selected row always on top
//   (row 0, fillRect navy highlight). SELECT stores the SSID as the portal AP
//   SSID (cfg "portal_ssid").
// - Delete Probe (V1 deleteProbe): sliding window from selected (top), text-color
//   highlight only, 8 rows. SELECT -> confirm "Delete <ssid> probe?" -> removes
//   the first file line equal to that SSID.
// - Delete All Probes (V1 deleteAllProbes): confirm -> truncates the file.
// Confirm popup mirrors V1 confirmPopup(): plain "Y" (green) / "N" (red), no
// cursor, no default; 'y' confirms, 'n' cancels (LEFT/RIGHT = Y/N on keyless
// boards). Result screen mirrors V1 waitAndReturnToMenu(): word-wrapped, centered,
// auto-returns after 1500 ms with no keypress.
// Device-agnostic.
#include <Arduino.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"     // responsive layout helpers (lay::px/body/title)
#include "../../core/marquee.h"    // shared focused-row SSID marquee (unified AP-list scroll)

namespace evil {

namespace probe_mgmt {
inline void load(std::vector<String>& out) {
  out.clear();
  storage().forEachLine("/evil/probes.txt", [&](const String& l) {
    String s = l; s.trim();
    if (s.length() && out.size() < 100) out.push_back(s);   // V1 MAX_SSIDS_Karma=100
    return true;
  });
}
inline bool rewrite(const std::vector<String>& v) {
  String data;
  for (auto& s : v) { data += s; data += '\n'; }
  return storage().writeText("/evil/probes.txt", data);
}
}  // namespace probe_mgmt

// Shared scrollable probe list; subclasses act on SELECT.
class ProbeListBase : public Module {
 public:
  uint32_t caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t heapBudgetK() const override { return 10; }

  bool enter(Context& ctx) override {
    probe_mgmt::load(items_);
    sel_ = 0; confirm_ = false; dirty_ = true;
    if (items_.empty()) { message(ctx, "No probes found"); }
    return true;
  }

  Tick loop(Context& ctx) override {
    // V1 waitAndReturnToMenu: show message, auto-return after 1500 ms (no key).
    if (done_) { if (millis() - doneAt_ >= 1500) return Tick::DONE; return Tick::CONTINUE; }
    if (confirm_) {
      // Delete confirm: SELECT=Yes / BACK=No so the 2-button StickS3 answers at the nav
      // floor (BACK=cancel is the safe default for a destructive prompt). y/n + LEFT/RIGHT bonus.
      bool yes = (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::LEFT  || ctx.nav == Nav::SELECT);
      bool no  = (ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::RIGHT || ctx.nav == Nav::BACK);
      if (yes)      { confirm_ = false; onConfirmed(ctx); }
      else if (no)  { confirm_ = false; message(ctx, cancelMsg()); }
      return Tick::CONTINUE;
    }
    switch (ctx.nav) {
      case Nav::BACK:   return Tick::DONE;
      case Nav::UP:     sel_ = (sel_ - 1 + (int)items_.size()) % items_.size(); dirty_ = true; break;
      case Nav::DOWN:   sel_ = (sel_ + 1) % items_.size(); dirty_ = true; break;
      case Nav::SELECT: onSelect(ctx); break;
      default: break;
    }
    if (dirty_) { draw(ctx); dirty_ = false; }
    else if (mq_.advance(ctx.display, focW_, focSz_)) dirty_ = true;   // scroll the focused name via a normal redraw
    return Tick::CONTINUE;
  }

 protected:
  virtual void onSelect(Context& ctx) = 0;
  virtual void onConfirmed(Context& ctx) { (void)ctx; }
  virtual const char* cancelMsg() const { return "Cancelled"; }

  // V1 listProbes draw: wrap-around window, selected always on row 0 (top),
  // fillRect navy highlight, 9 rows, y = i*15 + 1, no truncation.
  virtual void draw(Context& ctx) {
    Display& d = ctx.display;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const int lh = d.fontHeight() + lay::px(d, 3);   // V1 lineHeight 15 (fontHeight 12 + 3) at size 1.5
    const int maxD = d.height() / lh;                // V1 9 rows on the 135px Cardputer
    d.clear(theme().menuBg);
    int n = (int)items_.size(); if (n == 0) { d.flush(); return; }
    for (int i = 0; i < maxD; i++) {
      int idx = (sel_ + i) % n; int y = i * lh + lay::px(d, 1);
      if (i == 0) {
        d.fillRect(0, y, d.width(), lh, theme().menuSelBg);
        d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d));
        // scroll the selected probe name when it overflows (unified AP-list marquee)
        int availW = d.width() - lay::px(d, 5);
        mq_.setFocus((uint32_t)idx, items_[idx].c_str());
        char vbuf[64]; mq_.visible(d, vbuf, sizeof vbuf, availW, lay::title(d));
        d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d));
        d.text(lay::px(d, 5), y, vbuf);
        focW_ = availW; focSz_ = lay::title(d);
      } else {
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
        d.text(lay::px(d, 5), y, items_[idx].c_str());
      }
    }
    d.flush();
  }

  void startConfirm(Context& ctx, const String& q) { confirm_ = true; cq_ = q; drawConfirm(ctx); }
  // V1 confirmPopup draw: message centered (len*9) at H/2, plain "Y" green (60,110)
  // and "N" red (W-60,110), no selection cursor.
  void drawConfirm(Context& ctx) {
    Display& d = ctx.display; int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    int sx = (W - (int)cq_.length() * lay::px(d, 9)) / 2; if (sx < 0) sx = 0;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d)); d.text(sx, H / 2, cq_.c_str());
    d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 60), lay::px(d, 110), "Y");
    d.setText(color::Red, theme().menuBg, lay::title(d));   d.text(W - lay::px(d, 60), lay::px(d, 110), "N");
    d.flush();
  }
  // V1 waitAndReturnToMenu: word-wrap (charWidth 10), centered H+V, then dwell.
  void message(Context& ctx, const char* m) {
    Display& d = ctx.display; int W = d.width(), H = d.height();
    const int charWidth = lay::px(d, 10); int maxChars = W / charWidth; if (maxChars < 1) maxChars = 1;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const int lineSp = d.fontHeight();   // V1 12px line pitch at size 1.5
    std::vector<String> lines; String cur = ""; String msg = m;
    for (int i = 0; i < (int)msg.length(); i++) {
      char c = msg.charAt(i);
      if (c == ' ' && (int)cur.length() >= maxChars) { lines.push_back(cur); cur = ""; }
      cur += c;
      if ((int)cur.length() >= maxChars) {
        int ls = cur.lastIndexOf(' ');
        if (ls != -1) { lines.push_back(cur.substring(0, ls)); cur = cur.substring(ls + 1); }
        else { lines.push_back(cur); cur = ""; }
      }
    }
    if (cur.length() > 0) lines.push_back(cur);
    int totalH = (int)lines.size() * lineSp;
    int startY = (H - totalH) / 2;
    for (int i = 0; i < (int)lines.size(); i++) {
      int lw = (int)lines[i].length() * charWidth;
      int sx = (W - lw) / 2; if (sx < 0) sx = 0;
      d.text(sx, startY + i * lineSp, lines[i].c_str());
    }
    d.flush();
    done_ = true; doneAt_ = millis();
  }

  std::vector<String> items_;
  int  sel_ = 0;
  bool dirty_ = true, done_ = false, confirm_ = false;
  uint32_t doneAt_ = 0;
  String cq_;
  Marquee mq_;                 // focused-row name scroll (shared AP-list marquee)
  int focW_ = 0; float focSz_ = 1.0f;
};

class SelectProbeModule : public ProbeListBase {
 public:
  const char* name() const override { return "Select Probe"; }

  // V1 serial verbs list_probes / select_probes <i> (ino ~4178, listProbesSerial /
  // selectProbeSerial). Reachable only while this module is the active one (V2
  // one-module model: the kernel routes unrecognised serial lines to the running
  // module's onSerial). Both drive the module's already-loaded probe list (items_,
  // populated in enter() from /evil/probes.txt); select stores the probe as the
  // portal AP SSID via the same cfg key the on-screen SELECT uses (V1 clonedSSID).
  bool onSerial(const char* line) override {
    String a(line); a.trim();
    if (a == "list_probes") {
      Serial.println(F("List of Probes:"));
      for (int i = 0; i < (int)items_.size(); i++)
        Serial.println(String(i) + ": " + items_[i]);
      return true;
    }
    if (a.startsWith("select_probes ")) {
      int index = a.substring(String("select_probes ").length()).toInt();
      if (index >= 0 && index < (int)items_.size()) {
        storage().cfgSetStr("portal_ssid", items_[index]);
        Serial.println("Probe selected: " + items_[index]);
      } else {
        Serial.println(F("Probe index not found."));
      }
      return true;
    }
    return false;
  }
 protected:
  void onSelect(Context& ctx) override {
    // Feed the shared portal AP SSID (the SAME cfg key "Set Wifi SSID" writes), so a
    // following Portal / Evil Twin / Karma reuses this probe (user feedback #17). Message
    // now says "-> SSID set" so the effect is visible, not a bare "selected".
    storage().cfgSetStr("portal_ssid", items_[sel_]);
    message(ctx, (items_[sel_] + " -> SSID set").c_str());
  }
};

class DeleteProbeModule : public ProbeListBase {
 public:
  const char* name() const override { return "Delete Probe"; }
 protected:
  const char* cancelMsg() const override { return "Return to menu"; }  // V1 deleteProbe
  void onSelect(Context& ctx) override { startConfirm(ctx, "Delete " + items_[sel_] + " probe?"); }
  // V1 deleteProbe draw: sliding window from selected (top), text-color highlight
  // only (no fillRect), 8 rows, y = i*15 + 10, truncate to 21 chars.
  void draw(Context& ctx) override {
    Display& d = ctx.display;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const int lh = d.fontHeight() + lay::px(d, 3), maxD = 8;   // V1 lineHeight 15 at size 1.5, 8 rows
    d.clear(theme().menuBg);
    int n = (int)items_.size();
    for (int i = 0; i < maxD && i + sel_ < n; i++) {
      int idx = sel_ + i;
      bool foc = (idx == sel_);
      d.setText(foc ? theme().menuTextFocus : theme().menuTextUnfoc, theme().menuBg, lay::title(d));
      if (foc) {   // scroll the selected probe name when it overflows (unified AP-list marquee)
        int availW = d.width() - lay::px(d, 5);
        mq_.setFocus((uint32_t)idx, items_[idx].c_str());
        char vbuf[64]; mq_.visible(d, vbuf, sizeof vbuf, availW, lay::title(d));
        d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));
        d.text(lay::px(d, 5), i * lh + lay::px(d, 10), vbuf);
        focW_ = availW; focSz_ = lay::title(d);
      } else {
        String s = items_[idx]; if (s.length() > 21) s = s.substring(0, 21);
        d.text(lay::px(d, 5), i * lh + lay::px(d, 10), s.c_str());
      }
    }
    d.flush();
  }
  void onConfirmed(Context& ctx) override {
    // V1 removeProbeFromFile: delete the FIRST file line equal to the SSID.
    String tgt = items_[sel_];
    bool removed = false;
    std::vector<String> keep;
    for (auto& s : items_) {
      if (!removed && s == tgt) { removed = true; continue; }
      keep.push_back(s);
    }
    bool ok = removed && probe_mgmt::rewrite(keep);
    if (ok) { items_ = keep; message(ctx, (tgt + " deleted").c_str()); }
    else    message(ctx, "Error deleting probe");   // V1 failure path
  }
};

class DeleteAllProbesModule : public ProbeListBase {
 public:
  const char* name() const override { return "Delete All Probes"; }
  bool enter(Context& ctx) override {
    startConfirm(ctx, "Delete All Probes ?");   // V1 goes straight to the confirm
    return true;
  }
 protected:
  const char* cancelMsg() const override { return "Deletion cancelled"; }  // V1 deleteAllProbes
  void onSelect(Context& ctx) override { (void)ctx; }
  void onConfirmed(Context& ctx) override {
    bool ok = storage().writeText("/evil/probes.txt", "");
    if (ok) {
      message(ctx, "Deleted successfully");
      Serial.println(F("-------------------"));   // V1 deleteAllProbes success banner
      Serial.println(F("Probes deleted successfully"));
      Serial.println(F("-------------------"));
    } else {
      message(ctx, "Error..");                    // V1 failure path
      Serial.println(F("-------------------"));
      Serial.println(F("Error opening file for deletion"));
      Serial.println(F("-------------------"));
    }
  }
};

}  // namespace evil
