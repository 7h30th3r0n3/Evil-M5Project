#pragma once
// FileManager - faithful port of V1 fileManager(): SD browser. DIR header
// (yellow) + grey divider, folders cyan, files light-grey, navy selection bar,
// 11px rows from y=28. ENTER enters folder / ".." up, 'p' previews a text file,
// 'd' deletes (confirm). The preview is the full V1 previewTextFile(): it loads up
// to 2000 lines into RAM and scrolls vertically (UP/DOWN) and horizontally
// (LEFT/RIGHT) under a "File:" header. Device-agnostic: Display/Nav/key/Storage.
#include <Arduino.h>
#include <vector>
#include "../../core/sd_card.h"
#include "../../core/module.h"
#include "../../core/board.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive layout helpers (lay::)
#include "../../core/list_view.h"   // shared themed card list

namespace evil {

class FileManagerModule : public Module {
 public:
  const char* name() const override { return "FileManager"; }
  uint32_t    caps() const override { return CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override { path_ = "/"; cursor_ = 0; top_ = 0; load(); dirty_ = true; return true; }

  Tick loop(Context& ctx) override {
    if (preview_) { tickPreview(ctx); return Tick::CONTINUE; }
    int total = (int)names_.size();
    switch (ctx.nav) {
      case Nav::BACK: return Tick::DONE;
      case Nav::UP:   if (total) { cursor_ = (cursor_ == 0) ? total - 1 : cursor_ - 1; fixTop(ctx.display); dirty_ = true; } break;
      case Nav::DOWN: if (total) { cursor_ = (cursor_ + 1) % total; fixTop(ctx.display); dirty_ = true; } break;
      case Nav::SELECT: if (total) activate(ctx); break;
      default: break;
    }
    if ((ctx.key == 'p' || ctx.nav == Nav::LEFT) && total && !folder_[cursor_] && names_[cursor_] != "..") { showPreview(ctx); }  // LEFT=preview (nav floor); delete stays explicit 'd' (destructive)
    else if (ctx.key == 'd' && total && !folder_[cursor_] && names_[cursor_] != "..") { confirmDelete(ctx); }
    if (dirty_) { draw(ctx.display); dirty_ = false; }
    return Tick::CONTINUE;
  }

 private:
  // Responsive row metrics. On the Cardputer (135px) rowH(d)==15 and visRows(d)==
  // (135-28)/15==7, byte-identical to the former kRowH=15 / kVis=7 constants; on a
  // taller panel both grow so the list fills the screen without row overlap.
  int rowH(Display& d) { return lay::px(d, 15); }
  int visRows(Display& d) { int r = rowH(d); return r > 0 ? (d.height() - lay::px(d, 28)) / r : 1; }
  // Preview column budget, computed LIVE from screen width at the body font (was a fixed 26,
  // a V1 constant that overflowed when the body glyph is wider than V1's 6px -> text ran off
  // the right edge). Measures the actual glyph width so the window fits any screen/font.
  int pvCols(Display& d) {
    d.setText(color::Gray, color::Black, lay::body(d));
    int cw = d.textWidth("0"); if (cw < 1) cw = 6;
    int n = (d.width() - lay::px(d, 7)) / cw;
    return n < 4 ? 4 : n;
  }

  void load() {
    names_.clear(); folder_.clear();
    fs::File dir = storage().open(path_.c_str(), "r", false);
    if (dir) { fs::File e; while ((e = dir.openNextFile())) {
      String n = e.name(); int sl = n.lastIndexOf('/'); if (sl >= 0) n = n.substring(sl + 1);
      names_.push_back(n); folder_.push_back(e.isDirectory()); e.close();
      if (names_.size() >= 256) break; } dir.close(); }
    if (path_ != "/") { names_.insert(names_.begin(), ".."); folder_.insert(folder_.begin(), true); }
    if (cursor_ >= (int)names_.size()) cursor_ = 0;
    top_ = 0;
  }
  void fixTop(Display& d) {
    int vis = visRows(d);
    if (cursor_ < top_) top_ = cursor_;
    else if (cursor_ >= top_ + vis) top_ = cursor_ - vis + 1;
    if (top_ < 0) top_ = 0;
  }
  void activate(Context& ctx) {
    String sel = names_[cursor_];
    if (sel == "..") { int sl = path_.lastIndexOf('/'); path_ = (sl > 0) ? path_.substring(0, sl) : "/"; cursor_ = 0; load(); }
    else if (folder_[cursor_]) { path_ += (path_ == "/" ? "" : "/") + sel; cursor_ = 0; load(); }
    else { dumpToSerial(fullSel()); }  // V1: scanFileManager() dumps the whole file to Serial
    dirty_ = true;
  }
  // V1 scanFileManager(): open the file and write its entire contents, byte by
  // byte, to the serial port between "Opening <path>:" and "--- end of file ---".
  void dumpToSerial(const String& p) {
    fs::File f = storage().open(p.c_str(), "r", false);
    if (!f) { Serial.printf("Error: cannot open %s\n", p.c_str()); return; }
    Serial.printf("Opening %s:\n", p.c_str());
    while (f.available()) { char c = f.read(); Serial.write(c); }
    Serial.println(F("\n--- end of file ---"));
    f.close();
  }
  String fullSel() { return (path_ == "/" ? "/" : path_ + "/") + names_[cursor_]; }

  // V1 previewTextFile(): load the whole file (capped at 2000 lines) into RAM and
  // scroll it vertically (UP/DOWN) and horizontally (LEFT/RIGHT). Header "File:".
  void showPreview(Context& ctx) {
    pvLines_.clear(); pvTop_ = 0; pvLeft_ = 0;
    pvName_ = names_[cursor_];
    fs::File f = storage().open(fullSel().c_str(), "r", false);
    if (f) {
      const size_t kMaxPreviewLines = 2000;  // V1 FM_MAX_PREVIEW_LINES: bound heap
      const size_t kMaxLineLen = 512;         // cap each line (minified/binary files)
      const size_t kMaxBytes = 48 * 1024;     // and total RAM, so a huge file cannot OOM
      size_t total = 0;
      while (f.available() && pvLines_.size() < kMaxPreviewLines && total < kMaxBytes) {
        String l = f.readStringUntil('\n');
        if (l.endsWith("\r")) l.remove(l.length() - 1);
        if (l.length() > kMaxLineLen) l.remove(kMaxLineLen);
        total += l.length() + 1;
        pvLines_.push_back(l);
      }
      f.close();
    }
    preview_ = true;
    drawPreview(ctx.display);   // render now; leave dirty_ false so the browser
    dirty_ = false;            // draw at the end of this frame does not overwrite it
  }

  void tickPreview(Context& ctx) {
    const int nRows = visRows(ctx.display);
    switch (ctx.nav) {
      case Nav::BACK: preview_ = false; pvLines_.clear(); dirty_ = true; return;
      case Nav::UP:    if (pvTop_ > 0) { pvTop_--; dirty_ = true; } break;
      case Nav::DOWN:  if (pvTop_ + nRows < (int)pvLines_.size()) { pvTop_++; dirty_ = true; } break;
      case Nav::LEFT:  if (pvLeft_ > 0) { pvLeft_--; dirty_ = true; } break;
      case Nav::RIGHT: {
        int maxLen = 0;
        for (auto& L : pvLines_) if ((int)L.length() > maxLen) maxLen = L.length();
        int nCols = pvCols(ctx.display);  // horizontal-scroll limit = on-screen column budget
        if (pvLeft_ + nCols < maxLen) { pvLeft_++; dirty_ = true; }
        break;
      }
      case Nav::SELECT: {   // StickS3 has no LEFT/RIGHT: page horizontally with wrap so the tail of wide lines is readable
        int maxLen = 0;
        for (auto& L : pvLines_) if ((int)L.length() > maxLen) maxLen = L.length();
        int nCols = pvCols(ctx.display), last = maxLen - nCols; if (last < 0) last = 0;
        pvLeft_ = (pvLeft_ >= last) ? 0 : (pvLeft_ + nCols < last ? pvLeft_ + nCols : last);
        dirty_ = true;
        break;
      }
      default: break;
    }
    if (dirty_) { drawPreview(ctx.display); dirty_ = false; }
  }

  void drawPreview(Display& d) {
    const int areaY = lay::px(d, 13), lineH = lay::px(d, 11), nRows = visRows(d);
    const int nCols = pvCols(d);  // column budget computed from screen width (fits any panel)
    d.clear(color::Black);
    d.setText(color::Yellow, color::Black, lay::body(d));
    String hdr = "File: " + pvName_;  // trim to screen so a long name/path can't run off-edge
    while (hdr.length() > 6 && d.textWidth(hdr.c_str()) > d.width() - lay::px(d, 6)) hdr.remove(hdr.length() - 1);
    d.text(lay::px(d, 5), areaY, hdr.c_str());
    d.drawLine(0, areaY + lay::px(d, 12), d.width(), areaY + lay::px(d, 12), color::DarkGray);
    d.setText(color::Gray, color::Black, lay::body(d));
    for (int row = 0; row < nRows; ++row) {
      int idx = pvTop_ + row;
      if (idx >= (int)pvLines_.size()) break;
      String& full = pvLines_[idx];
      String sub = (pvLeft_ < (int)full.length()) ? full.substring(pvLeft_) : String("");
      if ((int)sub.length() > nCols) sub = sub.substring(0, nCols);
      d.text(lay::px(d, 5), areaY + lay::px(d, 14) + row * lineH, sub.c_str());
    }
    d.flush();  // V1 previewTextFile() draws NO footer hint
  }
  // V1 confirmPopup("Delete <name> ?"): single centered message at size 1.5 on a
  // cleared screen, 'Y' green at (60,110), 'N' red at (width-60,110); only the 'y'
  // and 'n' keys decide. On confirm, V1 evilFS().remove()s the file.
  void confirmDelete(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    String msg = "Delete " + names_[cursor_] + " ?";
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int messageWidth = d.textWidth(msg.c_str());         // measured at the real size (was a 9px/char estimate that went negative on the 128px Mini)
    int startX = (d.width() - messageWidth) / 2; if (startX < 0) startX = 0;
    d.text(startX, d.height() / 2, msg.c_str());
    // Y left / N right. >=240: V1's x=60 / width-60 (unchanged); on the 128px Mini pull them to the
    // margins so the two glyphs don't collide at the centre.
    int yx = (d.width() >= 240) ? lay::px(d, 60) : lay::px(d, 10);
    int nx = (d.width() >= 240) ? (d.width() - lay::px(d, 60)) : (d.width() - lay::px(d, 16));
    d.setText(color::Green, color::Black, lay::title(d)); d.text(yx, d.height() - lay::px(d, 25), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(nx, d.height() - lay::px(d, 25), "N"); d.flush();
    int total = (int)names_.size();
    Input* in = board().input;
    for (;;) { in->update(); char k = in->nextChar();
      Nav nav = in->next();                       // nav floor: picker OK=SELECT confirms, X=BACK cancels
      if (nav == Nav::SELECT) k = 'y';
      else if (nav == Nav::BACK) k = 'n';
      if (k == 'y') {
        String fp = fullSel();
        if (evilFS().exists(fp.c_str())) {                                     // V1 24500
          if (evilFS().remove(fp.c_str())) {
            Serial.printf("File deleted: %s\n", fp.c_str());             // V1 24502
            cursor_ = constrain(cursor_, 0, max(0, total - 2));          // V1 24504: keep pos, clamped, on delete success only
          } else {
            Serial.printf("Error: cannot delete %s\n", fp.c_str());      // V1 24506
          }
        } else {
          Serial.printf("Error: file %s no longer exists\n", fp.c_str()); // V1 24510
        }
        break;
      }
      if (k == 'n') break;
      delay(10);
    }
    int savedTop = top_;
    int vis = visRows(d);
    load();                                                              // load() resets top_=0
    top_ = constrain(savedTop, 0, max(0, (int)names_.size() - vis));     // V1 24381-eq: preserve scroll on reload, clamped
    if (cursor_ < top_ || cursor_ >= top_ + vis) fixTop(d);              // keep cursor on screen
    dirty_ = true;
  }
  void draw(Display& d) {
    // themed card list; folders cyan + trailing "/", files default grey
    String title = "DIR: " + path_;
    evil::drawCardList(d, title.c_str(), (int)names_.size(), cursor_,
      [this](int i) { String nm = names_[i]; if (folder_[i] && nm != "..") nm += "/"; return nm; },
      0x780F,
      [this](int i) -> uint16_t { return folder_[i] ? (uint16_t)color::Cyan : (uint16_t)0; });
  }

  // list entries at size 1.5: rowH(d)==15px rows, visRows(d)==7 visible on the
  // Cardputer (28 + 6*15 + 15 = 133 <= 135); both scale up on a taller panel.
  // visRows(d) also drives the text-preview visible-row count (preview stays size
  // 1.0, 11px lineH: 7*11 fits its area), fixTop() paging, and confirmDelete() clamping.
  String path_ = "/";
  std::vector<String> names_;
  std::vector<bool>   folder_;
  int cursor_ = 0, top_ = 0;
  bool dirty_ = true, preview_ = false;
  // scrollable preview state (V1 previewTextFile)
  std::vector<String> pvLines_;
  String pvName_;
  int pvTop_ = 0, pvLeft_ = 0;
};

}  // namespace evil
