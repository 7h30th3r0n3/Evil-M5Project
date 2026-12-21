#pragma once
// Shared themed list widget - gives every in-module picker the same modern look as the
// categorized menu (navy title bar + accent divider, rounded selected card, visible
// scrollbar). A module keeps its own data and nav logic; it just replaces its custom
// list-drawing loop with one drawCardList() call from its draw(). Responsive via lay::.
#include <functional>
#include "display.h"
#include "theme.h"
#include "layout.h"

namespace evil {

// Draw a modern card list. title = header text; count = rows; sel = selected index;
// getRow(i) returns that row's label. accent = header/selected border colour.
// Optional rowColor(i) tints a row's TEXT (for live/status lists); return 0 to use the default.
// Returns the number of fully-visible rows (so the module can page LEFT/RIGHT if it wants).
inline int drawCardList(Display& d, const char* title, int count, int sel,
                        const std::function<String(int)>& getRow,
                        uint16_t accent = 0x780F,
                        const std::function<uint16_t(int)>& rowColor = nullptr) {
  const int W = d.width(), H = d.height();
  d.clear(theme().menuBg);
  const int tbH = lay::px(d, 15);
  d.fillRect(0, 0, W, tbH, 0x10A2);
  d.fillRect(0, tbH - 2, W, 2, accent);
  d.setText(color::White, 0x10A2, lay::body(d));
  d.text(lay::px(d, 4), lay::px(d, 3), title ? title : "");

  const int top  = tbH + lay::px(d, 2);
  const int lh   = lay::px(d, 16);
  const int foot = lay::px(d, 2);
  int rows = (H - top - foot) / lh; if (rows < 1) rows = 1;
  if (sel < 0) sel = 0;
  if (count > 0 && sel >= count) sel = count - 1;
  int start = sel - rows / 2;
  if (start > count - rows) start = count - rows;
  if (start < 0) start = 0;

  const float ts = lay::title(d);
  const int rx = lay::px(d, 2), rw = W - lay::px(d, 5);
  const int tx = lay::px(d, 6);
  for (int r = 0; r < rows && start + r < count; r++) {
    int i = start + r, y = top + r * lh; bool foc = (i == sel);
    if (foc) {
      d.fillRoundRect(rx, y, rw, lh - 2, 4, 0x2124);
      d.drawRoundRect(rx, y, rw, lh - 2, 4, accent);
    }
    uint16_t fg = foc ? color::White : theme().menuTextUnfoc;
    if (rowColor) { uint16_t c = rowColor(i); if (c) fg = c; }
    d.setText(fg, foc ? 0x2124 : theme().menuBg, ts);
    String s = getRow(i);
    int maxc = (rw - (tx - rx) - lay::px(d, 6)) / (int)(6 * ts);
    if (maxc > 1 && (int)s.length() > maxc) s = s.substring(0, maxc);
    d.text(tx, y + 2, s.c_str());
  }

  if (count > rows) {   // visible scrollbar (dim track, bright thumb)
    int bw = lay::px(d, 3); if (bw < 3) bw = 3;
    int trkX = W - bw - 1, trkY = top, trkH = rows * lh;
    d.fillRect(trkX, trkY, bw, trkH, 0x4208);
    int thH = trkH * rows / count; if (thH < 8) thH = 8;
    int thY = trkY + (trkH - thH) * start / (count - rows);
    d.fillRect(trkX, thY, bw, thH, 0xE71C);
  }
  d.flush();
  return rows;
}

}  // namespace evil
