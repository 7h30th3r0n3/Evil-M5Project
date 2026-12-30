#pragma once
// Responsive layout helpers. The whole point of V2 is that one firmware fits any screen
// (Cardputer 240x135, Core2 320x240, CYD, round, ...). A module must size everything from the
// live Display geometry - never hardcode 240/135 pixel positions. These helpers give a single
// consistent toolkit so every converted module lays out the same way on every device.
//
// The anchor is a scale factor derived from screen height, normalised to the Cardputer's 135px:
//   scale == 1.0 on a 135px screen  -> rendering is byte-for-byte what V1/the Cardputer had,
//   scale  > 1.0 on a taller screen -> text, bars and row pitch grow proportionally.
// So converting a module to these helpers is a no-op on the Cardputer and makes it fit on Core2.
//
// Convention for a converted module screen:
//   int y = lay::header(d, "Title");          // top bar, returns the first content y
//   ... draw body using d.width()/d.height(), lay::rowH(d), lay::body(d) ...
//   lay::footer(d, "ENT ok  BACK");            // bottom hint bar
// and read geometry live (d.width()/d.height()), never literals.
#include "display.h"
#include "theme.h"

namespace evil {
namespace lay {

// Base UI scale from the screen height, normalised to the Cardputer (135px). Clamped so a very
// tall or tiny panel stays sane. 240px (Core2) -> ~1.78; 135px (Cardputer) -> 1.0.
inline float scale(Display& d) {
  float s = (float)d.height() / 135.0f;
#if defined(BOARD_TAB5) || defined(EVIL_UI_SCALE_BY_WIDTH)
  // Portrait panels (Tab5, AWOK 240x320 touch): height/135 over-scales a narrow panel (320px -> 2.37)
  // so the 240px-wide UI overflows and reads "too big". Bound by width/240 too: a 240-wide panel then
  // caps at 1.0 (Cardputer-width density) instead of 2.2.
  { float sw = (float)d.width() / 240.0f; if (sw < s) s = sw; }
#endif
  // NOTE: do NOT floor below 1.0 for the AWOK Mini (128x128). Module screens draw their text via
  // lay::body/title at this scale; sub-1.0 made them unreadable. Keep module text at >=1.0 and let
  // the catmenu use its OWN smaller scale (catmenu.h, EVIL_SMALL_UI) so only the dense menu shrinks.
  if (s < 1.0f) s = 1.0f;
#if defined(BOARD_COREP4X)
  if (s > 1.5f) s = 1.5f;   // CoreP4X 480x480: 2.0 is too big for the square panel; 1.5 gives denser, legible UI
#elif defined(BOARD_TAB5)
  if (s > 4.5f) s = 4.5f;   // Tab5 720px -> 5.33; cap at 4.5 so the 240x135-tuned UI is legible on the big slate
#else
  if (s > 2.2f) s = 2.2f;
#endif
  return s;
}

// Text sizes for the three common roles, scaled for the screen.
inline float body(Display& d)  { return 1.0f * scale(d); }
#if defined(EVIL_SMALL_UI)
// AWOK Mini 128x128: many modules draw status/prompt/body text at title size. At 1.5 only ~14 chars
// fit the 128px width; cap the title to size 1.0 so those lines fit ~21 chars. Headers stay legible
// via their filled bar + colour (lay::header). The audit's single biggest overflow cause.
inline float title(Display& d) { return 1.0f * scale(d); }
#else
inline float title(Display& d) { return 1.5f * scale(d); }
#endif
inline float hint(Display& d)  { return 1.0f * scale(d); }

// Oversized value text (counters, banners) drawn as `2.0f * lay::scale(d)` in many modules. On the
// 128px AWOK Mini that only fits ~10 chars; drop it to 1x there. Other boards keep the 2x look.
inline float big(Display& d) {
#if defined(EVIL_SMALL_UI)
  return 1.0f * scale(d);
#else
  return 2.0f * scale(d);
#endif
}

// Right-anchored X for a column whose literal X was tuned on the 240px-wide Cardputer. On ANY panel
// >=240px wide (Cardputer/Core2/CoreS3/CYD/Tab5/sticks) it returns the original X unchanged, so those
// boards are byte-identical; only on a narrower panel (AWOK Mini 128) does it shift left to stay on
// screen. Use `lay::rx(d, 150)` in place of a literal `lay::px(d,150)` / `150` right-column X.
inline int rx(Display& d, int x240) {
  // On >=240px panels return the SAME value lay::px(d,x240) gave (x240*scale), so every
  // `lay::px(d,N) -> lay::rx(d,N)` swap is byte-identical on Cardputer/Core2/CoreS3/Tab5/sticks.
  // Only on a <240px panel (AWOK Mini 128) does it right-anchor to stay on screen.
  return (d.width() >= 240) ? (int)(x240 * scale(d) + 0.5f) : (int)d.width() - (240 - x240);
}

// Clamp a row/line count (or a char-wrap width) that was hardcoded for the 240x135 Cardputer so it
// also fits a smaller panel: returns the original on >=the reference dimension, fewer on a smaller
// one. e.g. rows = lay::fit(orig, (d.height()-top)/rowH); cols = lay::fit(orig, d.width()/6).
inline int fit(int original, int computed) { return computed < original ? computed : original; }

// Scale an integer margin/offset that was tuned for the Cardputer.
inline int px(Display& d, int cardputerPx) { return (int)(cardputerPx * scale(d) + 0.5f); }

// Height of a standard title header bar and a bottom hint/footer bar.
inline int headerH(Display& d) { return px(d, 18); }
inline int footerH(Display& d) { return px(d, 14); }

// Vertical pitch for one row of a list, sized to the current body font plus a small gap.
inline int rowH(Display& d) {
  d.setText(color::White, color::Black, body(d));
  return d.fontHeight() + px(d, 3);
}

// Draw a title header bar (bg fill + divider + title). Returns the y where body content starts.
inline int header(Display& d, const char* titleStr,
                  Color fg = theme().menuTextFocus, Color bg = theme().taskbarBg) {
  int h = headerH(d);
  d.fillRect(0, 0, d.width(), h, bg);
  d.drawFastHLine(0, h, d.width(), theme().taskbarDivider);
  d.setText(fg, bg, title(d));
  d.text(px(d, 5), px(d, 2), titleStr);
  return h + px(d, 3);
}

// Draw a bottom hint bar.
inline void footer(Display& d, const char* hintStr,
                   Color fg = color::DarkGray, Color bg = color::Black) {
  int h = footerH(d), y = d.height() - h;
  d.fillRect(0, y, d.width(), h, bg);
  d.setText(fg, bg, hint(d));
  d.text(px(d, 4), y + px(d, 1), hintStr);
}

// Horizontally centred text at row y.
inline void centered(Display& d, const char* s, int y, Color fg, Color bg, float size) {
  d.setText(fg, bg, size);
  d.text((d.width() - d.textWidth(s)) / 2, y, s);
}

// Draw a string WORD-WRAPPED inside [x .. x+maxW], one lineH-tall line at a time from y.
// Breaks on spaces; a word longer than maxW is hard-split so it never overflows. Returns the y
// just past the last line. The caller sets colour+size via d.setText() first (so this works at any
// role size). This is the intended path for a full-screen status/error SENTENCE that must be read
// whole -- unlike a list row or a chat line, which clip (text wrap is off board-wide, see board text()).
inline int wrapped(Display& d, int x, int y, int maxW, const char* s, int lineH) {
  if (!s || !*s || maxW <= 0) return y;
  String line;
  const char* p = s;
  while (*p) {
    const char* ws = p;
    while (*p && *p != ' ') ++p;                 // consume one word
    String word = String(ws).substring(0, p - ws);
    String trial = line.length() ? line + " " + word : word;
    if (d.textWidth(trial.c_str()) <= maxW) {
      line = trial;
    } else {
      if (line.length()) { d.text(x, y, line.c_str()); y += lineH; line = ""; }
      while (d.textWidth(word.c_str()) > maxW && word.length() > 1) {   // a single too-long word
        int n = word.length();
        while (n > 1 && d.textWidth(word.substring(0, n).c_str()) > maxW) --n;
        d.text(x, y, word.substring(0, n).c_str()); y += lineH;
        word = word.substring(n);
      }
      line = word;
    }
    while (*p == ' ') ++p;                        // collapse the spaces between words
  }
  if (line.length()) { d.text(x, y, line.c_str()); y += lineH; }
  return y;
}

// How many body rows fit between a header and footer (for list paging).
inline int listRows(Display& d, bool withHeader = true, bool withFooter = true) {
  int top = withHeader ? headerH(d) + px(d, 3) : 0;
  int bot = withFooter ? footerH(d) : 0;
  int rh = rowH(d);
  int n = (d.height() - top - bot) / (rh > 0 ? rh : 1);
  return n < 1 ? 1 : n;
}

// Colour of an icon drawn on a list row. E-paper shows black and white only: there an icon takes the colour of
// the row's text, or it would vanish on the white selected row.
inline Color rowInk(Color c, Color rowText) {
#if defined(BOARD_PAPERMONO)
  (void)c; return rowText;
#else
  (void)rowText; return c;
#endif
}

// One bar of a signal meter. Lit or not is a matter of colour, except on e-paper: an unlit bar is a stub there.
inline void signalBar(Display& d, int x, int y, int w, int h, bool lit, Color unlit, Color rowText) {
#if defined(BOARD_PAPERMONO)
  if (!lit) { y += h - px(d, 1); h = px(d, 1); }
#endif
  d.fillRect(x, y, w, h, rowInk(lit ? color::Green : unlit, rowText));
}

}  // namespace lay
}  // namespace evil
