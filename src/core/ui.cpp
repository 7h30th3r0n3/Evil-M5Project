#include "storage.h"
#include "theme.h"
#include "ui.h"
#include "layout.h"
#include <cstdio>
#include <cstring>
#include <cctype>
#include "board.h"
#include "radio.h"
#include "kernel.h"   // kernelBackgroundActive() for the taskbar P:On/Off
#include <WiFi.h>     // WiFi.localIP() for the taskbar C: (STA-connected) indicator

namespace evil {

// V1 look parity (Cardputer-tuned, responsive row count for other boards):
static constexpr int kMenuTopY = 13;   // list starts just under the divider
// line height + text size are now per-zoom (Menu::lineH()/textSize(), V1 z/Z zoom)

// Total captured credentials ever (V1 getCapturedPasswordsCount): count the
// "-- Email --" markers in /evil/credentials.txt. Cached, refreshed every 2s so
// the frequent taskbar redraw does not re-read the SD each frame.
static int credsCount() {
  static int cached = 0; static uint32_t last = 0;
  if (last == 0 || millis() - last > 2000) {
    int n = 0;
    storage().forEachLine("/evil/credentials.txt", [&](const String& l) {
      if (l.startsWith("-- Email --")) n++; return true; });
    cached = n; last = millis();
  }
  return cached;
}

// Requantise an RGB565 colour to the exact shade an 8bpp (RGB332) M5GFX sprite pushes to the
// 16bpp panel. The menu draws the taskbar through the 8bpp auto-buffer canvas, while the live
// 500ms refresh draws direct to the panel; without this the same theme colour renders as two
// different shades, so the bar's background visibly changes on each refresh. Idempotent (a value
// already on the 332 grid maps to itself), so applying it in both paths is safe. Math mirrors
// M5GFX colortype.hpp: 565->888, 888->RGB332 (color332), RGB332->888 (R8/G8/B8), 888->565.
static inline Color quant8bpp(Color c) {
  uint8_t r5 = (c >> 11) & 0x1F, g6 = (c >> 5) & 0x3F, b5 = c & 0x1F;
  uint8_t r8 = (r5 << 3) | (r5 >> 2), g8 = (g6 << 2) | (g6 >> 4), b8 = (b5 << 3) | (b5 >> 2);
  uint8_t r3 = r8 >> 5, g3 = g8 >> 5, b2 = b8 >> 6;
  uint8_t R8 = (uint8_t)((((r3 << 3) + r3) << 2) + (r3 >> 1));
  uint8_t G8 = (uint8_t)((((g3 << 3) + g3) << 2) + (g3 >> 1));
  uint8_t B8 = (uint8_t)(b2 * 0x55);
  return (Color)(((R8 >> 3) << 11) | ((G8 >> 2) << 5) | (B8 >> 3));
}

// Small SD-card glyph for the taskbar: a card body with the classic cut top-right corner,
// drawn in `c` on background `bg`, fitting a (h*3/4) x h box at (x, y). Shown only while a
// card is mounted, just left of the battery.
static void drawSdIcon(Display& d, int x, int y, int h, Color c, Color bg) {
  int w = (h * 3) / 4; if (w < 5) w = 5;
  int n = h / 3;       if (n < 2) n = 2;             // size of the cut corner
  d.fillRect(x, y, w, h, c);                          // card body
  for (int i = 0; i < n; i++)                         // diagonal cut on the top-right corner
    d.fillRect(x + w - (n - i), y + i, (n - i), 1, bg);
  if (h >= 9) {                                       // hint of the contact pins when big enough
    for (int k = 0; k < 3; k++) d.fillRect(x + 1 + k * 2, y + h - 2, 1, 1, bg);
  }
}

// ---- Top taskbar (navy bg + purple divider + green status + battery) ----
// Taskbar height scales with the screen: the Cardputer (135px) keeps the V1 12px bar,
// a tall screen like the Core2 (240px) gets a proportionally taller bar + bigger text so
// it does not look tiny. The menu's top offset (menuTopY) follows the same rule.
int taskbarH(const Display& d) {
#if defined(BOARD_TAB5)
  // Tab5 (720px slate): the 18px bar is minuscule next to the 4.5x-scaled menu. Give it a
  // proportional height so sc (=taskbarH/12) tracks the menu scale (54/12 = 4.5x text).
  // Follows lay::scale (portrait = smaller scale): 12 * s, = 54 in landscape (s=4.5).
  float s = (float)d.height() / 135.0f, sw = (float)d.width() / 240.0f;
  if (sw < s) s = sw; if (s > 4.5f) s = 4.5f; if (s < 1.0f) s = 1.0f;
  return (int)(12.0f * s);
#else
  return d.height() >= 200 ? 18 : 12;
#endif
}

void drawTaskbar(Display& d) {
  const int W = d.width();
  const float sc = taskbarH(d) / 12.0f;                 // 1.0 on Cardputer, 1.5 on Core2
  const int bh = taskbarH(d) - 2;                        // bar body; divider sits on the last 2px
  const int ty = (int)(2 * sc);                          // text baseline inside the bar
  auto X = [&](int x) { return (int)(x * sc); };         // spread fixed x-positions for the bigger text
  // Pre-quantise the bar colours to their 8bpp-canvas shade so the direct live refresh matches the
  // menu's buffered (8bpp) draw - otherwise the same Navy renders as two shades and the bg flickers.
  const Color tbBg  = quant8bpp(theme().taskbarBg);
  const Color tbDiv = quant8bpp(theme().taskbarDivider);
  d.fillRect(0, 0, W, bh, tbBg);
  d.fillRect(0, bh, W, 2, tbDiv);                        // TFT_PURPLE divider

  // Narrow panels (AWOK Mini 128px): the 240-tuned X(5/50/95/140) layout pushes C: and the battery
  // off the right edge. Pack the four status fields with short labels + measured spacing so they all
  // fit. Gated on width so >=240px boards keep the original layout byte-identical.
  if (W < 240) {
    int sta2 = (int)WiFi.softAPgetStationNum(), pwd2 = credsCount();
    bool portal2 = kernelBackgroundActive(), net2 = WiFi.localIP().toString() != "0.0.0.0";
    int x = 1; char t[10];
    d.setText(sta2 > 0 ? color::Green : theme().taskbarText, tbBg, sc);
    snprintf(t, sizeof t, "S:%d", sta2); d.text(x, ty, t); x += d.textWidth(t) + 4;
    d.setText(pwd2 > 0 ? color::Green : theme().taskbarText, tbBg, sc);
    snprintf(t, sizeof t, "W:%d", pwd2); d.text(x, ty, t); x += d.textWidth(t) + 4;
    d.setText(theme().taskbarText, tbBg, sc); d.text(x, ty, "P:"); x += d.textWidth("P:");
    d.setText(portal2 ? color::Green : color::Red, tbBg, sc);
    d.text(x, ty, portal2 ? "On" : "Off"); x += d.textWidth(portal2 ? "On" : "Off") + 4;
    d.setText(theme().taskbarText, tbBg, sc); d.text(x, ty, "C:"); x += d.textWidth("C:");
    d.setText(net2 ? theme().taskbarText : color::Red, tbBg, sc);
    d.text(x, ty, net2 ? "On" : "Off");
    int usedX = x + d.textWidth(net2 ? "On" : "Off");   // right edge of the status fields
    int rightX = W - 2;
    int bat2 = boardBattery();
    if (bat2 >= 0) { snprintf(t, sizeof t, "%d%%", bat2);
      d.setText(bat2 >= 70 ? theme().taskbarText : (bat2 >= 40 ? color::Yellow : color::Red), tbBg, sc);
      rightX = W - d.textWidth(t) - 2; d.text(rightX, ty, t); }
    // SD icon left of the battery, only if a card is mounted AND it fits past the status fields.
    if (storage().sdOk()) {
      int ih = bh - 2; if (ih < 6) ih = 6; int iw = (ih * 3) / 4;
      int ix = rightX - iw - 3;
      if (ix > usedX + 2) drawSdIcon(d, ix, (bh - ih) / 2, ih, color::Green, tbBg);
    }
    return;
  }

  // V1 getConnectedPeopleCount(): number of stations associated to our softAP (colored
  // green when >0). Was hardcoded "Sta:0" in V2.
  int sta = (int)WiFi.softAPgetStationNum();
  d.setText(sta > 0 ? color::Green : theme().taskbarText, tbBg, sc);
  char stab[12]; snprintf(stab, sizeof(stab), "Sta:%d", sta);
  d.text(X(5), ty, stab);
  int pwd = credsCount();
  d.setText(pwd > 0 ? color::Green : theme().taskbarText, tbBg, sc);
  char pw[16]; snprintf(pw, sizeof(pw), "Pwd:%d", pwd);
  d.text(X(50), ty, pw);
  d.setText(theme().taskbarText, tbBg, sc);

  bool portalOn = kernelBackgroundActive();   // V1 isCaptivePortalOn (global captive portal)
  d.text(X(95), ty, "P:");
  d.setText(portalOn ? color::Green : color::Red, tbBg, sc);
  d.text(X(108), ty, portalOn ? "On" : "Off");

  // V1 taskbar: "C" is the STA uplink, i.e. connected TO a network, not merely "WiFi radio
  // on". A running captive portal is an AP (P:On) with no STA IP, so C must read Off then.
  bool netOn = WiFi.localIP().toString() != "0.0.0.0";
  d.setText(theme().taskbarText, tbBg, sc);
  d.text(X(140), ty, "C:");
  d.setText(netOn ? theme().taskbarText : color::Red, tbBg, sc);
  d.text(X(153), ty, netOn ? "On" : "Off");

  int rightX = W - 5;
  int bat = boardBattery();
  if (bat >= 0) {
    char b[8];
    snprintf(b, sizeof(b), "%d%%", bat);
    Color bc = bat >= 70 ? theme().taskbarText : (bat >= 40 ? color::Yellow : color::Red);
    d.setText(bc, tbBg, sc);
    int bw = d.textWidth(b);
    rightX = W - bw - 5;
    d.text(rightX, ty, b);
  }
  // SD card icon just left of the battery (or the right edge if there is no battery gauge),
  // shown only while a card is mounted.
  if (storage().sdOk()) {
    int ih = bh - 4; if (ih < 6) ih = 6;
    int iw = (ih * 3) / 4;
    drawSdIcon(d, rightX - iw - 5, (bh - ih) / 2, ih, color::Green, tbBg);
  }
}

// Live-but-flicker-free taskbar: repaint the top strip ONLY when a displayed value actually changes
// (softAP stations, captured creds, portal, STA uplink, battery). The kernel calls this at the menu
// every ~500ms; drawing unconditionally every tick flashed the strip (reported), and the old
// signature path redrew the WHOLE menu and missed the creds count. Returns true if it repainted.
bool drawTaskbarIfChanged(Display& d) {
  static uint32_t lastSig = 0xFFFFFFFFu;
  uint32_t sig = ((uint32_t)WiFi.softAPgetStationNum() << 24)
               ^ ((uint32_t)WiFi.localIP())
               ^ (kernelBackgroundActive() ? 0x55000000u : 0u)
               ^ ((uint32_t)(boardBattery() + 1) << 8)
               ^ (storage().sdOk() ? 0x00800000u : 0u)   // repaint when the SD icon appears/disappears
               ^ ((uint32_t)credsCount());
  if (sig == lastSig) return false;
  lastSig = sig;
  drawTaskbar(d);
  return true;
}

// ---- Menu ----
Menu::Menu(Display& d, const char* title, const char* const* items, int count)
    : d_(d), title_(title), items_(items), count_(count) {
  // Do NOT clamp count_ to the filtered_ scratch capacity: filtered_ only holds
  // search *matches* (rebuildFilter/realIndex already bound every write and read to
  // its size), while the unfiltered list renders items_[] directly with no cap. The
  // old clamp silently dropped every module past index 192 from the whole menu. A
  // very long search can still only surface its first sizeof(filtered_) matches, but
  // the full list stays navigable. RAM-neutral (no buffer resized).
  // Default the text zoom from the screen height so text and line pitch scale together.
  // The Cardputer (135px) keeps zoom 0 (sizes 1.5 / lineH 13, unchanged); a tall screen
  // like the Core2 (240px) starts at zoom 1 (2.0 / 18), which reads well and does not
  // overlap. z/Z still cycles from there. Width-based would also work; height is the
  // scarce axis for a vertical list.
#ifdef EVIL_UI_ZOOM_DEFAULT
  zoom_ = EVIL_UI_ZOOM_DEFAULT;        // per-board override (AWOK C5 Touch: 0 = one notch down, the 240x320 default 1 reads too big)
#else
  zoom_ = (d.height() >= 200) ? 1 : 0;
#endif
}

bool Menu::searching() const { return search_; }
int Menu::activeCount() const { return search_ ? fcount_ : count_; }
int Menu::realIndex(int v) const { return search_ ? filtered_[v] : v; }
int Menu::index() const {
  int ac = activeCount();
  if (ac <= 0) return -1;
  int s = sel_; if (s >= ac) s = ac - 1;
  return realIndex(s);
}

int Menu::visibleRows() const {
  int reserve = search_ ? 16 : 0;   // V1-sized search bar at bottom (barH 14 + margin)
  int topY = taskbarH(d_) + 1;      // list starts just under the (responsive) taskbar
  int rows = (d_.height() - topY - reserve) / lineH();
  if (rows < 3) rows = 3;
  if (rows > 12) rows = 12;
  return rows;
}

void Menu::rebuildFilter() {
  fcount_ = 0;
  if (qlen_ == 0) return;
  char q[24];
  for (int i = 0; i < qlen_; ++i) q[i] = (char)tolower((unsigned char)query_[i]);
  q[qlen_] = 0;
  const int cap = sizeof(filtered_) / sizeof(filtered_[0]);
  for (int i = 0; i < count_ && fcount_ < cap; ++i) {
    const char* name = items_[i];
    // case-insensitive substring search
    int nl = strlen(name);
    bool hit = false;
    for (int s = 0; s + qlen_ <= nl && !hit; ++s) {
      hit = true;
      for (int k = 0; k < qlen_; ++k)
        if (tolower((unsigned char)name[s + k]) != q[k]) { hit = false; break; }
    }
    if (hit) filtered_[fcount_++] = i;
  }
}

void Menu::draw() {
  const int W = d_.width();
  const int ac = activeCount();
  const int rows = visibleRows();

  d_.clear(theme().menuBg);
  drawTaskbar(d_);
  const int menuTopY = taskbarH(d_) + 1;   // responsive: list begins under the taskbar

  if (sel_ >= ac) sel_ = ac > 0 ? ac - 1 : 0;
  if (sel_ < 0) sel_ = 0;
  if (sel_ < top_) top_ = sel_;
  if (sel_ >= top_ + rows) top_ = sel_ - rows + 1;
  if (top_ < 0) top_ = 0;

  for (int i = 0; i < rows; ++i) {
    int vp = top_ + i;
    if (vp >= ac) break;
    bool cur = (vp == sel_);
    if (cur) {
      int ry = 1 + menuTopY + i * lineH();
      int rh = lineH();
      if (ry < menuTopY) { rh -= (menuTopY - ry); ry = menuTopY; }
      d_.fillRect(0, ry, W, rh, theme().menuSelBg);
      d_.setText(theme().menuTextFocus, theme().menuSelBg, textSize());
    } else {
      d_.setText(theme().menuTextUnfoc, theme().menuBg, textSize());
    }
    // Vertically center the glyph in the row so the text sits inside the blue selection bar.
    // The old `lineH/2 - 3` placed the glyph ~5px too low at zoom>=1 (tall screens: Core2/Fire/
    // CoreS3/CYD), making the bar look shifted up. Keep zoom-0 (Cardputer 135px) exactly as before
    // for V1 pixel parity. glyph height = 8 * textSize() (12/16/20 for zoom 0/1/2).
    int glyphH = (int)(8.0f * textSize() + 0.5f);
    int y = (zoom_ == 0)
            ? menuTopY + i * lineH() + (lineH() / 2) - 3                   // Cardputer: unchanged
            : menuTopY + i * lineH() + 1 + (lineH() - glyphH) / 2;         // tall: center in bar
    if (y < menuTopY) y = menuTopY;
    d_.text(5, y, items_[realIndex(vp)]);
  }

  if (search_) {
    // V1 drawSearchBar: black bar, yellow text at size 1.5 (not the menu zoom), "Search: <query>".
    int barH = 14;                                   // V1 barH=12, +2 so the 1.5 glyphs are not clipped
    int by = d_.height() - barH;
    d_.fillRect(0, by, W, barH, color::Black);       // V1: TFT_BLACK bar background
    d_.setText(color::Yellow, color::Black, 1.5f);   // V1: setTextSize(1.5f), TFT_YELLOW on TFT_BLACK
    char line[40];
    snprintf(line, sizeof(line), "Search: %s", query_);
    d_.text(5, by + 1, line);                        // V1 cursor (5, y+1)
  }
  d_.flush();
}

int Menu::handle(Nav n) {
  const int ac = activeCount();
  const int page = visibleRows();
  switch (n) {
    case Nav::UP:    if (ac > 0) sel_ = (sel_ - 1 + ac) % ac; draw(); return -2;
    case Nav::DOWN:  if (ac > 0) sel_ = (sel_ + 1) % ac;      draw(); return -2;
    case Nav::LEFT:  sel_ -= page; if (sel_ < 0) sel_ = 0;         draw(); return -2;
    case Nav::RIGHT: sel_ += page; if (sel_ >= ac) sel_ = ac - 1;  draw(); return -2;
    case Nav::SELECT: return ac > 0 ? realIndex(sel_) : -2;
    case Nav::BACK:
      // del/backspace (= Nav::BACK) in search erases ONE query char (V1 KEY_BACKSPACE);
      // emptying the query leaves search. Arrows still navigate the filtered list.
      if (search_) {
        if (qlen_ > 0) { query_[--qlen_] = 0; }
        if (qlen_ == 0) search_ = false;
        sel_ = 0; top_ = 0; rebuildFilter(); draw(); return -2;
      }
      return -1;
    default: return -2;
  }
}

void Menu::handleChar(char c) {
  // V1 menu input model: NOT in search, 's'/'S' opens the search field and 'z'/'Z'
  // cycles the text zoom; any other key is ignored (the menu is not type-to-search).
  // IN search, printable keys build the query and '\b' erases (emptying it exits).
  if (!search_) {
    if (c == 's' || c == 'S') { search_ = true; qlen_ = 0; query_[0] = 0; }
    else if (c == 'z' || c == 'Z') { zoom_ = (zoom_ + 1) % 3; draw(); return; }
    else return;
  } else {
    if (c == '\b') {
      if (qlen_ > 0) { query_[--qlen_] = 0; }
      if (qlen_ == 0) search_ = false;
    } else if (c >= ' ' && c < 127) {
      if (qlen_ < (int)sizeof(query_) - 1) { query_[qlen_++] = c; query_[qlen_] = 0; }
    } else {
      return;
    }
  }
  sel_ = 0; top_ = 0;
  rebuildFilter();
  draw();
}

// V1 serial 'search <q>': set the filter query programmatically (same effect as
// opening search with 's' and typing q), then re-filter and redraw.
void Menu::setSearch(const char* q) {
  qlen_ = 0;
  for (const char* p = q; p && *p && qlen_ < (int)sizeof(query_) - 1; ++p) query_[qlen_++] = *p;
  query_[qlen_] = 0;
  search_ = (qlen_ > 0);
  sel_ = 0; top_ = 0;
  rebuildFilter();
  draw();
}

// V1 serial 'search_clear': drop the filter, back to the full list.
void Menu::clearSearch() {
  qlen_ = 0; query_[0] = 0; search_ = false;
  sel_ = 0; top_ = 0;
  rebuildFilter();
  draw();
}

void drawStatus(Display& d, const char* title, const char* line1,
                const char* line2, Color accent) {
  // Responsive: already vertically centred via height(); now scale the text sizes and the
  // left margin for the screen so it does not render small on a large panel (Core2). On the
  // Cardputer lay::scale==1.0, so this is byte-for-byte the previous 2.0/1.0 at x=6.
  const float sc = lay::scale(d);
  const int mx = lay::px(d, 6);
  const int maxW = d.width() - mx * 2;
  d.clear(color::Black);
  d.setText(accent, color::Black, 2.0f * sc);
  d.text(mx, d.height() / 2 - d.fontHeight(), title);
  d.setText(color::White, color::Black, lay::body(d));
  const int lh = d.fontHeight() + lay::px(d, 2);
  int y = d.height() / 2 + lay::px(d, 6);
  // Word-wrap the body lines so a long status/error SENTENCE is shown whole instead of clipping at
  // the panel edge (board text-wrap is off). A line that already fits draws identically to before
  // (one d.text at the same x,y), so short messages -- the Cardputer's usual case -- are unchanged.
  if (line1) y = lay::wrapped(d, mx, y, maxW, line1, lh);
  if (line2) y = lay::wrapped(d, mx, y, maxW, line2, lh);
  d.flush();
}

}  // namespace evil
