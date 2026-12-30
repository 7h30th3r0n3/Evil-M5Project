#pragma once
// CatMenu - the V2.0 categorized menu: a modern two-level card UI (category list ->
// module list) drawn on the M5GFX-backed Display abstraction, so it scales 240x135
// <-> 320x240 from live geometry. Keeps the SAME item-index contract as the flat
// Menu (handle() returns the index into the items[] array the kernel passes, i.e.
// s_labels) so the kernel dispatch is identical. Icons are drawn vectorially (no
// asset files) in the per-category accent colour.
#include <math.h>
#include "display.h"
#include "input.h"
#include "theme.h"
#include "ui.h"
#include "../registry.h"   // Cat enum + categoryName()
#include "material_icons.h"   // per-module + per-category Material icons (Apache-2.0, 24x24)

namespace evil {

// Per-category accent colour. Uses the project's verified color:: constants (they render
// correctly in the menu's buffered canvas) so hues are true; two are computed RGB565.
#if defined(BOARD_PAPERMONO)
static constexpr Color kCardOn = color::White;   // 1-bit e-paper: the selected card is inverted
#else
static constexpr Color kCardOn = 0x2124;
#endif
inline Color catColor(uint8_t c) {
#if defined(BOARD_PAPERMONO)
  return color::White;   // blue, red or purple accents would come out black
#endif
  switch (c) {
    case CAT_WIFI:   return color::Blue;     // 0x001F
    case CAT_PORTAL: return color::Purple;   // 0x780F
    case CAT_BLE:    return color::Cyan;      // 0x07FF
    case CAT_NFC:    return color::Orange;    // 0xFDA0
    case CAT_SUBGHZ: return color::Magenta;   // 0xF81F (pink)
    case CAT_NET:    return color::Green;      // 0x07E0
    case CAT_HID:    return 0x2E97;            // teal (computed)
    case CAT_GPS:    return color::Yellow;     // 0xFFE0 (lime)
    case CAT_IR:     return color::Red;        // 0xF800
    case CAT_MESH:   return 0xB81F;            // violet (computed)
    case CAT_UART:   return 0x7FE0;            // chartreuse (terminal lime)
    case CAT_SYS:    return color::Gray;       // 0x8410
    default:         return color::White;
  }
}

// Blit a 24x24 Material bitmap (bit23 = leftmost col) scaled to a size x size box at (x0,y0).
inline void drawMatIcon(Display& d, const uint32_t* bm, int x0, int y0, int size, Color col) {
  if (!bm || size <= 0) return;
  for (int yy = 0; yy < size; yy++) {
    uint32_t row = bm[yy * 24 / size];
    for (int xx = 0; xx < size; xx++)
      if (row & (1u << (23 - (xx * 24 / size)))) d.drawPixel(x0 + xx, y0 + yy, col);
  }
}

// ======================= CatMenu ==============================================
class CatMenu : public IMenu {
 public:
  CatMenu(Display& d, const char* const* items, const uint8_t* itemCat, int count)
      : d_(d), items_(items), itemCat_(itemCat), count_(count) { rebuild(); }

  void draw() override {
    const int screen = search_ ? 2 : level_;
    if (screen != drawnScreen_) { drawnScreen_ = screen; d_.newScreen(); }
    float s = scale();
    static const float kZoomF[5] = { 1.0f, 1.25f, 1.5f, 1.75f, 0.80f };  // default, +1, +2, +3, then -1
    float z = kZoomF[zoom_ % 5];                              // z cycles these; default (0) = current look
#if defined(EVIL_SMALL_UI)
    const float kLblFloor = 1.0f, kCntFloor = 1.0f;   // 128x128 AWOK Mini: lower floors so the menu fits
#else
    const float kLblFloor = 2.0f, kCntFloor = 1.3f;
#endif
    float lblSz = 1.0f * s; if (lblSz < kLblFloor) lblSz = kLblFloor; lblSz *= z;  // item text
    float cntSz = 1.0f * s; if (cntSz < kCntFloor) cntSz = kCntFloor; cntSz *= z;  // count badge
    int W = d_.width(), H = d_.height();
    int tbH = taskbarH(d_);                                   // real status taskbar, kept in BOTH modes
    d_.clear(color::Black);
    drawTaskbar(d_);                                          // Sta/Pwd/P:/C:/battery, same as the flat menu
    if (search_) { drawSearch(s, z, W, H, tbH); return; }     // 's' filter: flat list across ALL modules
    Color accent = (level_ == 1) ? catColor(presentCat_[catSel_]) : theme().taskbarDivider;
    int top = tbH + (int)(4*s);
    // level 0 (categories): taskbar then the card list directly (no second header -> keeps rows).
    // level 1 (modules): a slim header under the taskbar with the category name + back chevron.
    if (level_ == 1) {
      int hdrH = (int)(18 * s);                            // tall enough for the name (no divider overlap)
      d_.fillRect(0, tbH, W, hdrH, 0x10A2);
      d_.fillRect(0, tbH + hdrH - 2, W, 2, accent);
      int cy = tbH + (hdrH - 2) / 2;                       // chevron centred in the header body
      d_.fillTriangle((int)(5*s), cy, (int)(13*s), cy-(int)(5*s), (int)(13*s), cy+(int)(5*s), accent);
#if defined(EVIL_SMALL_UI)
      float catSz = 1.4f * s; if (catSz < 1.0f) catSz = 1.0f;
#else
      float catSz = 1.4f * s; if (catSz < 1.4f) catSz = 1.4f;
#endif
      d_.setText(accent, 0x10A2, catSz);
      d_.text((int)(20*s), tbH + ((hdrH - 2) - (int)(8*catSz)) / 2,  // cleared from chevron + v-centred
              categoryName(presentCat_[catSel_]));
      top = tbH + hdrH + (int)(3*s);
    }
    // rows: fixed spacing; draw one extra (screen-clipped) row so the NEXT item peeks at the bottom
    int n      = (level_ == 0) ? nCat_ : catCount_[catSel_];
    int sel    = (level_ == 0) ? catSel_ : modSel_;
    int footH  = (int)(2 * s);                              // no footer hint, tiny bottom margin
#if defined(EVIL_SMALL_UI)
    int rowH   = (int)(26 * s * z); if (rowH < 12) rowH = 12;   // AWOK Mini: smaller row floor so more rows fit
#else
    int rowH   = (int)(26 * s * z); if (rowH < 18) rowH = 18;   // fixed spacing, scaled by zoom
#endif
    int rows   = (H - top - footH) / rowH; if (rows < 1) rows = 1;   // full rows that fit
    int first  = sel - rows/2; if (first > n - rows) first = n - rows; if (first < 0) first = 0;
    for (int r = 0; r <= rows && first + r < n; r++) {      // <= rows: the last one peeks (clipped)
      int idx = first + r, y = top + r * rowH;
      bool on = (idx == sel);
      uint8_t cat = (level_ == 0) ? presentCat_[idx] : itemCat_[ catItem_[catSel_][idx] ];
      Color acc = catColor(cat);
      int cardH = rowH - (int)(4*s);
      // card
      d_.fillRoundRect((int)(4*s), y, W - (int)(8*s), cardH, (int)(5*s), on ? kCardOn : 0x1082);
      if (on) d_.drawRoundRect((int)(4*s), y, W - (int)(8*s), cardH, (int)(5*s), acc);
      // icon chip - fills the card height; icon fills the chip (Material glyphs are padded)
      int chip = cardH - (int)(2*s), chipX = (int)(6*s), chipY = y + (cardH - chip)/2;
      d_.fillRoundRect(chipX, chipY, chip, chip, (int)(4*s), on ? acc : 0x18E3);
      int isz = chip; int ioff = 0;
      const uint32_t* bm = (level_ == 0) ? categoryMatIcon(cat)
                                         : moduleMatIcon(items_[ catItem_[catSel_][idx] ]);
      if (!bm) bm = categoryMatIcon(cat);     // fallback to the category icon
      drawMatIcon(d_, bm, chipX + ioff, chipY + ioff, isz, on ? color::Black : acc);
      // label (char advance ~6*size px -> truncate on lblSz, not s, so big text never overflows)
      int tx = chipX + chip + (int)(7*s);
      const char* label = (level_ == 0) ? categoryName(cat) : items_[ catItem_[catSel_][idx] ];
      d_.setText(color::White, on ? kCardOn : 0x1082, lblSz);
      int rightPad = (level_ == 0) ? (int)(26*s) : (int)(14*s);   // reserve room for the count badge
      int availW = W - tx - rightPad;
      int ty = y + (cardH - (int)(8*lblSz))/2;
      if (on) {   // remember geometry so tick() can marquee a long label (partial redraw, no flicker)
        int fw = d_.textWidth(label);
        selTx_ = tx; selTextY_ = ty; selAvailW_ = availW; selCardH_ = cardH; selY_ = y;
        selCardBg_ = kCardOn; selLblSz_ = lblSz; selLabel_ = label; selFullW_ = fw;
        selOverflow_ = (fw > availW + 2);
        int nk = (level_ << 20) | sel;
        if (nk != marqKey_) { marqKey_ = nk; marqOff_ = 0; marqHold_ = 10; }
      }
      int maxc = availW / (int)(6*lblSz); if (maxc < 1) maxc = 1;
      char buf[48]; int k = 0; for (; label[k] && k < maxc && k < 47; k++) buf[k] = label[k]; buf[k] = 0;
      d_.text(tx, ty, buf);
      // count badge (category level) - bigger now
      if (level_ == 0) {
        char cnt[8]; snprintf(cnt, sizeof cnt, "%d", catCount_[idx]);
        d_.setText(on ? acc : color::DarkGray, on ? kCardOn : 0x1082, cntSz);
        int bw = d_.textWidth(cnt) + (int)(9*s);
        d_.text(W - bw, y + (cardH - (int)(8*cntSz))/2, cnt);
      }
    }
    // scrollbar - visible: dim track, bright thumb, 3px wide
    if (n > rows) {
      int bw = (int)(3*s); if (bw < 3) bw = 3;
      int trkX = W - bw - 1, trkY = top, trkH = rows * rowH;
      d_.fillRect(trkX, trkY, bw, trkH, 0x4208);                 // medium-grey track
      int thumbH = trkH * rows / n; if (thumbH < 8) thumbH = 8;
      int thumbY = trkY + (trkH - thumbH) * first / (n - rows > 0 ? (n - rows) : 1);
      d_.fillRect(trkX, thumbY, bw, thumbH, 0xE71C);             // near-white thumb
    }
    d_.flushLazy();
  }

  int handle(Nav n) override {
    if (search_) {   // filtered flat list: arrows move, SELECT launches, BACK erases/exits
      switch (n) {
        case Nav::UP:    if (fcount_ > 0) fsel_ = (fsel_ - 1 + fcount_) % fcount_; draw(); return -2;
        case Nav::DOWN:  if (fcount_ > 0) fsel_ = (fsel_ + 1) % fcount_;           draw(); return -2;
        case Nav::SELECT: return fcount_ > 0 ? filt_[fsel_] : -2;
        case Nav::BACK:
          if (qlen_ > 0) { query_[--qlen_] = 0; if (qlen_ == 0) search_ = false; fsel_ = 0; rebuildFilter(); draw(); return -2; }
          search_ = false; draw(); return -2;
        default: return -2;
      }
    }
    int cnt = (level_ == 0) ? nCat_ : catCount_[catSel_];
    if (cnt <= 0) return -2;
    switch (n) {
      case Nav::UP:    { int& s = (level_==0)?catSel_:modSel_; s = (s - 1 + cnt) % cnt; } draw(); return -2;
      case Nav::DOWN:  { int& s = (level_==0)?catSel_:modSel_; s = (s + 1) % cnt; } draw(); return -2;
      case Nav::LEFT:  if (level_ == 1) { level_ = 0; draw(); } return -2;   // left = back to categories
      case Nav::RIGHT: if (level_ == 0) { enterCat(); draw(); } return -2;   // right = open category
      case Nav::SELECT:
        if (level_ == 0) { enterCat(); draw(); return -2; }
        return catItem_[catSel_][modSel_];                          // launch the module
      case Nav::BACK:
        if (level_ == 1) { level_ = 0; draw(); return -2; }
        return -1;                                                   // back at top level
      default: return -2;
    }
  }
  void handleChar(char c) override {
    // not in search: 's'/'S' opens the filter, 'z'/'Z' cycles zoom. In search: build the query.
    if (!search_) {
      if (c == 's' || c == 'S') { search_ = true; qlen_ = 0; query_[0] = 0; fsel_ = 0; rebuildFilter(); draw(); }
      else if (c == 'z' || c == 'Z') { zoom_ = (zoom_ + 1) % 5; draw(); }
      return;
    }
    if (c == '\b') { if (qlen_ > 0) query_[--qlen_] = 0; if (qlen_ == 0) search_ = false; }
    else if (c >= ' ' && c < 127) { if (qlen_ < (int)sizeof(query_) - 1) { query_[qlen_++] = c; query_[qlen_] = 0; } }
    else return;
    fsel_ = 0; rebuildFilter(); draw();
  }
  int  index() const override {
    if (level_ == 1 && catCount_[catSel_] > 0) return catItem_[catSel_][modSel_];
    if (nCat_ > 0 && catCount_[catSel_] > 0)   return catItem_[catSel_][0];
    return -1;
  }
  void setSearch(const char* q) override {   // serial 'search <q>'
    qlen_ = 0;
    for (const char* p = q; p && *p && qlen_ < (int)sizeof(query_) - 1; ++p) query_[qlen_++] = *p;
    query_[qlen_] = 0;
    search_ = (qlen_ > 0); fsel_ = 0; rebuildFilter(); draw();
  }
  void clearSearch() override { qlen_ = 0; query_[0] = 0; search_ = false; fsel_ = 0; draw(); }
  bool searching() const override { return search_; }
  bool tick() override {   // marquee a long selected label as a SEAMLESS rotation (label + gap, wrapping; redraw only when it changes -> low flicker)
    if (search_ || !selOverflow_ || !selLabel_) return false;
    int len = (int)strlen(selLabel_);
    int charW = (int)(6 * selLblSz_); if (charW < 1) charW = 1;
    int maxCh = selAvailW_ / charW; if (maxCh < 1) maxCh = 1; if (maxCh > 46) maxCh = 46;
    if (len <= maxCh) return false;                              // actually fits -> nothing to do
    const int GAP = 3;                                          // spaces between the tail and the wrapped-around head (seamless loop)
    int total = len + GAP;                                      // virtual looping length
    if (marqHold_ > 0) { marqHold_--; return false; }           // paused (start aligned): no redraw at all
    if (++marqStep_ < 2) return false;                          // advance ~1 char per 2 ticks
    marqStep_ = 0;
    marqOff_ = (marqOff_ + 1) % total;                          // continuous wrap: never snaps from the end back to the start
    if (marqOff_ == 0) marqHold_ = 16;                          // pause once per full rotation when the head is aligned
    char buf[48]; int k = 0;
    for (; k < maxCh; k++) { int j = (marqOff_ + k) % total; buf[k] = (j < len) ? selLabel_[j] : ' '; }  // read the label+gap ring
    buf[k] = 0;
    d_.setText(color::White, selCardBg_, selLblSz_);             // opaque bg overwrites the old chars in one pass (no clear flash)
    d_.text(selTx_, selTextY_, buf);
    d_.flush();
    return true;
  }

 private:
  float scale() const { float s = (float)d_.height() / 135.0f;
#if defined(BOARD_TAB5) || defined(EVIL_SMALL_UI) || defined(EVIL_UI_SCALE_BY_WIDTH)
    { float sw = (float)d_.width() / 240.0f; if (sw < s) s = sw; }   // bound by width too (Tab5 portrait; AWOK 240x320 touch; tiny panels)
#endif
#if defined(EVIL_SMALL_UI)
    if (s < 0.6f) s = 0.6f;   // AWOK Mini 128x128: allow sub-1.0 (match lay::scale())
#else
    if (s < 1) s = 1;
#endif
#if defined(BOARD_TAB5)
    if (s > 4.5f) s = 4.5f;   // match lay::scale() so the menu is legible on the Tab5 720px panel
#else
    if (s > 2.2f) s = 2.2f;
#endif
    return s; }
  void enterCat() { level_ = 1; modSel_ = 0; }
  void rebuild() {
    nCat_ = 0;
    for (uint8_t c = 0; c < CAT_N; c++) {
      int k = 0;
      for (int i = 0; i < count_; i++) if (itemCat_[i] == c && k < kMaxPer) catItem_[nCat_][k++] = i;
      if (k > 0) { presentCat_[nCat_] = c; catCount_[nCat_] = k; nCat_++; }
    }
  }
  static bool ciSub(const char* hay, const char* needle) {   // case-insensitive substring
    if (!needle[0]) return true;
    for (const char* p = hay; *p; ++p) {
      const char* a = p; const char* b = needle;
      while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
        if (ca != cb) break;
        ++a; ++b;
      }
      if (!*b) return true;
    }
    return false;
  }
  void rebuildFilter() {   // filter ALL modules by the query (flat, across every category)
    fcount_ = 0;
    for (int i = 0; i < count_ && fcount_ < (int)(sizeof(filt_)/sizeof(filt_[0])); ++i)
      if (ciSub(items_[i], query_)) filt_[fcount_++] = i;
    if (fsel_ >= fcount_) fsel_ = fcount_ > 0 ? fcount_ - 1 : 0;
  }
  void drawSearch(float s, float z, int W, int H, int tbH) {   // flat filtered list + yellow search bar
    float lblSz = 1.0f * s; if (lblSz < 2.0f) lblSz = 2.0f; lblSz *= z;
    int barH  = (int)(14 * s);
    int by    = H - barH;
    int top   = tbH + (int)(3*s);
    int footH = barH + (int)(2*s);
    int rowH  = (int)(26 * s * z); if (rowH < 18) rowH = 18;
    int rows  = (H - top - footH) / rowH; if (rows < 1) rows = 1;
    int first = fsel_ - rows/2; if (first > fcount_ - rows) first = fcount_ - rows; if (first < 0) first = 0;
    for (int r = 0; r <= rows && first + r < fcount_; r++) {
      int idx = first + r, y = top + r * rowH; bool on = (idx == fsel_);
      int mi = filt_[idx]; uint8_t cat = itemCat_[mi]; Color acc = catColor(cat);
      int cardH = rowH - (int)(4*s);
      d_.fillRoundRect((int)(4*s), y, W - (int)(8*s), cardH, (int)(5*s), on ? kCardOn : 0x1082);
      if (on) d_.drawRoundRect((int)(4*s), y, W - (int)(8*s), cardH, (int)(5*s), acc);
      int chip = cardH - (int)(2*s), chipX = (int)(6*s), chipY = y + (cardH - chip)/2;
      d_.fillRoundRect(chipX, chipY, chip, chip, (int)(4*s), on ? acc : 0x18E3);
      int isz = chip, ioff = 0;
      const uint32_t* bm = moduleMatIcon(items_[mi]); if (!bm) bm = categoryMatIcon(cat);
      drawMatIcon(d_, bm, chipX + ioff, chipY + ioff, isz, on ? color::Black : acc);
      int tx = chipX + chip + (int)(7*s);
      d_.setText(color::White, on ? kCardOn : 0x1082, lblSz);
      int maxc = (W - tx - (int)(10*s)) / (int)(6*lblSz); if (maxc < 1) maxc = 1;
      char buf[48]; int k = 0; const char* label = items_[mi];
      for (; label[k] && k < maxc && k < 47; k++) buf[k] = label[k]; buf[k] = 0;
      d_.text(tx, y + (cardH - (int)(8*lblSz))/2, buf);
    }
    if (fcount_ == 0) { d_.setText(color::DarkGray, color::Black, lblSz); d_.text((int)(12*s), top + (int)(8*s), "(no match)"); }
    d_.fillRect(0, by, W, barH, color::Black);
    float sbSz = 1.5f * s; if (sbSz < 1.5f) sbSz = 1.5f;
    d_.setText(color::Yellow, color::Black, sbSz);
    char line[52]; snprintf(line, sizeof line, "Search: %s_", query_);
    d_.text((int)(5*s), by + (int)(1*s), line);
    d_.flushLazy();
  }

  Display& d_;
  const char* const* items_;
  const uint8_t* itemCat_;
  int count_;
  static const int kMaxPer = 64;
  uint8_t presentCat_[CAT_N];
  int     catCount_[CAT_N];
  int     catItem_[CAT_N][kMaxPer];
  int     nCat_ = 0;
  int     level_ = 0;     // 0 = categories, 1 = modules
  int     catSel_ = 0, modSel_ = 0;
  int     drawnScreen_ = -1;   // 0 = categories, 1 = modules, 2 = search
  // search ('s' filter) + zoom ('z') state
  bool    search_ = false;
  char    query_[40] = {0}; int qlen_ = 0;
  int     filt_[256]; int fcount_ = 0, fsel_ = 0;
#ifdef EVIL_CATMENU_ZOOM
  int     zoom_ = EVIL_CATMENU_ZOOM;   // per-board default (e.g. 4 = the -1 / 0.80x step on dense C5 panels)
#else
  int     zoom_ = 0;
#endif
  // marquee state for the selected overflowing label
  bool    selOverflow_ = false;
  int     selTx_ = 0, selTextY_ = 0, selAvailW_ = 0, selCardH_ = 0, selY_ = 0, selFullW_ = 0;
  uint16_t selCardBg_ = 0; float selLblSz_ = 1.0f; const char* selLabel_ = nullptr;
  int     marqOff_ = 0, marqHold_ = 0, marqKey_ = -1, marqStep_ = 0;
};

}  // namespace evil
