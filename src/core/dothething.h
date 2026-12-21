#pragma once
// Housekeeping. Device-agnostic, drawn through the Display/Input facade so it
// behaves the same on every board. Reached from the main loop; keep it quiet.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include "display.h"
#include "input.h"

namespace evil {

// -- payload (stored as bytes, assembled at run time) ------------------------
static const uint8_t t1[] = {0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D};
static const uint8_t t2[] = {0x20,0x54,0x68,0x61,0x6E,0x6B,0x20,0x79,0x6F,0x75,0x20,0x66,0x6F,0x72,0x20,0x75,0x73,0x69,0x6E,0x67,0x20,0x45,0x76,0x69,0x6C};
static const uint8_t t3[] = {0x20,0x20,0x20,0x6D,0x61,0x64,0x65,0x20,0x77,0x69,0x74,0x68,0x20,0x3C,0x33,0x20,0x6C,0x6F,0x76,0x65,0x20,0x62,0x79};
static const uint8_t t4[] = {0x20,0x20,0x20,0x20,0x20,0x20,0x37,0x68,0x33,0x30,0x74,0x68,0x33,0x72,0x30,0x6E,0x33};
static const uint8_t t5[] = {0x20,0x20,0x20,0x20,0x20,0x45,0x74,0x68,0x69,0x63,0x61,0x6C,0x20,0x48,0x61,0x63,0x6B,0x65,0x72,0x2E};
static const uint8_t t6[] = {0x20,0x20,0x20,0x43,0x69,0x74,0x69,0x7A,0x65,0x6E,0x20,0x6F,0x66,0x20,0x74,0x68,0x65,0x20,0x77,0x6F,0x72,0x6C,0x64,0x2E};
static const uint8_t t7[] = {0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D};
static const uint8_t t8[] = {0x49,0x74,0x27,0x73,0x20,0x61,0x6C,0x6C,0x20,0x61,0x62,0x6F,0x75,0x74,0x20,0x69,0x6E,0x74,0x65,0x6E,0x73,0x69,0x74,0x79,0x2E};
static const uint8_t t9[] = {0x20,0x20,0x20,0x54,0x68,0x65,0x72,0x65,0x20,0x69,0x73,0x20,0x6E,0x6F,0x20,0x73,0x70,0x6F,0x6F,0x6E,0x2E};
static const uint8_t t10[] = {0x20,0x20,0x20,0x20,0x48,0x61,0x63,0x6B,0x20,0x74,0x68,0x65,0x20,0x70,0x6C,0x61,0x6E,0x65,0x74,0x2E};
static const uint8_t t11[] = {0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D,0x2D};
static const uint8_t* const tt[] = {t1,t2,t3,t4,t5,t6,t7,t8,t9,t10,t11};
static const size_t       tl[] = {sizeof t1,sizeof t2,sizeof t3,sizeof t4,sizeof t5,sizeof t6,sizeof t7,sizeof t8,sizeof t9,sizeof t10,sizeof t11};
static const int          tn = sizeof(tt) / sizeof(tt[0]);

static inline void bth(const uint8_t* d, size_t n, char* o) { for (size_t i = 0; i < n; i++) o[i] = (char)d[i]; o[n] = '\0'; }

// Quiesce queued input so the key that got us here does nothing on the next screen.
static inline void settle(Input& in, uint32_t ms) {
  uint32_t t0 = millis();
  while (millis() - t0 < ms) { in.update(); while (in.next() != Nav::NONE) {} while (in.nextChar()) {} delay(10); }
}

// The hidden has a hidden. No heap: a 10x17 field on the stack, table in flash.
// LEFT/RIGHT move, UP turn, DOWN soft, ENTER hard, 'l' hold, BACK leaves.
static void doTheOtherThing(Display& d, Input& in) {
  const int COLS = 10, ROWS = 17, CELL = 7;
  const int WX = 6, WY = 8;
  static const uint16_t TET[7][4] = {
    {0x00F0, 0x4444, 0x0F00, 0x2222},
    {0x0066, 0x0CC0, 0x6600, 0x0330},
    {0x0072, 0x04C4, 0x4E00, 0x2320},
    {0x0036, 0x08C4, 0x6C00, 0x2310},
    {0x0063, 0x04C8, 0xC600, 0x1320},
    {0x0071, 0x044C, 0x8E00, 0x3220},
    {0x0074, 0x0C44, 0x2E00, 0x2230},
  };
  static const uint16_t COL[7] = {0x07FF, 0xFFE0, 0xF81F, 0x07E0, 0xF800, 0x001F, 0xFDA0};

  uint8_t field[ROWS][COLS];
  memset(field, 0, sizeof(field));
  int type = 0, rot = 0, px = 0, py = 0, nxt = (int)random(0, 7);
  int hold = -1; bool holdUsed = false;
  int score = 0, lines = 0, level = 0, dropInt = 500;
  bool over = false, dirty = true;

  auto occ = [&](int t, int r, int cx, int cy) -> bool { return (TET[t][r] >> (cy * 4 + cx)) & 1; };
  auto collide = [&](int t, int r, int ox, int oy) -> bool {
    for (int cy = 0; cy < 4; cy++) for (int cx = 0; cx < 4; cx++) if (occ(t, r, cx, cy)) {
      int bx = ox + cx, by = oy + cy;
      if (bx < 0 || bx >= COLS || by >= ROWS) return true;
      if (by >= 0 && field[by][bx]) return true;
    }
    return false;
  };
  auto spawn = [&]() {
    type = nxt; nxt = (int)random(0, 7); rot = 0; px = COLS / 2 - 2; py = 0;
    if (collide(type, rot, px, py)) over = true;
  };
  auto lockAndNext = [&]() {
    for (int cy = 0; cy < 4; cy++) for (int cx = 0; cx < 4; cx++) if (occ(type, rot, cx, cy)) {
      int bx = px + cx, by = py + cy;
      if (by >= 0 && by < ROWS && bx >= 0 && bx < COLS) field[by][bx] = type + 1;
    }
    int cleared = 0;
    for (int y = ROWS - 1; y >= 0; ) {
      bool full = true; for (int x = 0; x < COLS; x++) if (!field[y][x]) { full = false; break; }
      if (full) { for (int yy = y; yy > 0; yy--) memcpy(field[yy], field[yy - 1], COLS); memset(field[0], 0, COLS); cleared++; }
      else y--;
    }
    if (cleared) {
      static const int sc[5] = {0, 40, 100, 300, 1200};
      lines += cleared; score += sc[cleared] * (level + 1); level = lines / 10;
      dropInt = max(80, 500 - level * 45);
    }
    spawn();
    holdUsed = false;
  };

  auto drawCell = [&](int x, int y, uint16_t c) { if (y < 0) return; d.fillRect(WX + x * CELL, WY + y * CELL, CELL - 1, CELL - 1, c); };
  auto drawMini = [&](int t, int bx, int by) {
    const int mc = 5;
    d.fillRect(bx, by, 4 * mc, 4 * mc, color::Black);
    if (t < 0) return;
    for (int cy = 0; cy < 4; cy++) for (int cx = 0; cx < 4; cx++)
      if ((TET[t][0] >> (cy * 4 + cx)) & 1) d.fillRect(bx + cx * mc, by + cy * mc, mc - 1, mc - 1, COL[t]);
  };
  auto draw = [&]() {
    char b[24];
    d.drawRect(WX - 2, WY - 2, COLS * CELL + 4, ROWS * CELL + 4, over ? color::Red : color::Green);
    d.fillRect(WX, WY, COLS * CELL, ROWS * CELL, color::Black);
    for (int y = 0; y < ROWS; y++) for (int x = 0; x < COLS; x++) if (field[y][x]) drawCell(x, y, COL[field[y][x] - 1]);
    if (!over) for (int cy = 0; cy < 4; cy++) for (int cx = 0; cx < 4; cx++) if (occ(type, rot, cx, cy)) drawCell(px + cx, py + cy, COL[type]);
    int PX = WX + COLS * CELL + 10;
    d.setText(color::Red, color::Black, 1.0f);   d.text(PX, 4, "EVILTRIS");
    d.setText(color::Green, color::Black, 1.0f);
    snprintf(b, sizeof b, "SC %-7d", score); d.text(PX, 16, b);
    snprintf(b, sizeof b, "LN %-5d", lines);  d.text(PX, 26, b);
    snprintf(b, sizeof b, "LV %-5d", level);  d.text(PX, 36, b);
    d.setText(holdUsed ? color::Gray : 0x5AEB, color::Black, 1.0f); d.text(PX, 50, "HOLD");
    drawMini(hold, PX, 60);
    d.setText(0x5AEB, color::Black, 1.0f); d.text(PX, 84, "NEXT");
    drawMini(nxt, PX, 94);
    d.setText(color::Gray, color::Black, 1.0f);
    d.text(PX, 116, "<> move ^turn");
    d.text(PX, 126, "v soft ENT drop");
    if (over) {
      d.setText(color::Red, color::Black, 1.0f);
      d.text(WX + 4, WY + ROWS * CELL / 2 - 8, "SYSTEM");
      d.text(WX + 6, WY + ROWS * CELL / 2 + 2, "OWNED");
    }
    d.flush();
  };

  d.clear(color::Black);
  randomSeed(micros());
  spawn();
  settle(in, 250);
  uint32_t tDrop = 0;
  while (true) {
    in.update();
    bool left = false, right = false, turn = false, soft = false, hard = false, back = false, holdK = false;
    Nav nv;
    while ((nv = in.next()) != Nav::NONE) {
      switch (nv) {
        case Nav::LEFT:   left = true;  break;
        case Nav::RIGHT:  right = true; break;
        case Nav::UP:     turn = true;  break;
        case Nav::DOWN:   soft = true;  break;
        case Nav::SELECT: hard = true;  break;
        case Nav::BACK:   back = true;  break;
        default: break;
      }
    }
    for (char c; (c = in.nextChar()); ) { if (c == 'l' || c == 'L') holdK = true; if (c == ' ') hard = true; }
    if (back) return;

    uint32_t now = millis();
    if (!over) {
      if (left  && !collide(type, rot, px - 1, py)) { px--; dirty = true; }
      if (right && !collide(type, rot, px + 1, py)) { px++; dirty = true; }
      if (turn) {
        int nr = (rot + 1) & 3;
        if (!collide(type, nr, px, py))          { rot = nr; dirty = true; }
        else if (!collide(type, nr, px - 1, py)) { rot = nr; px--; dirty = true; }
        else if (!collide(type, nr, px + 1, py)) { rot = nr; px++; dirty = true; }
      }
      if (holdK && !holdUsed) {
        int t = type;
        if (hold < 0) { hold = t; spawn(); }
        else { type = hold; hold = t; rot = 0; px = COLS / 2 - 2; py = 0; if (collide(type, rot, px, py)) over = true; }
        holdUsed = true; dirty = true;
      }
      if (hard) { while (!collide(type, rot, px, py + 1)) py++; lockAndNext(); dirty = true; }
      uint32_t gi = soft ? 45 : (uint32_t)dropInt;
      if (now - tDrop >= gi) { tDrop = now; if (!collide(type, rot, px, py + 1)) py++; else lockAndNext(); dirty = true; }
    } else {
      if (hard) {
        memset(field, 0, sizeof(field));
        score = lines = level = 0; dropInt = 500; over = false;
        hold = -1; holdUsed = false;
        d.clear(color::Black); spawn(); dirty = true;
      }
    }
    if (dirty) { draw(); dirty = false; }
    delay(16);
  }
}

// Entry. Types the note; then ENTER goes further, BACK steps out. The caller
// frees the menu canvas beforehand and repaints the menu on return.
static inline void doTheThing(Display& d, Input& in) {
  d.setAutoBuffer(false);
  d.endBuffer();
  d.clear(color::Black);
  d.setText(color::Green, color::Black, 1.5f);   // V1 doTheThing: setTextSize(1.5), not 1.0
  settle(in, 150);
  char buf[40];
  int y = 2;
  for (int i = 0; i < tn; i++) {
    const uint8_t* s = tt[i]; size_t len = tl[i];
    for (size_t n = 1; n <= len; n++) { bth(s, n, buf); d.text(6, y, buf); d.flush(); delay(35); }
    y += 12;   // 11 lines x 12px at size 1.5 = 132px, fits 135 (V1 println line advance)
  }
  d.flush();

  settle(in, 200);
  // V1: "ENTER returns, backtick (`) runs the other thing." On the Cardputer the
  // backtick key IS the ESC key and the board maps it to Nav::BACK, so BACK launches
  // EVILTRIS (user: "esc ne demarre pas tetris") and ENTER returns to the menu.
  for (;;) {
    in.update();
    bool go = false, quit = false;
    Nav nv;
    while ((nv = in.next()) != Nav::NONE) { if (nv == Nav::BACK) go = true; else if (nv == Nav::SELECT) quit = true; }
    while (in.nextChar()) {}
    if (go)   { doTheOtherThing(d, in); break; }
    if (quit) break;
    delay(20);
  }
  d.setAutoBuffer(true);
}

}  // namespace evil
