// Cardputer board: M5Cardputer (ESP32-S3, 240x135, matrix keyboard, no PSRAM).
// Provides the concrete Display (over M5.Display / LovyanGFX) and Input
// (keyboard -> Nav), and the Board descriptor. This is the ONLY Cardputer-
// specific file; modules never see it.
#include <M5Cardputer.h>
#include <SD.h>
#include <esp_heap_caps.h>
#include "minimp3_cardputer.h"   // header-only MP3 decode -> PCM -> M5.Speaker.playRaw
#include "../core/board.h"
#include "../core/storage.h"     // ledOn setting (V1 restoreConfigParameter("ledOn"))
#if defined(EVIL_EXT_DISPLAY)
#include "../core/external_display.h"   // ILI9488 on the Cardputer-ADV EXT header
#endif

namespace evil {

// ---- Display backed by M5.Display (LovyanGFX), with optional off-screen
// double-buffer. All drawing goes through g_, which points at the live screen
// in direct mode or at an off-screen M5Canvas when a module requested a buffer.
// Only one GFX pointer, so there is no per-primitive branch.
static uint32_t s_directClears = 0;   // full-screen clears issued in DIRECT mode (flicker probe)
static uint32_t s_bufClears = 0, s_flushes = 0, s_flushNoClear = 0;  // buffered-frame probe
static uint32_t s_bandFrames = 0, s_bandOverflow = 0;               // banded-mode probe
static uint32_t s_recMax = 0, s_bandUsMax = 0, s_bandUsSum = 0;     // log bytes peak, render time
static bool     s_clearedSinceFlush = false;

// Render modes, best first:
//  FULL   - one 8bpp canvas covering (almost) the screen. Used whenever it fits.
//  BANDED - the heap can't give ~30K contiguous (heavy module, or the heap fragmented after
//           a few modules: largest block measured 30K -> 23K over a session). Each frame's
//           draw calls (clear() .. flush()) are RECORDED into a small log, then replayed into
//           a 240xN strip canvas one band at a time, each band pushed when complete. The LCD
//           only ever receives finished pixels -> no flicker, for ~10-17K instead of ~31K.
//  DIRECT - nothing fits at all: draw straight to the LCD (the old behaviour).
class CardputerDisplay : public Display {
  enum Op : uint8_t { OP_FILLSCR=1, OP_FILLRECT, OP_DRAWRECT, OP_LINE, OP_PIXEL, OP_HLINE, OP_VLINE,
                      OP_RRECT, OP_FRRECT, OP_CIRC, OP_FCIRC, OP_TRI, OP_FTRI, OP_TCOL, OP_TSIZE, OP_TEXT };
 public:
  int16_t width() const override { return M5.Display.width(); }
  int16_t height() const override { return M5.Display.height(); }
  void clear(Color c) override {
    // Throttle only FAILED attempts: a transient (menu) canvas is re-allocated every frame.
    if (autoBuf_ && !buffered_ && !banded_ && millis() - lastTry_ >= 500) { if (!beginBuffer(8)) lastTry_ = millis(); }
    if (banded_) {                       // start recording a new frame
      recording_ = true; recLen_ = 0; dirty_ = true; s_bufClears++; s_clearedSinceFlush = true;
      rec(OP_FILLSCR, 0, 0, 0, 0, 0, 0, c, 0);
      rec(OP_TCOL, 0, 0, 0, 0, 0, 0, fg_, bg_);
      rec(OP_TSIZE, (int)(size_ * 100), 0, 0, 0, 0, 0, 0, 0);
      return;
    }
    if (!buffered_) s_directClears++; else { s_bufClears++; s_clearedSinceFlush = true; dirty_ = true; }
    g_->fillScreen(c);
    if (buffered_ && canvasH_ > 0 && canvasH_ < M5.Display.height())
      M5.Display.fillRect(0, canvasH_, M5.Display.width(), M5.Display.height() - canvasH_, c);
  }
#define EVIL_DRAW(OPC, A,B,C,D,E,F, COL, CALL) \
    if (recording_ && rec(OPC, A,B,C,D,E,F, COL, 0)) return; dirty_ = true; CALL;
  void fillRect(int x, int y, int w, int h, Color c) override {
    // A full-screen fillRect IS a clear: redirect it so it starts a flicker-free frame exactly like
    // clear() (many list screens, e.g. Select Network, clear their area with fillRect, not clear(),
    // so the auto-buffer never kicked in and they flickered like the pre-fix main menu).
    if (x == 0 && y == 0 && w >= M5.Display.width() - 8 && h >= M5.Display.height() - 8) { clear(c); return; }
    EVIL_DRAW(OP_FILLRECT, x,y,w,h,0,0, c, g_->fillRect(x, y, w, h, c))
  }
  void drawRect(int x, int y, int w, int h, Color c) override { EVIL_DRAW(OP_DRAWRECT, x,y,w,h,0,0, c, g_->drawRect(x, y, w, h, c)) }
  void drawLine(int x0, int y0, int x1, int y1, Color c) override { EVIL_DRAW(OP_LINE, x0,y0,x1,y1,0,0, c, g_->drawLine(x0, y0, x1, y1, c)) }
  void drawPixel(int x, int y, Color c) override { EVIL_DRAW(OP_PIXEL, x,y,0,0,0,0, c, g_->drawPixel(x, y, c)) }
  void drawFastHLine(int x, int y, int w, Color c) override { EVIL_DRAW(OP_HLINE, x,y,w,0,0,0, c, g_->drawFastHLine(x, y, w, c)) }
  void drawFastVLine(int x, int y, int h, Color c) override { EVIL_DRAW(OP_VLINE, x,y,h,0,0,0, c, g_->drawFastVLine(x, y, h, c)) }
  void drawRoundRect(int x, int y, int w, int h, int r, Color c) override { EVIL_DRAW(OP_RRECT, x,y,w,h,r,0, c, g_->drawRoundRect(x, y, w, h, r, c)) }
  void fillRoundRect(int x, int y, int w, int h, int r, Color c) override { EVIL_DRAW(OP_FRRECT, x,y,w,h,r,0, c, g_->fillRoundRect(x, y, w, h, r, c)) }
  void drawCircle(int x, int y, int r, Color c) override { EVIL_DRAW(OP_CIRC, x,y,r,0,0,0, c, g_->drawCircle(x, y, r, c)) }
  void fillCircle(int x, int y, int r, Color c) override { EVIL_DRAW(OP_FCIRC, x,y,r,0,0,0, c, g_->fillCircle(x, y, r, c)) }
  void drawTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { EVIL_DRAW(OP_TRI, x0,y0,x1,y1,x2,y2, c, g_->drawTriangle(x0,y0,x1,y1,x2,y2,c)) }
  void fillTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { EVIL_DRAW(OP_FTRI, x0,y0,x1,y1,x2,y2, c, g_->fillTriangle(x0,y0,x1,y1,x2,y2,c)) }
#undef EVIL_DRAW
  void setText(Color fg, Color bg, float size) override {
    fg_ = fg; bg_ = bg; size_ = size;
    g_->setTextColor(fg, bg);            // keep metrics (textWidth/fontHeight) right in every mode
    g_->setTextSize(size);
    if (recording_) { rec(OP_TCOL, 0,0,0,0,0,0, fg, bg); rec(OP_TSIZE, (int)(size * 100), 0,0,0,0,0, 0, 0); }
  }
  void text(int x, int y, const char* s) override {
    if (!s) return;
    if (recording_ && recText(x, y, s)) return;
    dirty_ = true;
    g_->setCursor(x, y);
    g_->print(s);
  }
  int textWidth(const char* s) override { return g_->textWidth(s); }
  int fontHeight() override { return g_->fontHeight(); }

  void scroll(int dx, int dy) override { commitFrame(); g_->scroll(dx, dy); }
  bool drawJpg(const uint8_t* data, size_t len, int x, int y, int w, int h) override {
    commitFrame();                       // banded: show the frame so far, then decode in place
    dirty_ = true;
    return w ? g_->drawJpg(data, len, x, y, w, h) : g_->drawJpg(data, len, x, y);
  }
  bool drawJpgScaled(const uint8_t* data, size_t len, int x, int y, float scale, float scaleY) override {
    commitFrame();
    dirty_ = true;
    // maxW/maxH 0 = no clip beyond the target; scale_y 0 = same as scale_x (aspect kept)
    return g_->drawJpg(data, len, x, y, 0, 0, 0, 0, scale, scaleY);
  }
  bool drawJpgRegion(const uint8_t* data, size_t len, int x, int y, int w, int h,
                     int offX, int offY, float sx, float sy) override {
    commitFrame();
    dirty_ = true;
    return g_->drawJpg(data, len, x, y, w, h, offX, offY, sx, sy);
  }
  bool drawJpgFile(const char* sdPath, int x, int y, int w, int h) override {
    // LGFX's SD wrapper fails to instantiate here (same as boardBootImage); read
    // the file into RAM and decode from the buffer.
    if (!sdPath || !SD.exists(sdPath)) return false;
    File f = SD.open(sdPath);
    if (!f) return false;
    size_t sz = f.size();
    if (sz == 0 || sz > 200000) { f.close(); return false; }
    uint8_t* buf = (uint8_t*)malloc(sz);
    if (!buf) { f.close(); return false; }
    size_t got = f.read(buf, sz);
    f.close();
    bool ok = (got == sz) && drawJpg(buf, sz, x, y, w, h);
    free(buf);
    return ok;
  }
  void setClip(int x, int y, int w, int h) override { g_->setClipRect(x, y, w, h); }
  void clearClip() override { g_->clearClipRect(); }

  void flush() override {
    if (banded_) { if (recording_) { s_flushes++; renderBands(); recording_ = false; } dirty_ = false; if (transient_) endBuffer(); return; }
    if (!buffered_) { dirty_ = false; return; }
    s_flushes++;
    if (!s_clearedSinceFlush) s_flushNoClear++;
    s_clearedSinceFlush = false;
    canvas_.pushSprite(0, 0);
    dirty_ = false;
    if (transient_) endBuffer();
  }
  // Menu mode: the canvas lives only for one frame (alloc at clear, free after flush), so the
  // idle menu holds no 32K canvas and the heap shown there is what a module will really get.
  void setTransientBuffer(bool on) override { transient_ = on; if (on && !recording_ && !dirty_) endBuffer(); }
  // Kernel calls this after every module tick: a frame drawn but never flushed still lands.
  void present() override { if ((banded_ && recording_) || (buffered_ && dirty_)) flush(); }

  bool beginBuffer(int depthBpp) override {
    (void)depthBpp;
    if (buffered_ || banded_) return true;
    if (beginFull()) return true;
    return beginBands();
  }

  void endBuffer() override {
    if (banded_) {
      band_.deleteSprite();
      if (rec_) { free(rec_); rec_ = nullptr; }
      banded_ = recording_ = false; recLen_ = 0;
      g_ = &M5.Display;
    }
    if (permanent_) return;   // the boot-time canvas is never torn down
    if (!buffered_) return;
    canvas_.deleteSprite();
    g_ = &M5.Display;
    buffered_ = false;
  }

  bool isBuffered() const override { return (buffered_ && !permanent_) || banded_; }

  // Kernel toggle: enable transparent auto-buffering on clear() (menu / light screens).
  void setAutoBuffer(bool on) override { if (!permanent_) autoBuf_ = on; skipLogged_ = false; lastTry_ = 0; }

  void beginPermanent() {
    if (buffered_) return;
    canvas_.setColorDepth(8);
    canvas_.setFont(&fonts::Font0);
    if (canvas_.createSprite(M5.Display.width(), M5.Display.height())) {
      canvasH_ = M5.Display.height();
      canvas_.setTextSize(1); g_ = &canvas_; buffered_ = true; permanent_ = true;
    }
  }

 private:
  // FULL canvas: tallest 8bpp height that fits the largest free block and still leaves
  // FLOOR free for the module (decided at alloc time, after enter() brought any radio up).
  bool beginFull() {
    const int w = M5.Display.width(), h = M5.Display.height();
    // Full canvas only with comfortable headroom left (32K). Below that the banded renderer
    // (~10K, equally flicker-free) is the better trade: with the boot WiFi link kept resident
    // (V1 behaviour) a 31K menu canvas left only ~24K free and modules (CCTV) starved/hung.
    const uint32_t FLOOR = 32u * 1024u;
    canvas_.setColorDepth(8);
    canvas_.setFont(&fonts::Font0);
    for (int hh = h; hh >= 118; --hh) {
      if (ESP.getFreeHeap() < (uint32_t)(w * hh) + FLOOR) continue;
      if (canvas_.createSprite(w, hh)) {
        canvasH_ = hh; canvas_.setTextSize(1); g_ = &canvas_; buffered_ = true;
        canvas_.setTextColor(fg_, bg_); canvas_.setTextSize(size_);
        if (!transient_) Serial.printf("[BUF] full 8bpp %dx%d (%u B) free-after=%uK\n", w, hh, (unsigned)(w*hh),
                      (unsigned)(ESP.getFreeHeap()/1024));
        return true;
      }
    }
    canvas_.setColorDepth(16);
    canvasH_ = 0;
    return false;
  }
  // BANDED: small strip + command log. Tallest band that leaves FLOOR_B free.
  bool beginBands() {
    const int w = M5.Display.width();
    const uint32_t FLOOR_B = 10u * 1024u;
    static const int kBand[] = { 45, 27, 17, 9 };
    for (int bh : kBand) {
      uint32_t need = (uint32_t)(w * bh) + REC_CAP + FLOOR_B;
      if (ESP.getFreeHeap() < need) continue;
      uint8_t* r = (uint8_t*)malloc(REC_CAP);
      if (!r) continue;
      band_.setColorDepth(8);
      band_.setFont(&fonts::Font0);
      if (!band_.createSprite(w, bh)) { free(r); continue; }
      rec_ = r; recLen_ = 0; bandH_ = bh; banded_ = true; recording_ = false;
      g_ = &M5.Display;
      if (!transient_) Serial.printf("[BUF] banded 240x%d + log %uB free-after=%uK maxblk=%uK\n", bh, (unsigned)REC_CAP,
                    (unsigned)(ESP.getFreeHeap()/1024),
                    (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)/1024));
      return true;
    }
    if (!skipLogged_) {
      skipLogged_ = true;
      Serial.printf("[BUF] skip: direct mode free=%uK maxblk=%uK\n", (unsigned)(ESP.getFreeHeap()/1024),
                    (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)/1024));
    }
    return false;
  }

  // Append one op. Returns false on overflow (frame so far is committed, recording stops,
  // caller then draws direct) so a pathological frame degrades instead of corrupting.
  bool rec(uint8_t op, int a, int b, int c, int d, int e, int f, uint16_t col, uint16_t col2) {
    int nArgs;
    switch (op) {
      case OP_FILLSCR: nArgs = 0; break;
      case OP_PIXEL: nArgs = 2; break;
      case OP_HLINE: case OP_VLINE: case OP_CIRC: case OP_FCIRC: nArgs = 3; break;
      case OP_FILLRECT: case OP_DRAWRECT: case OP_LINE: nArgs = 4; break;
      case OP_RRECT: case OP_FRRECT: nArgs = 5; break;
      case OP_TRI: case OP_FTRI: nArgs = 6; break;
      case OP_TCOL: nArgs = 0; break;
      case OP_TSIZE: nArgs = 1; break;
      default: nArgs = 0;
    }
    size_t need = 1 + nArgs * 2 + (op == OP_TSIZE ? 0 : 2) + (op == OP_TCOL ? 2 : 0);
    if (recLen_ + need > REC_CAP) { overflow(); return false; }
    uint8_t* p = rec_ + recLen_;
    *p++ = op;
    int16_t v[6] = { (int16_t)a, (int16_t)b, (int16_t)c, (int16_t)d, (int16_t)e, (int16_t)f };
    memcpy(p, v, nArgs * 2); p += nArgs * 2;
    if (op != OP_TSIZE) { memcpy(p, &col, 2); p += 2; }
    if (op == OP_TCOL) { memcpy(p, &col2, 2); p += 2; }
    recLen_ = p - rec_;
    return true;
  }
  bool recText(int x, int y, const char* s) {
    size_t n = strlen(s); if (n > 255) n = 255;
    size_t need = 1 + 4 + 1 + n;
    if (recLen_ + need > REC_CAP) { overflow(); return false; }
    uint8_t* p = rec_ + recLen_;
    *p++ = OP_TEXT;
    int16_t v[2] = { (int16_t)x, (int16_t)y }; memcpy(p, v, 4); p += 4;
    *p++ = (uint8_t)n; memcpy(p, s, n); p += n;
    recLen_ = p - rec_;
    return true;
  }
  void overflow() { s_bandOverflow++; renderBands(); recording_ = false; }
  void commitFrame() { if (banded_ && recording_) { renderBands(); recording_ = false; } }

  void renderBands() {
    const int H = M5.Display.height();
    uint32_t t0 = micros();
    if (recLen_ > s_recMax) s_recMax = recLen_;
    for (int y0 = 0; y0 < H; y0 += bandH_) {
      const uint8_t* p = rec_; const uint8_t* end = rec_ + recLen_;
      while (p < end) {
        uint8_t op = *p++;
        int16_t v[6] = {0}; uint16_t col = 0, col2 = 0;
        if (op == OP_TEXT) {
          memcpy(v, p, 4); p += 4; uint8_t n = *p++;
          band_.setCursor(v[0], v[1] - y0); band_.write(p, n); p += n;
          continue;
        }
        int nArgs = 0;
        switch (op) {
          case OP_PIXEL: nArgs = 2; break;
          case OP_HLINE: case OP_VLINE: case OP_CIRC: case OP_FCIRC: nArgs = 3; break;
          case OP_FILLRECT: case OP_DRAWRECT: case OP_LINE: nArgs = 4; break;
          case OP_RRECT: case OP_FRRECT: nArgs = 5; break;
          case OP_TRI: case OP_FTRI: nArgs = 6; break;
          case OP_TSIZE: nArgs = 1; break;
          default: nArgs = 0;
        }
        memcpy(v, p, nArgs * 2); p += nArgs * 2;
        if (op != OP_TSIZE) { memcpy(&col, p, 2); p += 2; }
        if (op == OP_TCOL) { memcpy(&col2, p, 2); p += 2; }
        switch (op) {
          case OP_FILLSCR:  band_.fillScreen(col); break;
          case OP_FILLRECT: band_.fillRect(v[0], v[1] - y0, v[2], v[3], col); break;
          case OP_DRAWRECT: band_.drawRect(v[0], v[1] - y0, v[2], v[3], col); break;
          case OP_LINE:     band_.drawLine(v[0], v[1] - y0, v[2], v[3] - y0, col); break;
          case OP_PIXEL:    band_.drawPixel(v[0], v[1] - y0, col); break;
          case OP_HLINE:    band_.drawFastHLine(v[0], v[1] - y0, v[2], col); break;
          case OP_VLINE:    band_.drawFastVLine(v[0], v[1] - y0, v[2], col); break;
          case OP_RRECT:    band_.drawRoundRect(v[0], v[1] - y0, v[2], v[3], v[4], col); break;
          case OP_FRRECT:   band_.fillRoundRect(v[0], v[1] - y0, v[2], v[3], v[4], col); break;
          case OP_CIRC:     band_.drawCircle(v[0], v[1] - y0, v[2], col); break;
          case OP_FCIRC:    band_.fillCircle(v[0], v[1] - y0, v[2], col); break;
          case OP_TRI:      band_.drawTriangle(v[0], v[1]-y0, v[2], v[3]-y0, v[4], v[5]-y0, col); break;
          case OP_FTRI:     band_.fillTriangle(v[0], v[1]-y0, v[2], v[3]-y0, v[4], v[5]-y0, col); break;
          case OP_TCOL:     band_.setTextColor(col, col2); break;
          case OP_TSIZE:    band_.setTextSize(v[0] / 100.0f); break;
        }
      }
      band_.pushSprite(0, y0);
    }
    s_bandFrames++;
    uint32_t dt = micros() - t0; s_bandUsSum += dt; if (dt > s_bandUsMax) s_bandUsMax = dt;
  }

  static constexpr size_t REC_CAP = 6144;
  M5Canvas          canvas_{&M5.Display};
  M5Canvas          band_{&M5.Display};
  lgfx::LGFXBase*   g_ = &M5.Display;   // live screen, or &canvas_ when FULL-buffered
  bool              buffered_ = false;  // FULL mode
  bool              banded_   = false;  // BANDED mode
  bool              recording_ = false; // banded: inside clear()..flush()
  bool              dirty_    = false;  // drawn since last flush (present() safety net)
  uint8_t*          rec_      = nullptr;
  size_t            recLen_   = 0;
  int               bandH_    = 0;
  int               canvasH_  = 0;      // actual canvas height (<screen when heap-shrunk)
  bool              skipLogged_ = false;
  uint32_t          lastTry_  = 0;
  bool              autoBuf_  = false;
  bool              transient_ = false;   // free the canvas after every flush (menu)
  bool              permanent_ = false;
  Color             fg_ = color::White, bg_ = color::Black;   // current text state
  float             size_ = 1.0f;
};

// ---- Input: keyboard -> Nav. One action queued per update(). ----
class CardputerInput : public Input {
 public:
  void update() override {
    M5Cardputer.update();
    uint32_t now = millis();
    auto st = M5Cardputer.Keyboard.keysState();
    bool pressed = M5Cardputer.Keyboard.isPressed();
    modFn_ = st.fn;      // held modifiers surfaced to modules (Fn+key / Ctrl+key)
    modCtrl_ = st.ctrl;

    // Nav, with auto-repeat while an arrow is held. In text mode the arrow
    // cluster ';' '.' ',' '/' is suppressed here and emitted as characters
    // below, so a text field can type them; ESC ('`') and ENTER still produce
    // Nav so a field keeps its cancel/confirm path.
    Nav n = Nav::NONE;
    if (pressed) {
      if (st.enter) n = Nav::SELECT;
      // V1 NAV_BACK == KEY_BACKSPACE (ino:1211): the del/backspace key returns to the
      // menu / exits a module. Only OUTSIDE text entry - inside a text field del erases
      // a character (emitted as '\b' below) and '`' (ESC) is the field's cancel.
      else if (st.del && !textMode_) n = Nav::BACK;
      else for (char c : st.word) {
        if (c == '`') { n = Nav::BACK;  break; }   // ESC: cancels a text field / secondary back
        if (textMode_) continue;                   // arrow cluster is text now
        if (c == ';') { n = Nav::UP;    break; }    // Cardputer arrow cluster
        if (c == '.') { n = Nav::DOWN;  break; }
        if (c == ',') { n = Nav::LEFT;  break; }
        if (c == '/') { n = Nav::RIGHT; break; }
      }
    }
    if (n == Nav::NONE) { heldNav_ = Nav::NONE; pending_ = Nav::NONE; }
    else if (n != heldNav_) { heldNav_ = n; pending_ = n; nextRepeat_ = now + 420; }
    else if (isRepeatable(n) && now >= nextRepeat_) { pending_ = n; nextRepeat_ = now + 110; }
    else pending_ = Nav::NONE;

    // Typed character (once per keypress) for menu search / text entry. The
    // arrow cluster ';' '.' ',' '/' is a character only in text mode; '`' is
    // always the BACK key and is never typed.
    pendingChar_ = 0;
    if (M5Cardputer.Keyboard.isChange() && pressed) {
      if (st.del && textMode_) pendingChar_ = '\b';  // erase only while typing; else del = Nav::BACK
      else if (st.tab) pendingChar_ = '\t';   // Tab key -> '\t' (SSH completion, etc.)
      else for (char c : st.word) {
        if (c < ' ' || c >= 127) continue;
        if (c == '`') continue;                                   // BACK, not a char
        if (!textMode_ && (c == ';' || c == '.' || c == ',' || c == '/')) continue;  // nav cluster
        pendingChar_ = c; break;
      }
    }
  }
  Nav  next() override     { Nav n = pending_; pending_ = Nav::NONE; return n; }
  char nextChar() override { char c = pendingChar_; pendingChar_ = 0; return c; }
  void setTextMode(bool on) override { textMode_ = on; }
  bool textMode() const override     { return textMode_; }
  bool modFn() const override        { return modFn_; }
  bool modCtrl() const override      { return modCtrl_; }

 private:
  static bool isRepeatable(Nav n) {
    return n == Nav::UP || n == Nav::DOWN || n == Nav::LEFT || n == Nav::RIGHT;
  }
  Nav      heldNav_ = Nav::NONE;
  Nav      pending_ = Nav::NONE;
  char     pendingChar_ = 0;
  uint32_t nextRepeat_ = 0;
  bool     textMode_ = false;   // route ';.,/' to nextChar() while a text field is active
  bool     modFn_ = false;      // Fn held this frame
  bool     modCtrl_ = false;    // Ctrl held this frame
};

static CardputerDisplay s_display;
static CardputerInput   s_input;
static Board            s_board;
#if defined(EVIL_EXT_DISPLAY)
static ExternalDisplay  s_extDisplay;   // constructed empty; hardware is touched only in begin()
#endif

void boardBegin() {
  auto cfg = M5.config();
  M5Cardputer.begin(cfg, true);   // 2nd arg = landscape, exactly like V1 setup()
  M5.Display.setTextFont(1);       // V1 sets no explicit rotation after this
  Serial.begin(115200);
#if defined(ARDUINO_USB_MODE) && ARDUINO_USB_MODE && defined(ARDUINO_USB_CDC_ON_BOOT) && ARDUINO_USB_CDC_ON_BOOT
  Serial.setTxTimeoutMs(1);
#endif

  s_board.id      = "cardputer";
  s_board.caps    = CAP_WIFI | CAP_BLE | CAP_SD | CAP_KEYBOARD |
                    CAP_HAT_BUS | CAP_LORA | CAP_IR | CAP_USB_HOST | CAP_SPEAKER;
  s_board.display = &s_display;
  s_board.input   = &s_input;
  s_board.pins.sd_cs   = 12;   // Cardputer SD (SPI)
  s_board.pins.sd_sck  = 40;
  s_board.pins.sd_miso = 39;
  s_board.pins.sd_mosi = 14;
  s_board.pins.ir_tx   = 44;   // Cardputer IR
  s_board.pins.hat_a   = 1;    // Grove/HAT bus: G1 (UART RX default, C5-serial/UART shell)
  s_board.pins.hat_b   = 2;    // Grove/HAT bus: G2 (UART TX default)

  // V1 setup() parity: on the Cardputer-ADV, enable the GNSS/LoRa HAT rail (GPIO5 HIGH)
  // and move the Grove/HAT UART to RX13/TX15 (the ADV wires the Grove UART there, not G1/G2).
  // Without this the C5-serial / UART-shell talk on GPIO1/2 and never see the companion C5.
  if (M5.getBoard() == m5::board_t::board_M5CardputerADV) {
#if !defined(EVIL_EXT_DISPLAY)
    pinMode(5, OUTPUT); digitalWrite(5, HIGH);
#endif
    s_board.pins.hat_a = 13;   // Cardputer-ADV Grove UART RX
    s_board.pins.hat_b = 15;   // Cardputer-ADV Grove UART TX
    s_board.pins.gps_rx = 15;  // GNSS UART2 RX (= gps_pins_mode 1), unchanged
    s_board.pins.gps_tx = 13;  // GNSS UART2 TX
    // Dedicated C5 UART (separate from GNSS on 15/13): C5 TX=G5 / RX=G6 / c5_rst=-1.
    // NOT hardcoded as default here: legacy shared Grove UART setups use 13/15 (= hat_a/hat_b).
    // C5 consumers auto-probe RX6/TX5 when c5_rx/c5_tx are unset; to pin explicitly, put in
    // /evil/config/config.txt:
    //     c5_tx=5     (S3->C5 RX, GPIO6)   c5_rx=6   (S3<-C5 TX, GPIO7 strap, kept as RX input)
    //     c5_rst=-1   (software recovery only; keep GPIO4 high-Z / never driven as reset)
    // GNSS (15/13, UART1) and C5 (5/6, UART2) then run concurrently on separate UARTs.
    // To hardwire the pins at compile time instead, uncomment:
    //   s_board.pins.c5_rx = 6; s_board.pins.c5_tx = 5; s_board.pins.c5_rst = -1;

#if defined(EVIL_EXT_DISPLAY)
    // ILI9488 on the EXT header owns GPIO5 (CS), GPIO6 (DC), GPIO3 (RST), GPIO14/40 (SPI).
    // The HAT rail enable above is therefore not driven in this build; GPIO5/6 are also the
    // C5 UART defaults, so do not combine the external display with a C5/LoRa cap.
    if (s_extDisplay.begin()) {
      s_board.caps |= CAP_EXTERNAL_DISPLAY;
      Serial.println("[EXT] ILI9488 external display ready (EXT header)");
    } else {
      Serial.println("[EXT] ILI9488 init failed");
    }
#endif
  }

  // NOTE: a resident full-screen canvas was tried here (V1 parity) but it grabs the
  // largest contiguous block (~32K), dropping maxblk below what WiFi connect/promiscuous
  // need on this PSRAM-less heap -> broke WiFi connect + Wardriving sniff. Reverted: the
  // per-module gated auto-buffer (kernel) still gives flicker-free menu/light screens
  // WITHOUT touching WiFi modules, which stay direct so the radio keeps its heap.
}

// V1 board auto-detect for the GPS wiring default (M5.getBoard()).
int boardGpsDefaultMode() {
  return (M5.getBoard() == m5::board_t::board_M5CardputerADV) ? 1 : 0;
}

// DEBUG: the raw M5Unified board enum, so `boardinfo` can show whether the ADV was detected.
int boardHwId() { return (int)M5.getBoard(); }

Board& board() { return s_board; }

#if defined(EVIL_EXT_DISPLAY)
// Secondary (extended) display, or nullptr when the ILI9488 did not initialise.
// Modules that want it: `extern Display* boardExternalDisplay();` inside namespace evil.
Display* boardExternalDisplay() { return s_extDisplay.ready() ? &s_extDisplay : nullptr; }
#endif

int boardBattery() {
  int b = M5.Power.getBatteryLevel();
  if (b < 0) return -1;
  if (b > 100) b = 100;
  return b;
}

void boardSetBrightness(int pct) { if (pct < 0) pct = 0; if (pct > 100) pct = 100; M5.Display.setBrightness(pct * 255 / 100); }   // clamp 0..100 (board_generic does too): pct>100 would overflow the uint8_t and wrap DIMMER

// Serial 'gfxbench': measure the render pipeline exactly as V1 does it (own M5Canvas,
// 8bpp, fill+draw+pushSprite), timing draw vs push, plus CPU and panel SPI clocks. Also a
// visual test: a bar sweeps and a counter ticks for ~60 frames at max speed.
void boardGfxBench() {
  auto* bus = M5.Display.getPanel() ? M5.Display.getPanel()->getBus() : nullptr;
  uint32_t spiW = 0;
  if (bus && bus->busType() == lgfx::bus_type_t::bus_spi)
    spiW = static_cast<lgfx::Bus_SPI*>(bus)->config().freq_write;
  Serial.printf("[GFX] cpu=%uMHz spi_write=%luHz panel=%dx%d rot=%d\n", (unsigned)getCpuFrequencyMhz(),
                (unsigned long)spiW, M5.Display.width(), M5.Display.height(), M5.Display.getRotation());
  const int W = M5.Display.width();
  M5Canvas cv(&M5.Display);
  cv.setColorDepth(8);
  int H = 0;
  for (int hh = M5.Display.height(); hh >= 100; --hh) if (cv.createSprite(W, hh)) { H = hh; break; }
  if (!H) { Serial.println("[GFX] no canvas fits"); return; }
  uint32_t drawUs = 0, pushUs = 0, pushMax = 0, t0all = millis();
  const int N = 60;
  for (int i = 0; i < N; ++i) {
    uint32_t a = micros();
    cv.fillScreen(TFT_BLACK);
    cv.fillRect((i * 7) % W, 20, 30, 60, TFT_GREEN);
    cv.drawCircle(60, 70, 40, TFT_DARKGREY);
    cv.setTextColor(TFT_WHITE, TFT_BLACK); cv.setCursor(4, 4); cv.printf("frame %d  canvas %dx%d", i, W, H);
    uint32_t b = micros();
    cv.pushSprite(0, 0);
    uint32_t c = micros();
    drawUs += b - a; pushUs += c - b; if (c - b > pushMax) pushMax = c - b;
  }
  uint32_t el = millis() - t0all;
  cv.deleteSprite();
  Serial.printf("[GFX] %d frames in %lums -> %.1f fps | draw avg %.2fms | push avg %.2fms max %.2fms\n",
                N, (unsigned long)el, N * 1000.0f / (el ? el : 1), drawUs / 1000.0f / N, pushUs / 1000.0f / N, pushMax / 1000.0f);
}
void boardDisplaySleep() { M5.Display.sleep(); }
void boardDisplayWake()  { M5.Display.wakeup(); }

bool boardBootImage(const char* sdPath) {
  // SD is already mounted by storage().begin(). Read the JPG into a buffer and
  // draw it (drawJpgFile(SD,...) fails to instantiate the LGFX SDFS wrapper).
  if (!sdPath || !SD.exists(sdPath)) return false;
  File f = SD.open(sdPath);
  if (!f) return false;
  size_t sz = f.size();
  if (sz == 0 || sz > 200000) { f.close(); return false; }
  uint8_t* buf = (uint8_t*)malloc(sz);
  if (!buf) { f.close(); return false; }
  size_t got = f.read(buf, sz);
  f.close();
  bool ok = false;
  if (got == sz) {
    int iw = 0, ih = 0;
    if (jpgDims(buf, sz, iw, ih)) {   // scale a fixed-size startup image to CONTAIN-fit + centre
      float sa = (float)M5.Display.width() / iw, sb = (float)M5.Display.height() / ih;
      float sc = sa < sb ? sa : sb;
      int dw = (int)(iw * sc + 0.5f), dh = (int)(ih * sc + 0.5f);
      int x = (M5.Display.width() - dw) / 2, y = (M5.Display.height() - dh) / 2;
      if (x > 0 || y > 0) M5.Display.fillScreen(0);
      ok = M5.Display.drawJpg(buf, sz, x, y, 0, 0, 0, 0, sc, sc);
    } else {
      ok = M5.Display.drawJpg(buf, sz, 0, 0, M5.Display.width(), M5.Display.height());
    }
  }
  free(buf);
  return ok;
}

// Play an MP3 from SD (software decode via minimp3 -> M5.Speaker.playRaw). No I2S
// driver is pulled in, so there is no clash with the M5 core's audio.
void boardPlayMp3(const char* path) { mp3PlayFile(path); }

void boardBootSound() {
  // V1 boot sound is an MP3 (default /evil/audio/sample.mp3).
  mp3PlayFile("/evil/audio/sample.mp3");
}

void boardSetVolume(int vol0to255) {
  if (vol0to255 < 0) vol0to255 = 0; if (vol0to255 > 255) vol0to255 = 255;
  M5.Speaker.setVolume((uint8_t)vol0to255);
}

void boardBeep(uint16_t freqHz, uint16_t ms) {
  // Cardputer has an onboard speaker (CAP_SPEAKER); M5.Speaker.tone is
  // non-blocking (the duration is handed to the audio task).
  if (freqHz) M5.Speaker.tone(freqHz, ms);
}

// ---- RGB LED: single WS2812 on GPIO21 (V1 Adafruit_NeoPixel PIN 21, NEO_GRB).
// Driven via the ESP32 core's neopixelWrite() (RMT, no extra library). Honors the
// V1 "ledOn" config. boardLedBlink is non-blocking: it sets the colour and records
// an off time that boardLedPoll() (kernel loop) applies, so a WiFi-task callback
// can blink without delay().
static constexpr uint8_t kLedPin = 21;
static uint32_t s_ledOffAt = 0;   // millis() deadline, 0 = no pending clear
static inline bool ledEnabled() { return storage().cfgInt("ledOn", 0) != 0; }   // V1 default: LED OFF

void boardLed(uint8_t r, uint8_t g, uint8_t b) {
  if (!ledEnabled()) return;
  neopixelWrite(kLedPin, r, g, b);
}
void boardLedOff() {
  neopixelWrite(kLedPin, 0, 0, 0);
  s_ledOffAt = 0;
}
void boardLedBlink(uint8_t r, uint8_t g, uint8_t b, uint16_t ms) {
  if (!ledEnabled()) return;
  neopixelWrite(kLedPin, r, g, b);
  s_ledOffAt = millis() + (ms ? ms : 1);
}
void boardLedPoll() {
  if (s_ledOffAt && (int32_t)(millis() - s_ledOffAt) >= 0) boardLedOff();
}

void boardScreenshotDump() {
  int w = M5.Display.width(), h = M5.Display.height();
  static const char HEXD[] = "0123456789abcdef";
  uint16_t* line = (uint16_t*)malloc((size_t)w * 2);
  char*     out  = (char*)malloc((size_t)w * 4 + 2);
  if (!line || !out) { if (line) free(line); if (out) free(out); Serial.println("SHOT_ERR nomem"); return; }
  Serial.printf("SHOT_BEGIN %d %d\n", w, h);
  for (int y = 0; y < h; ++y) {
    M5.Display.readRect(0, y, w, 1, line);   // RGB565 readback
    int p = 0;
    for (int x = 0; x < w; ++x) {
      uint16_t v = line[x];
      out[p++] = HEXD[(v >> 12) & 0xF]; out[p++] = HEXD[(v >> 8) & 0xF];
      out[p++] = HEXD[(v >> 4) & 0xF];  out[p++] = HEXD[v & 0xF];
    }
    out[p] = 0; Serial.println(out);
  }
  Serial.println("SHOT_END");
  free(line); free(out);
}

uint32_t boardDirectClearCount(bool reset) { uint32_t v = s_directClears; if (reset) s_directClears = 0; return v; }
void boardFrameStats(bool reset) {
  Serial.printf("[FRM] direct_clears=%lu buf_clears=%lu flushes=%lu flush_without_clear=%lu band_frames=%lu band_overflow=%lu rec_max=%luB band_ms avg=%.1f max=%.1f\n",
    (unsigned long)s_directClears, (unsigned long)s_bufClears, (unsigned long)s_flushes, (unsigned long)s_flushNoClear,
    (unsigned long)s_bandFrames, (unsigned long)s_bandOverflow, (unsigned long)s_recMax,
    s_bandFrames ? s_bandUsSum / 1000.0f / s_bandFrames : 0.0f, s_bandUsMax / 1000.0f);
  if (reset) { s_directClears = s_bufClears = s_flushes = s_flushNoClear = s_bandFrames = s_bandOverflow = 0;
               s_recMax = s_bandUsMax = s_bandUsSum = 0; }
}
bool boardReadRect(int x, int y, int w, int h, uint16_t* buf) {
  if (!buf) return false;
  M5.Display.readRect(x, y, w, h, buf);   // RGB565 readback (same path as boardScreenshotDump)
  return true;
}
int boardWidth()  { return M5.Display.width(); }
int boardHeight() { return M5.Display.height(); }

}  // namespace evil
