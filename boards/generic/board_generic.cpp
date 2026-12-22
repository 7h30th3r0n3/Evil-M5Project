// Generic family-C board: any ESP32 / ESP32-S3 wired to a ST7789 or ILI9341 over
// SPI, driven by Evil's own LovyanGFX path (not M5Unified). All pins come from the
// board-def (-DEVIL_TFT_* / -DEVIL_SD_* / -DEVIL_BTN_*) in tools/build.sh, so one
// backend serves the whole family by changing numbers. Direct-mode renderer for the
// first increment (correct, not yet flicker-buffered); buffering can be added later
// the same way board_cardputer.cpp does it, without touching module code.
#include <Arduino.h>
#include <SD.h>
#include <SPI.h>
#if EVIL_TOUCH_PROBE || defined(EVIL_TDECK_KBD)
#include <Wire.h>
#endif
#include "lgfx_generic.h"
#if defined(EVIL_TPAGER)
#include "xl9555_tpager.h"    // XL9555 I2C expander power-up (gates LoRa/GPS/SD/keyboard rails)
#include "tca8418_tpager.h"   // TCA8418 QWERTY matrix keyboard (I2C 0x34)
#endif
#include "../core/board.h"
#include "../core/display.h"
#include "../core/input.h"
#include "../core/storage.h"

// ---- SD / button board-def knobs (defaults: disabled = -1) ----
#ifndef EVIL_SD_CS
#define EVIL_SD_CS   -1
#endif
#ifndef EVIL_GPS_RX
#define EVIL_GPS_RX  -1
#endif
#ifndef EVIL_GPS_TX
#define EVIL_GPS_TX  -1
#endif
#ifndef EVIL_SD_SCK
#define EVIL_SD_SCK  EVIL_TFT_SCLK
#endif
#ifndef EVIL_SD_MISO
#define EVIL_SD_MISO -1
#endif
#ifndef EVIL_SD_MOSI
#define EVIL_SD_MOSI EVIL_TFT_MOSI
#endif
// Board peripheral power-enable (LilyGo T-Deck: GPIO10 must be driven HIGH to power the
// display, keyboard and radios). -1 = no such pin (most boards power the panel directly).
#ifndef EVIL_POWERON
#define EVIL_POWERON    -1
#endif
#ifndef EVIL_BTN_UP
#define EVIL_BTN_UP     -1
#endif
#ifndef EVIL_BTN_DOWN
#define EVIL_BTN_DOWN   -1
#endif
#ifndef EVIL_BTN_SELECT
#define EVIL_BTN_SELECT -1
#endif
#ifndef EVIL_BTN_BACK
#define EVIL_BTN_BACK   -1
#endif
// LilyGo T-Deck input: trackball (5 GPIOs: 4 directions pulse-encoded + a centre click) and a
// BlackBerry-style QWERTY keyboard on I2C (an on-board ESP32-C3 at 0x55 returns the ASCII of the
// pressed key). -1 = absent. EVIL_TDECK_KBD enables the whole path.
#ifndef EVIL_TB_UP
#define EVIL_TB_UP     -1
#endif
#ifndef EVIL_TB_DOWN
#define EVIL_TB_DOWN   -1
#endif
#ifndef EVIL_TB_LEFT
#define EVIL_TB_LEFT   -1
#endif
#ifndef EVIL_TB_RIGHT
#define EVIL_TB_RIGHT  -1
#endif
// T-LoRa Pager rotary wheel (quadrature A/B + push click), direct GPIO. -1 = absent.
#ifndef EVIL_ROT_A
#define EVIL_ROT_A     -1
#endif
#ifndef EVIL_ROT_B
#define EVIL_ROT_B     -1
#endif
#ifndef EVIL_ROT_CLICK
#define EVIL_ROT_CLICK -1
#endif
#ifndef EVIL_TB_CLICK
#define EVIL_TB_CLICK  -1
#endif
#ifndef EVIL_KBD_SDA
#define EVIL_KBD_SDA   -1
#endif
#ifndef EVIL_KBD_SCL
#define EVIL_KBD_SCL   -1
#endif
#ifndef EVIL_KBD_ADDR
#define EVIL_KBD_ADDR  0x55
#endif
// Resistive touch (XPT2046, bit-bang SPI on its own pins). -1 = no touch panel.
// CYD: CLK25 / DIN(MOSI)32 / DO(MISO)39 / CS33 / IRQ36. Touch -> nav zones.
#ifndef EVIL_TOUCH_CS
#define EVIL_TOUCH_CS   -1
#endif
#ifndef EVIL_TOUCH_CLK
#define EVIL_TOUCH_CLK  -1
#endif
#ifndef EVIL_TOUCH_MOSI
#define EVIL_TOUCH_MOSI -1
#endif
#ifndef EVIL_TOUCH_MISO
#define EVIL_TOUCH_MISO -1
#endif
#ifndef EVIL_TOUCH_IRQ
#define EVIL_TOUCH_IRQ  -1
#endif
// Touch->nav zone thresholds in raw XPT2046 units (per-panel; CYD defaults). Y top..bottom
// ~250..1800, X left..right ~220..1860. Top third=UP, bottom third=DOWN, middle: X<mid=BACK.
#ifndef EVIL_TOUCH_YUP
#define EVIL_TOUCH_YUP  700
#endif
#ifndef EVIL_TOUCH_YDN
#define EVIL_TOUCH_YDN  1350
#endif
#ifndef EVIL_TOUCH_XMID
#define EVIL_TOUCH_XMID 1040
#endif
// Raw->screen calibration (CYD XPT2046) for the on-screen keyboard's cell mapping.
#ifndef EVIL_TOUCH_XMIN
#define EVIL_TOUCH_XMIN 220
#endif
#ifndef EVIL_TOUCH_XMAX
#define EVIL_TOUCH_XMAX 1860
#endif
#ifndef EVIL_TOUCH_YMIN
#define EVIL_TOUCH_YMIN 250
#endif
#ifndef EVIL_TOUCH_YMAX
#define EVIL_TOUCH_YMAX 1800
#endif

static evilgfx::LGFX_Generic glcd;   // global (the board funcs below live in namespace evil)

namespace evil {

// =================== Display (optional full off-screen canvas) ===================
// Direct draws flicker (every clear()+redraw hits the panel). Like board_cardputer,
// an off-screen LGFX sprite is the draw target when buffered; flush()/present() push
// it in one shot. setAutoBuffer(on) (the kernel sets it for menus/light screens) makes
// clear() lazily allocate the canvas. Falls back 16bpp->8bpp->direct on low heap, so a
// board that can't spare the RAM still renders correctly (just directly).
namespace {
bool genericKbActive();                   // on-screen keyboard overlay (defined after GenericInput)
void genericKbDraw(lgfx::LGFXBase* g);
// Set by the kernel: redraws the CURRENT screen into whatever the display's draw target is. Used by the
// shot-capture path to re-render a direct-mode screen into an off-screen canvas for a serial screenshot.
static void (*s_shotRedrawCb)() = nullptr;
class GenericDisplay : public Display {
  lgfx::LGFX_Sprite canvas_{&glcd};
  lgfx::LGFXBase*   g_ = &glcd;      // draw target: panel (direct) or the canvas (buffered)
  bool buffered_ = false, dirty_ = false, autoBuf_ = false, transient_ = false;
  int  canvasBpp_ = 0;   // depth of the live sprite (8 or 16); 8bpp needs a raw-buffer shot (readRect misreads it)
  bool shotCap_ = false; // shot-only capture active: a temp half-res 16bpp canvas rendered off-screen for
                         // the serial screenshot of a DIRECT-mode panel (never pushed to the panel)
  uint32_t directClears_ = 0;

  bool makeCanvas(int bpp) {
#ifdef EVIL_NO_8BPP_CANVAS
    // On the AWOK 240x320 touch panels the 8bpp sprite renders all-white (the RGB332 buffer fills
    // with 0xFF), so a board with enough heap to buffer 8bpp (Touch V2, 182K) shows a white/black
    // screen. Refuse the 8bpp canvas here: the board then renders DIRECT to the panel, which is
    // correct (same path the C5 Touch already uses). 16bpp buffering is still allowed when it fits.
    if (bpp < 16) return false;
#endif
    canvas_.setColorDepth(bpp);
    canvas_.setPsram(psramFound());   // large panels (T-Pager 480x222 = 208KB) only fit a full-frame canvas
                              // in PSRAM. But force it ON only when PSRAM actually inited: on the AWOK Dual
                              // C5 the C5 PSRAM timing-tune can fail ("MSPI Timing: Failed to allocate dummy
                              // cacheline"), psramFound()=false -> setPsram(true) made even the 8bpp 240x320
                              // canvas (76KB, fits SRAM) retry PSRAM and fail -> direct mode -> heavy flicker
                              // that looks like a boot loop. Gating on psramFound() lets it buffer in SRAM.
#ifdef EVIL_DISPLAY_DOWNSCALE
    // 240x320 touch panels: a full-res 16bpp canvas (150KB) does not fit and the 8bpp canvas reads back
    // corrupted (M5GFX 8bpp bug). Render into a half-res 16bpp sprite (120x160 = 38KB, fits + reads back
    // correctly like the Mini), pushed x2 (pixel-doubled) to the panel in flush(). Makes the panel
    // screenshotable over serial. The UI lays out at the reduced logical size (width()/height() below).
    if (!canvas_.createSprite(glcd.width() / EVIL_DISPLAY_DOWNSCALE, glcd.height() / EVIL_DISPLAY_DOWNSCALE)) return false;
#else
    if (!canvas_.createSprite(glcd.width(), glcd.height())) return false;
#endif
    canvas_.setTextFont(1);   // same font as the panel so buffered text metrics match (selection bar)
    g_ = &canvas_; buffered_ = true; canvasBpp_ = bpp; return true;
  }
 public:
  int16_t width()  const override { if (shotCap_) return glcd.width()  / 2; return glcd.width(); }
  int16_t height() const override { if (shotCap_) return glcd.height() / 2; return glcd.height(); }

  void clear(Color c) override {
    if (autoBuf_ && !buffered_) { if (!makeCanvas(16)) makeCanvas(8); }   // lazy: 16bpp then 8bpp
    if (!buffered_) directClears_++;
    g_->fillScreen(c); dirty_ = true;
  }
  void fillRect(int x, int y, int w, int h, Color c) override {
    if (x == 0 && y == 0 && w >= width() - 8 && h >= height() - 8) { clear(c); return; }
    g_->fillRect(x, y, w, h, c); dirty_ = true;
  }
  void drawRect(int x, int y, int w, int h, Color c) override { g_->drawRect(x, y, w, h, c); dirty_ = true; }
  void drawLine(int x0, int y0, int x1, int y1, Color c) override { g_->drawLine(x0, y0, x1, y1, c); dirty_ = true; }
  void drawPixel(int x, int y, Color c) override { g_->drawPixel(x, y, c); dirty_ = true; }
  void drawFastHLine(int x, int y, int w, Color c) override { g_->drawFastHLine(x, y, w, c); dirty_ = true; }
  void drawFastVLine(int x, int y, int h, Color c) override { g_->drawFastVLine(x, y, h, c); dirty_ = true; }
  void drawRoundRect(int x, int y, int w, int h, int r, Color c) override { g_->drawRoundRect(x, y, w, h, r, c); dirty_ = true; }
  void fillRoundRect(int x, int y, int w, int h, int r, Color c) override { g_->fillRoundRect(x, y, w, h, r, c); dirty_ = true; }
  void drawCircle(int x, int y, int r, Color c) override { g_->drawCircle(x, y, r, c); dirty_ = true; }
  void fillCircle(int x, int y, int r, Color c) override { g_->fillCircle(x, y, r, c); dirty_ = true; }
  void drawTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { g_->drawTriangle(x0,y0,x1,y1,x2,y2,c); dirty_ = true; }
  void fillTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { g_->fillTriangle(x0,y0,x1,y1,x2,y2,c); dirty_ = true; }

  void setText(Color fg, Color bg, float size) override { g_->setTextColor(fg, bg); g_->setTextSize(size); }
  void text(int x, int y, const char* s) override { if (!s) return; g_->setTextWrap(false, false); g_->setCursor(x, y); g_->print(s); dirty_ = true; }  // S1: clip long strings at the edge, never wrap onto (and overlap) the next line
  int  textWidth(const char* s) override { return g_->textWidth(s); }
  int  fontHeight() override { return g_->fontHeight(); }

  void scroll(int dx, int dy) override { g_->scroll(dx, dy); dirty_ = true; }
  bool drawJpg(const uint8_t* data, size_t len, int x, int y, int w, int h) override {
    dirty_ = true; return w ? g_->drawJpg(data, len, x, y, w, h) : g_->drawJpg(data, len, x, y);
  }
  bool drawJpgScaled(const uint8_t* data, size_t len, int x, int y, float scale, float scaleY) override {
    dirty_ = true; return g_->drawJpg(data, len, x, y, 0, 0, 0, 0, scale, scaleY);
  }
  bool drawJpgRegion(const uint8_t* data, size_t len, int x, int y, int w, int h,
                     int offX, int offY, float sx, float sy) override {
    dirty_ = true; return g_->drawJpg(data, len, x, y, w, h, offX, offY, sx, sy);
  }
  bool drawJpgFile(const char* sdPath, int x, int y, int w, int h) override {
    if (!sdPath || !SD.exists(sdPath)) return false;
    File f = SD.open(sdPath); if (!f) return false;
    size_t sz = f.size(); if (sz == 0 || sz > 200000) { f.close(); return false; }
    uint8_t* buf = (uint8_t*)malloc(sz); if (!buf) { f.close(); return false; }
    size_t got = f.read(buf, sz); f.close();
    bool ok = (got == sz) && drawJpg(buf, sz, x, y, w, h);
    free(buf); return ok;
  }
  void setClip(int x, int y, int w, int h) override { g_->setClipRect(x, y, w, h); }
  void clearClip() override { g_->clearClipRect(); }

  void flush() override {
    if (!buffered_) { if (genericKbActive()) genericKbDraw(&glcd); dirty_ = false; return; }
    if (shotCap_) { dirty_ = false; return; }   // shot capture: keep it off-screen, never touch the panel
    if (genericKbActive()) genericKbDraw(&canvas_);   // bake the keyboard into the frame
#ifdef EVIL_DISPLAY_DOWNSCALE
    // pixel-double the reduced canvas onto the full panel (nearest-neighbour -> crisp, no blur)
    canvas_.pushRotateZoom(&glcd, glcd.width() / 2.0f, glcd.height() / 2.0f, 0.0f,
                           (float)EVIL_DISPLAY_DOWNSCALE, (float)EVIL_DISPLAY_DOWNSCALE);
#else
    canvas_.pushSprite(0, 0);
#endif
    dirty_ = false;
    if (transient_) endBuffer();
  }
  void present() override { if ((buffered_ && dirty_) || genericKbActive()) flush(); }
  bool beginBuffer(int depthBpp) override {
    if (buffered_) return true;
    if (makeCanvas(depthBpp >= 16 ? 16 : 8)) return true;
    return (depthBpp >= 16) ? makeCanvas(8) : false;
  }
  void endBuffer() override {
    if (!buffered_) return;
    canvas_.deleteSprite(); g_ = &glcd; buffered_ = false; dirty_ = false;
  }
  bool isBuffered() const override { return buffered_; }
  void setTransientBuffer(bool on) override {
#if defined(EVIL_SMALL_UI) || defined(EVIL_DISPLAY_DOWNSCALE)
    // AWOK Mini (SMALL_UI) and the 240x320 touch panels (DOWNSCALE): the panel can't be read back over
    // serial, so the `shot` command can only dump the off-screen canvas. Keep it persistent (never
    // transient) so a screenshot is always available. The reduced canvas (Mini 128x128x2=32K, touch
    // 120x160x2=38K) is small enough to stay resident without starving WiFi (same as the Mini).
    (void)on; transient_ = false; if (autoBuf_ && !buffered_) { if (!makeCanvas(16)) makeCanvas(8); }
#else
    transient_ = on; if (on && !dirty_) endBuffer();
#endif
  }
  void setAutoBuffer(bool on) override { autoBuf_ = on; }

  uint32_t directClears(bool reset) { uint32_t v = directClears_; if (reset) directClears_ = 0; return v; }

  // Serial screenshot (same wire format as board_cardputer.cpp: "SHOT_BEGIN w h", then h
  // lines of w*4 hex chars = RGB565 per pixel, then "SHOT_END"). The CYD/generic panel is
  // configured write-only (readable=false), so we read back from the buffered canvas sprite
  // instead of the panel -> works for every buffered screen (the menu and most modules). The
  // on-screen keyboard is baked in first so a shot taken while it is up shows it.
  // Allocate a half-res 16bpp off-screen canvas, render the current screen into it (via the kernel
  // callback), so a DIRECT-mode 240x320 touch panel (unreadable over serial) can still be screenshotted.
  // The canvas is NEVER pushed to the panel (flush() is suppressed under shotCap_), so the live display
  // is untouched. 120x160x2 = 38KB, fits even the C5 Touch's heap.
  bool beginShotCapture() {
    if (buffered_ || !s_shotRedrawCb) return false;
    canvas_.setColorDepth(16);
    canvas_.setPsram(psramFound());
    if (!canvas_.createSprite(glcd.width() / 2, glcd.height() / 2)) return false;
    canvas_.setTextFont(1);
    g_ = &canvas_; buffered_ = true; canvasBpp_ = 16; shotCap_ = true;
    canvas_.fillScreen(0);
    return true;
  }
  void endShotCapture() {
    canvas_.deleteSprite(); g_ = &glcd; buffered_ = false; shotCap_ = false; dirty_ = false;
  }
  void dumpShot() {
    // Direct-mode panel (no canvas) + a redraw callback: capture-render off-screen, dump that, discard.
    if (!buffered_ && s_shotRedrawCb && beginShotCapture()) {
      s_shotRedrawCb();     // kernel redraws the current screen into the capture canvas
      dumpCanvas();
      endShotCapture();
      return;
    }
    dumpCanvas();
  }
  void dumpCanvas() {
    // Buffered module -> read the canvas (always reliable). Direct-mode module (the heap floor
    // refused a canvas) -> read the PANEL via RAMRD (needs readable=true in lgfx_generic.h).
    bool fromCanvas = buffered_;
    if (fromCanvas && genericKbActive()) genericKbDraw(&canvas_);
    // Buffered: dump at the CANVAS size (= width()/height(), reduced under EVIL_DISPLAY_DOWNSCALE).
    // Direct: the panel size. (readRect on the canvas must use the sprite's real dimensions.)
    int w = fromCanvas ? width() : glcd.width();
    int h = fromCanvas ? height() : glcd.height();
    static const char HEXD[] = "0123456789abcdef";
    uint16_t* line = (uint16_t*)malloc((size_t)w * 2);
    char*     out  = (char*)malloc((size_t)w * 4 + 2);
    if (!line || !out) { if (line) free(line); if (out) free(out); Serial.println(F("SHOT_ERR nomem")); return; }
    // 8bpp sprite: canvas_.readRect() misreads it (returns all-white), so convert the raw RGB332
    // buffer ourselves. 16bpp sprite and direct-mode panel keep the readRect path.
    const uint8_t* raw8 = (fromCanvas && canvasBpp_ == 8) ? (const uint8_t*)canvas_.getBuffer() : nullptr;
    Serial.printf("SHOT_BEGIN %d %d\n", w, h);
    for (int y = 0; y < h; ++y) {
      if (raw8) {                                            // RGB332 -> RGB565
        const uint8_t* rr = raw8 + (size_t)y * w;
        for (int x = 0; x < w; ++x) {
          uint8_t b = rr[x];
          uint16_t r = (b >> 5) & 0x7, g = (b >> 2) & 0x7, bl = b & 0x3;
          line[x] = (uint16_t)(((r * 31 / 7) << 11) | ((g * 63 / 7) << 5) | (bl * 31 / 3));
        }
      }
      else if (fromCanvas) canvas_.readRect(0, y, w, 1, line);   // sprite RAM readback (RGB565)
      else            glcd.readRect(0, y, w, 1, line);      // panel RAMRD (direct-mode screens)
      int p = 0;
      for (int x = 0; x < w; ++x) {
        uint16_t v = line[x];
        out[p++] = HEXD[(v >> 12) & 0xF]; out[p++] = HEXD[(v >> 8) & 0xF];
        out[p++] = HEXD[(v >> 4) & 0xF];  out[p++] = HEXD[v & 0xF];
      }
      out[p] = 0; Serial.println(out);
    }
    Serial.println(F("SHOT_END"));
    free(line); free(out);
  }
  // Panel-independent rect readback (canvas when buffered). Returns false in direct mode.
  bool readRectCanvas(int x, int y, int w, int h, uint16_t* buf) {
    if (!buffered_ || !buf) return false;
    canvas_.readRect(x, y, w, h, buf); return true;
  }
};
GenericDisplay s_display;

// =================== Input (up to 4 GPIO buttons) ===================
class GenericInput : public Input {
  struct Btn { int pin; Nav nav; bool last; uint32_t t0, nextRep; };
  Btn b_[4] = {
    { EVIL_BTN_UP,     Nav::UP,     false, 0, 0 },
    { EVIL_BTN_DOWN,   Nav::DOWN,   false, 0, 0 },
    { EVIL_BTN_SELECT, Nav::SELECT, false, 0, 0 },
    { EVIL_BTN_BACK,   Nav::BACK,   false, 0, 0 },
  };
#if defined(EVIL_TDECK_KBD)
  Btn tb_[5] = {   // T-Deck trackball: 4 directions (pulse-encoded) + centre click
    { EVIL_TB_UP,    Nav::UP,     false, 0, 0 },
    { EVIL_TB_DOWN,  Nav::DOWN,   false, 0, 0 },
    { EVIL_TB_LEFT,  Nav::LEFT,   false, 0, 0 },
    { EVIL_TB_RIGHT, Nav::RIGHT,  false, 0, 0 },
    { EVIL_TB_CLICK, Nav::SELECT, false, 0, 0 },
  };
#endif
#if defined(EVIL_JOY_UP)
  // AWOK Dual Mini v2: a real 5-way joystick = discrete active-low switches (NOT a pulse/quadrature
  // encoder like the T-Deck trackball). The 4 directions behave like plain auto-repeating buttons;
  // the centre is short=SELECT / long=BACK. In text mode the directions drive a cursor over the
  // on-screen keyboard and the centre activates the highlighted cell (kbCursorMove/kbCursorActivate).
  Btn joy_[4] = {
    { EVIL_JOY_UP,    Nav::UP,    false, 0, 0 },
    { EVIL_JOY_DOWN,  Nav::DOWN,  false, 0, 0 },
    { EVIL_JOY_LEFT,  Nav::LEFT,  false, 0, 0 },
    { EVIL_JOY_RIGHT, Nav::RIGHT, false, 0, 0 },
  };
  bool joyCDown_ = false; uint32_t joyCT_ = 0; bool joyCLong_ = false;  // centre: short=SELECT, long=BACK
  int  kbRow_ = 0, kbCol_ = 0;                                          // on-screen keyboard cursor
#endif
  Nav  pending_ = Nav::NONE;
  char pendingChar_ = 0;
  bool touchLast_ = false;      // edge-detect: one Nav per fresh touch
  Nav tZone_ = Nav::NONE;       // held scroll zone (UP/DOWN auto-repeat)
  uint32_t tNextRep_ = 0;
  // middle-band tap-vs-hold-vs-swipe (quick tap = BACK/SELECT, hold = open keyboard,
  // horizontal drag = LEFT/RIGHT) + keyboard state. downX_/downY_ = touch-down position.
  bool midDown_ = false; uint32_t midT_ = 0; Nav midZone_ = Nav::NONE; bool longFired_ = false;
  int  downX_ = 0, downY_ = 0;
  bool kbActive_ = false, kbShift_ = false, kbOneShot_ = false, textMode_ = false;
#if defined(EVIL_TPAGER)
  int      rotLastA_ = 1; uint32_t rotCool_ = 0;                 // rotary quadrature decode
  bool     rotDown_  = false; uint32_t rotClickT_ = 0; bool rotLong_ = false;  // wheel click: short=SELECT, long=BACK
#endif

  static char kbChar(int row, int col, bool shift) {   // 4 char rows x up to 10 cols
    static const char* L[4] = { "1234567890", "qwertyuiop", "asdfghjkl;", "zxcvbnm.,/" };
    // SHIFT+digit-row is otherwise redundant (shifted digits == digits), so it carries the
    // symbols touch-only boards would otherwise never reach: +/-/=/_ drive zoom & adjust in
    // map_view / wardriving map / csi_radar / cap_subghz, and []{}() cover the rest.
    static const char* U[4] = { "+-=_[](){}", "QWERTYUIOP", "ASDFGHJKL:", "ZXCVBNM<>?" };
    if (row < 0 || row > 3) return 0;
    const char* s = (shift ? U : L)[row];
    return (col >= 0 && col < (int)strlen(s)) ? s[col] : 0;
  }

#if EVIL_TOUCH_CS >= 0
#if !defined(EVIL_TOUCH_LGFX)
  // Bit-bang one 12-bit XPT2046 conversion (CS framed by the caller). CYD-style: the touch is on
  // its OWN pins, separate from the display bus. (Not used on AWOK Touch v2, where the XPT2046
  // shares the display VSPI -> EVIL_TOUCH_LGFX reads it through lgfx instead, see below.)
  static uint16_t xptRead12(uint8_t cmd) {
    digitalWrite(EVIL_TOUCH_CS, LOW);
    for (int i = 7; i >= 0; i--) {
      digitalWrite(EVIL_TOUCH_MOSI, (cmd >> i) & 1);
      digitalWrite(EVIL_TOUCH_CLK, HIGH); delayMicroseconds(2); digitalWrite(EVIL_TOUCH_CLK, LOW); delayMicroseconds(2);
    }
    uint16_t v = 0;
    for (int i = 0; i < 12; i++) {                 // 12 data bits, MSB first (after the busy bit)
      digitalWrite(EVIL_TOUCH_CLK, HIGH); delayMicroseconds(2);
      v = (v << 1) | (digitalRead(EVIL_TOUCH_MISO) ? 1 : 0);
      digitalWrite(EVIL_TOUCH_CLK, LOW); delayMicroseconds(2);
    }
    digitalWrite(EVIL_TOUCH_CS, HIGH);
    return v;
  }
#endif
  // true + raw x/y (0..4095) when the panel is pressed. Both paths return RAW XPT2046 units so the
  // nav-zone + on-screen-keyboard logic below is identical for the CYD (bit-bang) and AWOK (lgfx).
  static bool xptTouched(int& rx, int& ry) {
#if defined(EVIL_TOUCH_LGFX)
    return glcd.evilTouchRaw(rx, ry);   // XPT2046 on the shared display bus (AWOK Dual Touch v2)
#else
    if (EVIL_TOUCH_IRQ >= 0 && digitalRead(EVIL_TOUCH_IRQ)) return false;   // IRQ high = released
    rx = xptRead12(0x90);   // X
    ry = xptRead12(0xD0);   // Y
    return (rx > 150 && rx < 3950 && ry > 150 && ry < 3950);
#endif
  }
#endif

 public:
  void begin() {
    for (auto& b : b_) if (b.pin >= 0) pinMode(b.pin, INPUT_PULLUP);
#if defined(EVIL_JOY_UP)
    // GPIO13 has an internal pull-up; GPIO34/35/36/39 are input-only (no internal pulls) but the
    // AWOK PCB provides external pull-ups, so INPUT_PULLUP is correct on 13 and a harmless no-op there.
    for (auto& b : joy_) if (b.pin >= 0) pinMode(b.pin, INPUT_PULLUP);
    if (EVIL_JOY_CENTER >= 0) pinMode(EVIL_JOY_CENTER, INPUT_PULLUP);
#endif
#if defined(EVIL_TDECK_KBD)
    for (auto& b : tb_) if (b.pin >= 0) pinMode(b.pin, INPUT_PULLUP);  // trackball lines idle high
    if (EVIL_KBD_SDA >= 0) { Wire.begin(EVIL_KBD_SDA, EVIL_KBD_SCL); Wire.setClock(100000); }
#endif
#if defined(EVIL_TPAGER)
    if (EVIL_ROT_A >= 0)     pinMode(EVIL_ROT_A, INPUT_PULLUP);
    if (EVIL_ROT_B >= 0)     pinMode(EVIL_ROT_B, INPUT_PULLUP);
    if (EVIL_ROT_CLICK >= 0) pinMode(EVIL_ROT_CLICK, INPUT_PULLUP);
    if (EVIL_ROT_A >= 0) rotLastA_ = digitalRead(EVIL_ROT_A);
    evil::tpagerKbBegin(Wire, 0x34);   // Wire already begun by boardBegin()'s expander init
#endif
#if EVIL_TOUCH_CS >= 0 && !defined(EVIL_TOUCH_LGFX)
    // Bit-bang touch (CYD): claim the touch's OWN pins. NOT done for EVIL_TOUCH_LGFX (AWOK Touch),
    // where CLK/MOSI/MISO ARE the display bus and lgfx already owns them (its init set CS up too).
    pinMode(EVIL_TOUCH_CLK, OUTPUT); pinMode(EVIL_TOUCH_MOSI, OUTPUT);
    pinMode(EVIL_TOUCH_MISO, INPUT); pinMode(EVIL_TOUCH_CS, OUTPUT);
    if (EVIL_TOUCH_IRQ >= 0) pinMode(EVIL_TOUCH_IRQ, INPUT);
    digitalWrite(EVIL_TOUCH_CS, HIGH); digitalWrite(EVIL_TOUCH_CLK, LOW);
#endif
  }
  void update() override {
    uint32_t now = millis();
    for (auto& b : b_) {
      if (b.pin < 0) continue;
      bool down = (digitalRead(b.pin) == LOW);            // active-low (pull-up)
      if (down && !b.last) { pending_ = b.nav; b.t0 = now; b.nextRep = now + 420; }  // edge
      else if (down && b.last && (b.nav == Nav::UP || b.nav == Nav::DOWN) && now >= b.nextRep) {
        pending_ = b.nav; b.nextRep = now + 110;          // auto-repeat scroll
      }
      b.last = down;
    }
#if defined(EVIL_JOY_UP)
    // 5-way joystick (AWOK Mini). Directions = Nav (auto-repeat); in text mode they move the
    // on-screen-keyboard cursor instead. Centre: short press = SELECT (or activate the highlighted
    // key), long press (>500ms) = BACK (and closes the keyboard if open).
    for (auto& b : joy_) {
      if (b.pin < 0) continue;
      bool down = (digitalRead(b.pin) == LOW);
      bool fire = false;
      if (down && !b.last) { fire = true; b.t0 = now; b.nextRep = now + 420; }             // edge
      else if (down && b.last && now >= b.nextRep) { fire = true; b.nextRep = now + 140; } // auto-repeat
      if (fire) {
        if (kbActive_) kbCursorMove(b.nav);
        else           pending_ = b.nav;
      }
      b.last = down;
    }
    if (EVIL_JOY_CENTER >= 0) {
      bool cd = (digitalRead(EVIL_JOY_CENTER) == LOW);
      if (cd && !joyCDown_) { joyCDown_ = true; joyCT_ = now; joyCLong_ = false; }
      else if (cd && joyCDown_ && !joyCLong_ && (now - joyCT_) > 500) {   // long press = BACK
        if (kbActive_) { kbActive_ = false; kbOneShot_ = false; }
        pending_ = Nav::BACK; joyCLong_ = true;
      } else if (!cd && joyCDown_) {                                       // release
        joyCDown_ = false;
        if (!joyCLong_) { if (kbActive_) kbCursorActivate(); else pending_ = Nav::SELECT; }
      }
    }
#endif
#if defined(EVIL_TPAGER)
    // Rotary wheel (quadrature A/B): turn = UP/DOWN, click = SELECT (short) / BACK (long). You can't
    // press the wheel AND turn it at once, so there is NO rotary LEFT/RIGHT -- instead, modules whose
    // LEFT/RIGHT is their primary nav (and that don't use UP/DOWN) alias UP/DOWN to it (see audit).
    // CW/CCW swapped to match the 180deg (SETROT=3) display.
    if (EVIL_ROT_A >= 0) {
      int a = digitalRead(EVIL_ROT_A);
      if (a != rotLastA_ && a == 0 && (now - rotCool_) > 20) {
        pending_ = (digitalRead(EVIL_ROT_B) != 0) ? Nav::UP : Nav::DOWN; rotCool_ = now;
      }
      rotLastA_ = a;
    }
    if (EVIL_ROT_CLICK >= 0) {
      bool cd = (digitalRead(EVIL_ROT_CLICK) == LOW);
      if (cd && !rotDown_) { rotDown_ = true; rotClickT_ = now; rotLong_ = false; }
      else if (cd && rotDown_ && !rotLong_ && (now - rotClickT_) > 500) { pending_ = Nav::BACK; rotLong_ = true; }
      else if (!cd && rotDown_) { rotDown_ = false; if (!rotLong_) pending_ = Nav::SELECT; }
    }
    // QWERTY keyboard (TCA8418): Enter -> SELECT, other keys -> char.
    { int kc = evil::tpagerKbRead();
      if (kc > 0) {
        if (kc == '\r' || kc == '\n')     pending_ = Nav::SELECT;
        else if (!textMode_ && kc == ',') pending_ = Nav::LEFT;    // keyboard LEFT/RIGHT (nav mode only) -- reaches
        else if (!textMode_ && kc == '.') pending_ = Nav::RIGHT;   // bi-axis modules (LoRa setup etc.) the 1-axis
        else                              pendingChar_ = (char)kc; // rotary can't; ','/'.' still type in text fields
      } }
#endif
#if defined(EVIL_TDECK_KBD)
    // Trackball: the direction lines are pulse/quadrature encoders -> a single roll fires a burst of
    // edges. Reading them as auto-repeating buttons made the cursor fly uncontrollably. Instead emit
    // at most ONE Nav step per direction per cooldown window, on ANY level change (so it works whether
    // the line idles high or low), and NO auto-repeat. Rolling faster just keeps ticking at the cap.
    // Desensitised: a single physical roll bursts many edges, so require TB_EDGES_PER_STEP pulses
    // AND a cooldown before emitting one Nav step (one "detent" = one move). This stops a nudge right
    // from firing several RIGHTs and diving into a submenu. nextRep is reused as the per-dir edge count.
    const uint32_t TB_COOLDOWN = 260;   // ms min between steps per direction
    const uint32_t TB_EDGES_PER_STEP = 3;   // pulses required per step (higher = less sensitive)
    for (auto& b : tb_) {
      if (b.pin < 0) continue;
      bool lvl = (digitalRead(b.pin) == LOW);
      if (b.nav == Nav::SELECT) {                         // centre click = SELECT on press edge (debounced)
        if (lvl && !b.last && (now - b.t0) >= 250) { pending_ = Nav::SELECT; b.t0 = now; }
      } else if (lvl != b.last) {                          // an encoder pulse on this direction
        if (++b.nextRep >= TB_EDGES_PER_STEP && (now - b.t0) >= TB_COOLDOWN) {
          pending_ = b.nav; b.t0 = now; b.nextRep = 0;     // enough pulses + cooldown -> one step
        }
      }
      b.last = lvl;
    }
    // QWERTY keyboard: the on-board ESP32-C3 at 0x55 returns one byte = the ASCII of the pressed
    // key (0 = nothing). Enter = SELECT, ESC = BACK, backspace = '\b' while typing else BACK, and
    // printable chars feed nextChar() for text fields and menu search.
    if (EVIL_KBD_SDA >= 0 && Wire.requestFrom((int)EVIL_KBD_ADDR, 1) == 1) {
      int c = Wire.read();
      if (c > 0) {
        if      (c == '\r' || c == '\n')      pending_ = Nav::SELECT;
        else if (c == 0x1B)                   pending_ = Nav::BACK;
        else if (c == 0x08 || c == 0x7F)      { if (textMode_) pendingChar_ = '\b'; else pending_ = Nav::BACK; }
        else if (c >= 32 && c < 127)          pendingChar_ = (char)c;
      }
    }
#endif
#if EVIL_TOUCH_CS >= 0
    int rx, ry;
    bool t = xptTouched(rx, ry);
#ifdef EVIL_TOUCH_STREAM
    // Calibration test build: stream RAW (pre-transform) coords continuously while pressed, so a slow
    // edge-drag reveals the panel's axis orientation unambiguously. Remove the flag for release.
    if (t) Serial.printf("[TRAW] x=%d y=%d\n", rx, ry);
#endif
    // Resistive panel orientation fix: the XPT2046 axes on the AWOK ILI9341 touch boards do not line up
    // with the display (ROT=2). Reorient raw coords BEFORE any zone/keyboard logic so everything
    // downstream (nav zones, corner-kb, sx/sy) is correct. Values stay in the 0..4095 raw space.
    if (t) {
#if defined(EVIL_TOUCH_SWAP)
      { int _tmp = rx; rx = ry; ry = _tmp; }
#endif
#if defined(EVIL_TOUCH_INVX)
      rx = 4095 - rx;
#endif
#if defined(EVIL_TOUCH_INVY)
      ry = 4095 - ry;
#endif
    }
    if (kbActive_) {                         // keyboard owns the touch while it is up
      if (t && !touchLast_) kbTap(rx, ry);
      touchLast_ = t;
      return;
    }
    if (t && !touchLast_) { downX_ = rx; downY_ = ry; }   // record touch-down for swipe detection
    // Top-left corner tap = open the on-screen keyboard (reliable, discoverable gesture;
    // the middle-band long-press below also opens it). Corner is raw x<450 && y<600.
    if (t && !touchLast_ && rx < 450 && ry < 600) {
      Serial.println("[KB] open (corner)");
      kbActive_ = true; kbOneShot_ = false; kbShift_ = false;
      touchLast_ = t; return;
    }
    // Nav zones (calibrated CYD XPT2046; panel uses only part of the 12-bit range). Top third
    // = UP, bottom third = DOWN (immediate + hold-to-scroll); middle band = tap BACK(left)/
    // SELECT(right) on RELEASE, or a LONG-PRESS opens the on-screen keyboard (command shortcut).
    if (t) {
      Nav z;
      if      (ry < EVIL_TOUCH_YUP)   z = Nav::UP;
      else if (ry > EVIL_TOUCH_YDN)   z = Nav::DOWN;
      else if (rx < EVIL_TOUCH_XMID)  z = Nav::BACK;
      else                            z = Nav::SELECT;
      if (z == Nav::UP || z == Nav::DOWN) {
        if (!touchLast_) { Serial.printf("[TOUCH] raw x=%d y=%d\n", rx, ry); pending_ = z; tZone_ = z; tNextRep_ = now + 420; }
        else if (z == tZone_ && now >= tNextRep_) { pending_ = z; tNextRep_ = now + 110; }
        midDown_ = false;
      } else {                               // middle band: tap / hold / horizontal-swipe
        if (!touchLast_) { midDown_ = true; midT_ = now; midZone_ = z; longFired_ = false; }
        else if (midDown_ && !longFired_) {
          // A horizontal drag (started in the middle band) = LEFT/RIGHT: the only way to reach the
          // 36 modules whose in-screen controls use Nav::LEFT/RIGHT (MJPEG camera switch, pan, etc.)
          // on a touch-only board. ~300 raw units ~= 1/5 width; must be more horizontal than vertical.
          int dx = rx - downX_, dy = ry - downY_;
          if (abs(dx) > 300 && abs(dx) > abs(dy)) {
            pending_ = (dx > 0) ? Nav::RIGHT : Nav::LEFT;  // suppress the tap + kb-open for this touch
            midDown_ = false; longFired_ = true;
          } else if (now - midT_ > 650) { kbActive_ = true; kbOneShot_ = true; kbShift_ = false; longFired_ = true; }
        }
      }
    } else {                                 // release: short middle-band press -> tap action
      if (midDown_ && !longFired_ && (now - midT_) <= 650) pending_ = midZone_;
      midDown_ = false;
    }
    touchLast_ = t;
#endif
  }
  Nav  next() override     { Nav n = pending_; pending_ = Nav::NONE; return n; }
  char nextChar() override { char c = pendingChar_; pendingChar_ = 0; return c; }
  void setTextMode(bool on) override { textMode_ = on;
#if defined(EVIL_TDECK_KBD)
    (void)on;   // physical QWERTY: no on-screen keyboard overlay
#else
    kbActive_ = on; if (on) { kbOneShot_ = false; kbShift_ = false;
#if defined(EVIL_JOY_UP)
      kbRow_ = 0; kbCol_ = 0;   // reset the joystick cursor to the top-left key each time it opens
#endif
    }
#endif
  }
  bool textMode() const override { return textMode_; }
  bool kbActive() const { return kbActive_; }

#if EVIL_TOUCH_CS >= 0 || defined(EVIL_JOY_UP)
  // Keyboard geometry: a BOTTOM panel of 5 rows (bottom 5/7 of the screen), leaving the top
  // 2/7 for the owning module's text field (prompt + typed text), so the user sees what they
  // type. Draw and hit-test share this exact layout. kbTop/rh computed identically in both.
  static void kbGeom(int H, int& rh, int& kbTop) { rh = H / 7; kbTop = H - rh * 5; }

  // Activate keyboard cell (row,col). Rows 0-3 = chars (10 cols); row 4 = SHIFT|SPACE|DEL|OK|ESC.
  // Shared by the touch hit-test (kbTap) and the joystick cursor (kbCursorActivate).
  void kbActivateCell(int row, int col) {
    if (row <= 3) { char c = kbChar(row, col, kbShift_); if (c) pendingChar_ = c; return; }  // stays open; OK/ESC closes
    if      (col <= 1) kbShift_ = !kbShift_;                                  // SHIFT
    else if (col <= 5) pendingChar_ = ' ';                                    // SPACE
    else if (col <= 7) pendingChar_ = '\b';                                   // DEL
    else if (col == 8) { pending_ = Nav::SELECT; kbActive_ = false; kbOneShot_ = false; }  // OK
    else               { pending_ = Nav::BACK;  kbActive_ = false; kbOneShot_ = false; }  // ESC
  }
#if defined(EVIL_JOY_UP)
  // Joystick-driven on-screen keyboard: the directions wrap a 5x10 cursor, the centre activates it.
  void kbCursorMove(Nav n) {
    if      (n == Nav::UP)    kbRow_ = (kbRow_ + 4) % 5;
    else if (n == Nav::DOWN)  kbRow_ = (kbRow_ + 1) % 5;
    else if (n == Nav::LEFT)  kbCol_ = (kbCol_ + 9) % 10;
    else if (n == Nav::RIGHT) kbCol_ = (kbCol_ + 1) % 10;
  }
  void kbCursorActivate() { kbActivateCell(kbRow_, kbCol_); }
#endif
#if EVIL_TOUCH_CS >= 0
  // Map a touch to a keyboard cell. A tap above kbTop lands in the text-preview area (ignored).
  void kbTap(int rx, int ry) {
    int W = glcd.width(), H = glcd.height();
    int sx = (rx - EVIL_TOUCH_XMIN) * W / (EVIL_TOUCH_XMAX - EVIL_TOUCH_XMIN);
    int sy = (ry - EVIL_TOUCH_YMIN) * H / (EVIL_TOUCH_YMAX - EVIL_TOUCH_YMIN);
    if (sx < 0) sx = 0; if (sx >= W) sx = W - 1;
    if (sy < 0) sy = 0; if (sy >= H) sy = H - 1;
    int rh, kbTop; kbGeom(H, rh, kbTop);
    if (sy < kbTop) return;                               // tap in the text field area -> not a key
    int row = (sy - kbTop) / rh; if (row > 4) row = 4;
    int col = sx / (W / 10); if (col > 9) col = 9;
    kbActivateCell(row, col);
  }
#endif
  // Painted by the Display into the frame before push. Bottom-panel keyboard: clears ONLY its
  // own panel so the module's text field (drawn above kbTop) stays visible while typing.
  void kbDraw(lgfx::LGFXBase* g) {
    if (!kbActive_ || !g) return;
    int W = g->width(), H = g->height(), cw = W / 10, rh, kbTop;
    kbGeom(H, rh, kbTop);
    g->fillRect(0, kbTop, W, H - kbTop, TFT_BLACK);       // clear ONLY the keyboard panel
    g->drawFastHLine(0, kbTop, W, TFT_DARKGREY);          // separator line above the keys
    g->setTextFont(1);
    for (int r = 0; r < 4; r++) for (int c = 0; c < 10; c++) {
      char ch = kbChar(r, c, kbShift_); if (!ch) continue;
      int x = c * cw, y = kbTop + r * rh;
      g->drawRect(x, y, cw, rh, TFT_DARKGREY);
      // Mini (128px): a cell is only ~12px wide, so size-2 glyphs fill it edge-to-edge. Drop to 1.5
      // on narrow panels for a little breathing room; >=240 keeps size 2 (byte-identical).
      if (W < 240) { g->setTextSize(1.5f); g->setTextColor(TFT_WHITE, TFT_BLACK); g->setCursor(x + cw / 2 - 4, y + rh / 2 - 6); }
      else         { g->setTextSize(2);    g->setTextColor(TFT_WHITE, TFT_BLACK); g->setCursor(x + cw / 2 - 5, y + rh / 2 - 7); }
      char s[2] = { ch, 0 }; g->print(s);
    }
    const char* fl[5] = { "SH", "SPC", "DEL", "OK", "ESC" };
    int fx[6] = { 0, 2, 6, 8, 9, 10 };
    g->setTextSize(1);
    for (int i = 0; i < 5; i++) {
      int x = fx[i] * cw, w = (fx[i + 1] - fx[i]) * cw, y = kbTop + 4 * rh;
      g->drawRect(x, y, w, rh, TFT_DARKGREY);
      g->setTextColor((i == 0 && kbShift_) ? TFT_ORANGE : TFT_CYAN, TFT_BLACK);
      g->setCursor(x + 4, y + rh / 2 - 4); g->print(fl[i]);
    }
#if defined(EVIL_JOY_UP)
    // Highlight the joystick cursor cell: rows 0-3 = one char cell; row 4 = the function cell whose
    // column range contains kbCol_.
    {
      int hx, hw, hy = kbTop + kbRow_ * rh;
      if (kbRow_ <= 3) { hx = kbCol_ * cw; hw = cw; }
      else {
        int fx2[6] = { 0, 2, 6, 8, 9, 10 }, seg = 0;
        for (int i = 0; i < 5; i++) if (kbCol_ >= fx2[i] && kbCol_ < fx2[i + 1]) { seg = i; break; }
        hx = fx2[seg] * cw; hw = (fx2[seg + 1] - fx2[seg]) * cw;
      }
      g->drawRect(hx, hy, hw, rh, TFT_GREEN);
      g->drawRect(hx + 1, hy + 1, hw - 2, rh - 2, TFT_GREEN);
    }
#endif
  }
#else
  void kbDraw(lgfx::LGFXBase*) {}
#endif
};
GenericInput s_input;

// Display<->keyboard bridge: the Display bakes the keyboard overlay into the frame.
bool genericKbActive() { return s_input.kbActive(); }
void genericKbDraw(lgfx::LGFXBase* g) { s_input.kbDraw(g); }
}  // namespace

// =================== Board singleton + free functions ===================
static Board s_board;

void boardBegin() {
#if EVIL_POWERON >= 0
  // Power the peripheral rail BEFORE touching the panel (T-Deck: without this GPIO10 the LCD,
  // keyboard and radios stay unpowered and the screen is black).
  pinMode(EVIL_POWERON, OUTPUT); digitalWrite(EVIL_POWERON, HIGH); delay(50);
#endif
#if defined(EVIL_TPAGER)
  // T-LoRa Pager: there is NO single power GPIO -- the XL9555 I2C expander (0x20) power-gates the
  // LoRa/GPS/SD/keyboard rails. Bring up the main I2C bus (SDA3/SCL2) and power the board up BEFORE
  // the panel probe + before any peripheral init. (The ST7796 RST is power-on only, EVIL_TFT_RST=-1,
  // so the display itself does not depend on the expander -- but the keyboard and radios do.)
  Serial.begin(115200);
#if defined(ARDUINO_USB_MODE) && ARDUINO_USB_MODE && defined(ARDUINO_USB_CDC_ON_BOOT) && ARDUINO_USB_CDC_ON_BOOT
  Serial.setTxTimeoutMs(1);
#endif
  Wire.begin(EVIL_KBD_SDA, EVIL_KBD_SCL); Wire.setClock(100000);
  bool xl_ok = evil::tpagerExpanderBegin(Wire, 0x20);
  Serial.printf("[TPAGER] expander XL9555(0x20) begin -> %s (SDA=%d SCL=%d)\n", xl_ok ? "OK" : "FAIL/no-ACK", EVIL_KBD_SDA, EVIL_KBD_SCL);
  // Shared SPI bus carries Display(38)+LoRa(36)+SD(21)+NFC(39). Park the LoRa + NFC chip-selects HIGH
  // (de-asserted) so their floating CS can't contend on the bus during SD.begin() (SD was FAILING).
  pinMode(EVIL_LORA_NSS, OUTPUT); digitalWrite(EVIL_LORA_NSS, HIGH);   // SX1262 CS = 36
  pinMode(39, OUTPUT); digitalWrite(39, HIGH);                          // ST25R3916 NFC CS = 39
  { int n = 0; Serial.println("[TPAGER] I2C scan (SDA3/SCL2):");
    for (uint8_t a = 1; a < 127; a++) { Wire.beginTransmission(a); if (Wire.endTransmission() == 0) { Serial.printf("   ACK 0x%02X\n", a); n++; } }
    Serial.printf("[TPAGER] I2C devices: %d (expect 0x20 expander, 0x34 keyboard, 0x51 RTC, 0x6B PMU...)\n", n); }
  // GPS probe: does the u-blox M10 emit NMEA on RX12/TX4 @ 9600? (GPS_EN is expander-driven above)
  { Serial1.begin(EVIL_GPS_BAUD, SERIAL_8N1, EVIL_GPS_RX, EVIL_GPS_TX);
    uint32_t t0 = millis(); int gb = 0; char gs[48]; int gi = 0;
    while (millis() - t0 < 1500) { while (Serial1.available()) { char c = Serial1.read(); gb++; if (gi < 47 && c >= ' ') gs[gi++] = c; } }
    gs[gi] = 0;
    Serial.printf("[TPAGER] GPS probe RX%d TX%d @%d: %d bytes. sample: %s\n", EVIL_GPS_RX, EVIL_GPS_TX, EVIL_GPS_BAUD, gb, gs);
    Serial1.end(); }
  delay(20);
#endif
#if defined(EVIL_PANEL_CYD_AUTO)
  glcd.evilInitAuto();                 // read the CYD controller ID, pick ILI9341 vs ILI9342 init
  glcd.setRotation(glcd.evilSetRot()); // rotation chosen by the autodetect (9342->0, 9341->3)
#else
  glcd.init();
  glcd.setRotation(EVIL_TFT_SETROT);   // landscape (ST7789-native portrait->1 ; ILI9342-native landscape->0)
#endif
  glcd.setTextFont(1);                  // match the M5 boards' font so row pitch / text baseline
                                        // line up with the selection bar (board_cardputer.cpp:422)
  glcd.setBrightness(storage().cfgInt("brightness", 89) * 255 / 100);
  glcd.fillScreen(color::Black);
  Serial.begin(115200);
#if defined(ARDUINO_USB_MODE) && ARDUINO_USB_MODE && defined(ARDUINO_USB_CDC_ON_BOOT) && ARDUINO_USB_CDC_ON_BOOT
  Serial.setTxTimeoutMs(1);
#endif

  s_board.id      = "generic";
  s_board.caps    = CAP_WIFI | CAP_BLE | (EVIL_SD_CS >= 0 ? CAP_SD : 0)
#if defined(EVIL_HAS_LORA)
                    | CAP_LORA          // onboard SX1262 (T-Deck): LoRaWAN/PoisonMesh without a HAT
#endif
                    ;
  s_board.display = &s_display;
  s_board.input   = &s_input;
  s_board.pins.gps_rx  = EVIL_GPS_RX;   // GNSS UART (CYD: 22/27 via build.sh; -1 = fall back to mode)
  s_board.pins.gps_tx  = EVIL_GPS_TX;
  s_board.pins.sd_cs   = EVIL_SD_CS;
  s_board.pins.sd_sck  = EVIL_SD_SCK;
  s_board.pins.sd_miso = EVIL_SD_MISO;
  s_board.pins.sd_mosi = EVIL_SD_MOSI;

  s_input.begin();

#if EVIL_TOUCH_PROBE
  // One-shot diagnostic for capacitive-touch CYD variants (glass screen, no XPT2046 response):
  // scan the candidate I2C pin pairs for known capacitive controllers (GT911/CST816/FT6236...).
  // Pulses a candidate RST high first so a GT911 held in reset wakes at its default 0x5D.
  delay(300);
  Serial.println("[I2CPROBE] scan capacitive touch (SDA,SCL)...");
  const int pairs[][2] = {{33,32},{32,33},{21,22},{22,21},{33,25},{25,33},{15,4},{4,15}};
  const int rstPins[]  = {25, 36, 4, -1};
  const uint8_t addrs[] = {0x5D,0x14,0x15,0x38,0x5A,0x2A,0x1A};
  int found = 0;
  for (int rp : rstPins) {
    if (rp >= 0) { pinMode(rp, OUTPUT); digitalWrite(rp, LOW); delay(12); digitalWrite(rp, HIGH); delay(60); }
    for (auto& p : pairs) {
      Wire.end(); delay(2);
      if (!Wire.begin(p[0], p[1], 100000)) continue;
      for (uint8_t a : addrs) {
        Wire.beginTransmission(a);
        if (Wire.endTransmission() == 0) {
          Serial.printf("[I2CPROBE] ACK addr=0x%02X  SDA=%d SCL=%d  (rst=%d)\n", a, p[0], p[1], rp);
          found++;
        }
      }
    }
  }
  Serial.printf("[I2CPROBE] done, %d device(s). (0x5D/0x14=GT911, 0x15=CST816, 0x38=FT6236)\n", found);
  Wire.end();

#if EVIL_TOUCH_CS >= 0
  // XPT2046 RAW read IGNORING the IRQ gate: many CYD units leave T_IRQ unwired (floats high),
  // which makes the normal IRQ-gated path report "never touched" even with a healthy digitizer.
  // Read X/Y + pressure (Z1/Z2) directly for 20s; if the numbers move when pressed, the panel is
  // ALIVE and the fix is to drop the IRQ gate. If they never move, the digitizer is truly dead.
  pinMode(EVIL_TOUCH_CLK, OUTPUT); pinMode(EVIL_TOUCH_MOSI, OUTPUT);
  pinMode(EVIL_TOUCH_MISO, INPUT); pinMode(EVIL_TOUCH_CS, OUTPUT);
  if (EVIL_TOUCH_IRQ >= 0) pinMode(EVIL_TOUCH_IRQ, INPUT);
  digitalWrite(EVIL_TOUCH_CS, HIGH); digitalWrite(EVIL_TOUCH_CLK, LOW);
  auto rd12 = [](uint8_t cmd)->uint16_t{
    digitalWrite(EVIL_TOUCH_CS, LOW);
    for (int i=7;i>=0;i--){ digitalWrite(EVIL_TOUCH_MOSI,(cmd>>i)&1);
      digitalWrite(EVIL_TOUCH_CLK,HIGH); delayMicroseconds(2); digitalWrite(EVIL_TOUCH_CLK,LOW); delayMicroseconds(2); }
    uint16_t v=0;
    for (int i=0;i<12;i++){ digitalWrite(EVIL_TOUCH_CLK,HIGH); delayMicroseconds(2);
      v=(v<<1)|(digitalRead(EVIL_TOUCH_MISO)?1:0); digitalWrite(EVIL_TOUCH_CLK,LOW); delayMicroseconds(2); }
    digitalWrite(EVIL_TOUCH_CS,HIGH); return v;
  };
  Serial.println("[XPTRAW] 20s: TOUCHE L'ECRAN. (x,y,z1,z2 ; irq=etat broche IRQ)");
  uint32_t t0=millis(); int printed=0;
  while (millis()-t0 < 20000) {
    uint16_t x=rd12(0x90), y=rd12(0xD0), z1=rd12(0xB0), z2=rd12(0xC0);
    int irq = (EVIL_TOUCH_IRQ>=0)?digitalRead(EVIL_TOUCH_IRQ):-1;
    bool press = (z1 > 120);                 // pressure present
    if (press || (printed % 20 == 0))        // print on press, else a heartbeat every ~2s
      Serial.printf("[XPTRAW] x=%4u y=%4u z1=%4u z2=%4u irq=%d %s\n", x,y,z1,z2,irq, press?"<< PRESS":"");
    printed++;
    delay(100);
  }
  Serial.println("[XPTRAW] done");
#endif
#endif
}

Board& board() { return s_board; }

int boardBattery() { return -1; }
void boardBeep(uint16_t, uint16_t) {}                 // no speaker on a generic board
void boardLed(uint8_t, uint8_t, uint8_t) {}
void boardLedOff() {}
void boardLedBlink(uint8_t, uint8_t, uint8_t, uint16_t) {}
void boardLedPoll() {}
void boardScreenshotDump() { s_display.dumpShot(); }  // read back the buffered canvas (panel is write-only)
void boardSetShotRedraw(void (*fn)()) { s_shotRedrawCb = fn; }  // kernel registers the current-screen redraw
bool boardReadRect(int x, int y, int w, int h, uint16_t* buf) {
  if (!buf) return false;
  // Canvas when buffered; else panel RAMRD (readable=true in lgfx_generic.h).
  if (s_display.readRectCanvas(x, y, w, h, buf)) return true;
  glcd.readRect(x, y, w, h, buf); return true;
}
uint32_t boardDirectClearCount(bool reset) { return s_display.directClears(reset); }
int  boardWidth()  { return glcd.width(); }
int  boardHeight() { return glcd.height(); }
void boardSetBrightness(int pct) { if (pct < 0) pct = 0; if (pct > 100) pct = 100; glcd.setBrightness(pct * 255 / 100); }
void boardDisplaySleep() { glcd.setBrightness(0); glcd.sleep(); }
void boardDisplayWake()  { glcd.wakeup(); glcd.setBrightness(storage().cfgInt("brightness", 89) * 255 / 100); }
int  boardGpsDefaultMode() { return 0; }

bool boardBootImage(const char* sdPath) {
  if (!sdPath || !SD.exists(sdPath)) return false;
  File f = SD.open(sdPath); if (!f) return false;
  size_t sz = f.size(); if (sz == 0 || sz > 200000) { f.close(); return false; }
  uint8_t* buf = (uint8_t*)malloc(sz); if (!buf) { f.close(); return false; }
  size_t got = f.read(buf, sz); f.close();
  bool ok = false;
  if (got == sz) {
    int iw = 0, ih = 0;
    if (jpgDims(buf, sz, iw, ih)) {   // scale a fixed-size startup image to CONTAIN-fit + centre
      float sa = (float)glcd.width() / iw, sb = (float)glcd.height() / ih;
      float sc = sa < sb ? sa : sb;
      int dw = (int)(iw * sc + 0.5f), dh = (int)(ih * sc + 0.5f);
      int x = (glcd.width() - dw) / 2, y = (glcd.height() - dh) / 2;
      if (x > 0 || y > 0) glcd.fillScreen(0);
      ok = glcd.drawJpg(buf, sz, x, y, 0, 0, 0, 0, sc, sc);
    } else {
      ok = glcd.drawJpg(buf, sz, 0, 0, glcd.width(), glcd.height());
    }
  }
  free(buf); return ok;
}
void boardBootSound() {}                              // no speaker
void boardPlayMp3(const char*) {}                     // no speaker
void boardSetVolume(int) {}
void boardGfxBench() {}                               // serial GFX benchmark: not wired on generic yet
void boardFrameStats(bool) {}                         // serial flicker/frame probe: n/a in direct mode

}  // namespace evil
