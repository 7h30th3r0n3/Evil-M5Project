// Core2 board: M5Stack Core2 (classic ESP32, 320x240 landscape, PSRAM, 3 touch
// buttons + capacitive screen, NO physical keyboard, NO native USB-OTG, NO RGB
// LED). Provides the concrete Display (over M5.Display / LovyanGFX, the same
// M5GFX backend the Cardputer uses) and Input (3 buttons + touch + an on-screen
// virtual keyboard driven by those buttons, re-implemented from the V1 Core2
// getUserInput()), plus the Board descriptor. This is the ONLY Core2-specific
// file; modules never see it.
//
// The Display half is intentionally the same engine as board_cardputer.cpp: both
// draw through M5.Display, so the module code renders identically. The only real
// delta from the Cardputer is Input (no keyboard) and the board init/caps/pins.
#include <M5Unified.h>
#include "../core/sd_card.h"
#include <esp_heap_caps.h>

// ESP32-P4 family (Tab5, CoreP4X): shared arch guards
#if defined(BOARD_TAB5) || defined(BOARD_COREP4X)
  #define EVIL_P4 1
#endif

#if defined(BOARD_COREP4X)
  #define ETH_RMII_TX_EN  33
  #define ETH_RMII_TX0    41
  #define ETH_RMII_TX1    35
  #define ETH_RMII_RX0    29
  #define ETH_RMII_RX1_EN 30
  #define ETH_RMII_CRS_DV 28
  #define ETH_RMII_CLK    32
  #include <ETH.h>
#endif

#if defined(EVIL_P4) && __has_include(<driver/ppa.h>)
  // ESP32-P4 Pixel Processing Accelerator: hardware scale/rotate/mirror. Used to offload
  // the CCTV MJPEG software upscale (the ~290ms/frame wall at 1280x666). esp_cache_msync
  // writes the CPU-decoded PSRAM sprite back before the PPA DMA reads it (coherency).
  #include <driver/ppa.h>
  #include <esp_cache.h>
  #include <lgfx/v1/platforms/esp32p4/Panel_DSI.hpp>   // live DSI framebuffer (scan-out, no page flip)
  #define EVIL_TAB5_PPA 1
#endif
#include "minimp3_core2.h"       // header-only MP3 decode -> PCM -> M5.Speaker.playRaw
#include "../core/board.h"
#include "../core/storage.h"     // settings access (parity with the Cardputer board)
#if defined(BOARD_PAPERMONO)
#include "papermono_epd.h"       // e-paper refreshes + touch orientation
#endif

// ---- Stick input: physical button GPIOs (hardware facts, from the M5 schematics /
// Bruce board configs). The StickC-Plus family has NO touch and NO keyboard, only a few
// side/front buttons, all active-LOW. We read the raw GPIOs (not M5.BtnA/B, whose aliasing
// differs per stick) so UP/DOWN/SELECT are deterministic, and drive a button-cycled glyph
// keyboard (reusing the Core2 QWERTY layout) so every char/shortcut stays reachable.
#if defined(BOARD_STICKC_PLUS2)
  #define EVIL_STICK 1
  #define STK_UP_PIN 35
  #define STK_DW_PIN 39
  #define STK_SEL_PIN 37
#elif defined(BOARD_STICKC_PLUS)      // StickC-Plus v1.1
  #define EVIL_STICK 1
  #define STK_UP_PIN 0
  #define STK_DW_PIN 39
  #define STK_SEL_PIN 37
#elif defined(BOARD_STICKC)           // M5StickC (2020): only 2 buttons (no UP) -> DOWN wraps for UP
  #define EVIL_STICK 1
  #define STK_UP_PIN (-1)
  #define STK_DW_PIN 39
  #define STK_SEL_PIN 37
#elif defined(BOARD_STICKS3)          // StickS3: only 2 buttons (no UP) -> DOWN wraps for UP
  #define EVIL_STICK 1
  #define STK_UP_PIN (-1)
  #define STK_DW_PIN 12
  #define STK_SEL_PIN 11
#endif

// Button-cycled keyboard + chord key-picker: used by the sticks (GPIO buttons) AND by the Core Fire
// (M5 BtnA/B/C) because the Fire has NO touchscreen, so the touch keyboard/picker are unreachable on
// it. The button SOURCE differs per board (kUp/kDw/kSel below); the cursor-keyboard logic is shared.
#if defined(EVIL_STICK) || defined(BOARD_COREFIRE)
  #define EVIL_BTNKBD 1
#endif

namespace evil {

// Forward declaration: the Display's present() paints the virtual-keyboard strip
// AFTER the running module has drawn its frame (the kernel order is input.update()
// -> module.loop() -> display.present()), so the keyboard overlay always lands on
// top. Defined once s_input exists.
static void core2DrawVkbOverlay(lgfx::LGFXBase* g);
static bool core2OverlayActive();
#if defined(BOARD_PAPERMONO)
static PaperMonoEpd s_epd;
static void core2EpdTick(bool key);   // sends the frames that had to wait for the panel
static void core2EpdNav(bool enterOrBack);
#endif

#if EVIL_BTNKBD
// DIAGNOSTIC button injection: boardStickInject() sets a synthetic button mask that rd() (stick
// GPIO) / kUp/kDw/kSel (Core Fire M5 buttons) honor until s_injUntil (millis), so the button-only
// nav/keyboard + L/R chords can be driven and screenshotted over serial (the `btn` command) with no
// physical press. 0 = inactive = read the real buttons. Available on ANY button-keyboard board.
static volatile uint8_t  s_injMask  = 0;   // bit0=UP bit1=DOWN bit2=SELECT
static volatile uint32_t s_injUntil = 0;
#endif

// ---- Display backed by M5.Display (LovyanGFX), with optional off-screen
// double-buffer. Lifted verbatim from board_cardputer.cpp (it is pure M5GFX, no
// Cardputer hardware), with geometry read live from width()/height() so the
// 320x240 Core2 panel is handled with no hardcoded numbers. present() additionally
// paints the on-screen keyboard overlay. See board_cardputer.cpp for the full
// rationale of the FULL / BANDED / DIRECT render modes.
static uint32_t s_directClears = 0;
static uint32_t s_bufClears = 0, s_flushes = 0, s_flushNoClear = 0;
static uint32_t s_bandFrames = 0, s_bandOverflow = 0;
static uint32_t s_recMax = 0, s_bandUsMax = 0, s_bandUsSum = 0;
static bool     s_clearedSinceFlush = false;

class Core2Display : public Display {
  enum Op : uint8_t { OP_FILLSCR=1, OP_FILLRECT, OP_DRAWRECT, OP_LINE, OP_PIXEL, OP_HLINE, OP_VLINE,
                      OP_RRECT, OP_FRRECT, OP_CIRC, OP_FCIRC, OP_TRI, OP_FTRI, OP_TCOL, OP_TSIZE, OP_TEXT };
 public:
  int16_t width() const override { return M5.Display.width(); }
  int16_t height() const override { return M5.Display.height(); }
  void clear(Color c) override {
    if (autoBuf_ && !buffered_ && !banded_ && millis() - lastTry_ >= 500) { if (!beginBuffer(8)) lastTry_ = millis(); }
    if (banded_) {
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
    c = ink(c);
    if (x == 0 && y == 0 && w >= M5.Display.width() - 8 && h >= M5.Display.height() - 8) { clear(c); return; }
    EVIL_DRAW(OP_FILLRECT, x,y,w,h,0,0, c, g_->fillRect(x, y, w, h, c))
  }
  void drawRect(int x, int y, int w, int h, Color c) override { EVIL_DRAW(OP_DRAWRECT, x,y,w,h,0,0, c, g_->drawRect(x, y, w, h, c)) }
  void drawLine(int x0, int y0, int x1, int y1, Color c) override { EVIL_DRAW(OP_LINE, x0,y0,x1,y1,0,0, c, g_->drawLine(x0, y0, x1, y1, c)) }
  void drawPixel(int x, int y, Color c) override { EVIL_DRAW(OP_PIXEL, x,y,0,0,0,0, c, g_->drawPixel(x, y, c)) }
  void drawFastHLine(int x, int y, int w, Color c) override { EVIL_DRAW(OP_HLINE, x,y,w,0,0,0, c, g_->drawFastHLine(x, y, w, c)) }
  void drawFastVLine(int x, int y, int h, Color c) override { EVIL_DRAW(OP_VLINE, x,y,h,0,0,0, c, g_->drawFastVLine(x, y, h, c)) }
  void drawRoundRect(int x, int y, int w, int h, int r, Color c) override { EVIL_DRAW(OP_RRECT, x,y,w,h,r,0, c, g_->drawRoundRect(x, y, w, h, r, c)) }
  void fillRoundRect(int x, int y, int w, int h, int r, Color c) override { c = ink(c); EVIL_DRAW(OP_FRRECT, x,y,w,h,r,0, c, g_->fillRoundRect(x, y, w, h, r, c)) }
  void drawCircle(int x, int y, int r, Color c) override { EVIL_DRAW(OP_CIRC, x,y,r,0,0,0, c, g_->drawCircle(x, y, r, c)) }
  void fillCircle(int x, int y, int r, Color c) override { EVIL_DRAW(OP_FCIRC, x,y,r,0,0,0, c, g_->fillCircle(x, y, r, c)) }
  void drawTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { EVIL_DRAW(OP_TRI, x0,y0,x1,y1,x2,y2, c, g_->drawTriangle(x0,y0,x1,y1,x2,y2,c)) }
  void fillTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { EVIL_DRAW(OP_FTRI, x0,y0,x1,y1,x2,y2, c, g_->fillTriangle(x0,y0,x1,y1,x2,y2,c)) }
#undef EVIL_DRAW
  void setText(Color fg, Color bg, float size) override {
    // Pass the size through unscaled. The main menu sizes itself (Menu::textSize()/lineH()
    // scale together via its zoom level, now picked from screen height), and scaling here
    // fought that (text grew but lineH stayed, so menu rows overlapped on the Core2). Module
    // screens that are tuned for 240x135 are relaid out per-module, not by a blunt global scale.
#if defined(BOARD_PAPERMONO)
    // The e-paper shows black or white only: gray text on black would break up into dots. Snap the
    // background to its nearest side and write in the other.
    // (Same dark colour twice = text used to erase, keep that.)
    const bool light = epdLight(bg);
    fg = (light || fg == bg) ? color::Black : color::White;
    bg = light ? color::White : color::Black;
#endif
    fg_ = fg; bg_ = bg; size_ = size;
    g_->setTextColor(fg, bg);
    g_->setTextSize(size);
    if (recording_) { rec(OP_TCOL, 0,0,0,0,0,0, fg, bg); rec(OP_TSIZE, (int)(size * 100), 0,0,0,0,0, 0, 0); }
  }
  void text(int x, int y, const char* s) override {
    if (!s) return;
    if (recording_ && recText(x, y, s)) return;
    dirty_ = true;
    // S1: never let a long string wrap onto the next line. LGFX wraps by default, and modules that
    // draw a variable field (Site:/Page:, a long SSID/probe/portal name) at a fixed x then had the
    // overflow redrawn on the next row ON TOP of the following field -> unreadable data collision
    // (Captive Portal Site over Clients, list remainder over the next entry). Clipping at the panel
    // edge is always correct; genuine multi-line text is laid out explicitly by the module.
    g_->setTextWrap(false, false);
    g_->setCursor(x, y);
    g_->print(s);
  }
  int textWidth(const char* s) override { return g_->textWidth(s); }
  int fontHeight() override { return g_->fontHeight(); }

  void scroll(int dx, int dy) override { commitFrame(); g_->scroll(dx, dy); }
  bool drawJpg(const uint8_t* data, size_t len, int x, int y, int w, int h) override {
    commitFrame();
    dirty_ = true;
    return w ? g_->drawJpg(data, len, x, y, w, h) : g_->drawJpg(data, len, x, y);
  }
  bool drawJpgScaled(const uint8_t* data, size_t len, int x, int y, float scale, float scaleY) override {
    commitFrame();
    dirty_ = true;
    return g_->drawJpg(data, len, x, y, 0, 0, 0, 0, scale, scaleY);
  }
  bool drawJpgRegion(const uint8_t* data, size_t len, int x, int y, int w, int h,
                     int offX, int offY, float sx, float sy) override {
    commitFrame();
    dirty_ = true;
    return g_->drawJpg(data, len, x, y, w, h, offX, offY, sx, sy);
  }
  bool drawJpgFile(const char* sdPath, int x, int y, int w, int h) override {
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

#if EVIL_TAB5_PPA
  // Hardware JPEG fill via the P4 PPA scaler, writing STRAIGHT into the live DSI framebuffer.
  // M5GFX's Tab5 panel keeps a single RGB565 frame buffer that the DSI DMA scans out continuously
  // (num_fbs=1, no page flip), so a region written there is displayed with no "push". The software
  // upscale AND a pushImage of the scaled buffer both hit M5GFX's ~1-3 Mpx/s pixel path (~290ms /
  // ~720ms a frame). Here the PPA scales the decoded JPEG directly into the framebuffer at the
  // viewport offset: decode ~8ms + PPA ~10ms, no per-pixel CPU push.
  bool drawJpgHwScaled(const uint8_t* data, size_t len, int jw, int jh,
                       int dx, int dy, int dw, int dh) override {
    if (ppaFailed_ || !data || !len || dw <= 0 || dh <= 0 || jw <= 0 || jh <= 0) return false;

    // (0) Live framebuffer + geometry.
    if (!ppaFb_) {
      auto* pnl = (lgfx::Panel_DSI*)M5.Display.panel();
      if (!pnl) { ppaFailed_ = true; return false; }
      ppaFb_ = pnl->config_detail().buffer;
      if (!ppaFb_) { ppaFailed_ = true; return false; }
    }
    const int rot = M5.Display.getRotation() & 3;
    const int pw = M5.Display.width(), ph = M5.Display.height();   // logical (rotated) dims
    if (dx < 0 || dy < 0 || dx + dw > pw || dy + dh > ph) return false;

    // The DSI framebuffer is PANEL-NATIVE orientation; M5GFX reaches it through a per-rotation
    // logical->native transform. PPA writes raw native memory, so we apply the same transform: the
    // native picture dims (NW,NH), the native top-left (ox,oy) of the logical block, and the PPA
    // rotation (CCW) that orients the image. Tab5 is native portrait 720x1280; rot1/3 are landscape.
    int NW, NH, ox, oy;
    ppa_srm_rotation_angle_t ang;
    switch (rot) {
      case 0: NW = pw; NH = ph; ox = dx;            oy = dy;            ang = PPA_SRM_ROTATION_ANGLE_0;   break;
      case 1: NW = ph; NH = pw; ox = ph - dy - dh;  oy = dx;            ang = PPA_SRM_ROTATION_ANGLE_270; break;
      case 2: NW = pw; NH = ph; ox = pw - dx - dw;  oy = ph - dy - dh;  ang = PPA_SRM_ROTATION_ANGLE_180; break;
      default:NW = ph; NH = pw; ox = dy;            oy = pw - dx - dw;  ang = PPA_SRM_ROTATION_ANGLE_90;  break;  // rot 3
    }
    int bw = (rot & 1) ? dh : dw, bh = (rot & 1) ? dw : dh;   // native block footprint (rotated)
    if (ox < 0 || oy < 0 || ox + bw > NW || oy + bh > NH) return false;

    // (1) PPA client (once per session).
    if (!ppa_) {
      ppa_client_config_t cc = {};
      cc.oper_type = PPA_OPERATION_SRM;
      cc.max_pending_trans_num = 1;
      if (ppa_register_client(&cc, &ppa_) != ESP_OK || !ppa_) { ppa_ = nullptr; ppaFailed_ = true; return false; }
    }

    // (2) Native-size RGB565 decode sprite (reuse; grow if the source gets bigger).
    if (jw > jpgSprW_ || jh > jpgSprH_) {
      if (jpgSprW_) jpgSpr_.deleteSprite();
      jpgSpr_.setColorDepth(16);
      jpgSpr_.setPsram(true);
      if (!jpgSpr_.createSprite(jw, jh)) { jpgSprW_ = jpgSprH_ = 0; ppaFailed_ = true; return false; }
      jpgSprW_ = jw; jpgSprH_ = jh;
    }
    if (!jpgSpr_.drawJpg(data, len, 0, 0)) return false;

    // (3) Cache writeback: the sprite is CPU-written PSRAM, the PPA is a DMA master reading
    // PHYSICAL memory. Without flushing the dirty cache lines the PPA scales stale/partial source
    // pixels -> the frame comes out glitched. ~9us for a 160x120 source.
    esp_cache_msync(jpgSpr_.getBuffer(), (size_t)jpgSprW_ * jpgSprH_ * 2,
                    ESP_CACHE_MSYNC_FLAG_DIR_C2M | ESP_CACHE_MSYNC_FLAG_UNALIGNED);

    // (4) Scale (and rotate to native orientation) straight into the scan-out framebuffer.
    ppa_srm_oper_config_t op = {};
    op.in.buffer      = jpgSpr_.getBuffer();
    op.in.pic_w       = jpgSprW_;
    op.in.pic_h       = jpgSprH_;
    op.in.block_w     = jw;
    op.in.block_h     = jh;
    op.in.srm_cm      = PPA_SRM_COLOR_MODE_RGB565;
    op.out.buffer     = ppaFb_;
    op.out.buffer_size= (size_t)NW * NH * 2;
    op.out.pic_w      = NW;
    op.out.pic_h      = NH;
    op.out.block_offset_x = ox;
    op.out.block_offset_y = oy;
    op.out.srm_cm     = PPA_SRM_COLOR_MODE_RGB565;
    // The decode sprite is LovyanGFX rgb565 (swapped / big-endian byte order); the DSI framebuffer
    // is rgb565_nonswapped. M5GFX's software blit converts byte order on the fly, the PPA raw copy
    // does not -> without this the luminance is sharp but the chroma is scrambled (psychedelic).
    op.byte_swap      = true;
    op.rotation_angle = ang;
    op.scale_x        = (float)dw / (float)jw;
    op.scale_y        = (float)dh / (float)jh;
    op.alpha_update_mode = PPA_ALPHA_NO_CHANGE;
    op.mode           = PPA_TRANS_MODE_BLOCKING;
    if (ppa_do_scale_rotate_mirror(ppa_, &op) != ESP_OK) return false;
    dirty_ = true;
    return true;
  }
#endif

  void flush() override {
    if (banded_) { if (recording_) { s_flushes++; renderBands(); recording_ = false; } core2DrawVkbOverlay(&M5.Display); dirty_ = false; if (transient_) endBuffer(); return; }
    if (!buffered_) { dirty_ = false; return; }
    s_flushes++;
    if (!s_clearedSinceFlush) s_flushNoClear++;
    s_clearedSinceFlush = false;
    core2DrawVkbOverlay(g_);     // bake the keyboard INTO the frame -> one atomic push, no flicker
    pushCanvas();
    dirty_ = false;
    if (transient_) endBuffer();
  }
  void setTransientBuffer(bool on) override { transient_ = on; if (on && !recording_ && !dirty_) endBuffer(); }
  // Kernel calls this after every module tick. Commit any pending frame, THEN
  // paint the virtual-keyboard strip on top (nothing drawn by the module can be
  // below it, since the module already ran this frame).
  void present() override {
#if defined(BOARD_PAPERMONO)
    Lazy skippable(lazy_);
#endif
    bool kb = core2OverlayActive();
    // Force a full-screen buffer while the keyboard is up so its frame is pushed
    // atomically (no painting over an already-shown module frame = no flicker).
    if (kb && !buffered_ && !banded_) beginFull();
    if ((banded_ && recording_) || (buffered_ && dirty_)) { flush(); return; }
    if (buffered_ && kb) { core2DrawVkbOverlay(g_); pushCanvas(); return; }  // keep overlay fresh when module isn't dirty
    if (!buffered_ && !banded_ && kb) core2DrawVkbOverlay(&M5.Display);                   // direct fallback
  }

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
    if (permanent_) return;
    if (!buffered_) return;
    canvas_.deleteSprite();
    g_ = &M5.Display;
    buffered_ = false;
  }

  bool isBuffered() const override { return (buffered_ && !permanent_) || banded_; }
  void setAutoBuffer(bool on) override {
#if defined(BOARD_PAPERMONO)
    if (on) beginPermanent();   // drawing straight to the e-paper refreshes it once per primitive: keep one PSRAM canvas for good
#endif
    if (!permanent_) autoBuf_ = on; skipLogged_ = false; lastTry_ = 0;
  }
#if defined(BOARD_PAPERMONO)
  // E-paper: a refresh takes 0.5 s (2 s for a full one) and runs on its own once started, so a frame that
  // comes too early waits here. Called at every input poll, by the kernel and by blocking module loops.
  void epdTick(bool key) {
    if (key) lastKey_ = millis();
    s_epd.service();
    if (late_) late_ = !epdPush(true);
  }
  void flushLazy() override { Lazy skippable(lazy_); flush(); }
  void newScreen() override { newScreen_ = true; }
  void maybeNewScreen(bool on) override { enterAt_ = on ? millis() | 1 : 0; }
  lgfx::LGFXBase* target() { return g_; }
#endif

#if defined(EVIL_P4)
  // Runtime rotation (Settings / IMU auto-rotate). Any canvas was sized for the old w x h, so drop
  // it (banded or full), rotate the panel (M5GFX rotates touch with it), and re-allocate if the
  // display was buffered. The next draw repaints everything at the new geometry.
  void reorient(int r) {
    bool wasBuf = buffered_ || banded_;
    bool wasPerm = permanent_;
    if (banded_) { permanent_ = false; endBuffer(); }
    if (buffered_) { canvas_.deleteSprite(); g_ = &M5.Display; buffered_ = false; }
    permanent_ = false; canvasH_ = 0;
    M5.Display.setRotation(r & 3);
    M5.Display.fillScreen(TFT_BLACK);
    if (wasPerm) beginPermanent(); else if (wasBuf) beginFull();
  }

  // Full-screen live video (CCTV/MJPEG): drop the permanent 921KB PSRAM canvas so each decoded
  // JPEG blits STRAIGHT to the DSI panel instead of into the canvas + a full-canvas push per
  // frame (the 160x120 @ ~0.4 fps bottleneck). endVideo() rebuilds the canvas for the menu.
  void beginVideo() override {
    if (!permanent_) return;                 // already direct
    if (buffered_) canvas_.deleteSprite();
    g_ = &M5.Display; buffered_ = false; permanent_ = false; canvasH_ = 0;
    M5.Display.fillScreen(TFT_BLACK);
  }
  void endVideo() override {
#if EVIL_TAB5_PPA
    ppaFree();   // release the PPA client + scale buffers when leaving the viewer
#endif
    if (!permanent_) beginPermanent();
  }
#endif
  void beginPermanent() {
    if (buffered_) return;
    const int w = M5.Display.width(), h = M5.Display.height();
    canvas_.setColorDepth(8);
    canvas_.setFont(&fonts::Font0);
    // Prefer PSRAM for the full-screen canvas where it exists: keeps internal heap free for modules.
    bool psram = (ESP.getFreePsram() >= (uint32_t)(w * h));
    canvas_.setPsram(psram);
    if (!canvas_.createSprite(w, h) && psram) { canvas_.setPsram(false); canvas_.createSprite(w, h); }
    if (canvas_.width() == w) {   // sprite allocated
      canvasH_ = h;
      canvas_.setTextSize(1); g_ = &canvas_; buffered_ = true; permanent_ = true;
    }
  }

 private:
#if defined(BOARD_PAPERMONO)
  static bool epdLight(Color c) {
    return c == kSelected || epdGray((c >> 11) << 3, ((c >> 5) & 0x3F) << 2, (c & 0x1F) << 3) >= 128;
  }
  static constexpr Color kSelected = 0x2124;   // dark gray that lists put behind the selected row: inverted here
  static Color ink(Color c) { return c == kSelected ? color::White : c; }

  struct Lazy { bool& f; Lazy(bool& b) : f(b) { f = true; } ~Lazy() { f = false; } };
  void pushCanvas() { late_ = !epdPush(lazy_); }
  // False when the frame has to wait: epdTick() then sends the latest one as soon as it can.
  bool epdPush(bool lazy) {
    const uint32_t now = millis();
    // Endless fast refreshes wear the panel out for good (M5Stack's warning). A module that redraws by
    // itself gets one every 2 s after a burst of 3, or 4 per second while the user is pressing something.
    const uint32_t cost = transient_ ? 0 : now - lastKey_ < 3000 ? 250 : 2000;   // transient_ = the menu
    credit_ += now - creditAt_; creditAt_ = now;
    if (credit_ > 6000) credit_ = 6000;
    if (credit_ < cost) return false;
    if (s_epd.busy()) {
      if (lazy) return false;
      s_epd.wait();              // a plain flush() may come right before some blocking work: show it now
    }
    s_epd.load((const uint8_t*)canvas_.getBuffer());
    // SELECT or BACK opened another screen inside a module when over 1.5 % of the picture changes. Measured:
    // 0.4 % for a screen that updates itself, 2.7 % and more between two screens.
    if (enterAt_ && (int32_t)(now - enterAt_) < 3000 && s_epd.diff() > PaperMonoEpd::W * PaperMonoEpd::H / 64) newScreen_ = true;
    enterAt_ = 0;
    if (!s_epd.changed()) return true;
    credit_ -= cost;
    const uint32_t t0 = micros();
    // The full refresh (2 s, the panel flashes) removes the ghosting. It belongs between two screens, never in
    // the middle of one, except after 30 light refreshes in a row: M5Stack warns that endless light ones
    // damage the panel.
    if (!s_epd.refresh(newScreen_ || s_epd.partials() >= 30)) Serial.println(F("[EPD] panel does not answer"));
    newScreen_ = false;
    const uint32_t dt = micros() - t0;
    s_bandFrames++; s_bandUsSum += dt; if (dt > s_bandUsMax) s_bandUsMax = dt;
    return true;
  }
  bool     lazy_ = false, late_ = false, newScreen_ = false;
  uint32_t lastKey_ = 0, credit_ = 6000, creditAt_ = 0, enterAt_ = 0;
#else
  static Color ink(Color c) { return c; }
  void pushCanvas() { canvas_.pushSprite(0, 0); }
#endif
  bool beginFull() {
    const int w = M5.Display.width(), h = M5.Display.height();
    const uint32_t FLOOR = 32u * 1024u;
    canvas_.setColorDepth(8);
    canvas_.setFont(&fonts::Font0);
    // PSRAM path first: a full-screen canvas in PSRAM leaves ALL internal heap for the module, so
    // we skip the banded fallback entirely (less flicker, more RAM). Fall through to internal if none.
    if (ESP.getFreePsram() >= (uint32_t)(w * h)) {
      canvas_.setPsram(true);
      if (canvas_.createSprite(w, h)) {
        canvasH_ = h; canvas_.setTextSize(1); g_ = &canvas_; buffered_ = true;
        canvas_.setTextColor(fg_, bg_); canvas_.setTextSize(size_);
        if (!transient_) Serial.printf("[BUF] full PSRAM 8bpp %dx%d (%u B) heap-free=%uK psram-free=%uK\n",
                      w, h, (unsigned)(w*h), (unsigned)(ESP.getFreeHeap()/1024), (unsigned)(ESP.getFreePsram()/1024));
        return true;
      }
      canvas_.setPsram(false);   // PSRAM alloc failed -> internal RAM path below
    }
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
      if (!transient_) Serial.printf("[BUF] banded %dx%d + log %uB free-after=%uK maxblk=%uK\n", w, bh, (unsigned)REC_CAP,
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
    band_.setTextWrap(false, false);   // S1: same no-wrap rule on the banded replay path (OP_TEXT -> band_.write)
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
  lgfx::LGFXBase*   g_ = &M5.Display;
  bool              buffered_ = false;
  bool              banded_   = false;
  bool              recording_ = false;
  bool              dirty_    = false;
  uint8_t*          rec_      = nullptr;
  size_t            recLen_   = 0;
  int               bandH_    = 0;
  int               canvasH_  = 0;
  bool              skipLogged_ = false;
  uint32_t          lastTry_  = 0;
  bool              autoBuf_  = false;
  bool              transient_ = false;
  bool              permanent_ = false;
  Color             fg_ = color::White, bg_ = color::Black;
  float             size_ = 1.0f;
#if EVIL_TAB5_PPA
  ppa_client_handle_t ppa_        = nullptr;  // SRM client (lazy, freed in endVideo)
  M5Canvas            jpgSpr_{&M5.Display};    // native-size RGB565 decode sprite (PSRAM)
  int                 jpgSprW_    = 0, jpgSprH_ = 0;
  void*               ppaFb_      = nullptr;   // live DSI scan-out framebuffer (not owned)
  bool                ppaFailed_  = false;
 public:
  void ppaFree() {
    if (ppa_) { ppa_unregister_client(ppa_); ppa_ = nullptr; }
    if (jpgSprW_) { jpgSpr_.deleteSprite(); jpgSprW_ = jpgSprH_ = 0; }
    ppaFb_ = nullptr;   // owned by the panel, not us
    ppaFailed_ = false;
  }
 private:
#endif
};

// ---- Input: 3 buttons (BtnA/BtnB/BtnC) + touch + an on-screen virtual keyboard.
// Core2 has no physical keyboard, so typed-character entry (nextChar) is produced
// by a virtual keyboard re-implemented from the V1 Core2 getUserInput(): the same
// 5 modes (abc / ABC / 123 / !@# / CTL) and the same selector interaction, but
// driven one frame at a time to fit the non-blocking Input facade.
//
// NAVIGATION mode (textMode off):
//   BtnA -> UP (auto-repeat)      BtnC -> DOWN (auto-repeat)
//   BtnB click -> SELECT          BtnB hold  -> BACK
//   PWR  click -> BACK (button-only secondary back)
//   Touch tap  -> SELECT          swipe up/down -> UP/DOWN   swipe l/r -> RIGHT/LEFT (page)
//
// TEXT mode (textMode on): the virtual keyboard owns the buttons.
//   BtnA -> previous glyph        BtnC -> next glyph
//   BtnB -> emit the glyph (nextChar), or run the CTL action
//   PWR  -> cycle mode (abc/ABC/123/!@#/CTL)
//   CTL actions: DEL -> backspace, CLEAR -> a burst of backspaces, DONE ->
//   Nav::SELECT (the field's confirm), CANCEL -> Nav::BACK (the field's cancel).
//   BtnB hold -> BACK.
#if defined(EVIL_P4)
// Gravity axis -> display rotation for IMU auto-rotate (measured on Tab5, placeholder for P4X).
#ifndef EVIL_ROT_XPOS
#define EVIL_ROT_XPOS 3
#define EVIL_ROT_XNEG 1
#define EVIL_ROT_YPOS 0
#define EVIL_ROT_YNEG 2
#endif
#endif
class Core2Input : public Input {
 public:
  void update() override {
    M5.update();
    uint32_t now = millis();
#if defined(BOARD_PAPERMONO)
    core2EpdTick(M5.Touch.getCount() || M5.BtnA.isPressed() || M5.BtnB.isPressed());
#endif
    pending_ = Nav::NONE;
    pendingChar_ = 0;
    // Drain any queued backspaces (CTL CLEAR) first, one per frame.
    if (clearLeft_ > 0) { pendingChar_ = '\b'; --clearLeft_; return; }
    // textMode (module text field) and pickerMode (one-shot key picker for module
    // shortcuts like y/n/r/s on this keyboard-less board) both drive the same glyph
    // strip; pickerMode is opened by a long-press in navUpdate and closes itself
    // after emitting one char.
#if defined(BOARD_TAB5)
    // Tab5 external A164 keyboard (bit-banged I2C on Ext.Port1). It has priority over touch:
    // if a key produced a Nav action or character this frame, take it and skip the touch path.
    // If the keyboard is absent (or idle) the touchscreen + on-screen VKB still drive the UI.
    if (kbPoll(now)) return;
#endif
#if EVIL_BTNKBD
    // Sticks and Core Fire: button-driven cursor keyboard + button nav (no touch, or no touch HW).
    if (textMode_ || pickerMode_) vkbUpdateStick(now);
    else                          navUpdateStick(now);
#else
#if defined(BOARD_TAB5)
    // With a physical keyboard attached the Tab5 acts like a Cardputer: text comes from the
    // keys, so the on-screen VKB is never raised and touch keeps driving plain navigation.
    if (kbPresent_)                    navUpdate(now);
    else if (textMode_ || pickerMode_) vkbUpdate(now);
    else                               navUpdate(now);
#else
    if (textMode_ || pickerMode_) vkbUpdate(now);
    else                          navUpdate(now);
#endif
#endif
  }
  Nav  next() override {
    Nav n = pending_; pending_ = Nav::NONE;
#if defined(BOARD_PAPERMONO)
    if (n != Nav::NONE) core2EpdNav(n == Nav::SELECT || n == Nav::BACK);   // some modules read the keys in their own loop
#endif
    return n;
  }
  char nextChar() override { char c = pendingChar_; pendingChar_ = 0; return c; }
  void setTextMode(bool on) override {
    if (on && !textMode_) { page_ = 0; shift_ = false; }   // fresh keyboard on entry
    textMode_ = on;
  }
  bool textMode() const override { return textMode_; }
  void setConfirmMode(bool on) override { confirmMode_ = on; }

  bool overlayActive() const {
#if defined(BOARD_TAB5)
    if (kbPresent_) return false;   // physical keyboard -> no on-screen VKB (type like a Cardputer)
#endif
    return textMode_ || pickerMode_;
  }

  // Painted by Core2Display INTO the frame buffer (g) before it is pushed, so the
  // keyboard and the module frame reach the panel in one atomic push - no flicker.
  // QWERTY, per-row weighted key widths so every row spans the 320px panel.
  void drawOverlay(lgfx::LGFXBase* g) {
    if (!overlayActive() || !g) return;
    auto& d = *g;
    const int W = M5.Display.width(), H = M5.Display.height();
    int barY, rowH; kbGeom(barY, rowH);
    d.fillRect(0, barY, W, H - barY, TFT_BLACK);
    d.drawFastHLine(0, barY, W, TFT_DARKGREY);
    // In text mode the module draws its own prompt + typed text in the band above the
    // keyboard, and the keys already show the mode (shift key = "SH*", page key =
    // "123"/"abc"), so no title line here - it only risked overlapping the module text.
    // The picker has no module text below it, so it keeps its instruction line.
    if (pickerMode_) {
      d.setTextSize(1);
      d.setTextColor(TFT_ORANGE, TFT_BLACK);
      d.setCursor(4, barY - 11);
      d.print("Tap a shortcut key -> module");
    }
    VKey ks[16];
    int flatN = 0;   // running flat key index (matches flatKeys order) for the stick cursor
    for (int r = 0; r < 4; r++) {
      int n = buildRow(r, ks);
      float sw = 0; for (int i = 0; i < n; i++) sw += ks[i].w;
      int y = barY + r * rowH; float ax = 0;
      for (int i = 0; i < n; i++) {
        int kx = (int)(ax / sw * W + 0.5f);
        int kw = (int)((ax + ks[i].w) / sw * W + 0.5f) - kx;
        ax += ks[i].w;
        bool fn = ks[i].code < 0;
        bool cur = false;
#if EVIL_BTNKBD
        cur = (flatN == kbIdx_);   // highlight the cursor key (button-cycled keyboard)
#endif
        (void)flatN; flatN++;
        if (cur) d.fillRect(kx, y, kw, rowH, TFT_GREEN);     // selected key background
        d.drawRect(kx, y, kw, rowH, TFT_DARKGREY);
        char one[2] = { (char)ks[i].code, 0 };
        const char* lab = ks[i].label ? ks[i].label : one;
        d.setTextSize(fn ? 1 : 2);
        uint16_t fg = cur ? TFT_BLACK : (fn ? TFT_YELLOW : TFT_WHITE);
        uint16_t bg = cur ? TFT_GREEN : TFT_BLACK;
        d.setTextColor(fg, bg);
        int tw = d.textWidth(lab), th = d.fontHeight();
        d.setCursor(kx + (kw - tw) / 2, y + (rowH - th) / 2);
        d.print(lab);
      }
    }
  }

 private:
  // Auto-repeat tracker for a held button (edge, then steady repeat).
  struct Held {
    bool was = false; uint32_t next = 0;
    bool poll(bool pressed, uint32_t now) {
      if (pressed && !was) { was = true; next = now + 350; return true; }
      if (!pressed) { was = false; return false; }
      if (now >= next) { next = now + 150; return true; }
      return false;
    }
  };

#if defined(BOARD_TAB5)
  // ---- Tab5 external keyboard ("Keyboard for Tab5", A164) ---------------------------
  // STM32 keypad MCU at I2C 0x6D on Ext.Port1 (SDA=G0, SCL=G1). Both of the P4's HP-I2C
  // controllers are already claimed by M5Unified (Ex_I2C NUM0 on G43/44, In_I2C NUM1 on
  // G31/32), so driving it with hardware Wire(1) reconfigures the internal bus and hangs
  // the board (WDT). V1 solves this by BIT-BANGING a software open-drain master on G0/G1 --
  // identical proven sequence is reused here. HID mode (REG 0x30 -> [modifier, keycode]).
  // No clock-stretch wait and fixed 5us bit delays, so a poll cannot block the loop task.
  static constexpr int KB_SDA = 0, KB_SCL = 1, KB_ADDR = 0x6D;
  bool     kbPresent_  = false;
  uint32_t kbNextProbe_ = 0;
  uint8_t  kbHeldKc_ = 0, kbHeldMod_ = 0;
  uint32_t kbRepeatAt_ = 0;
  static inline void kbSdaHi() { pinMode(KB_SDA, INPUT_PULLUP); }
  static inline void kbSdaLo() { pinMode(KB_SDA, OUTPUT); digitalWrite(KB_SDA, LOW); }
  static inline void kbSclHi() { pinMode(KB_SCL, INPUT_PULLUP); }
  static inline void kbSclLo() { pinMode(KB_SCL, OUTPUT); digitalWrite(KB_SCL, LOW); }
  static inline int  kbSdaRd() { return digitalRead(KB_SDA); }
  static inline void kbDly()   { delayMicroseconds(5); }
  static void kbStart() { kbSdaHi(); kbSclHi(); kbDly(); kbSdaLo(); kbDly(); kbSclLo(); kbDly(); }
  static void kbStop()  { kbSdaLo(); kbDly(); kbSclHi(); kbDly(); kbSdaHi(); kbDly(); }
  static bool kbWr(uint8_t b) {
    for (int i = 0; i < 8; i++) { if (b & 0x80) kbSdaHi(); else kbSdaLo(); kbDly(); kbSclHi(); kbDly(); kbSclLo(); kbDly(); b <<= 1; }
    kbSdaHi(); kbDly(); kbSclHi(); kbDly(); int ack = kbSdaRd(); kbSclLo(); kbDly(); return ack == 0;
  }
  static uint8_t kbRd(bool ack) {
    uint8_t b = 0; kbSdaHi();
    for (int i = 0; i < 8; i++) { kbDly(); kbSclHi(); kbDly(); b = (b << 1) | (kbSdaRd() ? 1 : 0); kbSclLo(); }
    if (ack) kbSdaLo(); else kbSdaHi(); kbDly(); kbSclHi(); kbDly(); kbSclLo(); kbSdaHi(); kbDly(); return b;
  }
  static bool kbReadReg(uint8_t reg, uint8_t* buf, int len) {
    kbStart();
    if (!kbWr(KB_ADDR << 1))       { kbStop(); return false; }
    if (!kbWr(reg))                { kbStop(); return false; }
    kbStart();
    if (!kbWr((KB_ADDR << 1) | 1)) { kbStop(); return false; }
    for (int i = 0; i < len; i++) buf[i] = kbRd(i < len - 1);
    kbStop(); return true;
  }
  static bool kbWriteReg(uint8_t reg, uint8_t val) {
    kbStart();
    if (!kbWr(KB_ADDR << 1)) { kbStop(); return false; }
    bool ok = kbWr(reg) && kbWr(val); kbStop(); return ok;
  }
  void kbInit() {
    kbSdaHi(); kbSclHi();                       // release the bus
    uint8_t v; kbPresent_ = kbReadReg(0xFE, &v, 1);   // firmware-version reg = presence probe
    if (kbPresent_) { kbWriteReg(0x10, 1); kbWriteReg(0x02, 0); Serial.printf("[KB] Tab5 keyboard present fw=0x%02X (HID)\n", v); }
  }
  static char kbHidToAscii(uint8_t kc, bool shift) {
    if (kc >= 0x04 && kc <= 0x1D) { char c = 'a' + (kc - 0x04); return shift ? (char)(c - 32) : c; }
    if (kc >= 0x1E && kc <= 0x26) { static const char n[]="123456789", s[]="!@#$%^&*("; return shift ? s[kc-0x1E] : n[kc-0x1E]; }
    switch (kc) {
      case 0x27: return shift ? ')' : '0';  case 0x2C: return ' ';
      case 0x2D: return shift ? '_' : '-';  case 0x2E: return shift ? '+' : '=';
      case 0x2F: return shift ? '{' : '[';  case 0x30: return shift ? '}' : ']';
      case 0x31: return shift ? '|' : '\\'; case 0x33: return shift ? ':' : ';';
      case 0x34: return shift ? '"' : '\''; case 0x35: return shift ? '~' : '`';
      case 0x36: return shift ? '<' : ',';  case 0x37: return shift ? '>' : '.';
      case 0x38: return shift ? '?' : '/';
    }
    return 0;
  }
  // Map one HID keycode to a Nav action or character. Returns true if it produced input.
  bool kbInject(uint8_t kc, uint8_t mod) {
    bool shift = (mod & 0x22) != 0;    // L/R Shift
    switch (kc) {
      case 0x28: case 0x58: pending_ = Nav::SELECT; return true;                 // Enter / KP-Enter
      case 0x29:            pending_ = Nav::BACK;   return true;                 // Esc
      case 0x2A: case 0x4C: if (textMode_) { pendingChar_ = '\b'; } else pending_ = Nav::BACK; return true;  // Backspace / Delete
      case 0x52:            pending_ = Nav::UP;     return true;                 // Up
      case 0x51:            pending_ = Nav::DOWN;   return true;                 // Down
      case 0x50: case 0x4B: pending_ = Nav::LEFT;   return true;                 // Left / PageUp
      case 0x4F: case 0x4E: pending_ = Nav::RIGHT;  return true;                 // Right / PageDown
      case 0x2B:            pendingChar_ = '\t';    return true;                 // Tab
    }
    char c = kbHidToAscii(kc, shift);
    if (c) { pendingChar_ = c; return true; }
    return false;
  }
  // Poll the keyboard. Returns true if it generated a Nav/char this frame (touch is skipped).
  bool kbPoll(uint32_t now) {
    if (!kbPresent_) {
      if (now < kbNextProbe_) return false;
      kbNextProbe_ = now + 1000;              // 1 Hz hot-plug re-probe
      kbInit();
      if (!kbPresent_) return false;
    }
    uint8_t n;
    if (!kbReadReg(0x02, &n, 1)) { kbPresent_ = false; kbNextProbe_ = now + 1000; kbHeldKc_ = 0; return false; }  // unplugged
    if (n == 0 || n == 0xFF) {                // no new edge: synthesize auto-repeat for a held key
      if (kbHeldKc_ && now >= kbRepeatAt_) { bool got = kbInject(kbHeldKc_, kbHeldMod_); kbRepeatAt_ = now + 110; return got; }
      return false;
    }
    uint8_t ev[2];
    if (!kbReadReg(0x30, ev, 2)) { kbPresent_ = false; kbNextProbe_ = now + 1000; kbHeldKc_ = 0; return false; }
    uint8_t mod = ev[0], kc = ev[1];
    if (kc == 0 || kc == 0xFF) { kbHeldKc_ = 0; return false; }   // release -> stop repeat
    bool got = kbInject(kc, mod);
    kbHeldKc_ = kc; kbHeldMod_ = mod; kbRepeatAt_ = now + 400;    // arm auto-repeat
    return got;
  }
#endif

  void navUpdate(uint32_t now) {
    // Buttons: A/C scroll (auto-repeat), B select/back, PWR back.
#if defined(BOARD_PAPERMONO)
    if (heldA_.poll(M5.BtnA.isPressed(), now)) { pending_ = Nav::DOWN; return; }   // no third button: lists wrap around
#else
    if (heldA_.poll(M5.BtnA.isPressed(), now)) { pending_ = Nav::UP;   return; }
    if (heldC_.poll(M5.BtnC.isPressed(), now)) { pending_ = Nav::DOWN; return; }
#endif
    if (M5.BtnB.wasHold())    { pending_ = Nav::BACK;   return; }
    if (M5.BtnB.wasClicked()) { pending_ = Nav::SELECT; return; }
    if (M5.BtnPWR.wasClicked()) { pending_ = Nav::BACK; return; }
    // Touch on the main screen area -> tap = SELECT, swipe = directional.
    auto t = M5.Touch.getDetail();
    if (t.wasPressed()) { tx0_ = t.x; ty0_ = t.y; tt0_ = now; longFired_ = false; }
    // Long-press (held >600ms, no drift, on the screen) opens the one-shot key picker.
    // This board has no keyboard, so module shortcuts read via ctx.key (y/n/r/s/p/...)
    // are otherwise unreachable in navigation mode. tap and swipe keep working because
    // they fire on RELEASE and this fires while still held; longFired_ suppresses the
    // release so the long-press itself never also lands as a SELECT.
    if (t.isPressed() && !longFired_ && ty0_ < (int)M5.Display.height() && (now - tt0_) > 600) {
      int dx = t.x - tx0_, dy = t.y - ty0_;
      int adx = dx < 0 ? -dx : dx, ady = dy < 0 ? -dy : dy;
      if (adx < 24 && ady < 24) { longFired_ = true; pickerMode_ = true; page_ = 0; shift_ = false; return; }
    }
    // Only touches that START on the 320x240 SCREEN become tap/swipe. On the Core2 the
    // three buttons BtnA/BtnB/BtnC are a capacitive strip BELOW the screen (y >= 240) and
    // M5.Touch reports a press/release there too; without this guard, releasing BtnA/BtnC
    // (used for UP/DOWN) landed in the "small movement -> SELECT" branch and fired a spurious
    // ENTER on every nav press (user: "a chaque fois que je bouge ca enter"). Those strip
    // touches belong to BtnA/B/C, handled above, so ignore them here.
    if (t.wasReleased() && ty0_ < (int)M5.Display.height() && !longFired_) {
      int dx = t.x - tx0_, dy = t.y - ty0_;
      int adx = dx < 0 ? -dx : dx, ady = dy < 0 ? -dy : dy;
      if (adx < 24 && ady < 24 && (now - tt0_) < 500) {
        // Confirm mode: split a tap into a Yes/No answer by screen half (left=LEFT/Yes,
        // right=RIGHT/No). Otherwise a plain tap is SELECT. Lets a touch-only device answer
        // BOTH sides of a Yes/No, not just Yes (which a tap=SELECT always gave).
        pending_ = confirmMode_ ? (tx0_ < (int)M5.Display.width() / 2 ? Nav::LEFT : Nav::RIGHT)
                                : Nav::SELECT;
      }
#if defined(EVIL_P4)
      // Edge-swipe BACK (Android/iOS style): a rightward swipe that STARTS on the far-left edge =
      // BACK. The keyboard-less P4 devices otherwise have no touch BACK (only the power button). Gated on
      // the start x so a normal mid-screen left/right swipe (menu page / CCTV stream switch) is
      // untouched; the left-edge band is ~1/16 of the width (~80px landscape).
      else if (adx > ady && adx > 48 && dx > 0 && tx0_ <= (int)M5.Display.width() / 16)
        pending_ = Nav::BACK;
#endif
      else if (adx > ady && adx > 48) pending_ = (dx < 0) ? Nav::RIGHT : Nav::LEFT;  // swipe left -> next page
      else if (ady > adx && ady > 48) pending_ = (dy < 0) ? Nav::DOWN  : Nav::UP;    // swipe up -> scroll down
    }
  }

  // ---- Touch keyboard geometry + QWERTY layout (shared by draw and hit-test) -------
  // Keys fill the bottom ~3/4 of the panel; the top quarter stays for the module's own
  // prompt / typed text. 3 QWERTY letter rows + a function row; each key is weighted so
  // rows with different key counts (10 / 9 / 9 / 4) all span the 320px width.
  void kbGeom(int& barY, int& rowH) {
    int H = M5.Display.height();
    // Start the keyboard at H/3 (not H/4): modules draw their typed text around
    // lay::px(30) in a ~1.5*scale font, whose bottom (~y74 on the 240px Core2) reached
    // INTO a H/4=60 keyboard and hid the text under the keys (user: "input cache
    // derriere le clavier"). H/3 leaves the whole prompt/text band clear.
    barY = H / 3; rowH = (H - barY) / 4;
  }
  enum { ACT_NONE = 0, ACT_SHIFT = -1, ACT_PAGE = -2, ACT_SPACE = -3,
         ACT_DEL = -4, ACT_DONE = -5, ACT_CANCEL = -6,
         // Picker-only arrow keys: on the 2-button StickS3 no chord is free for LEFT/RIGHT
         // (DOWN+SEL is spent opening this picker), so the ~26 modules that use Nav::LEFT/RIGHT
         // would be unreachable. Surfacing '<'/'>' inside the picker makes L/R reachable on every
         // keyboard-less board with no extra hardware (harmless on 3-button sticks, which also
         // keep the faster UP+SEL / DW+SEL chords).
         ACT_LEFT = -7, ACT_RIGHT = -8 };
  struct VKey { int code; float w; const char* label; };   // code>0 printable char, <0 action
  // Fill row r (0..3) of the current page into o[]; returns the key count.
  int buildRow(int r, VKey* o) {
    auto pk = [&](char c) -> VKey {
      char u = (page_ == 0 && shift_ && c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
      return VKey{ (unsigned char)u, 1.0f, nullptr };
    };
    int n = 0;
    if (r == 3) {                       // function row (same on both pages)
      o[n++] = VKey{ ACT_PAGE,   1.6f, page_ ? "abc" : "123" };
      // In the one-shot key picker, give up some of the space bar to two arrow keys so LEFT/RIGHT
      // are reachable (crucial on the 2-button StickS3). The text keyboard keeps the wide space bar.
      o[n++] = VKey{ ACT_SPACE,  pickerMode_ ? 3.0f : 5.0f, "space" };
      if (pickerMode_) {
        o[n++] = VKey{ ACT_LEFT,  1.0f, "<" };
        o[n++] = VKey{ ACT_RIGHT, 1.0f, ">" };
      }
      o[n++] = VKey{ ACT_DONE,   2.0f, "OK" };
      o[n++] = VKey{ ACT_CANCEL, 1.4f, "X" };
      return n;
    }
    static const char* rows0[3] = { "qwertyuiop", "asdfghjkl", "zxcvbnm" };
    static const char* rows1[3] = { "1234567890", "@#$%&*-+=/", "_.,:;!?'" };
    const char* s = (page_ == 0 ? rows0 : rows1)[r];
    if (r == 2) o[n++] = VKey{ ACT_SHIFT, 1.6f, shift_ ? "SH*" : "SH" };   // left of the bottom letter row
    for (const char* p = s; *p; ++p) o[n++] = pk(*p);
    if (r == 2) o[n++] = VKey{ ACT_DEL, 1.6f, "DEL" };                     // right of the bottom letter row
    return n;
  }
  // Map a touch point to a printable char (>0) or an action sentinel (ACT_*).
  int keyAt(int px, int py) {
    int barY, rowH; kbGeom(barY, rowH);
    int W = M5.Display.width();
    if (py < barY || py >= barY + rowH * 4) return ACT_NONE;
    int r = (py - barY) / rowH; if (r > 3) r = 3;
    VKey ks[16]; int n = buildRow(r, ks);
    float sw = 0; for (int i = 0; i < n; i++) sw += ks[i].w;
    float ax = 0;
    for (int i = 0; i < n; i++) {
      int kx = (int)(ax / sw * W + 0.5f);
      int kw = (int)((ax + ks[i].w) / sw * W + 0.5f) - kx;
      ax += ks[i].w;
      if (px >= kx && px < kx + kw) return ks[i].code;
    }
    return ACT_NONE;
  }

  void vkbUpdate(uint32_t) {
    // BtnB hold is a physical escape hatch (closes the picker / cancels the field).
    if (M5.BtnB.wasHold()) { if (pickerMode_) pickerMode_ = false; else pending_ = Nav::BACK; return; }
    auto t = M5.Touch.getDetail();
    if (!t.wasPressed()) return;                        // one action per finger-down (snappy)
    if (t.y >= M5.Display.height()) return;             // BtnA/B/C capacitive strip, not the keyboard
    int a = keyAt(t.x, t.y);
    switch (a) {
      case ACT_NONE:   return;
      case ACT_SHIFT:  shift_ = !shift_; return;
      case ACT_PAGE:   page_ ^= 1;       return;
      case ACT_SPACE:  pendingChar_ = ' '; if (pickerMode_) pickerMode_ = false; return;
      case ACT_DEL:    if (!pickerMode_) pendingChar_ = '\b'; return;   // no delete in a one-shot pick
      case ACT_DONE:   if (pickerMode_) pickerMode_ = false; else pending_ = Nav::SELECT; return;
      case ACT_CANCEL: if (pickerMode_) pickerMode_ = false; else pending_ = Nav::BACK;   return;
      case ACT_LEFT:   pending_ = Nav::LEFT;  if (pickerMode_) pickerMode_ = false; return;
      case ACT_RIGHT:  pending_ = Nav::RIGHT; if (pickerMode_) pickerMode_ = false; return;
      default:         pendingChar_ = (char)a; if (pickerMode_) pickerMode_ = false; return;  // printable
    }
  }

#if EVIL_BTNKBD
  // ---- Button input (no touch keyboard): 3 buttons. ---------------------------------
  // Used by the sticks (raw GPIO) AND the Core Fire (M5 BtnA/B/C), which has no touchscreen.
  // NAV: UP/DOWN scroll (auto-repeat), SELECT click = SELECT, SELECT hold = BACK,
  //      UP+DOWN chord = open the one-shot key picker (reach y/n/r/s module shortcuts).
  // KEYBOARD: the same QWERTY glyph grid, but a cursor the user moves with UP/DOWN and
  //      fires with SELECT -> every character and action stays reachable with 3 buttons.
#if EVIL_STICK
  static bool rd(int pin) {   // stick: pressed = LOW (pin<0 = absent)
    if (pin < 0) return false;
    if (s_injUntil) {                                   // serial button injection active?
      if ((int32_t)(millis() - s_injUntil) < 0) {       // window still open (rollover-safe)
        if (pin == STK_UP_PIN)  return (s_injMask & 1) != 0;
        if (pin == STK_DW_PIN)  return (s_injMask & 2) != 0;
        if (pin == STK_SEL_PIN) return (s_injMask & 4) != 0;
        return false;
      }
      s_injMask = 0; s_injUntil = 0;                    // expired -> release, back to hardware
    }
    return digitalRead(pin) == LOW;
  }
  // Abstract 3-button source so navUpdateStick/vkbUpdateStick are board-agnostic.
  bool kUp()  { return rd(STK_UP_PIN); }
  bool kDw()  { return rd(STK_DW_PIN); }
  bool kSel() { return rd(STK_SEL_PIN); }
#else   // BOARD_COREFIRE: physical BtnA/B/C via M5Unified (A=UP, C=DOWN, B=SELECT/BACK)
  // Honor serial button injection (the `btn` command) the same way the stick rd() does, so the
  // Core Fire nav + L/R chords can be verified over serial with no physical press.
  static bool injOr(uint8_t bit, bool hw) {
    if (s_injUntil) {
      if ((int32_t)(millis() - s_injUntil) < 0) return (s_injMask & bit) != 0;
      s_injMask = 0; s_injUntil = 0;             // expired -> release, back to hardware
    }
    return hw;
  }
  bool kUp()  { return injOr(1, M5.BtnA.isPressed()); }
  bool kDw()  { return injOr(2, M5.BtnC.isPressed()); }
  bool kSel() { return injOr(4, M5.BtnB.isPressed()); }
#endif

  // Flatten all 4 rows of the current page into a single ordered list (for the cursor).
  int flatKeys(VKey* out, int maxn) {
    int n = 0; VKey ks[16];
    for (int r = 0; r < 4; r++) { int m = buildRow(r, ks); for (int i = 0; i < m && n < maxn; i++) out[n++] = ks[i]; }
    return n;
  }
  void activate(int code) {
    switch (code) {
      case ACT_SHIFT:  shift_ = !shift_; return;
      case ACT_PAGE:   page_ ^= 1; kbIdx_ = 0; return;
      case ACT_SPACE:  pendingChar_ = ' '; if (pickerMode_) pickerMode_ = false; return;
      case ACT_DEL:    if (!pickerMode_) pendingChar_ = '\b'; return;
      case ACT_DONE:   if (pickerMode_) pickerMode_ = false; else pending_ = Nav::SELECT; return;
      case ACT_CANCEL: if (pickerMode_) pickerMode_ = false; else pending_ = Nav::BACK; return;
      case ACT_LEFT:   pending_ = Nav::LEFT;  if (pickerMode_) pickerMode_ = false; return;
      case ACT_RIGHT:  pending_ = Nav::RIGHT; if (pickerMode_) pickerMode_ = false; return;
      default:         pendingChar_ = (char)code; if (pickerMode_) pickerMode_ = false; return;
    }
  }
  // SELECT click vs hold. Returns 1 on a short-release click, 2 when the hold threshold
  // is crossed (fires once), 0 otherwise.
  int selEvent(bool sel, uint32_t now) {
    if (sel && !selWas_) { selWas_ = true; selT_ = now; selHeld_ = false; }
    else if (sel && selWas_ && !selHeld_ && now - selT_ > 600) { selHeld_ = true; return 2; }
    else if (!sel && selWas_) { selWas_ = false; if (!selHeld_) return 1; }
    return 0;
  }
  void navUpdateStick(uint32_t now) {
    bool up = kUp(), dw = kDw(), sel = kSel();
    // ---- chords (two buttons together) ----
    // swallowSel(): latch so the SELECT release that ends a *+SEL chord doesn't also fire SELECT/BACK.
    if (up && dw) { if (!combo_) { combo_ = true; pickerMode_ = true; kbIdx_ = 0; page_ = 0; shift_ = false; } return; }
#if EVIL_STICK && (STK_UP_PIN < 0)
    // 2-button stick (StickS3: no UP): UP+DOWN impossible, so DOWN+SELECT opens the key picker.
    // No spare chord remains for LEFT/RIGHT on 2 buttons (documented HW limit of this device).
    if (dw && sel) { if (!combo_) { combo_ = true; pickerMode_ = true; kbIdx_ = 0; page_ = 0; shift_ = false; selWas_ = true; selHeld_ = true; } return; }
#else
    // 3-button devices (Core Fire, StickC-Plus 1.1/2): give the 36 modules that use Nav::LEFT/RIGHT
    // (CCTV cam switch, map pan, +/- adjust, pager...) a reachable control. UP+SELECT = LEFT,
    // DOWN+SELECT = RIGHT. selWas_/selHeld_ latched so the SELECT release doesn't double-fire.
    // The chord AUTO-REPEATS while held (same edge-then-steady cadence as the nav buttons): the
    // many +/- adjust screens (settings, rssi floor, freq span) were one step per re-chord, which
    // was unusable for a wide sweep. heldChord*_ are polled every frame so they reset on release.
    bool cl = up && sel, cr = dw && sel;
    if (cl || cr) {
      combo_ = true; selWas_ = true; selHeld_ = true;
      if      (cl && heldChordL_.poll(true, now)) pending_ = Nav::LEFT;
      else if (cr && heldChordR_.poll(true, now)) pending_ = Nav::RIGHT;
      if (cl) heldChordR_.poll(false, now); else heldChordL_.poll(false, now);
      return;
    }
    heldChordL_.poll(false, now); heldChordR_.poll(false, now);
#endif
    combo_ = false;
    if (heldA_.poll(up, now)) { pending_ = Nav::UP;   return; }
    if (heldC_.poll(dw, now)) { pending_ = Nav::DOWN; return; }
#if EVIL_STICK && (STK_UP_PIN < 0)
    // 2-button StickS3 has no UP button: a DOUBLE-CLICK of SELECT emits Nav::UP so you can go back
    // up a menu without cycling all the way round. Detection is on the SECOND PRESS edge within
    // ~450ms of the first click's release (the natural double-click gap) so a comfortable human
    // double-tap registers. The single click is deferred up to that window to tell single from
    // double; a hold still = BACK. (Pending single fires only once released with no 2nd press, so
    // a click->hold becomes BACK, not a stray SELECT.)
    const uint32_t DCWIN = 450;
    bool pressEdge = sel && !selPrev_; selPrev_ = sel;
    if (pressEdge && selPendingClick_ && (uint32_t)(now - selClickT_) < DCWIN) doubleArmed_ = true;
    int e = selEvent(sel, now);
    if (e == 2) { pending_ = Nav::BACK; selPendingClick_ = false; doubleArmed_ = false; }
    else if (e == 1) {
      if (doubleArmed_) { pending_ = Nav::UP; doubleArmed_ = false; selPendingClick_ = false; }  // 2nd click release = UP
      else { selPendingClick_ = true; selClickT_ = now; }                                         // 1st click: await a 2nd
    }
    if (selPendingClick_ && !sel && !doubleArmed_ && (uint32_t)(now - selClickT_) >= DCWIN) { pending_ = Nav::SELECT; selPendingClick_ = false; }  // no 2nd -> single SELECT
#else
    int e = selEvent(sel, now);
    if (e == 2) pending_ = Nav::BACK;          // hold
    else if (e == 1) pending_ = Nav::SELECT;   // click
#endif
  }
  void vkbUpdateStick(uint32_t now) {
    bool up = kUp(), dw = kDw(), sel = kSel();
    VKey flat[64]; int n = flatKeys(flat, 64); if (n <= 0) return;
    if (kbIdx_ >= n) kbIdx_ = n - 1;
    if (heldUp_.poll(up, now)) { kbIdx_ = (kbIdx_ - 1 + n) % n; return; }
    if (heldDw_.poll(dw, now)) { kbIdx_ = (kbIdx_ + 1) % n; return; }
    int e = selEvent(sel, now);
    if (e == 2) { if (pickerMode_) pickerMode_ = false; else pending_ = Nav::BACK; }  // hold = close field
    else if (e == 1) activate(flat[kbIdx_].code);                                      // click = fire glyph
  }
#endif

  // V1 Core2 getUserInput character sets (unchanged).
  static const char* const MODE_LABELS[5];
  static const char* const CHARSETS[4];
  static const char* const CTL_LABELS[4];
  static const char* const PICKSET;   // key-picker glyphs, ordered by how often modules read them
  static const int NUM_MODES = 5;
  static const int NUM_CTL   = 4;

  Nav  pending_ = Nav::NONE;
  char pendingChar_ = 0;
  bool textMode_ = false;
  bool confirmMode_ = false;  // Yes/No confirm: split a tap into LEFT(Yes)/RIGHT(No) by screen half
  bool pickerMode_ = false;   // one-shot key picker (long-press) for module shortcuts
  bool longFired_ = false;    // suppresses the tap-SELECT after a long-press opens the picker
  int  page_ = 0;             // touch keyboard: 0 = letters, 1 = digits/symbols
  bool shift_ = false;        // touch keyboard: uppercase letters
  int  mode_ = 0, charIdx_ = 0;   // (legacy, unused by the touch keyboard)
  int  clearLeft_ = 0;
  Held heldA_, heldC_;
#if EVIL_BTNKBD
  Held heldUp_, heldDw_;        // auto-repeat on the UP/DOWN buttons (stick GPIO or Fire BtnA/C)
  Held heldChordL_, heldChordR_;  // auto-repeat on the UP+SEL / DW+SEL chords (LEFT/RIGHT on 3-btn)
  int  kbIdx_ = 0;              // button-cycled keyboard: index of the highlighted glyph
  bool selWas_ = false, selHeld_ = false; uint32_t selT_ = 0;   // SELECT click-vs-hold
  bool selPendingClick_ = false, selPrev_ = false, doubleArmed_ = false; uint32_t selClickT_ = 0;  // StickS3 double-click -> Nav::UP
  bool combo_ = false;         // UP+DOWN chord -> open key picker
#endif
  int  tx0_ = 0, ty0_ = 0; uint32_t tt0_ = 0;
};

const char* const Core2Input::MODE_LABELS[5] = { "abc", "ABC", "123", "!@#", "CTL" };
const char* const Core2Input::CHARSETS[4] = {
  "abcdefghijklmnopqrstuvwxyz .-_",
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ .-_",
  "0123456789.:/-_@#",
  "!@#$%^&*()+={}[]|\\<>?,;'\"~`"
};
const char* const Core2Input::CTL_LABELS[4] = { "DEL", "CLEAR", "DONE", "CANCEL" };
// Covers every single-char shortcut the modules actually read via ctx.key (see the
// ctx.key=='x' sites across src/modules), most-used first so y/n/p/r/s are a few taps
// in. PWR cancels the picker, so no mode cycling is needed here.
const char* const Core2Input::PICKSET = "ynYNprsidcaefkhmotwxvbRISCFEW12 .,;/`";

static Core2Display s_display;
static Core2Input   s_input;
static Board        s_board;

static void core2DrawVkbOverlay(lgfx::LGFXBase* g) { s_input.drawOverlay(g); }
static bool core2OverlayActive() { return s_input.overlayActive(); }
#if defined(BOARD_PAPERMONO)
static void core2EpdTick(bool key) { s_display.epdTick(key); }
static void core2EpdNav(bool enterOrBack) { s_display.maybeNewScreen(enterOrBack); }
#endif

void boardBegin() {
  auto cfg = M5.config();
#if defined(BOARD_PAPERMONO)
  cfg.clear_display = false;     // skip the 4.7 s full refresh: the first frame repaints the whole panel anyway
#endif
  M5.begin(cfg);                 // M5Unified: Core2 comes up 320x240 landscape (rotation 1)
#if defined(BOARD_PAPERMONO)
  const bool epdOk = s_epd.begin();
  paperMonoFixTouch();
#endif
  // Coherent sizing: any panel that comes up PORTRAIT (StickC/S3-stick 135x240) is rotated to
  // LANDSCAPE so the 240x135 Cardputer-tuned layout fits (the user's "meme taille d'ecran").
  // Core2/CoreS3 (320x240) are already landscape (w>h) -> untouched.
  // Sticks are physically held with the USB/buttons such that the DEFAULT landscape (rot 1) comes
  // out UPSIDE-DOWN (user: "l'ecran des sticks doit etre rotate de 180 degre"), so the stick family
  // takes rotation 3 (= rot 1 + 180). Other portrait panels keep rotation 1.
  if (M5.Display.width() < M5.Display.height()) {
#if EVIL_STICK
    M5.Display.setRotation(3);
    if (M5.Display.width() < M5.Display.height()) M5.Display.setRotation(1);
#else
    M5.Display.setRotation(1);
    if (M5.Display.width() < M5.Display.height()) M5.Display.setRotation(3);
#endif
  }
#if defined(BOARD_TAB5) && !defined(BOARD_COREP4X)
  // Tab5 (ESP32-P4, 1280x720 MIPI-DSI) comes up landscape so the portrait block above is
  // skipped, but the panel's native "up" is opposite to how the slate is physically held
  // (USB-C / power edge) -> the user sees the UI upside-down. Flip 180.
  // CoreP4X (480x480 square) starts at rotation 0 and needs no flip.
  M5.Display.setRotation((M5.Display.getRotation() + 2) & 3);
#endif
  M5.Display.setTextFont(1);
#if defined(BOARD_PAPERMONO)
  s_display.beginPermanent();   // everything is drawn in one PSRAM canvas, sent to the panel by s_epd
#endif
#if defined(EVIL_P4)
  Serial.setRxBufferSize(16384);   // large RX ring so the ACK-paced C6 OTA stream (c6flashstream) never drops bytes
#endif
  Serial.begin(115200);
#if defined(ARDUINO_USB_MODE) && ARDUINO_USB_MODE && defined(ARDUINO_USB_CDC_ON_BOOT) && ARDUINO_USB_CDC_ON_BOOT
  Serial.setTxTimeoutMs(1);
#endif

  s_board.id      = "core2";
  // Core2 (per DEVICE-MATRIX): WiFi+BLE, SD, IMU (MPU6886), capacitive touch,
  // Grove/HAT bus, speaker, PSRAM. NO keyboard, NO native USB-OTG gadget, NO IR,
  // NO addressable RGB LED.
  s_board.caps    = CAP_WIFI | CAP_BLE | CAP_SD | CAP_IMU | CAP_TOUCH |
                    CAP_HAT_BUS | CAP_LORA | CAP_SPEAKER | CAP_PSRAM;   // CAP_LORA: can take the HAT LoRa-1262 cap
#if defined(BOARD_CORES3)
  // CoreS3 is an ESP32-S3 with native USB-OTG (unlike the classic-ESP32 Core2 this file also
  // serves). The USB gadget modules (Jiggler/BadUSB/SD-USB/MITM Proxy) are compiled in on S3
  // (SOC_USB_OTG_SUPPORTED) but were hidden only because this shared mask, inherited from the
  // classic Core2, lacked CAP_USB_HOST. Advertise it so they reach the menu. (Lockpicker keeps
  // its own TinyUSB-NCM gate.) The USB-OTG gadget shares the USB-C data pins with the
  // USB-Serial-JTAG console, so activating a gadget drops the CDC serial - expected for a gadget.
  s_board.caps |= CAP_USB_HOST;
#endif
  s_board.display = &s_display;
  s_board.input   = &s_input;
  s_board.pins.sd_cs   = 4;    // Core2 TF card (shared VSPI with the panel)
  s_board.pins.sd_sck  = 18;
  s_board.pins.sd_miso = 38;
  s_board.pins.sd_mosi = 23;
  s_board.pins.ir_tx   = -1;   // no onboard IR
  s_board.pins.led     = -1;   // no addressable LED
  s_board.pins.hat_a   = 13;   // Core2 Grove/HAT UART RX (V1 GPS pins 13/14)
  s_board.pins.hat_b   = 14;   // Core2 Grove/HAT UART TX
  // GNSS UART pins per device, Port A (the red Grove port where the M5 GPS unit plugs in). Pins are
  // board-declared -> gps_core uses them directly (was falling back to GPIO1 everywhere). From the
  // M5Stack docs pin maps (needs HW validation). hat_a/hat_b above remain the HAT/C5 bus (GPS and HAT
  // can sit on different Grove ports). gps_alt_* = the board's Port C (blue, UART) where it exists:
  // M5 ships the GPS unit for Port C, so GPS Diagnostics probes it too. StickS3 overrides below.
  #if defined(BOARD_CORES3)
  s_board.pins.gps_rx = 2;  s_board.pins.gps_tx = 1;    // CoreS3 Port A (docs: G2=PORT.A SDA, G1=SCL)
  s_board.pins.gps_alt_rx = 18; s_board.pins.gps_alt_tx = 17;   // CoreS3 Port C UART (docs: G18=PC_RX, G17=PC_TX)
  #elif defined(BOARD_COREFIRE)
  s_board.pins.gps_rx = 21; s_board.pins.gps_tx = 22;   // Fire Port A (docs: G21/G22; Port C 16/17 is PSRAM, no alt)
  #else
  s_board.pins.gps_rx = 32; s_board.pins.gps_tx = 33;   // Core2 + StickC-Plus/Plus2 Port A (docs: G32/G33)
  s_board.pins.gps_alt_rx = 13; s_board.pins.gps_alt_tx = 14;   // Core2 Port C UART (docs: G13/G14); harmless on StickC (no Port C)
  #endif
#if defined(BOARD_TAB5)
  s_board.id = "tab5";
  // Tab5 GNSS UART. Port A (the red HY2.0 Grove) carries G53/G54 (external I2C bus). The generic
  // #else above set the wrong Core2 pins (32/33), so GPS never saw Port A. gps_alt = the M5-Bus
  // Port C direct UART (G7=PC_RX, G6=PC_TX). GPS Diag's sweep + "Set GPS Port" probe/offer both.
  s_board.pins.gps_rx = 54; s_board.pins.gps_tx = 53;          // Port A (HY2.0 Grove): RX=G54 (<- GPS TX), device-verified NMEA fix @115200
  s_board.pins.gps_alt_rx = 7; s_board.pins.gps_alt_tx = 6;    // Port C (M5-Bus) direct UART
  // Tab5 microSD runs in SPI mode over the SDIO pins (proven on V1): SCK=G43, MISO=G39,
  // MOSI=G44, CS=G42. The shared SPI storage path mounts it with these.
  s_board.pins.sd_sck  = 43;
  s_board.pins.sd_miso = 39;
  s_board.pins.sd_mosi = 44;
  s_board.pins.sd_cs   = 42;
#endif
#if defined(BOARD_COREP4X)
  s_board.id = "corep4x";
  s_board.caps |= CAP_USB_HOST;
  // CAP_IR disabled: the bit-bang IR uses GPIO register direct writes (GPIO_OUT1_W1TS_REG)
  // that don't map correctly on ESP32-P4, causing a hang. Needs P4-native RMT driver.
  s_board.pins.gps_rx = 18; s_board.pins.gps_tx = 16;
  s_board.pins.gps_alt_rx = -1; s_board.pins.gps_alt_tx = -1;
  // M5IOE1 GPIO12 = L3B_EN: powers Ethernet PHY, IR, and microSD.
  // M5.begin() does NOT enable this rail; we must do it before SD.begin().
  {
    auto& ioe = M5.getIOExpander(0);
    constexpr uint8_t L3B_EN = 11;
    ioe.setHighImpedance(L3B_EN, false);
    ioe.setDirection(L3B_EN, true);
    ioe.digitalWrite(L3B_EN, true);
    delay(50);
  }
  s_board.pins.sd_cs = 50; s_board.pins.sd_sck = 10;
  s_board.pins.sd_miso = 8; s_board.pins.sd_mosi = 7;
  s_board.pins.ir_tx = 49;
  s_board.pins.hat_a = 37; s_board.pins.hat_b = 38;
  // Ethernet IP101GRI: disabled for now (RMII data pins conflict with other peripherals;
  // the library defaults TX_EN=G49 = IR TX, and the CoreP4X RMII pin map isn't published).
  // TODO: find the correct RMII data pin map and define ETH_RMII_* before ETH.h.
#endif
#if defined(BOARD_PAPERMONO)
  s_board.id = "papermono";
  // PaperMono: 3.97" e-paper 480x800 (SSD1677), LoRa SX1262 + NFC ST25R3916 onboard, no HAT or Grove.
  // The HAT modules drive the Cardputer HAT pins (G14/39/40, G3..G6). Here those are the e-paper data line,
  // the SX1262 bus, a button and the touch/NFC/LoRa interrupts, so keep these modules off.
  s_board.caps &= ~(uint32_t)CAP_HAT_BUS;
  s_board.caps |= CAP_LORA;
  s_board.caps |= CAP_USB_HOST;
  // microSD power = M5IOE1 pin 14 (factory firmware: high, then 300 ms). Card detect = pin 1, low when
  // a card is in. The library counts these pins from 0.
  {
    auto& ioe = M5.getIOExpander(0);
    constexpr uint8_t SD_PWR = 13, SD_DET = 0;
    ioe.setHighImpedance(SD_PWR, false);
    ioe.setDirection(SD_PWR, true);
    // Off first: the expander keeps the card powered across a reset, and a card left in SPI mode or in the
    // middle of a transfer only comes back with a power cycle. Lines low, or they keep feeding it.
    for (int pin : { 13, 12, 11, 10, 9, 8 }) { pinMode(pin, OUTPUT); digitalWrite(pin, LOW); }
    ioe.digitalWrite(SD_PWR, false);
    delay(100);
    for (int pin : { 13, 12, 11, 10, 9, 8 }) pinMode(pin, INPUT);
    ioe.digitalWrite(SD_PWR, true);
    ioe.setDirection(SD_DET, false);
    ioe.setPullMode(SD_DET, m5::IOExpander_Base::gpio_pull_t::pull_up);
    delay(300);
    Serial.printf("[EPD] init %s\n", epdOk ? "ok" : "FAILED");
    Serial.printf("[SD] slot: %s\n", ioe.digitalRead(SD_DET) ? "empty" : "card inserted");
  }
  // The card sits on the native SD slot (storage.cpp), so the SPI bus is free for the radio.
  s_board.pins.sd_cs = s_board.pins.sd_sck = s_board.pins.sd_miso = s_board.pins.sd_mosi = -1;
  s_board.pins.ir_tx = -1;
  s_board.pins.led   = -1;
  // LoRa SX1262 (NSS=G41, BUSY=G21, IRQ=G5 set in build.sh). Same power up as the factory firmware:
  // supply on M5PM1 G2, antenna switch on M5IOE1 pin 2, reset on M5IOE1 pin 10.
  {
    auto& pm = M5.Power.M5pm1;
    pm.setGPIOFunction(m5::M5PM1_Class::gpio2, m5::M5PM1_Class::gpio);
    pm.setGPIODrive(m5::M5PM1_Class::gpio2, m5::M5PM1_Class::push_pull);
    pm.setGPIOMode(m5::M5PM1_Class::gpio2, m5::M5PM1_Class::output);
    pm.setGPIOOutput(m5::M5PM1_Class::gpio2, true);
    auto& ioe = M5.getIOExpander(0);
    constexpr uint8_t ANT_SW = 1, LORA_RST = 9;
    for (uint8_t pin : { ANT_SW, LORA_RST }) { ioe.setHighImpedance(pin, false); ioe.setDirection(pin, true); }
    ioe.digitalWrite(ANT_SW, true);
    ioe.digitalWrite(LORA_RST, false); delay(100);
    ioe.digitalWrite(LORA_RST, true);  delay(20);
    SPI.begin(39, 40, 38, -1);
  }
  // NFC ST25R3916: I2C 0x50 (shared bus G47/G48), IRQ=G6.
  // No external UART port, and G2 is button A: a UART TX there would fight the button.
  s_board.pins.gps_rx = -1; s_board.pins.gps_tx = -1;
  s_board.pins.gps_alt_rx = -1; s_board.pins.gps_alt_tx = -1;
  s_board.pins.hat_a = -1; s_board.pins.hat_b = -1;
#endif
#if EVIL_STICK
  s_board.id = "stick";
  if (STK_UP_PIN >= 0) pinMode(STK_UP_PIN, INPUT);        // UP absent (-1) on 2-button sticks
  pinMode(STK_DW_PIN, INPUT); pinMode(STK_SEL_PIN, INPUT);// buttons: ext pull-ups, active LOW
  #if defined(BOARD_STICKS3)
  // StickS3: NO SD slot (user-confirmed), but it DOES have PSRAM. No SD pins -> evilFS() uses the
  // internal-flash LittleFS. S3 has IRAM for BLE. No touch -> button keyboard. CAP_PSRAM is set by
  // the runtime probe below (only if PSRAM actually initialized).
  // CAP_USB_HOST: the StickS3 is an ESP32-S3 whose USB-C is wired to the native USB-OTG (it
  // enumerates as an Espressif USB-JTAG unit, not a UART bridge), so BadUSB/Jiggler/Lockpicker/
  // MITM-Proxy work here exactly like on the Cardputer/CoreS3. (Classic-ESP32 sticks have no native
  // USB -> they correctly stay without it.)
  s_board.caps = CAP_WIFI | CAP_BLE | CAP_IMU | CAP_SPEAKER | CAP_USB_HOST | CAP_IR | CAP_HAT_BUS | CAP_LORA;
#if defined(EVIL_SD_CS) && defined(EVIL_SD_SCK) && defined(EVIL_SD_MISO) && defined(EVIL_SD_MOSI)
  // Optional HAT microSD (e.g. PINGEQUA RF Pack on shared SPI SCK5/MISO4/MOSI6, CS7).
  // CAP_SD stays cleared so a bare StickS3 skips the 4s SD-missing screen and falls back
  // to LittleFS via the non-blocking CMD0 soft-probe in Storage::begin().
  s_board.pins.sd_cs   = EVIL_SD_CS;
  s_board.pins.sd_sck  = EVIL_SD_SCK;
  s_board.pins.sd_miso = EVIL_SD_MISO;
  s_board.pins.sd_mosi = EVIL_SD_MOSI;
#else
  s_board.pins.sd_cs = s_board.pins.sd_sck = s_board.pins.sd_miso = s_board.pins.sd_mosi = -1;
#endif
  s_board.pins.gps_rx = 9; s_board.pins.gps_tx = 10;   // StickS3 Grove G9/G10 (TX=G10, user wiring)
  s_board.pins.ir_tx  = 46;                            // StickS3 onboard IR TX (G46; RX=G42)
  s_board.pins.hat_a  = 9; s_board.pins.hat_b = 10;    // UART shell / C5 on the Grove (shares GPS port)
  #else
  // StickC-Plus / Plus2 / original StickC: NO SD slot. The Core2 SD pins (18/38/23) would hang the
  // PICO's internal flash/PSRAM bus -> INT_WDT bootloop, so disable SD; LittleFS on internal flash
  // holds /evil.
  #if defined(BOARD_STICKC)
  // Original M5StickC (2020): NO buzzer -> no CAP_SPEAKER (the Plus family has one).
  s_board.caps = CAP_WIFI | CAP_IMU | CAP_IR | CAP_HAT_BUS | CAP_LORA;
  #else
  s_board.caps = CAP_WIFI | CAP_IMU | CAP_SPEAKER | CAP_IR | CAP_HAT_BUS | CAP_LORA;   // + IR + Grove UART (shell/C5)
  #endif
  s_board.pins.hat_a = 32; s_board.pins.hat_b = 33;    // UART shell / C5 on the Grove (shares GPS port)
  #if defined(BOARD_STICKC_PLUS2)
  s_board.caps |= CAP_BLE;   // BLE re-enabled via the BLE-only core patch (see tools/build.sh core2 note).
                             // StickC-Plus 1.1 and the original StickC stay BLE-off (EVIL_LITE 4MB builds).
  s_board.pins.ir_tx = 19;   // StickC-Plus2 IR TX (G19, shared with the red LED)
  #else
  s_board.pins.ir_tx = 9;    // StickC-Plus 1.1 / original StickC IR TX (G9, active-low driver)
  s_board.pins.ir_active_low = 1;   // G9 drives the IR LED active-low (M5 docs confirm for both)
  #endif
  s_board.pins.sd_cs = s_board.pins.sd_sck = s_board.pins.sd_miso = s_board.pins.sd_mosi = -1;
  #endif
#endif
  // Authoritative PSRAM capability: trust what actually initialized, not a per-board guess. A board
  // whose PSRAM failed to come up (e.g. wrong SPI line mode) must NOT advertise CAP_PSRAM, and any
  // board with working PSRAM gets it. Big buffers (the off-screen canvas) then use it (see newBuffer).
  if (ESP.getPsramSize() > 0) s_board.caps |= CAP_PSRAM;
  else                        s_board.caps &= ~(uint32_t)CAP_PSRAM;
  Serial.printf("[PSRAM] %s (%u KB)\n", (s_board.caps & CAP_PSRAM) ? "available" : "none",
                (unsigned)(ESP.getPsramSize() / 1024));
}

// Core2 has no Cardputer-ADV style HAT pin switching; GPS uses the Grove pins set
// above directly (gps_pins_mode 0 = board().pins.hat_a as RX).
int boardGpsDefaultMode() { return 0; }

// DIAGNOSTIC: drive the raw-GPIO read path with a synthetic button chord (see board.h). Real only
// on the stick family (EVIL_STICK); a no-op where there are no physical stick buttons.
void boardStickInject(uint8_t mask, uint32_t ms) {
#if EVIL_BTNKBD
  s_injMask  = mask;
  s_injUntil = millis() + (ms ? ms : 150);
  if (!s_injUntil) s_injUntil = 1;   // 0 means "inactive", so never leave it at 0 while armed
#else
  (void)mask; (void)ms;
#endif
}

Board& board() { return s_board; }

int boardBattery() {
  int b = M5.Power.getBatteryLevel();
  if (b < 0) return -1;
  if (b > 100) b = 100;
  return b;
}

void boardSetBrightness(int pct) { if (pct < 0) pct = 0; if (pct > 100) pct = 100; M5.Display.setBrightness(pct * 255 / 100); }   // clamp 0..100 (board_generic does too): pct>100 would overflow the uint8_t and wrap DIMMER

#if defined(BOARD_TAB5)
// Screen rotation 0-3 = absolute M5GFX rotation. Default 3 = the slate held landscape with the
// USB-C/power edge as set at boot (the 180 flip in boardBegin). 0/2 = portrait.
void boardSetRotation(int rot) {
  rot &= 3;
  if (rot == M5.Display.getRotation()) return;
  s_display.reorient(rot);
  Serial.printf("[ROT] rotation=%d (%dx%d)\n", rot, M5.Display.width(), M5.Display.height());
}

// IMU auto-rotate (BMI270 via M5Unified). Called from the menu loop only. Picks the rotation from
// the dominant in-plane gravity axis, needs 2 agreeing samples (debounce), ignores a flat slate.
// Returns true when the rotation changed (caller redraws). Not persisted: Settings keeps the base.
bool boardAutoRotatePoll() {
  static uint32_t last = 0; static int cand = -1, cnt = 0;
  if (millis() - last < 400) return false;
  last = millis();
  float ax = 0, ay = 0, az = 0;
  M5.Imu.update();
  if (!M5.Imu.getAccel(&ax, &ay, &az)) return false;
  const float th = 0.55f;
  int r = -1;
  if (fabsf(ax) > fabsf(ay) && fabsf(ax) > th) r = (ax > 0) ? EVIL_ROT_XPOS : EVIL_ROT_XNEG;
  else if (fabsf(ay) > th)                     r = (ay > 0) ? EVIL_ROT_YPOS : EVIL_ROT_YNEG;
  if (r < 0 || r == M5.Display.getRotation()) { cand = -1; cnt = 0; return false; }
  if (r == cand) ++cnt; else { cand = r; cnt = 1; }
  if (cnt < 2) return false;
  cand = -1; cnt = 0;
  boardSetRotation(r);
  return true;
}
void boardImuDump() {
  float ax = 0, ay = 0, az = 0;
  M5.Imu.update();
  bool ok = M5.Imu.getAccel(&ax, &ay, &az);
  Serial.printf("[IMU] ok=%d ax=%.2f ay=%.2f az=%.2f rot=%d %dx%d\n", ok, ax, ay, az,
                M5.Display.getRotation(), M5.Display.width(), M5.Display.height());
}
#endif

// Serial 'gfxbench': same render-pipeline probe the Cardputer board exposes.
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
#if defined(BOARD_PAPERMONO)
void boardDisplaySleep() {}   // the picture holds without power and the panel supply is already off
void boardDisplayWake()  {}
#else
void boardDisplaySleep() { M5.Display.sleep(); }
void boardDisplayWake()  { M5.Display.wakeup(); }
#endif

bool boardBootImage(const char* sdPath) {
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
#if defined(BOARD_PAPERMONO)
  lgfx::LGFXBase& out = *s_display.target();   // the panel only takes frames from s_epd
#else
  auto& out = M5.Display;
#endif
  if (got == sz) {
    int iw = 0, ih = 0;
    if (jpgDims(buf, sz, iw, ih)) {   // scale a fixed-size startup image to CONTAIN-fit + centre
      float sa = (float)M5.Display.width() / iw, sb = (float)M5.Display.height() / ih;
      float sc = sa < sb ? sa : sb;
      int dw = (int)(iw * sc + 0.5f), dh = (int)(ih * sc + 0.5f);
      int x = (M5.Display.width() - dw) / 2, y = (M5.Display.height() - dh) / 2;
      if (x > 0 || y > 0) out.fillScreen(0);
      ok = out.drawJpg(buf, sz, x, y, 0, 0, 0, 0, sc, sc);
    } else {
      ok = out.drawJpg(buf, sz, 0, 0, M5.Display.width(), M5.Display.height());
    }
  }
#if defined(BOARD_PAPERMONO)
  s_display.flush();
#endif
  free(buf);
  return ok;
}

void boardPlayMp3(const char* path) { mp3PlayFile(path); }

void boardBootSound() { mp3PlayFile("/evil/audio/sample.mp3"); }

void boardSetVolume(int vol0to255) {
  if (vol0to255 < 0) vol0to255 = 0; if (vol0to255 > 255) vol0to255 = 255;
  M5.Speaker.setVolume((uint8_t)vol0to255);
}

void boardBeep(uint16_t freqHz, uint16_t ms) {
  if (freqHz) M5.Speaker.tone(freqHz, ms);   // Core2 has an I2S speaker (CAP_SPEAKER)
}

// Core2 has NO addressable RGB LED (the Cardputer's WS2812 is absent). Every LED
// call is an inert no-op so modules can call them unconditionally.
void boardLed(uint8_t, uint8_t, uint8_t) {}
void boardLedOff() {}
void boardLedBlink(uint8_t, uint8_t, uint8_t, uint16_t) {}
void boardLedPoll() {}

static void panelRead(int x, int y, int w, int h, uint16_t* buf) {
#if defined(BOARD_PAPERMONO)
  s_epd.read(x, y, w, h, buf);
#else
  M5.Display.readRect(x, y, w, h, buf);
#endif
}

void boardScreenshotDump() {
  int w = M5.Display.width(), h = M5.Display.height();
  static const char HEXD[] = "0123456789abcdef";
  uint16_t* line = (uint16_t*)malloc((size_t)w * 2);
  char*     out  = (char*)malloc((size_t)w * 4 + 2);
  if (!line || !out) { if (line) free(line); if (out) free(out); Serial.println("SHOT_ERR nomem"); return; }
  Serial.printf("SHOT_BEGIN %d %d\n", w, h);
  for (int y = 0; y < h; ++y) {
    panelRead(0, y, w, 1, line);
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
#if defined(BOARD_PAPERMONO)
  Serial.printf("[EPD] partial=%lu full=%lu since_full=%d busy=%d\n", (unsigned long)s_epd.fasts,
                (unsigned long)s_epd.fulls, s_epd.partials(), s_epd.busy());
#endif
  if (reset) { s_directClears = s_bufClears = s_flushes = s_flushNoClear = s_bandFrames = s_bandOverflow = 0;
               s_recMax = s_bandUsMax = s_bandUsSum = 0; }
}
bool boardReadRect(int x, int y, int w, int h, uint16_t* buf) {
  if (!buf) return false;
  panelRead(x, y, w, h, buf);
  return true;
}
#if defined(BOARD_PAPERMONO)
bool boardSdInserted() { return !M5.getIOExpander(0).digitalRead(0); }
void boardNfcPower(bool on) {   // M5IOE1 pin 4 (counted from 0 here)
  auto& ioe = M5.getIOExpander(0);
  ioe.setHighImpedance(3, false);
  ioe.setDirection(3, true);
  ioe.digitalWrite(3, on);
}
bool boardI2cWrite(uint8_t addr, const uint8_t* head, size_t hn, const uint8_t* data, size_t n) {
  auto& bus = M5.In_I2C;
  const bool ok = bus.start(addr, false, 400000) && bus.write(head, hn) && (!n || bus.write(data, n));
  return bus.stop() && ok;
}
bool boardI2cRead(uint8_t addr, const uint8_t* head, size_t hn, uint8_t* out, size_t n) {
  auto& bus = M5.In_I2C;
  const bool ok = bus.start(addr, false, 400000) && bus.write(head, hn) &&
                  bus.restart(addr, true, 400000) && bus.read(out, n, true);
  return bus.stop() && ok;
}
#endif
int boardWidth()  { return M5.Display.width(); }
int boardHeight() { return M5.Display.height(); }

}  // namespace evil
