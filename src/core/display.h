#pragma once
// Device-agnostic drawing surface. A thin facade over the board's GFX backend
// (M5GFX/LovyanGFX on most boards, TFT_eSPI on CYD). Modules draw through this,
// never through M5.Display directly, so the same module renders on any screen.
// The subset mirrors what the AWOK m5_shim already proved sufficient.
#include <cstdint>
#include <cstddef>   // size_t (drawJpg buffer length)

namespace evil {

using Color = uint16_t;  // RGB565, same as M5GFX/LovyanGFX

namespace color {
constexpr Color Black    = 0x0000;
constexpr Color White    = 0xFFFF;
constexpr Color Green    = 0x07E0;
constexpr Color Red      = 0xF800;
constexpr Color Blue     = 0x001F;
constexpr Color Yellow   = 0xFFE0;
constexpr Color Cyan     = 0x07FF;
constexpr Color Magenta  = 0xF81F;
constexpr Color Gray     = 0x8410;
constexpr Color DarkGray = 0x7BEF;   // TFT_DARKGREY (was 0x4208: far too dark, hint text unreadable)
constexpr Color Purple   = 0x780F;   // TFT_PURPLE
constexpr Color Navy     = 0x000F;   // TFT_NAVY
constexpr Color Orange   = 0xFDA0;   // TFT_ORANGE (was 0xFD20: hue off vs V1)
constexpr Color DarkGreen = 0x03E0;  // TFT_DARKGREEN (V1 de-emphasised green, e.g. subghz 'Yek')
}  // namespace color

class Display {
 public:
  virtual ~Display() = default;

  // Geometry (post-rotation, logical pixels).
  virtual int16_t width() const = 0;
  virtual int16_t height() const = 0;

  // Primitives.
  virtual void clear(Color c = color::Black) = 0;
  virtual void fillRect(int x, int y, int w, int h, Color c) = 0;
  virtual void drawRect(int x, int y, int w, int h, Color c) = 0;
  // Full primitive set so modules reproduce the V1 screens pixel-for-pixel.
  virtual void drawLine(int x0, int y0, int x1, int y1, Color c) = 0;
  virtual void drawPixel(int x, int y, Color c) = 0;
  virtual void drawFastHLine(int x, int y, int w, Color c) = 0;
  virtual void drawFastVLine(int x, int y, int h, Color c) = 0;
  virtual void drawRoundRect(int x, int y, int w, int h, int r, Color c) = 0;
  virtual void fillRoundRect(int x, int y, int w, int h, int r, Color c) = 0;
  virtual void drawCircle(int x, int y, int r, Color c) = 0;
  virtual void fillCircle(int x, int y, int r, Color c) = 0;
  virtual void drawTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) = 0;
  virtual void fillTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) = 0;

  // Text. size is a scale factor (1.0 = base font). Top-left anchored text().
  virtual void setText(Color fg, Color bg, float size) = 0;
  virtual void text(int x, int y, const char* s) = 0;
  virtual int  textWidth(const char* s) = 0;
  virtual int  fontHeight() = 0;

  // Hardware/area scroll (V1 M5.Display.scroll): shift the current content by
  // (dx,dy) px, exposing background at the edge. Default no-op on backends that
  // cannot scroll (callers then page-wipe). Used by append-log panels (SkyJack...).
  virtual void scroll(int dx, int dy) { (void)dx; (void)dy; }

  // Decode a JPEG (in-RAM buffer, or an SD file) to the framebuffer at (x,y),
  // optionally scaled into w x h (0 = native). V1 drawJpg/drawJpgFile. Default
  // false on backends without a JPEG decoder (callers then skip the image layer:
  // CCTV MJPEG viewer, wardriving satellite tiles). Returns true if drawn.
  virtual bool drawJpg(const uint8_t* data, size_t len, int x, int y, int w = 0, int h = 0) {
    (void)data; (void)len; (void)x; (void)y; (void)w; (void)h; return false;
  }
  // Decode a JPEG at (x,y) SCALED by `scale` (1.0 = native). drawJpg's w/h are only a clip box
  // in LovyanGFX (scale stays 1.0), which cropped scaled-down MJPEG frames instead of fitting them.
  // scaleY 0 = same as scale (aspect kept); a different scaleY stretches.
  virtual bool drawJpgScaled(const uint8_t* data, size_t len, int x, int y, float scale, float scaleY = 0.0f) {
    (void)data; (void)len; (void)x; (void)y; (void)scale; (void)scaleY; return false;
  }
  // Decode a JPEG scaled by (sx, sy), shifted by (offX, offY) source-scaled pixels and clipped
  // to the w x h box at (x, y): a zoomed crop (CCTV 'z' zoom on the frame centre).
  virtual bool drawJpgRegion(const uint8_t* data, size_t len, int x, int y, int w, int h,
                             int offX, int offY, float sx, float sy) {
    (void)data; (void)len; (void)x; (void)y; (void)w; (void)h; (void)offX; (void)offY; (void)sx; (void)sy; return false;
  }
  virtual bool drawJpgFile(const char* sdPath, int x, int y, int w = 0, int h = 0) {
    (void)sdPath; (void)x; (void)y; (void)w; (void)h; return false;
  }
  // Hardware-accelerated JPEG scale-blit (ESP32-P4 PPA on the Tab5): decode + scale the JPEG
  // straight into the live framebuffer region (dx,dy,dw,dh). Default returns false so callers
  // fall back to the software drawJpgScaled on every other backend.
  virtual bool drawJpgHwScaled(const uint8_t* data, size_t len, int jw, int jh,
                               int dx, int dy, int dw, int dh) {
    (void)data; (void)len; (void)jw; (void)jh; (void)dx; (void)dy; (void)dw; (void)dh; return false;
  }
  // Hardware clip window: fence all subsequent drawing to the w x h box at (x,y) until
  // clearClip(). Used by the wardriving map (#20) to keep satellite tiles and the track
  // from painting over the HUD bars, so the bars no longer need a per-frame repaint (the
  // direct-draw repaint was the residual OSD flicker). Default no-op on backends without it.
  virtual void setClip(int x, int y, int w, int h) { (void)x; (void)y; (void)w; (void)h; }
  virtual void clearClip() {}

  // Present the frame. No-op for direct backends, meaningful for buffered ones.
  virtual void flush() {}
  // Called by the kernel after every module tick: commits a frame that was drawn but not
  // flushed (banded recording or a dirty full canvas). No-op in direct mode.
  virtual void present() {}
  // Same as flush(), for a frame that the next one may replace (menu moves). A slow e-paper panel can
  // then skip it and keep reading the keys. Everywhere else it is a plain flush().
  virtual void flushLazy() { flush(); }
  // What comes next is another screen: submenu opened or closed, module started or stopped. An e-paper
  // panel does its full cleaning refresh there, so that it never flashes in the middle of something.
  virtual void newScreen() {}
  // A key was just read. `on` = SELECT or BACK: the next frame may be another screen of the same module (an inner
  // submenu). The e-paper backend then treats it as newScreen(), if the picture really changes. Other keys cancel.
  virtual void maybeNewScreen(bool on) { (void)on; }

  // Optional off-screen double-buffering for flicker-free animation (the V1
  // M5Canvas pattern). beginBuffer() redirects every draw call into an
  // off-screen canvas; flush() blits that canvas to the screen in one shot;
  // endBuffer() releases it. If the canvas cannot be allocated (low heap on a
  // no-PSRAM board), the backend silently stays in direct mode: all draw calls
  // still render correctly, flush() just becomes a no-op. Returns true only
  // when a buffer is actually active. depthBpp 16 = RGB565 (colors pass through,
  // ~64KB for 240x135), 8 = palette (~32KB). An animated module calls
  // beginBuffer() in enter(), flush() once per frame, endBuffer() in exit();
  // a module that never calls it keeps today's direct behaviour unchanged.
  virtual bool beginBuffer(int depthBpp = 16) { (void)depthBpp; return false; }
  virtual void endBuffer() {}
  // True while an off-screen canvas (full or banded) is held. The radio arbiter uses it to
  // drop the canvas around BLE controller init, which needs a large contiguous block.
  virtual bool isBuffered() const { return false; }
  // Menu mode: release the off-screen canvas after every flush (re-created on the next clear()).
  virtual void setTransientBuffer(bool on) { (void)on; }
  // Enable/disable transparent auto-buffering: when on, clear() lazily creates the
  // off-screen canvas so a clear()+redraw()+flush() frame is flicker-free with no
  // per-module change. The Kernel turns it on for the menu and heap-light screens.
  virtual void setAutoBuffer(bool on) { (void)on; }
  // Full-screen live-video mode (MJPEG/CCTV). On boards with a PERMANENT off-screen canvas
  // (Tab5: a 1280x720 921KB PSRAM canvas), drawing each frame into the canvas and pushing the
  // whole thing per frame is the bottleneck (160x120 @ ~0.4 fps). beginVideo() drops the canvas
  // so frames decode straight to the panel (like the direct-draw boards: Cardputer ~25 fps), and
  // endVideo() restores it on exit. No-op where the display already draws direct (default).
  virtual void beginVideo() {}
  virtual void endVideo() {}
};

}  // namespace evil
