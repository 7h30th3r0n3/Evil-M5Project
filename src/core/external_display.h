#pragma once
// External ILI9488 (480x320, 3-wire SPI, write-only) on the Cardputer-Adv EXT 2.54-14P header.
// Pinout per AndyAiCardputer/cardputer-adv-tests (EXTERNAL_DISPLAY_ILI9488_GUIDE.md):
//   VCC 3.3V | GND | CS -> G5 (EXT13) | RST -> G3 (EXT1) | DC -> G6 (EXT5)
//   MOSI -> G14 (EXT9) | SCK -> G40 (EXT7) | MISO not used
// Notes:
//  - SCK/MOSI are the same pins as the SD card bus, so bus_shared is true.
//  - G5 is also the GNSS/LoRa HAT rail enable in boardBegin(); do not drive it as an output
//    when this display is enabled (LovyanGFX owns G5 as chip-select).
//  - Call begin() once after M5Cardputer.begin(); construction does no hardware access.
#include <M5Cardputer.h>
#include <SD.h>
#include "display.h"

namespace evil {

class LGFX_ILI9488 : public lgfx::LGFX_Device {
  lgfx::Panel_ILI9488 panel_;
  lgfx::Bus_SPI       bus_;
 public:
  LGFX_ILI9488() {
    {
      auto b = bus_.config();
      b.spi_host    = SPI3_HOST;
      b.spi_mode    = 0;
      b.freq_write  = 20000000;
      b.freq_read   = 16000000;
      b.spi_3wire   = true;
      b.use_lock    = true;
      b.dma_channel = SPI_DMA_CH_AUTO;
      b.pin_sclk    = 40;
      b.pin_mosi    = 14;
      b.pin_miso    = -1;
      b.pin_dc      = 6;
      bus_.config(b);
      panel_.setBus(&bus_);
    }
    {
      auto p = panel_.config();
      p.pin_cs        = 5;
      p.pin_rst       = 3;
      p.pin_busy      = -1;
      p.panel_width   = 320;
      p.panel_height  = 480;
      p.memory_width  = 320;
      p.memory_height = 480;
      p.offset_x      = 0;
      p.offset_y      = 0;
      p.readable      = false;
      p.invert        = false;
      p.rgb_order     = false;
      p.dlen_16bit    = false;
      p.bus_shared    = true;
      panel_.config(p);
    }
    setPanel(&panel_);
  }
};

#ifndef EVIL_EXT_ROTATION
#define EVIL_EXT_ROTATION 1   // 1 = landscape 480x320 (3 = landscape flipped)
#endif

// Direct-draw Display over the ILI9488. No framebuffer: 480x320 does not fit the PSRAM-less S3 heap.
class ExternalDisplay : public Display {
 public:
  bool begin() {
    if (ok_) return true;
    ok_ = gfx_.init();
    if (!ok_) return false;
    gfx_.setRotation(EVIL_EXT_ROTATION);
    gfx_.setTextFont(1);
    gfx_.fillScreen(0);
    return true;
  }
  bool ready() const { return ok_; }

  int16_t width() const override { return ok_ ? gfx_.width() : 480; }
  int16_t height() const override { return ok_ ? gfx_.height() : 320; }

  void clear(Color c = color::Black) override { gfx_.fillScreen(c); }
  void fillRect(int x, int y, int w, int h, Color c) override { gfx_.fillRect(x, y, w, h, c); }
  void drawRect(int x, int y, int w, int h, Color c) override { gfx_.drawRect(x, y, w, h, c); }
  void drawLine(int x0, int y0, int x1, int y1, Color c) override { gfx_.drawLine(x0, y0, x1, y1, c); }
  void drawPixel(int x, int y, Color c) override { gfx_.drawPixel(x, y, c); }
  void drawFastHLine(int x, int y, int w, Color c) override { gfx_.drawFastHLine(x, y, w, c); }
  void drawFastVLine(int x, int y, int h, Color c) override { gfx_.drawFastVLine(x, y, h, c); }
  void drawRoundRect(int x, int y, int w, int h, int r, Color c) override { gfx_.drawRoundRect(x, y, w, h, r, c); }
  void fillRoundRect(int x, int y, int w, int h, int r, Color c) override { gfx_.fillRoundRect(x, y, w, h, r, c); }
  void drawCircle(int x, int y, int r, Color c) override { gfx_.drawCircle(x, y, r, c); }
  void fillCircle(int x, int y, int r, Color c) override { gfx_.fillCircle(x, y, r, c); }
  void drawTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { gfx_.drawTriangle(x0,y0,x1,y1,x2,y2,c); }
  void fillTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { gfx_.fillTriangle(x0,y0,x1,y1,x2,y2,c); }

  void setText(Color fg, Color bg, float size) override { gfx_.setTextColor(fg, bg); gfx_.setTextSize(size); }
  void text(int x, int y, const char* s) override { if (!s) return; gfx_.setCursor(x, y); gfx_.print(s); }
  int  textWidth(const char* s) override { return gfx_.textWidth(s); }
  int  fontHeight() override { return gfx_.fontHeight(); }

  void scroll(int dx, int dy) override { gfx_.scroll(dx, dy); }
  bool drawJpg(const uint8_t* d, size_t n, int x, int y, int w, int h) override {
    return w ? gfx_.drawJpg(d, n, x, y, w, h) : gfx_.drawJpg(d, n, x, y);
  }
  bool drawJpgScaled(const uint8_t* d, size_t n, int x, int y, float sc, float scY) override {
    return gfx_.drawJpg(d, n, x, y, 0, 0, 0, 0, sc, scY);
  }
  bool drawJpgRegion(const uint8_t* d, size_t n, int x, int y, int w, int h,
                     int offX, int offY, float sx, float sy) override {
    return gfx_.drawJpg(d, n, x, y, w, h, offX, offY, sx, sy);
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
  void setClip(int x, int y, int w, int h) override { gfx_.setClipRect(x, y, w, h); }
  void clearClip() override { gfx_.clearClipRect(); }

 private:
  LGFX_ILI9488 gfx_;
  bool ok_ = false;
};

}  // namespace evil
