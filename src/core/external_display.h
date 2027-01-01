#pragma once
// External ILI9488 display on the M5Stack Cardputer-Adv EXT header (2.54-14P).
// Pinout (from andyaicardputer/cardputer-adv-tests):
//   VCC -> 3.3V, GND -> GND
//   CS  -> PIN 13  (GPIO 5)
//   RST -> PIN 1   (GPIO 3)
//   DC  -> PIN 5   (GPIO 6)
//   MOSI-> PIN 9   (GPIO 14)
//   SCK -> PIN 7   (GPIO 40)
//   MISO-> n/a     (3-wire SPI, write-only)
//
// GPIO 5 is shared with the CC1101 LoRa chip-select on the LoRa-1262 cap.
// Both devices share the same SPI bus; the LoRa driver selects its own CS
// before transactions, so they can coexist. The external display uses
// SPI3_HOST (HSPI) at 20 MHz, mode 0.
#include <M5Cardputer.h>
#include <lgfx/v1/LGFX_Device.hpp>

namespace evil {

class ExternalDisplay : public Display {
 public:
  ExternalDisplay() { init(); }

  int16_t width() const override { return 480; }
  int16_t height() const override { return 320; }

  void clear(Color c = color::Black) override { ext_.fillScreen(c); }
  void fillRect(int x, int y, int w, int h, Color c) override { ext_.fillRect(x, y, w, h, c); }
  void drawRect(int x, int y, int w, int h, Color c) override { ext_.drawRect(x, y, w, h, c); }
  void drawLine(int x0, int y0, int x1, int y1, Color c) override { ext_.drawLine(x0, y0, x1, y1, c); }
  void drawPixel(int x, int y, Color c) override { ext_.drawPixel(x, y, c); }
  void drawFastHLine(int x, int y, int w, Color c) override { ext_.drawFastHLine(x, y, w, c); }
  void drawFastVLine(int x, int y, int h, Color c) override { ext_.drawFastVLine(x, y, h, c); }
  void drawRoundRect(int x, int y, int w, int h, int r, Color c) override { ext_.drawRoundRect(x, y, w, h, r, c); }
  void fillRoundRect(int x, int y, int w, int h, int r, Color c) override { ext_.fillRoundRect(x, y, w, h, r, c); }
  void drawCircle(int x, int y, int r, Color c) override { ext_.drawCircle(x, y, r, c); }
  void fillCircle(int x, int y, int r, Color c) override { ext_.fillCircle(x, y, r, c); }
  void drawTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { ext_.drawTriangle(x0,y0,x1,y1,x2,y2,c); }
  void fillTriangle(int x0,int y0,int x1,int y1,int x2,int y2,Color c) override { ext_.fillTriangle(x0,y0,x1,y1,x2,y2,c); }

  void setText(Color fg, Color bg, float size) override {
    ext_.setTextColor(fg, bg);
    ext_.setTextSize(size);
  }
  void text(int x, int y, const char* s) override {
    if (!s) return;
    ext_.setCursor(x, y);
    ext_.print(s);
  }
  int textWidth(const char* s) override { return ext_.textWidth(s); }
  int fontHeight() override { return ext_.fontHeight(); }

  void scroll(int dx, int dy) override { ext_.scroll(dx, dy); }
  bool drawJpg(const uint8_t* data, size_t len, int x, int y, int w, int h) override {
    return w ? ext_.drawJpg(data, len, x, y, w, h) : ext_.drawJpg(data, len, x, y);
  }
  bool drawJpgScaled(const uint8_t* data, size_t len, int x, int y, float scale, float scaleY) override {
    return ext_.drawJpg(data, len, x, y, 0, 0, 0, 0, scale, scaleY);
  }
  bool drawJpgRegion(const uint8_t* data, size_t len, int x, int y, int w, int h,
                     int offX, int offY, float sx, float sy) override {
    return ext_.drawJpg(data, len, x, y, w, h, offX, offY, sx, sy);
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
  void setClip(int x, int y, int w, int h) override { ext_.setClipRect(x, y, w, h); }
  void clearClip() override { ext_.clearClipRect(); }
  void flush() override { /* direct display, no buffering */ }
  void present() override { /* direct display */ }

 private:
  void init() {
    // Configure the SPI bus for the ILI9488 on the EXT header.
    auto cfg = ext_.config();
    cfg.panel = lgfx::v1::panel_device_t::panel_ili9488;
    cfg.pin_cs = 5;   // EXT PIN 13 -> GPIO 5
    cfg.pin_rst = 3;  // EXT PIN 1  -> GPIO 3
    cfg.pin_dc = 6;   // EXT PIN 5  -> GPIO 6
    cfg.freq_write = 20000000;
    cfg.freq_read = 16000000;
    cfg.spi_mode = 0;
    cfg.spi_host = SPI3_HOST;

    auto bus = ext_.bus();
    auto bcfg = bus->config();
    bcfg.pin_sclk = 40;  // EXT PIN 7 -> GPIO 40
    bcfg.pin_mosi = 14;  // EXT PIN 9 -> GPIO 14
    bcfg.pin_miso = -1;  // 3-wire, not used
    bcfg.freq_write = 20000000;
    bcfg.spi_mode = 0;
    bus->config(bcfg);

    ext_.init();
    ext_.setRotation(3);  // 180 degrees, portrait
    ext_.fillScreen(TFT_BLACK);
  }

  lgfx::v1::LGFX_Device ext_;
};

}  // namespace evil