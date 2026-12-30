#pragma once
// PaperMono e-paper output (SSD1677, 800x480, 1 bit per pixel) using the waveforms the panel maker stores
// in the controller. M5Stack recommends them over the M5GFX ones, which leave heavy ghosting and a net
// charge on the panel: https://docs.m5stack.com/en/core/PaperMono
// Command order from https://github.com/m5stack/M5PaperMono-OTP-Demo (MIT).
#include <M5Unified.h>
#include <lgfx/v1/panel/Panel_SSD1677.hpp>
#include <esp_heap_caps.h>
#include <initializer_list>
#include <string.h>
#include <utility>

namespace evil {

// Brightness (0..255) used to pick black or white. The strongest channel counts most: with plain luma a
// red, blue or purple bar on black would vanish.
inline int epdGray(int r, int g, int b) {
  const int m = r > g ? (r > b ? r : b) : (g > b ? g : b);
  return (3 * m + (r + 2 * g + b) / 4) / 4;
}

class PaperMonoEpd {
 public:
  static constexpr int W = 800, H = 480, ROW = W / 8, FRAME = ROW * H;

  // Call once, after M5.begin().
  bool begin() {
    // M5GFX opens the panel on SPI2 through Arduino's global SPI object, which Evil also uses for the SD.
    // When the SD mount retries it calls SPI.end(), and that detaches the panel's pins for good (the menu
    // never showed). Give the panel SPI3, leave SPI2 to the rest.
    auto* panel = M5.Display.getPanel();
    bus_ = static_cast<lgfx::Bus_SPI*>(panel->getBus());
    auto c = bus_->config();
    bus_->release();
    c.spi_host = SPI3_HOST;
    bus_->config(c);
    if (!bus_->init()) return false;
    M5.Display.setAutoDisplay(false);   // nothing but this class refreshes the panel

    uint8_t* mem = (uint8_t*)heap_caps_malloc(2 * FRAME, MALLOC_CAP_SPIRAM);
    if (!mem) return false;
    memset(mem, 0xFF, 2 * FRAME);
    next_ = mem; shown_ = mem + FRAME;

    // M5GFX keeps a 96 KB copy of the screen in internal RAM. It is not used any more: move it to PSRAM.
    struct Peek : lgfx::Panel_SSD1677_4Gray {
      static uint8_t*& buf(lgfx::Panel_Device* p) { return static_cast<Peek*>(p)->_buf; }
    };
    if (uint8_t* ext = (uint8_t*)heap_caps_calloc(1, 2 * FRAME, MALLOC_CAP_SPIRAM)) {
      free(Peek::buf(panel));
      Peek::buf(panel) = ext;
    }

    // Shades near black or white snap to it, so cards and text stay clean. Mid tones (photos) are dithered.
    static const uint8_t bayer[16] = { 0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5 };
    for (int v = 0; v < 256; ++v) {
      const int g = epdGray((v >> 5) * 255 / 7, ((v >> 2) & 7) * 255 / 7, (v & 3) * 85);
      for (int y = 0; y < 4; ++y) {
        uint8_t bits = 0;
        for (int x = 0; x < 8; ++x) if (g > 64 + 8 * bayer[y * 4 + (x & 3)]) bits |= 0x80 >> x;
        lut_[y][v] = bits;
      }
    }
    return true;
  }

  bool busy() const { return digitalRead(BUSY); }
  bool wait(uint32_t ms = 6000) {
    const uint32_t t0 = millis();
    while (busy()) { if (millis() - t0 > ms) return false; delay(1); }
    return true;
  }

  // Convert an 800x480 RGB332 canvas into the next frame.
  void load(const uint8_t* px) {
    uint8_t* out = next_;
    for (int y = 0; y < H; ++y) {
      const uint8_t* l = lut_[y & 3];
      for (int x = 0; x < ROW; ++x, px += 8)
        *out++ = (l[px[0]] & 0x80) | (l[px[1]] & 0x40) | (l[px[2]] & 0x20) | (l[px[3]] & 0x10) |
                 (l[px[4]] & 0x08) | (l[px[5]] & 0x04) | (l[px[6]] & 0x02) | (l[px[7]] & 0x01);
    }
  }
  bool changed() const { return partials_ < 0 || memcmp(next_, shown_, FRAME) != 0; }
  // Pixels that differ between the loaded frame and what the panel shows.
  int diff() const {
    const uint32_t *a = (const uint32_t*)next_, *b = (const uint32_t*)shown_;
    int n = 0;
    for (int i = 0; i < FRAME / 4; ++i) n += __builtin_popcount(a[i] ^ b[i]);
    return n;
  }

  // Send the loaded frame. Returns while the panel is still working: see busy().
  // A partial refresh drives the pixels that change, a full one cleans the whole panel.
  bool refresh(bool full) {
    if (!wait()) return false;
    if (partials_ < 0) full = true;               // unknown picture on the panel at power up
    M5.Display.startWrite();
    cmd(0x12);                                    // software reset, the image RAM is kept
    bus_->wait(); delay(10);
    bool ok = wait();
    reg(0x18, {0x80});                            // internal temperature sensor
    reg(0x0C, {0xAE, 0xC7, 0xC3, 0xC0, 0x80});    // booster soft start
    reg(0x01, {0xDF, 0x01, 0x02});                // 480 gates
    reg(0x3C, {(uint8_t)(full ? 0x01 : 0x80)});   // border: driven on a full refresh, left alone otherwise
    reg(0x21, {0x00});
    if (full) {
      reg(0x22, {0xF8});
      plane(0x24, next_, true);
      ok = ok && activate() && wait();
      reg(0x22, {0x14});
      plane(0x26, next_);
      plane(0x24, next_);
    } else {
      plane(0x24, next_);
      plane(0x26, shown_);
      reg(0x22, {0xFF});
    }
    activate();
    M5.Display.endWrite();
    std::swap(next_, shown_);
    partials_ = full ? 0 : partials_ + 1;
    supplyOn_ = full;                             // a partial refresh ends by switching it off
    if (!ok) partials_ = -1;
    (full ? fulls : fasts)++;
    return ok;
  }

  // Call often: switches the panel's high voltage supply off once a full refresh is over.
  void service() {
    if (!supplyOn_ || busy()) return;
    supplyOn_ = false;
    M5.Display.startWrite();
    reg(0x22, {0x03});
    activate();
    M5.Display.endWrite();
  }

  int partials() const { return partials_; }      // since the last full refresh, -1 = nothing shown yet

  // What the panel shows, as RGB565.
  void read(int x, int y, int w, int h, uint16_t* out) const {
    for (int j = y; j < y + h; ++j)
      for (int i = x; i < x + w; ++i)
        *out++ = (shown_[j * ROW + (i >> 3)] >> (7 - (i & 7))) & 1 ? 0xFFFF : 0;
  }

  uint32_t fasts = 0, fulls = 0;

 private:
  static constexpr int BUSY = 18;
  void cmd(uint8_t c) { bus_->writeCommand(c, 8); }
  void reg(uint8_t c, std::initializer_list<uint8_t> data) {
    cmd(c);
    for (uint8_t v : data) bus_->writeData(v, 8);
  }
  bool activate() { cmd(0x20); bus_->wait(); delay(2); return true; }   // BUSY rises a moment after the command
  void plane(uint8_t c, const uint8_t* frame, bool invert = false) {
    // The gates run bottom to top on this panel: count the lines down from 479 (as M5GFX does), or the
    // picture comes out mirrored.
    reg(0x11, {0x01});
    reg(0x44, {0x00, 0x00, 0x1F, 0x03});
    reg(0x45, {0xDF, 0x01, 0x00, 0x00});
    reg(0x4E, {0x00, 0x00});
    reg(0x4F, {0xDF, 0x01});
    cmd(c);
    uint8_t row[ROW];
    for (int y = 0; y < H; ++y, frame += ROW) {
      for (int i = 0; i < ROW; ++i) row[i] = invert ? ~frame[i] : frame[i];
      bus_->writeBytes(row, ROW, true, false);
    }
    bus_->wait();
  }

  lgfx::Bus_SPI* bus_ = nullptr;
  uint8_t *next_ = nullptr, *shown_ = nullptr;
  int  partials_ = -1;
  bool supplyOn_ = false;
  uint8_t lut_[4][256];
};

// The touch chip reports portrait points (480x800) but M5GFX 0.3 treats them as landscape like the panel,
// so no point lands where the finger is. One quarter turn puts them right in all four rotations.
inline void paperMonoFixTouch() {
  auto* panel = M5.Display.getPanel();
  auto* touch = panel->touch();
  if (!touch) return;
  auto c = touch->config();
  c.offset_rotation = 1;
  touch->config(c);
  panel->touchCalibrate();
}

}  // namespace evil
