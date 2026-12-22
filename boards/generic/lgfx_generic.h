#pragma once
// Generic LovyanGFX panel for the "family C" boards (any ESP32/ESP32-S3 wired to a
// ST7789 or ILI9341 over SPI). EVERY hardware parameter comes from a compile-time
// -DEVIL_TFT_* define supplied by the board-def in tools/build.sh, so one backend
// serves ~33 Bruce-class boards by changing numbers only (never a new driver).
//
// This is the Evil-native display path (NOT M5Unified): M5.begin() only knows M5
// panels. We drive the panel directly through lgfx (the same engine M5GFX wraps),
// with the controller picked by -DEVIL_PANEL_ILI9341 (else ST7789).
//
// IMPORTANT: use M5GFX's BUNDLED lgfx, not the standalone LovyanGFX library. A few
// modules (bt_keyboard, totem_compass IMU, tagtinker, map_view) include M5 headers
// that pull M5GFX's lgfx; including standalone LovyanGFX too would put TWO copies of
// lgfx::v1 in the build and the enums/colors collide. M5GFX exposes the same
// lgfx::Panel_* / Bus_SPI / LGFX_Device classes, so one lgfx serves everyone.
#include <M5GFX.h>
// M5GFX.h brings the lgfx autodetect but not every Panel/Bus class as a usable type;
// pull the specific ones we instantiate (resolved against M5GFX/src on the include path).
// M5GFX bundles ST7789 and ILI9342 (the M5 variant of the ILI934x family; its init
// is compatible with ILI9341 boards). Pull only the controller this board selects.
#if defined(EVIL_PANEL_CYD_AUTO)
// CYD panel AUTODETECT: the ESP32-2432S028R ships with either a genuine ILI9341 (needs the
// stock ILI9341 init, portrait-native 240x320, invert OFF) or an ILI9342 variant (M5 init,
// landscape-native 320x240, invert ON). The two are USB-indistinguishable, so one firmware
// reads the controller ID register (0xD3 RDID4) at boot over MISO and picks the matching
// panel + rotation + invert itself. Both panel classes are compiled in; only one is active.
#include "Panel_ILI9341_evil.hpp"
#include <lgfx/v1/panel/Panel_ILI9342.hpp>
#elif defined(EVIL_PANEL_ILI9341_REAL)
// Genuine ILI9341 (some CYD units glitch under M5GFX's ILI9342 init). Vendored here because
// M5GFX's bundled lgfx ships only Panel_ILI9342; this subclasses the same Panel_LCD base.
#include "Panel_ILI9341_evil.hpp"
#elif defined(EVIL_PANEL_ILI9341) || defined(EVIL_PANEL_ILI9342)
#include <lgfx/v1/panel/Panel_ILI9342.hpp>
#elif defined(EVIL_PANEL_ST7796)
#include "Panel_ST7796_evil.hpp"   // vendored (M5GFX ships only ST7789/ILI9342); LilyGo T-LoRa Pager
#elif defined(EVIL_PANEL_ST7735S)
#include <lgfx/v1/panel/Panel_ST7735.hpp>   // M5GFX bundles ST7735/ST7735S; AWOK Dual Mini v2 (128x128)
#else
#include <lgfx/v1/panel/Panel_ST7789.hpp>
#endif
#include <lgfx/v1/platforms/esp32/Bus_SPI.hpp>
#include <lgfx/v1/platforms/esp32/Light_PWM.hpp>
#if defined(EVIL_TOUCH_LGFX)
#include "Touch_XPT2046_evil.hpp"   // vendored XPT2046 for M5GFX's lgfx (shared-bus resistive touch)
#endif

// ---- board-def knobs (sane ESP32-S3 + ST7789 240x135 defaults; override per board) ----
#ifndef EVIL_TFT_SCLK
#define EVIL_TFT_SCLK   36
#endif
#ifndef EVIL_TFT_MOSI
#define EVIL_TFT_MOSI   35
#endif
#ifndef EVIL_TFT_MISO
#define EVIL_TFT_MISO   -1
#endif
#ifndef EVIL_TFT_DC
#define EVIL_TFT_DC     34
#endif
#ifndef EVIL_TFT_CS
#define EVIL_TFT_CS     37
#endif
#ifndef EVIL_TFT_RST
#define EVIL_TFT_RST    33
#endif
#ifndef EVIL_TFT_BL
#define EVIL_TFT_BL     38
#endif
#ifndef EVIL_TFT_WIDTH
#define EVIL_TFT_WIDTH  135
#endif
#ifndef EVIL_TFT_HEIGHT
#define EVIL_TFT_HEIGHT 240
#endif
#ifndef EVIL_TFT_OFFX
#define EVIL_TFT_OFFX   0
#endif
#ifndef EVIL_TFT_OFFY
#define EVIL_TFT_OFFY   0
#endif
#ifndef EVIL_TFT_ROT
#define EVIL_TFT_ROT    0   // panel offset_rotation (0-7); the Evil UI runs landscape via setRotation(1)
#endif
#ifndef EVIL_TFT_INVERT
#define EVIL_TFT_INVERT true    // ST7789 modules are usually inverted
#endif
#ifndef EVIL_TFT_RGBORDER
#define EVIL_TFT_RGBORDER false // false = BGR (most ST7789); set true for RGB panels
#endif
#ifndef EVIL_TFT_SPI_HOST
#define EVIL_TFT_SPI_HOST SPI2_HOST
#endif
#ifndef EVIL_TFT_FREQ
#define EVIL_TFT_FREQ   40000000
#endif
#ifndef EVIL_TFT_BL_ON
#define EVIL_TFT_BL_ON  true    // backlight active level
#endif
#ifndef EVIL_TFT_3WIRE
#define EVIL_TFT_3WIRE  0       // 0 = standard 4-wire SPI (DC pin). MISO=-1 just means
#endif                          // write-only, NOT 3-wire (that embeds DC in the stream).
#ifndef EVIL_TFT_SETROT
#define EVIL_TFT_SETROT 1       // runtime setRotation() for landscape. ST7789 portrait-native
#endif                          // panels -> 1; ILI9342 landscape-native (CYD) -> 0.

namespace evilgfx {

class LGFX_Generic : public lgfx::LGFX_Device {
#if defined(EVIL_PANEL_CYD_AUTO)
  lgfx::Panel_ILI9342 _pnl9342;   // M5 ILI934x init, landscape-native 320x240, inverted
  lgfx::Panel_ILI9341 _pnl9341;   // vendored stock ILI9341 init, portrait-native 240x320, not inverted
  int     _evilSetRot = 0;        // runtime rotation chosen by autodetect (9342->0, 9341->3)
  uint8_t _evilModel  = 0;        // detected controller nibble (0x41 / 0x42; 0 = read failed)
#elif defined(EVIL_PANEL_ILI9341_REAL)
  lgfx::Panel_ILI9341 _pnl;
#elif defined(EVIL_PANEL_ILI9341) || defined(EVIL_PANEL_ILI9342)
  lgfx::Panel_ILI9342 _pnl;
#elif defined(EVIL_PANEL_ST7796)
  lgfx::Panel_ST7796  _pnl;
#elif defined(EVIL_PANEL_ST7735S)
  lgfx::Panel_ST7735S _pnl;   // AWOK Dual Mini v2: 128x128, mounted upside-down (offset_rotation=2)
#else
  lgfx::Panel_ST7789  _pnl;
#endif
  lgfx::Bus_SPI   _bus;
  lgfx::Light_PWM _light;
#if defined(EVIL_TOUCH_LGFX)
  lgfx::Touch_XPT2046 _touch;       // AWOK Touch v2: resistive touch sharing the display's VSPI bus
#endif

#if defined(EVIL_PANEL_CYD_AUTO)
  // Apply the pins/offsets/readback common to both CYD panels; W/H and invert differ per panel.
  void cfgPanel_(lgfx::Panel_LCD& p, int w, int h, bool invert) {
    p.setBus(&_bus);
    auto c = p.config();
    c.pin_cs   = EVIL_TFT_CS;
    c.pin_rst  = EVIL_TFT_RST;
    c.pin_busy = -1;
    c.panel_width   = w;
    c.panel_height  = h;
    c.offset_x      = EVIL_TFT_OFFX;
    c.offset_y      = EVIL_TFT_OFFY;
    c.offset_rotation = EVIL_TFT_ROT;
    c.invert   = invert;
    c.rgb_order = EVIL_TFT_RGBORDER;
    c.readable = true;
    c.bus_shared = true;
    p.config(c);
    if ((int)EVIL_TFT_BL >= 0) p.setLight(&_light);
  }
#endif

 public:
  LGFX_Generic() {
    { auto c = _bus.config();
      c.spi_host   = EVIL_TFT_SPI_HOST;
      c.spi_mode   = 0;
      c.freq_write = EVIL_TFT_FREQ;
      c.freq_read  = 16000000;
      c.spi_3wire  = (bool)(EVIL_TFT_3WIRE);
      c.use_lock   = true;
#if defined(CONFIG_IDF_TARGET_ESP32C5)
      // ESP32-C5 (AWOK Dual C5): LGFX's Bus_SPI DMA path writes the legacy spi_dma_out_link register
      // (Bus_SPI.inl: `*spi_dma_out_link_reg = 0`), which does not exist on the C5 (it uses GDMA). That
      // store faults ("Store access fault" in flush() -> writeBytes) on the first panel push -> panic ->
      // boot loop. Disable DMA here so LGFX uses CPU/FIFO transfers (slower but correct) on the C5.
      c.dma_channel = 0;
#else
      c.dma_channel = SPI_DMA_CH_AUTO;
#endif
      c.pin_sclk = EVIL_TFT_SCLK;
      c.pin_mosi = EVIL_TFT_MOSI;
      c.pin_miso = EVIL_TFT_MISO;
      c.pin_dc   = EVIL_TFT_DC;
#if defined(EVIL_PANEL_CYD_AUTO)
      _bus.config(c); }
    if ((int)EVIL_TFT_BL >= 0) {
      auto lc = _light.config();
      lc.pin_bl = EVIL_TFT_BL;
      lc.invert = !(EVIL_TFT_BL_ON);
      lc.freq = 44100; lc.pwm_channel = 7;
      _light.config(lc);
    }
    cfgPanel_(_pnl9342, 320, 240, true);    // ILI9342 variant
    cfgPanel_(_pnl9341, 240, 320, false);   // genuine ILI9341
    setPanel(&_pnl9342);                     // probe with the M5 panel; switch after reading the ID
  }

  // Init the bus+panel, read the controller ID register, and re-init with the matching panel.
  // Safe fallback: an unreadable/ambiguous ID keeps the ILI9342 path (the original generic-cyd).
  void evilInitAuto() {
    this->init();                            // bring up bus + the 9342 probe panel (nothing drawn yet)
    uint8_t model = 0;
    uint32_t d3 = 0, rd = 0;
    if (auto* p = reinterpret_cast<lgfx::Panel_LCD*>(getPanel())) {
      d3 = p->readCommand(0xD3, 0, 4);       // RDID4 -> ...,0x93,0x41(ILI9341)/0x42(ILI9342)
      rd = p->readCommand(0x04, 0, 4);       // RDDID backup
      for (int sh = 0; sh <= 24 && !model; sh += 8) { uint8_t b = (d3 >> sh) & 0xFF; if (b == 0x41 || b == 0x42) model = b; }
      for (int sh = 0; sh <= 24 && !model; sh += 8) { uint8_t b = (rd >> sh) & 0xFF; if (b == 0x41 || b == 0x42) model = b; }
    }
    Serial.begin(115200);
    Serial.printf("[PANELID] D3=0x%08X 04=0x%08X model=0x%02X\n", (unsigned)d3, (unsigned)rd, model);
    if (model == 0x41) {                     // genuine ILI9341 -> switch panel, re-init
      setPanel(&_pnl9341);
      this->init();
      _evilSetRot = 3; _evilModel = 0x41;
      Serial.println("[PANELID] -> ILI9341 (stock init, rot=3, invert=off)");
    } else {                                 // 0x42 or read-failed -> ILI9342 (original, safe default)
      _evilSetRot = 0; _evilModel = model ? model : 0x42;
      Serial.println("[PANELID] -> ILI9342 (M5 init, rot=0, invert=on)");
    }
  }
  int     evilSetRot() const { return _evilSetRot; }
  uint8_t evilModel()  const { return _evilModel; }
};
#else
      _bus.config(c); _pnl.setBus(&_bus); }
    { auto c = _pnl.config();
      c.pin_cs   = EVIL_TFT_CS;
      c.pin_rst  = EVIL_TFT_RST;
      c.pin_busy = -1;
      c.panel_width   = EVIL_TFT_WIDTH;
      c.panel_height  = EVIL_TFT_HEIGHT;
      c.offset_x      = EVIL_TFT_OFFX;
      c.offset_y      = EVIL_TFT_OFFY;
      c.offset_rotation = EVIL_TFT_ROT;
      c.invert   = EVIL_TFT_INVERT;
      c.rgb_order = EVIL_TFT_RGBORDER;
      // Panel readback (ILI9341/9342/ST7789 RAMRD via MISO). Enables serial screenshots of
      // DIRECT-mode screens (modules the heap floor refused a canvas to): dumpShot reads the
      // panel directly. freq_read kept low (16 MHz) for reliable readback on shared SPI.
#if defined(EVIL_PANEL_ST7735S) && !defined(CONFIG_IDF_TARGET_ESP32C5)
      // AWOK Dual Mini v2 (CLASSIC ESP32) ST7735S green-tab: the GRAM is 132x162 (wider than the 128
      // panel) and MISO is not wired. Match the V1 awok_lgfx.h that drove this exact panel: set the
      // memory window and disable readback. Without memory_width/height the 180deg (offset_rotation=2)
      // rowstart maths is wrong and the image is pushed off-screen / shifted. (V1: mem 132x132,
      // dummy_read 8/1, readable false.) GATED OUT on the C5: the Mini C5 is a DIFFERENT, working panel
      // (OFFY=31, readable=true, no memory window) and must not be touched.
      c.memory_width     = 132;
      c.memory_height    = 132;
      c.dummy_read_pixel = 8;
      c.dummy_read_bits  = 1;
      c.readable         = false;
#else
      c.readable = true;
#endif
      c.bus_shared = true;   // shared with the SD card on the same SPI, like the M5 HAT boards
      _pnl.config(c); }
    if ((int)EVIL_TFT_BL >= 0) {
      auto c = _light.config();
      c.pin_bl = EVIL_TFT_BL;
      c.invert = !(EVIL_TFT_BL_ON);
      c.freq = 44100; c.pwm_channel = 7;
      _light.config(c); _pnl.setLight(&_light);
    }
#if defined(EVIL_TOUCH_LGFX)
    // XPT2046 on the SAME SPI host as the panel (shared VSPI). Raw-coord reads only: the Evil touch
    // UI (nav zones + on-screen keyboard) works in raw 0..4095 units, so no lgfx calibration is set.
    { auto tc = _touch.config();
      tc.spi_host   = EVIL_TFT_SPI_HOST;
      tc.pin_sclk   = EVIL_TFT_SCLK;
      tc.pin_mosi   = EVIL_TFT_MOSI;
      tc.pin_miso   = EVIL_TFT_MISO;
      tc.pin_cs     = EVIL_TOUCH_CS;
      tc.pin_int    = EVIL_TOUCH_IRQ;
      tc.bus_shared = true;
      tc.freq       = 1000000;
      _touch.config(tc);
      _touch.init();
    }
#endif
    setPanel(&_pnl);
  }
#if defined(EVIL_TOUCH_LGFX)
  // Raw XPT2046 read (0..4095), bypassing lgfx calibration. Returns true + rx/ry when pressed, so
  // the input layer can reuse the same raw-coord nav-zone + keyboard logic as the bit-bang path.
  bool evilTouchRaw(int& rx, int& ry) {
    lgfx::touch_point_t tp;
    if (_touch.getTouchRaw(&tp, 1) == 0 || tp.size == 0) return false;
    rx = tp.x; ry = tp.y; return true;
  }
#endif
};
#endif

}  // namespace evilgfx
