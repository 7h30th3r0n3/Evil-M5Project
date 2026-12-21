// Touch_XPT2046_evil.hpp — resistive XPT2046 touch controller for the generic LovyanGFX backend.
//
// WHY VENDORED: the generic backend draws through M5GFX's BUNDLED lgfx (see lgfx_generic.h). M5GFX
// ships only the capacitive touch controllers (GT911/FT5x06/CSTxxx/CHSC6540); it has NO XPT2046.
// LovyanGFX upstream HAS Panel/Touch_XPT2046, but including the standalone LovyanGFX library would
// put a SECOND copy of lgfx::v1 in the build and the types collide. So, exactly like the vendored
// panels (Panel_ST7796_evil.hpp / Panel_ILI9341_evil.hpp), this adapts LovyanGFX's XPT2046 driver
// (BSD, lovyan03) to compile against M5GFX's lgfx::v1::ITouch. Header-only (inline methods) so it
// drops into the backend without a separate .cpp.
//
// USED BY: the AWOK Dual ESP32 Touch v2, whose XPT2046 shares the display's VSPI bus (bus_shared).
// The lgfx touch cooperates with the panel at the SPI-peripheral level (each access is bracketed by
// begin/endTransaction), so it coexists with the display on one bus — unlike the generic bit-bang
// reader, which would re-mux the display's SCLK pin and kill the panel.
#pragma once

#include <lgfx/v1/Touch.hpp>
#include <lgfx/v1/platforms/common.hpp>   // M5GFX lgfx: lgfx::spi::* + gpio_hi/lo/in, pinMode
#include <algorithm>                      // std::sort (M5GFX has no lgfx/v1/internal/algorithm.h)
#include <string.h>

namespace lgfx {
inline namespace v1 {

struct Touch_XPT2046 : public ITouch {
  Touch_XPT2046(void) {
    _cfg.freq  = 1000000;
    _cfg.x_min = 300;
    _cfg.x_max = 3900;
    _cfg.y_min = 400;
    _cfg.y_max = 3900;
  }

  bool init(void) override {
    _inited = false;
    if (_cfg.pin_cs > -1) {
      lgfx::gpio_hi(_cfg.pin_cs);
      lgfx::pinMode(_cfg.pin_cs, lgfx::pin_mode_t::output);
    }
    if (lgfx::spi::init(_cfg.spi_host, _cfg.pin_sclk, _cfg.pin_miso, _cfg.pin_mosi).has_error()) {
      return false;
    }
    if (_cfg.pin_int >= 0) {
      lgfx::pinMode(_cfg.pin_int, pin_mode_t::input);
    }
    _inited = true;
    return true;
  }

  void wakeup(void) override {}
  void sleep(void) override {}

  uint_fast8_t getTouchRaw(touch_point_t* __restrict tp, uint_fast8_t count) override {
    if (!_inited || count == 0) return 0;
    tp->size = 0;
    if (_cfg.pin_int >= 0 && lgfx::gpio_in(_cfg.pin_int)) {
      return 0;
    }

    uint8_t data[57];
    memset(data, 0, 8);
    data[ 0] = 0x91;
    data[ 2] = 0xB1;
    data[ 4] = 0xD1;
    data[ 6] = 0xC1;
    data[56] = 0x80; // last power off.
    memcpy(&data[ 8], data,  8);
    memcpy(&data[16], data, 16);
    memcpy(&data[32], data, 24);

    spi::beginTransaction(_cfg.spi_host, _cfg.freq, 0);
    if (_cfg.pin_cs > -1) lgfx::gpio_lo(_cfg.pin_cs);
    spi::readBytes(_cfg.spi_host, data, 57);
    if (_cfg.pin_cs > -1) lgfx::gpio_hi(_cfg.pin_cs);
    spi::endTransaction(_cfg.spi_host);

    size_t ix = 0, iy = 0, iz = 0;
    uint_fast16_t xt[7], yt[7], zt[7];
    for (size_t j = 0; j < 7; ++j) {
      auto d = &data[j * 8];
      int x = (d[5] << 8 | d[6]) >> 3;
      int y = (d[1] << 8 | d[2]) >> 3;
      int z = 0x3200 + y - x + (((d[3] << 8 | d[4]) - (d[7] << 8 | d[8])) >> 1);
      if (x > 128 && x <= 3968) xt[ix++] = x;
      if (y > 128 && y <= 3968) yt[iy++] = y;
      if (z > 0)                zt[iz++] = z;
    }
    if (ix < 3 || iy < 3 || iz < 3) return 0;

    std::sort(xt, xt + ix);
    std::sort(yt, yt + iy);
    std::sort(zt, zt + iz);

    tp->x    = xt[ix >> 1];
    tp->y    = yt[iy >> 1];
    tp->size = zt[iz >> 1] >> 8;
    return tp->size ? 1 : 0;
  }
};

}  // namespace v1
}  // namespace lgfx
