#pragma once

// SPDX-License-Identifier: MIT

// LCDWiki ES3C28P (touch) / ES3N28P (no touch) board support.
// Pin assignments: https://www.lcdwiki.com/2.8inch_ESP32-S3_Display
// The display uses LovyanGFX. The FT6336G is read through Wire so the same
// I2C bus remains available to the ES8311 audio codec.

#include <Arduino.h>
#include <FS.h>
#include <SD_MMC.h>

#ifndef LGFX_USE_V1
#define LGFX_USE_V1
#endif
#include <LovyanGFX.hpp>

class ES3C28PDisplay final : public lgfx::LGFX_Device {
 public:
  ES3C28PDisplay();

 private:
  lgfx::Bus_SPI _bus;
  // The ILI9341V panel needs the alternate init table and the TFT_eSPI
  // ILI9341 portrait MADCTL directions. The generic rotation table mirrors
  // the image on the tested ES3C28P.
  class Panel final : public lgfx::Panel_ILI9341_2 {
   protected:
    uint8_t getMadCtl(uint8_t rotation) const override {
      static constexpr uint8_t kDirections[] = {
          0x40,  // portrait: MX
          0x20,  // landscape: MV
          0x80,  // inverted portrait: MY
          0xE0,  // inverted landscape: MX | MY | MV
      };
      return kDirections[rotation & 3];
    }
  } _panel;
  lgfx::Light_PWM _backlight;
};

// Physical screen: 240 x 320 after es3c28pBegin(). UI scaling and any
// navigation bar are owned by the caller.
extern ES3C28PDisplay es3c28pDisplay;

// Initializes the display and probes FT6336G at I2C address 0x38. The
// ES3N28P displays normally and reports no touch. SD is started separately.
bool es3c28pBegin(bool enableTouch = true);

// Returns a held touch in physical portrait coordinates (x: 0..239,
// y: 0..319). False means no current touch or no touch controller.
bool es3c28pPollTouch(int16_t& x, int16_t& y);
bool es3c28pHasTouch();

// Mount the onboard four-bit SDMMC slot. A missing card returns false.
bool es3c28pBeginSD();
void es3c28pEndSD();

// The schematic has a 200 kOhm / 200 kOhm divider on GPIO9. Zero means
// no measured battery voltage; this is not a charge-state indicator.
uint16_t es3c28pBatteryMilliVolts();

// Drive the onboard WS2812B at GPIO42 (RGB input, GRB wire order).
void es3c28pSetLed(uint8_t red, uint8_t green, uint8_t blue);
