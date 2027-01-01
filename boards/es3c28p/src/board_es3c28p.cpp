// SPDX-License-Identifier: MIT
#include "board_es3c28p.h"

#include <Wire.h>

namespace {
// LCDWiki ES3C28P / ES3N28P v1.0 schematic and Arduino demos.
constexpr int kLcdSclk = 12;
constexpr int kLcdMosi = 11;
constexpr int kLcdMiso = 13;
constexpr int kLcdCs = 10;
constexpr int kLcdDc = 46;
constexpr int kLcdBacklight = 45;
constexpr int kTouchSda = 16;
constexpr int kTouchScl = 15;
constexpr int kTouchInt = 17;
constexpr int kTouchReset = 18;
constexpr uint8_t kTouchAddress = 0x38;
constexpr int kBatteryAdc = 9;
constexpr int kAudioEnable = 1;  // Active low.
constexpr int kRgbLed = 42;

bool s_touchPresent = false;
bool s_displayReady = false;
bool s_sdReady = false;

bool touchAcknowledges() {
  Wire.beginTransmission(kTouchAddress);
  return Wire.endTransmission() == 0;
}

bool readTouchRegister(uint8_t reg, uint8_t* data, size_t count) {
  Wire.beginTransmission(kTouchAddress);
  Wire.write(reg);
  if (Wire.endTransmission(false) != 0) return false;
  if (Wire.requestFrom(kTouchAddress, static_cast<uint8_t>(count)) != count) return false;
  for (size_t i = 0; i < count; ++i) data[i] = Wire.read();
  return true;
}
}  // namespace

ES3C28PDisplay es3c28pDisplay;

ES3C28PDisplay::ES3C28PDisplay() {
  {
    auto cfg = _bus.config();
    cfg.spi_host = SPI3_HOST;  // Vendor TFT_eSPI setup selects the HSPI port.
    cfg.spi_mode = 0;
    cfg.freq_write = 40000000;
    cfg.freq_read = 20000000;
    cfg.spi_3wire = false;
    cfg.use_lock = true;
    cfg.dma_channel = SPI_DMA_CH_AUTO;
    cfg.pin_sclk = kLcdSclk;
    cfg.pin_mosi = kLcdMosi;
    cfg.pin_miso = kLcdMiso;
    cfg.pin_dc = kLcdDc;
    _bus.config(cfg);
    _panel.setBus(&_bus);
  }
  {
    auto cfg = _panel.config();
    cfg.pin_cs = kLcdCs;
    cfg.pin_rst = -1;  // LCD RESET is tied to ESP32-S3 EN.
    cfg.pin_busy = -1;
    cfg.memory_width = 240;
    cfg.memory_height = 320;
    cfg.panel_width = 240;
    cfg.panel_height = 320;
    cfg.offset_x = 0;
    cfg.offset_y = 0;
    cfg.offset_rotation = 0;
    cfg.readable = true;
    cfg.invert = true;  // Vendor ILI9341V IPS init sends Display Inversion ON (0x21).
    cfg.rgb_order = false;
    cfg.dlen_16bit = false;
    cfg.bus_shared = false;  // SD is on the separate SDMMC peripheral.
    _panel.config(cfg);
  }
  {
    auto cfg = _backlight.config();
    cfg.pin_bl = kLcdBacklight;
    cfg.invert = false;  // GPIO45 high turns the backlight on.
    cfg.freq = 12000;
    cfg.pwm_channel = 7;
    _backlight.config(cfg);
    _panel.setLight(&_backlight);
  }
  setPanel(&_panel);
}

bool es3c28pBegin(bool enableTouch) {
  // Keep the external speaker amplifier quiet until an audio feature needs it.
  pinMode(kAudioEnable, OUTPUT);
  digitalWrite(kAudioEnable, HIGH);

  if (!s_displayReady) {
    // Power the BSS138-gated backlight before sending the panel init table.
    // Latch the active-high backlight line before panel initialization.
    pinMode(kLcdBacklight, OUTPUT);
    digitalWrite(kLcdBacklight, HIGH);
    s_displayReady = es3c28pDisplay.init();
    if (!s_displayReady) return false;
    es3c28pDisplay.setRotation(0);  // Native portrait panel: 240 x 320.
    es3c28pDisplay.setBrightness(220);
  }

  if (enableTouch) {
    Wire.begin(kTouchSda, kTouchScl, 400000);
    pinMode(kTouchInt, INPUT);
    if (!touchAcknowledges()) {
      // A reset gives a slow-starting FT6336G one more chance. On ES3N28P
      // this pin has no attached touch controller and the probe stays false.
      pinMode(kTouchReset, OUTPUT);
      digitalWrite(kTouchReset, HIGH);
      delay(2);
      digitalWrite(kTouchReset, LOW);
      delay(20);
      digitalWrite(kTouchReset, HIGH);
      delay(80);
    }
    s_touchPresent = touchAcknowledges();
  } else {
    s_touchPresent = false;
  }

  analogSetPinAttenuation(kBatteryAdc, ADC_11db);
  return true;
}

bool es3c28pPollTouch(int16_t& x, int16_t& y) {
  if (!s_touchPresent) return false;

  uint8_t status = 0;
  if (!readTouchRegister(0x02, &status, 1)) return false;
  const uint8_t count = status & 0x0F;
  if (count == 0 || count > 2) return false;

  uint8_t point[4] = {};
  if (!readTouchRegister(0x03, point, sizeof(point))) return false;
  const uint8_t event = point[0] >> 6;
  if (event == 1 || event == 3) return false;  // Lifted or reserved event.

  const uint16_t rawX = (static_cast<uint16_t>(point[0] & 0x0F) << 8) | point[1];
  const uint16_t rawY = (static_cast<uint16_t>(point[2] & 0x0F) << 8) | point[3];
  if (rawX >= 240 || rawY >= 320) return false;

  // The FT6336G reports the panel's native portrait coordinates. Match the
  // portrait MADCTL direction used for the visible image.
  x = rawX;
  y = rawY;
  return true;
}

bool es3c28pHasTouch() { return s_touchPresent; }

bool es3c28pBeginSD() {
  if (s_sdReady) return true;
  if (!SD_MMC.setPins(38, 40, 39, 41, 48, 47)) return false;
  s_sdReady = SD_MMC.begin("/sdcard", false);  // Four-bit mode.
  return s_sdReady;
}

void es3c28pEndSD() {
  SD_MMC.end();
  s_sdReady = false;
}

uint16_t es3c28pBatteryMilliVolts() {
  uint32_t sum = 0;
  for (int i = 0; i < 4; ++i) sum += analogReadMilliVolts(kBatteryAdc);
  const uint32_t batteryMv = (sum / 4) * 2;  // 200k / 200k divider.
  return batteryMv > UINT16_MAX ? UINT16_MAX : static_cast<uint16_t>(batteryMv);
}

void es3c28pSetLed(uint8_t red, uint8_t green, uint8_t blue) {
  rgbLedWrite(kRgbLed, red, green, blue);
}
