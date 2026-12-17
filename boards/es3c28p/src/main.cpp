// SPDX-License-Identifier: MIT
// Standalone ES3C28P/ES3N28P board check. No Wi-Fi or BLE modes are started.

#include <Arduino.h>
#include "board_es3c28p.h"

namespace {
bool displayReady = false;
bool sdMounted = false;
uint32_t lastBatteryDraw = 0;

void drawBattery() {
  auto& screen = es3c28pDisplay;
  screen.fillRect(8, 134, 224, 25, TFT_BLACK);
  screen.setCursor(10, 138);
  screen.setTextColor(TFT_WHITE, TFT_BLACK);
  screen.printf("Battery: %u mV", es3c28pBatteryMilliVolts());
}

void drawStatus() {
  auto& screen = es3c28pDisplay;
  screen.fillScreen(TFT_BLACK);
  screen.setTextFont(1);
  screen.setTextSize(2);
  screen.setTextColor(TFT_CYAN, TFT_BLACK);
  screen.setCursor(10, 14);
  screen.println("ES3 BOARD CHECK");
  screen.setTextSize(1.5f);
  screen.setTextColor(TFT_WHITE, TFT_BLACK);
  screen.setCursor(10, 62);
  screen.printf("Touch: %s", es3c28pHasTouch() ? "FT6336G ready" : "not found");
  screen.setCursor(10, 91);
  screen.printf("microSD: %s", sdMounted ? "mounted" : "not mounted");
  drawBattery();
  screen.drawFastHLine(8, 169, 224, TFT_DARKGREY);
  screen.setCursor(10, 185);
  screen.setTextColor(TFT_YELLOW, TFT_BLACK);
  screen.print("Tap to show position");
}
}  // namespace

void setup() {
  Serial.begin(115200);
  displayReady = es3c28pBegin();
  if (!displayReady) {
    Serial.println("ES3 display initialization failed");
    return;
  }
  sdMounted = es3c28pBeginSD();  // Mount check only; no file is created.
  drawStatus();
  es3c28pSetLed(0, sdMounted ? 8 : 0, sdMounted ? 0 : 8);
  Serial.printf("Touch: %s; microSD: %s; battery: %u mV\n",
                es3c28pHasTouch() ? "ready" : "absent",
                sdMounted ? "mounted" : "not mounted",
                es3c28pBatteryMilliVolts());
}

void loop() {
  if (!displayReady) {
    delay(1000);
    return;
  }
  const uint32_t now = millis();
  if (static_cast<uint32_t>(now - lastBatteryDraw) >= 5000) {
    lastBatteryDraw = now;
    drawBattery();
  }

  int16_t x = 0, y = 0;
  if (!es3c28pPollTouch(x, y)) {
    delay(15);
    return;
  }
  static uint32_t lastTouchDraw = 0;
  if (static_cast<uint32_t>(now - lastTouchDraw) < 80) return;
  lastTouchDraw = now;
  auto& screen = es3c28pDisplay;
  screen.fillRect(8, 217, 224, 55, TFT_BLACK);
  screen.setTextSize(2);
  screen.setTextColor(TFT_GREEN, TFT_BLACK);
  screen.setCursor(10, 226);
  screen.printf("X:%3d Y:%3d", x, y);
  Serial.printf("touch x=%d y=%d\n", x, y);
}
