#include <Arduino.h>
#include <M5GFX.h>
#include <M5Unified.h>
#include <SD.h>
#include <SPI.h>
#include <utility/M5IOE1_Class.hpp>

namespace {

constexpr uint8_t kSdCs = 10;
constexpr uint8_t kSdSck = 9;
constexpr uint8_t kSdMosi = 7;
constexpr uint8_t kSdMiso = 8;
constexpr auto kSdEnable = m5::M5IOE1_Class::gpio6;
constexpr auto kSdDetect = m5::M5IOE1_Class::gpio14;

enum class SdStatus { detect_error, absent, mount_error, mounted };

SdStatus sdStatus = SdStatus::detect_error;
bool boardDetected = false;
int16_t touchX = -1;
int16_t touchY = -1;
bool touching = false;
bool markerVisible = false;
int16_t markerX = 0;
int16_t markerY = 0;
bool powerDrawn = false;
int16_t shownBatteryMv = 0;
int16_t shownUsbMv = 0;
uint32_t lastPowerMs = 0;

SdStatus checkSd() {
  auto& ioe1 = M5.getIOExpander(0);

  // ToughC5: M5IOE1 GPIO6 enables TF_3V3_L3B; GPIO14 detects the card.
  ioe1.setHighImpedance(kSdEnable, false);
  ioe1.setDirection(kSdEnable, true);
  ioe1.digitalWrite(kSdEnable, true);
  ioe1.setDirection(kSdDetect, false);
  ioe1.setPullMode(kSdDetect, m5::IOExpander_Base::pull_up);

  bool detectLevel = true;
  if (!ioe1.getInputLevel(kSdDetect, &detectLevel)) {
    return SdStatus::detect_error;
  }
  if (detectLevel) {  // Active low.
    return SdStatus::absent;
  }

  SPI.begin(kSdSck, kSdMiso, kSdMosi, kSdCs);
  // Mount only. Never open, create, format, or write a file.
  return SD.begin(kSdCs, SPI, 25000000) ? SdStatus::mounted
                                        : SdStatus::mount_error;
}

const char* sdText(SdStatus status) {
  switch (status) {
    case SdStatus::absent: return "No card inserted";
    case SdStatus::mounted: return "Card mounted";
    case SdStatus::mount_error: return "Card mount failed";
    default: return "Detect unavailable";
  }
}

void drawStaticStatus() {
  auto& display = M5.Display;
  display.fillScreen(TFT_BLACK);
  display.setTextColor(TFT_WHITE, TFT_BLACK);
  display.setTextSize(2);
  display.setCursor(8, 6);
  display.print("ToughC5 board check");

  display.setTextSize(1);
  display.setCursor(8, 35);
  display.printf("Board: %s", boardDetected ? "M5ToughC5" : "unidentified");
  display.setCursor(8, 50);
  display.printf("Display: %d x %d   rotation 1", display.width(),
                 display.height());
  display.setCursor(8, 95);
  display.printf("microSD: %s", sdText(sdStatus));

  display.drawRect(1, 139, display.width() - 2, display.height() - 140,
                   TFT_DARKGREY);
  display.setTextColor(TFT_LIGHTGREY, TFT_BLACK);
  display.setCursor(7, 145);
  display.print("TL");
  display.setCursor(display.width() - 21, 145);
  display.print("TR");
  display.setCursor(7, display.height() - 15);
  display.print("BL");
  display.setCursor(display.width() - 21, display.height() - 15);
  display.print("BR");
}

void drawTouchState() {
  auto& display = M5.Display;
  display.fillRect(8, 65, display.width() - 16, 11, TFT_BLACK);
  display.setTextColor(TFT_WHITE, TFT_BLACK);
  display.setCursor(8, 65);
  display.printf("Touch: %s", touching ? "pressed" : "released");
}

void drawTouchPoint() {
  auto& display = M5.Display;
  display.fillRect(8, 80, display.width() - 16, 11, TFT_BLACK);
  display.setTextColor(TFT_WHITE, TFT_BLACK);
  display.setCursor(8, 80);
  if (touchX >= 0) {
    display.printf("Last point: x=%d  y=%d", touchX, touchY);
  } else {
    display.print("Last point: touch the screen");
  }
}

void drawPower() {
  auto& display = M5.Display;
  const int16_t batteryMv = M5.Power.getBatteryVoltage();
  const int16_t usbMv = M5.Power.getVBUSVoltage();
  display.setTextColor(TFT_WHITE, TFT_BLACK);

  if (!powerDrawn || batteryMv != shownBatteryMv) {
    display.fillRect(8, 110, display.width() - 16, 11, TFT_BLACK);
    display.setCursor(8, 110);
    if (batteryMv > 0) {
      display.printf("Battery: %d mV", batteryMv);
    } else if (batteryMv == 0) {
      display.print("Battery: not detected");
    } else {
      display.print("Battery: reading pending");
    }
    shownBatteryMv = batteryMv;
  }
  if (!powerDrawn || usbMv != shownUsbMv) {
    display.fillRect(8, 125, display.width() - 16, 11, TFT_BLACK);
    display.setCursor(8, 125);
    if (usbMv >= 0) {
      display.printf("USB input: %d mV", usbMv);
    } else {
      display.print("USB input: unavailable");
    }
    shownUsbMv = usbMv;
  }
  powerDrawn = true;
}

void eraseMarker() {
  if (!markerVisible) return;
  // The marker is confined to the blank plot interior, away from labels and border.
  M5.Display.fillRect(markerX - 7, markerY - 7, 15, 15, TFT_BLACK);
  markerVisible = false;
}

void drawMarker() {
  auto& display = M5.Display;
  const int16_t width = display.width();
  const int16_t height = display.height();
  if (width < 80 || height < 200) return;

  // Fit all screen coordinates into the lower test area. The text keeps raw x/y.
  const int16_t x = constrain(touchX, 0, width - 1);
  const int16_t y = constrain(touchY, 0, height - 1);
  markerX = map(x, 0, width - 1, 34, width - 35);
  markerY = map(y, 0, height - 1, 163, height - 28);
  display.drawCircle(markerX, markerY, 6, TFT_YELLOW);
  display.drawLine(markerX - 4, markerY, markerX + 4, markerY, TFT_YELLOW);
  display.drawLine(markerX, markerY - 4, markerX, markerY + 4, TFT_YELLOW);
  markerVisible = true;
}

void updateTouch() {
  const auto detail = M5.Touch.getDetail();
  const bool pressed = detail.isPressed();
  if (pressed == touching &&
      (!pressed || (detail.x == touchX && detail.y == touchY))) {
    return;
  }

  eraseMarker();
  if (pressed) {
    touchX = detail.x;
    touchY = detail.y;
    drawTouchPoint();
    drawMarker();
  }
  if (pressed != touching) {
    touching = pressed;
    drawTouchState();
  }
}

}  // namespace

void setup() {
  Serial.begin(115200);
  M5.begin();
  M5.Display.setRotation(1);  // M5Stack's ToughC5 example: upright 320 x 240.
  boardDetected = M5.getBoard() == m5::board_t::board_M5ToughC5;
  if (boardDetected) {
    sdStatus = checkSd();
  }
  drawStaticStatus();
  drawTouchState();
  drawTouchPoint();
  drawPower();
  lastPowerMs = millis();
  Serial.printf("Board: %s, display: %dx%d, microSD: %s\n",
                boardDetected ? "M5ToughC5" : "unidentified",
                M5.Display.width(), M5.Display.height(), sdText(sdStatus));
}

void loop() {
  M5.update();
  updateTouch();
  if (millis() - lastPowerMs >= 1000) {
    drawPower();
    lastPowerMs = millis();
  }
  delay(10);
}
