# ToughC5 board check

This standalone PlatformIO project checks the M5Stack ToughC5 display, touch
coordinates, microSD detection, and basic battery and USB voltage readings. It
does not use the application code in the repository. It does not connect to
Wi-Fi or Bluetooth.

## Build

From this directory, run `pio run -e toughc5-board-check`. The project uses
the ESP32-C5 pioarduino platform and the M5Unified and M5GFX libraries. It
does not run an upload command automatically.

The screen should show an upright 320 x 240 status view. Touch each corner to
check the reported coordinates and crosshair position. The lower test area
maps the full screen to a smaller rectangle, keeping its marker clear of the
fixed labels. The coordinate text reports the unscaled touch location.
M5GFX detects the
ToughC5 through its M5PM1 and M5IOE1 controllers; the result appears on the
screen and serial output. The microSD status is
sampled at startup; reboot after inserting or removing a card. When a card is
present, the project only attempts to mount it. No test file is created and no
card contents are opened. With no card inserted, the expected message is
`No card inserted`.

Battery and USB voltage values come from `M5.Power`; a missing battery or an
unsupported reading is shown as such. This check does not change the charge
current or other power settings.

## Hardware references

- [ToughC5 product and pin information](https://docs.m5stack.com/en/core/ToughC5)
- [ToughC5 touch example](https://docs.m5stack.com/en/arduino/toughc5/touch)
- [ToughC5 microSD example](https://docs.m5stack.com/en/arduino/toughc5/microsd)
- [ToughC5 power example](https://docs.m5stack.com/en/arduino/toughc5/battery)
- [M5Tools ESP32-C5 PlatformIO configuration](https://github.com/m5stack/M5Tools/blob/master/platformio.ini)
