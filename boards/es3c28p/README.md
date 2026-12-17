# ES3C28P / ES3N28P board support

This directory contains a standalone hardware check for the 2.8-inch LCDWiki
ESP32-S3 display. It brings up the 240 × 320 ILI9341V panel in portrait,
probes the ES3C28P's FT6336G touch controller, checks whether a microSD card
mounts, and shows the battery ADC reading. The ES3N28P uses the same display
and SD wiring but has no touch controller. The example starts no Wi-Fi or BLE
mode and creates no SD files.

The pin map comes from the [LCDWiki board page](https://www.lcdwiki.com/2.8inch_ESP32-S3_Display)
and [vendor schematic](https://www.lcdwiki.com/res/ES3C28P/2.8inch_ESP32-S3_Display_Schematic.pdf).
The ILI9341V panel uses LovyanGFX's alternate ILI9341 initialization table.
Its portrait direction matches the ILI9341 `MADCTL` setting used by TFT_eSPI;
the generic LovyanGFX direction mirrored text on the tested board.

| Part | Wiring |
| --- | --- |
| LCD | SPI SCLK 12, MOSI 11, MISO 13, CS 10, DC 46; backlight 45 active high; reset tied to ESP32-S3 EN |
| Touch | FT6336G I2C `0x38`, SDA 16, SCL 15, INT 17, reset 18 |
| microSD | Four-bit SDMMC CLK 38, CMD 40, D0 39, D1 41, D2 48, D3 47 |
| RGB LED | GPIO42 |
| Battery ADC | GPIO9 with a 2:1 voltage divider |

Build from the repository root with PlatformIO Core:

```powershell
pio run -d boards/es3c28p -e es3c28p-board-check
```

The build pins pioarduino platform 54.03.20 (Arduino-ESP32 3.2.0) and
LovyanGFX 1.3.1. To run the example, enter the ESP32-S3 ROM downloader by
holding BOOT while reconnecting USB, release BOOT, and upload to its port:

```powershell
pio run -d boards/es3c28p -e es3c28p-board-check -t upload --upload-port COMxx
```

Replace `COMxx` with the downloader port. Reconnect USB without BOOT if the
board stays in ROM download mode after upload. This example replaces the
application currently in flash; keep a backup of any firmware or data needed
before uploading. The microSD check mounts the card but does not create a test
file or modify its contents through the example code.

The board support and example code use the repository's MIT license. LovyanGFX
is a separately licensed dependency; retain its upstream license when
redistributing the library.
