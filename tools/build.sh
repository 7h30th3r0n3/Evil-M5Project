#!/usr/bin/env bash
# Usage: tools/build.sh [board] [--upload /dev/ttyACMx] [--out DIR]
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BOARD="${1:-cardputer}"; shift || true
PORT=""; OUTDIR=""
while [ $# -gt 0 ]; do case "$1" in --upload) PORT="$2"; shift 2;; --out) OUTDIR="$2"; shift 2;; *) shift;; esac; done
# arduino-cli: use $ACLI if exported, else the repo author's local toolchain, else whatever is on $PATH.
# External builders just need arduino-cli installed (or ACLI=/path/to/arduino-cli tools/build.sh ...).
ACLI="${ACLI:-$HOME/cyber/dev/hardware/toolchain/arduino-cli}"
[ -x "$ACLI" ] || ACLI="$(command -v arduino-cli || echo arduino-cli)"
# Per-board FQBN + board define. Additive: cardputer is unchanged; core2 adds a
# second target. Core2 is a classic ESP32 (16MB flash, PSRAM) using the M5Unified
# backend; USB-OTG modules self-exclude via SOC_USB_OTG_SUPPORTED (see usb_ncm.cpp).
case "$BOARD" in
  core2)
    FQBN="m5stack:esp32:m5stack_core2:PartitionScheme=custom,PSRAM=enabled"
    # EVIL_BLE_DISABLED: the classic ESP32 (Core2) has only 128K of IRAM and the
    # m5stack core ships BLE on Bluedroid (dual-mode BT controller, libbtdm_app.a)
    # whose IRAM footprint alone is ~32K. With WiFi + PHY + libc already in IRAM
    # the link overflows iram0_0_seg by ~10.8K and there is NO arduino-cli lever
    # to recover it (WiFi IRAM opt is already off in the precompiled libs, and no
    # NimBLE host variant is shipped for the classic ESP32). So the whole BLE/BT
    # subsystem is gated out on Core2 to get a flashable binary; WiFi, SubGHz,
    # LoRa, display, input and USB-less modules stay fully functional. Restoring
    # BLE needs a custom SDK libs rebuild (NimBLE host, or a BLE-only controller
    # without HLI) which is out of scope here. See boards/core2 / radio.cpp.
    # BLE ENABLED on classic ESP32: requires the BLE-only-controller core patch (see memory
    # evil-v2-ble-classic-recovery) — m5stack esp32-libs/3.3.10 with BLE-only libbt.a (14.2.0) +
    # timers/event_groups moved to flash in sections.ld. Without that patch this overflows IRAM by
    # ~10.9K; re-apply the patch after any core reinstall or re-add -DEVIL_BLE_DISABLED here.
    BOARDDEF="-DBOARD_CORE2 -DEVIL_HAS_LFS -DEVIL_GPS_BAUD=9600"
    ;;
  cores3)
    # M5Stack CoreS3: ESP32-S3 (16MB flash, 8MB PSRAM), 320x240 ILI9342 + capacitive touch,
    # AXP2101 PMIC, native USB-OTG. Reuses the board_core2.cpp M5Unified backend verbatim
    # (it has ZERO board-specific #ifdefs - geometry/PMIC/buttons all go through M5Unified,
    # which auto-detects CoreS3). Unlike the classic-ESP32 Core2, the S3 has the IRAM headroom
    # for BLE, so BLE stays ENABLED; USB-OTG modules (Jiggler/BadUSB/SdUsb) also compile in
    # (SOC_USB_OTG_SUPPORTED). ARDUINO_USB_CDC_ON_BOOT=1 so Serial = the native USB-CDC.
    FQBN="m5stack:esp32:m5stack_cores3:PartitionScheme=custom,PSRAM=enabled"
    BOARDDEF="-DBOARD_CORES3 -DEVIL_HAS_LFS -DEVIL_GPS_BAUD=9600"
    ;;
  stickc)
    # M5StickC (2020, the original): ESP32-PICO-D4, 4MB flash, NO PSRAM, NO SD, NO buzzer.
    # 2 buttons only (BtnA=G37, BtnB=G39; no UP -> DOWN wraps for UP, handled in board_core2.cpp).
    # IR TX=G9 active-low. Same 4MB/EVIL_LITE constraints as the StickC-Plus v1.1: BLE off (IRAM),
    # HAT-heavy modules dropped (no HAT bus usage anyway).
    FQBN="m5stack:esp32:m5stack_stickc:FlashSize=4M,PartitionScheme=custom"
    BOARDDEF="-DBOARD_STICKC -DEVIL_BLE_DISABLED -DEVIL_LITE -DEVIL_HAS_LFS -DEVIL_GPS_BAUD=9600"
    ;;
  stickc_plus)
    # M5StickC-Plus (v1.1): classic ESP32-PICO-D4, 135x240 -> 240x135 landscape. Buttons SEL=37/
    # UP=0/DW=39. NO SD, NO touch, NO PSRAM. Reuses board_core2.cpp (M5Unified). BLE off.
    # 4MB flash: the EVIL_LITE firmware (HAT-heavy modules dropped) is ~3.15MB, which overflows the
    # built-in huge_app 3MB app slot by a hair. PartitionScheme=custom makes arduino-cli use the
    # sketch partitions.csv below (app0 = 0x340000 = 3.40MB), so it fits with ~260KB to spare and
    # NO module is dropped beyond the EVIL_LITE HAT set (this board has no HAT bus anyway).
    FQBN="m5stack:esp32:m5stack_stickc_plus:FlashSize=4M,PartitionScheme=custom"
    # EVIL_LITE drops the HAT-dependent heavy modules (Cap Sub-GHz/NFC/LoRaWAN/Chameleon, ~1MB of
    # code) so the firmware fits huge_app's 3MB app slot. Those need a CC1101/NFC/LoRa HAT the
    # StickC-Plus has no bus for anyway, so nothing usable is lost on this board.
    BOARDDEF="-DBOARD_STICKC_PLUS -DEVIL_BLE_DISABLED -DEVIL_LITE -DEVIL_HAS_LFS -DEVIL_GPS_BAUD=9600"
    ;;
  stickc_plus2)
    # M5StickC-Plus2: classic ESP32-PICO-V3 (embedded PSRAM), 135x240 ST7789 -> 240x135 landscape.
    # Buttons differ from Plus v1.1 (BtnPWR is a real GPIO button). NO SD, NO touch. BLE off.
    FQBN="m5stack:esp32:m5stack_stickc_plus2:PartitionScheme=custom,PSRAM=enabled"
    BOARDDEF="-DBOARD_STICKC_PLUS2 -DEVIL_HAS_LFS -DEVIL_GPS_BAUD=9600"   # BLE enabled: needs the BLE-only core patch (see core2 note)
    ;;
  sticks3)
    # M5StickS3: ESP32-S3 (8MB), 135x240 -> 240x135 landscape. 2 buttons only (SEL=11, DW=12).
    # NO microSD (user-confirmed) -> evilFS() uses the internal-flash LittleFS. BLE stays enabled.
    # PSRAM is OPI (octal) on this board (board default = PSRAM=opi); forcing PSRAM=enabled (=QSPI/quad)
    # made it fail to init ("quad_psram: wrong line mode"), so PSRAM went unused. PSRAM=opi fixes it.
    FQBN="m5stack:esp32:m5stack_sticks3:PartitionScheme=custom,PSRAM=opi"
    # PINGEQUA RF Pack S3 HAT (CC1101 + nRF24 + microSD on the shared SPI bus SCK5/MISO4/MOSI6):
    # SD on CS=7 is soft-probed via CMD0 (<15ms fallback to LittleFS when absent); CC1101
    # (CS=2/GDO0=3) and nRF24 (CSN=8/CE=1) are built-in StickS3 defaults (overridable via evilpins.conf).
    BOARDDEF="-DBOARD_STICKS3 -DEVIL_HAS_LFS -DEVIL_GPS_BAUD=9600 -DEVIL_SD_CS=7 -DEVIL_SD_SCK=5 -DEVIL_SD_MISO=4 -DEVIL_SD_MOSI=6"
    ;;
  corefire)
    # M5Stack Fire: classic ESP32 (16MB, PSRAM), 320x240, 3 physical buttons (BtnA/B/C like Core2),
    # SD on the M5 bus (cs=4), NO touch. Reuses the Core2 M5Unified backend verbatim. BLE off (IRAM).
    FQBN="m5stack:esp32:m5stack_fire:PartitionScheme=custom,PSRAM=enabled"
    BOARDDEF="-DBOARD_COREFIRE -DEVIL_HAS_LFS -DEVIL_GPS_BAUD=9600"   # BLE enabled: needs the BLE-only core patch (see core2 note)
    ;;
  generic)
    # Family-C pilot: a plain ESP32-S3 + ST7789 over SPI, driven by Evil's own
    # LovyanGFX backend (boards/generic), NOT M5Unified. All panel/SD/button pins
    # come from -DEVIL_* here, so the same backend serves ~33 Bruce-class boards by
    # changing numbers. 32M/app5M is a compile-validation layout (the app is ~3.8MB);
    # a real board picks its own flash size + a custom 4MB-app partition.
    FQBN="esp32:esp32:esp32s3:FlashSize=32M,PartitionScheme=app5M_fat24M_32MB,PSRAM=disabled"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_PANEL_ST7789 -DEVIL_SD_CS=10 -DEVIL_SD_MISO=13 -DEVIL_BTN_UP=0 -DEVIL_BTN_DOWN=47 -DEVIL_BTN_SELECT=14 -DEVIL_BTN_BACK=21"
    ;;
  generic-cardputer)
    # HW validation of the generic LovyanGFX backend on a board we physically have:
    # the Cardputer is an ESP32-S3 + ST7789, so boards/generic (NOT M5Unified) can
    # drive its panel. Cardputer FQBN = 8M + custom 4MB-app partition (fits the ~3.8MB
    # app). Display pins are the generic defaults (= Cardputer); set the Cardputer SD
    # pins (CS12/SCK40/MISO39/MOSI14). No GPIO buttons -> drive via the serial harness.
    FQBN="m5stack:esp32:m5stack_cardputer:FlashSize=8M,PartitionScheme=custom,PSRAM=disabled"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_PANEL_ST7789 -DEVIL_SD_CS=12 -DEVIL_SD_SCK=40 -DEVIL_SD_MISO=39 -DEVIL_SD_MOSI=14 -DEVIL_TFT_RGBORDER=true -DEVIL_TFT_OFFX=52 -DEVIL_TFT_OFFY=40"
    ;;
  generic-cyd)
    # HW test of the generic backend on a NON-M5 board: CYD (ESP32-2432S028R),
    # classic ESP32 + ILI9341 320x240, no PMIC (display directly driven), SD on a
    # SEPARATE VSPI bus from the HSPI display. BLE off (classic-ESP32 IRAM, like core2).
    # Standard CYD-2432S028R pins: TFT HSPI SCLK14/MOSI13/MISO12/CS15/DC2/RST-1/BL21,
    # SD VSPI SCK18/MISO19/MOSI23/CS5. ILI9341 is NOT inverted and is BGR.
    # GPS (the CYD's "Port A"): the spare CN1 header exposes GPIO22 + GPIO27 (3V3/GND too), so a
    # UART GPS unit goes on EVIL_GPS_RX=22 / EVIL_GPS_TX=27 at 9600 (bare u-blox/M5 GPS default).
    # GPIO22 is also on the P3 header; GPIO35 (P3) is input-only if you prefer it as RX. (From docs,
    # needs HW validation.)
    # PartitionScheme=custom -> the esp32 core reads build-dir partitions.csv for the linker app
    # size too (not just the flashed table), so the 3.25MB app slot (below) applies and the
    # ILI934x build + LittleFS lib fits (huge_app capped the app at 3MB and overflowed with LFS).
    FQBN="esp32:esp32:esp32:FlashSize=4M,PartitionScheme=custom"
    # ILI9342 driver (M5GFX has no ILI9341; register-compatible) is landscape-native
    # 320x240 -> setRotation 0 for landscape (NOT 1, which gave portrait). RGB order
    # flipped to RGB (colors were wrong in BGR).
    BOARDDEF="-DBOARD_GENERIC -DEVIL_BLE_DISABLED -DEVIL_PANEL_ILI9341 -DEVIL_HAS_LFS -DEVIL_GPS_RX=22 -DEVIL_GPS_TX=27 -DEVIL_GPS_BAUD=9600 \
-DEVIL_TFT_SCLK=14 -DEVIL_TFT_MOSI=13 -DEVIL_TFT_MISO=12 -DEVIL_TFT_CS=15 -DEVIL_TFT_DC=2 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=21 \
-DEVIL_TFT_WIDTH=320 -DEVIL_TFT_HEIGHT=240 -DEVIL_TFT_SETROT=0 -DEVIL_TFT_INVERT=true -DEVIL_TFT_RGBORDER=false -DEVIL_TFT_OFFX=0 -DEVIL_TFT_OFFY=0 \
-DEVIL_SD_CS=5 -DEVIL_SD_SCK=18 -DEVIL_SD_MISO=19 -DEVIL_SD_MOSI=23 \
-DEVIL_TOUCH_CS=33 -DEVIL_TOUCH_CLK=25 -DEVIL_TOUCH_MOSI=32 -DEVIL_TOUCH_MISO=39 -DEVIL_TOUCH_IRQ=36"
    ;;
  generic-cyd2)
    # SECOND CYD unit (ESP32-2432S028R) = a GENUINE ILI9341. HW probe (decoy with LovyanGFX's real
    # Panel_ILI9341): colours correct with invert=false + BGR, image just 180deg off at rotation 1.
    # With M5GFX's ILI9342 init (generic-cyd) it glitches; with ST7789 it goes all-white. So: use
    # the vendored REAL ILI9341 (EVIL_PANEL_ILI9341_REAL -> boards/generic/Panel_ILI9341_evil.hpp),
    # native portrait 240x320, SETROT=3 for upright landscape (rotation 1 was 180deg), invert OFF,
    # BGR. (CYD #1 stays on generic-cyd / ILI9342.) Pins/touch/SD identical to generic-cyd.
    FQBN="esp32:esp32:esp32:FlashSize=4M,PartitionScheme=custom"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_LITE -DEVIL_PANEL_ILI9341_REAL -DEVIL_HAS_LFS -DEVIL_GPS_RX=22 -DEVIL_GPS_TX=27 -DEVIL_GPS_BAUD=9600 ${EVIL_EXTRA_DEF:-} \
-DEVIL_TFT_SCLK=14 -DEVIL_TFT_MOSI=13 -DEVIL_TFT_MISO=12 -DEVIL_TFT_CS=15 -DEVIL_TFT_DC=2 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=21 \
-DEVIL_TFT_WIDTH=240 -DEVIL_TFT_HEIGHT=320 -DEVIL_TFT_SETROT=3 -DEVIL_TFT_INVERT=false -DEVIL_TFT_RGBORDER=false -DEVIL_TFT_OFFX=0 -DEVIL_TFT_OFFY=0 \
-DEVIL_SD_CS=5 -DEVIL_SD_SCK=18 -DEVIL_SD_MISO=19 -DEVIL_SD_MOSI=23 \
-DEVIL_TOUCH_CS=33 -DEVIL_TOUCH_CLK=25 -DEVIL_TOUCH_MOSI=32 -DEVIL_TOUCH_MISO=39 -DEVIL_TOUCH_IRQ=36"
    ;;
  generic-cyd-auto)
    # UNIVERSAL CYD build: self-configures for either panel at boot. The ESP32-2432S028R ships as
    # a genuine ILI9341 (generic-cyd2) OR an ILI9342 variant (generic-cyd); the two units are
    # USB-indistinguishable, so instead of two firmwares this one reads the controller ID register
    # (0xD3 RDID4) over MISO at boot and picks the matching init + rotation + invert itself
    # (EVIL_PANEL_CYD_AUTO -> lgfx_generic.h evilInitAuto()). Safe fallback on an unreadable ID =
    # ILI9342 (the original generic-cyd). Flash this to BOTH CYDs without telling them apart.
    # W/H/SETROT/INVERT come from the detected panel at runtime, NOT from -DEVIL_TFT_* here.
    FQBN="esp32:esp32:esp32:FlashSize=4M,PartitionScheme=custom"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_BLE_DISABLED -DEVIL_PANEL_CYD_AUTO -DEVIL_HAS_LFS -DEVIL_GPS_RX=22 -DEVIL_GPS_TX=27 -DEVIL_GPS_BAUD=9600 \
-DEVIL_TFT_SCLK=14 -DEVIL_TFT_MOSI=13 -DEVIL_TFT_MISO=12 -DEVIL_TFT_CS=15 -DEVIL_TFT_DC=2 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=21 \
-DEVIL_TFT_RGBORDER=false -DEVIL_TFT_OFFX=0 -DEVIL_TFT_OFFY=0 \
-DEVIL_SD_CS=5 -DEVIL_SD_SCK=18 -DEVIL_SD_MISO=19 -DEVIL_SD_MOSI=23 \
-DEVIL_TOUCH_CS=33 -DEVIL_TOUCH_CLK=25 -DEVIL_TOUCH_MOSI=32 -DEVIL_TOUCH_MISO=39 -DEVIL_TOUCH_IRQ=36"
    ;;
  generic-tdeck)
    # LilyGo T-Deck (standard COLOR ST7789 320x240, ESP32-S3 16MB/8MB OPI PSRAM). NOT the Pro
    # (e-paper). GPIO10 = peripheral power-enable: MUST be HIGH before the panel inits (handled by
    # EVIL_POWERON in board_generic.cpp) or the screen stays black. Display, SD and LoRa share one
    # SPI bus (SCK40/MOSI41/MISO38). ST7789 native-portrait 240x320 -> SETROT=1 for landscape.
    # Nav: trackball on G3(up)/G15(down) + click G0(select); the QWERTY keyboard (I2C 0x55,
    # SDA18/SCL8) is wired separately (EVIL_TDECK_KBD). Pins: Xinyuan-LilyGO/T-Deck utilities.h.
    FQBN="esp32:esp32:esp32s3:FlashSize=16M,PartitionScheme=custom,PSRAM=opi"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_PANEL_ST7789 -DEVIL_HAS_LFS -DEVIL_POWERON=10 -DEVIL_TDECK_KBD \
-DEVIL_TFT_SCLK=40 -DEVIL_TFT_MOSI=41 -DEVIL_TFT_MISO=38 -DEVIL_TFT_CS=12 -DEVIL_TFT_DC=11 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=42 \
-DEVIL_TFT_WIDTH=240 -DEVIL_TFT_HEIGHT=320 -DEVIL_TFT_SETROT=1 -DEVIL_TFT_INVERT=true -DEVIL_TFT_RGBORDER=false \
-DEVIL_SD_CS=39 -DEVIL_SD_SCK=40 -DEVIL_SD_MISO=38 -DEVIL_SD_MOSI=41 \
-DEVIL_KBD_SDA=18 -DEVIL_KBD_SCL=8 -DEVIL_TB_UP=3 -DEVIL_TB_DOWN=15 -DEVIL_TB_LEFT=1 -DEVIL_TB_RIGHT=2 -DEVIL_TB_CLICK=0 \
-DEVIL_HAS_LORA -DEVIL_LORA_NSS=9 -DEVIL_LORA_IRQ=45 -DEVIL_LORA_RST=17 -DEVIL_LORA_BUSY=13 \
-DEVIL_GPS_RX=44 -DEVIL_GPS_TX=43 -DEVIL_GPS_BAUD=38400"
    # Onboard SX1262 LoRa (CS9/DIO1 45/RST17/BUSY13) shares the display SPI bus (SCK40/MOSI41/MISO38);
    # GPS UART (RX44/TX43) is populated on the T-Deck Plus. SX1262 + display on ONE bus: runtime SPI
    # arbitration vs lgfx is the thing to validate on hardware (LoRaWAN sniffer / PoisonMesh / PoisonCore).
    ;;
  generic-tpager)
    # LilyGo T-LoRa Pager (ESP32-S3 16MB / 8MB QSPI PSRAM). NOT the same HW as the T-Deck:
    #  - Display ST7796 480x222 (native portrait 222x480, offset_x 49) -> vendored Panel_ST7796_evil.hpp
    #    (M5GFX ships only ST7789/ILI9342). SETROT=1 for landscape.
    #  - Input: QWERTY via TCA8418 matrix on I2C 0x34 (NOT the T-Deck's 0x55 co-proc) + a rotary wheel
    #    (A=G40 B=G41 click=G7, direct GPIO). Both wired under EVIL_TPAGER in board_generic.cpp.
    #  - XL9555 I2C expander @ 0x20 power-gates display-RST + LoRa/GPS/SD/keyboard EN (there is NO
    #    single power GPIO like the T-Deck's G10) -> tpagerExpanderBegin() must run FIRST in begin().
    #  - One shared SPI bus (SCK35/MOSI34/MISO33): Display CS38, LoRa CS36, SD CS21, NFC CS39.
    #  - Native USB CDC (debug console on for bring-up). Pins: LilyGoLib variants/lilygo_tlora_pager.
    FQBN="esp32:esp32:esp32s3:FlashSize=16M,PartitionScheme=custom,PSRAM=enabled,CDCOnBoot=cdc"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_PANEL_ST7796 -DEVIL_HAS_LFS -DEVIL_TPAGER \
-DEVIL_TFT_SCLK=35 -DEVIL_TFT_MOSI=34 -DEVIL_TFT_MISO=33 -DEVIL_TFT_CS=38 -DEVIL_TFT_DC=37 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=42 \
-DEVIL_TFT_WIDTH=222 -DEVIL_TFT_HEIGHT=480 -DEVIL_TFT_OFFX=49 -DEVIL_TFT_SETROT=3 -DEVIL_TFT_INVERT=true -DEVIL_TFT_RGBORDER=false \
-DEVIL_SD_CS=21 -DEVIL_SD_SCK=35 -DEVIL_SD_MISO=33 -DEVIL_SD_MOSI=34 \
-DEVIL_ROT_A=40 -DEVIL_ROT_B=41 -DEVIL_ROT_CLICK=7 -DEVIL_KBD_SDA=3 -DEVIL_KBD_SCL=2 \
-DEVIL_HAS_LORA -DEVIL_LORA_NSS=36 -DEVIL_LORA_IRQ=14 -DEVIL_LORA_RST=47 -DEVIL_LORA_BUSY=48 \
-DEVIL_GPS_RX=12 -DEVIL_GPS_TX=4 -DEVIL_GPS_BAUD=9600"
    ;;
  generic-awok-mini)
    # AWOK Dual ESP32 Mini v2 (white/display port): classic ESP32-D0WD-V3, 16MB flash, NO PSRAM.
    # Display = ST7735S 128x128, mounted UPSIDE-DOWN -> offset_rotation=2 (EVIL_TFT_ROT) + setRotation 0
    # (SETROT), offset_x=2/offset_y=1, backlight GPIO32 ACTIVE-LOW (BL_ON=false). Display + SD share ONE
    # VSPI bus (SCK18/MISO19/MOSI23), like the HAT boards (bus_shared=true). SPI clock capped at 20MHz
    # (ST7735S limit). Input = real 5-way joystick (discrete active-low switches, NOT a pulse encoder):
    # UP=36 DOWN=35 LEFT=13 RIGHT=39 CENTER=34 (34/35/36/39 are input-only with external PCB pull-ups;
    # 13 uses the internal pull-up). Centre short=SELECT / long=BACK; in text fields the joystick drives
    # an on-screen keyboard. GPS on UART2 RX21/TX22 @9600. BLE OFF by default (classic-ESP32 IRAM, like
    # the CYD); set EVIL_BLE_NIMBLE=1 for the NimBLE-core swap to re-enable the BLE modules.
    # Unavailable by HW (pin collisions / S3-only): CC1101/NFC/LoRa (CS=5 == LCD RST=5), USB-HID, IR.
    FQBN="esp32:esp32:esp32:FlashSize=16M,PartitionScheme=custom"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_BLE_DISABLED -DEVIL_PANEL_ST7735S -DEVIL_HAS_LFS -DEVIL_SMALL_UI -DEVIL_TFT_SPI_HOST=SPI3_HOST \
-DEVIL_TFT_SCLK=18 -DEVIL_TFT_MOSI=23 -DEVIL_TFT_MISO=19 -DEVIL_TFT_CS=17 -DEVIL_TFT_DC=16 -DEVIL_TFT_RST=5 -DEVIL_TFT_BL=32 -DEVIL_TFT_BL_ON=false \
-DEVIL_TFT_WIDTH=128 -DEVIL_TFT_HEIGHT=128 -DEVIL_TFT_OFFX=2 -DEVIL_TFT_OFFY=1 -DEVIL_TFT_ROT=2 -DEVIL_TFT_SETROT=0 -DEVIL_TFT_INVERT=false -DEVIL_TFT_RGBORDER=false -DEVIL_TFT_FREQ=20000000 \
-DEVIL_SD_CS=4 -DEVIL_SD_SCK=18 -DEVIL_SD_MISO=19 -DEVIL_SD_MOSI=23 \
-DEVIL_JOY_UP=36 -DEVIL_JOY_DOWN=35 -DEVIL_JOY_LEFT=13 -DEVIL_JOY_RIGHT=39 -DEVIL_JOY_CENTER=34 \
-DEVIL_GPS_RX=21 -DEVIL_GPS_TX=22 -DEVIL_GPS_BAUD=9600"
    ;;
  generic-awok-touch)
    # AWOK Dual ESP32 Touch v2: classic ESP32-D0WD-V3, 16MB flash, NO PSRAM. Display = ILI9341 240x320
    # (genuine -> vendored Panel_ILI9341_evil, portrait-native), backlight GPIO32 ACTIVE-HIGH (BL_ON=true),
    # RST tied (-1). Input = XPT2046 RESISTIVE touch sharing the display's VSPI bus (SCK18/MISO19/MOSI23),
    # own CS=21 -> EVIL_TOUCH_LGFX reads it through the vendored lgfx driver (the generic bit-bang path
    # can't be used: it would re-mux the display's SCLK pin). Display + SD + touch all on ONE VSPI bus.
    # SD CS=14. GPS on UART2 RX4/TX13 @115200. BLE OFF by default (classic-ESP32 IRAM); EVIL_BLE_NIMBLE=1
    # re-enables it via the NimBLE-core swap. Renders NATIVELY at 240x320 (V2 improvement: V1 up-scaled a
    # 128 UI). Touch raw calibration below is the AWOK XPT2046 extent; nav-zone thresholds keep CYD
    # defaults and want HW tuning. Unavailable by HW (S3-only / pin reuse): USB-HID, IR, CC1101/NFC.
    FQBN="esp32:esp32:esp32:FlashSize=16M,PartitionScheme=custom"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_BLE_DISABLED -DEVIL_PANEL_ILI9341_REAL -DEVIL_HAS_LFS -DEVIL_NO_8BPP_CANVAS -DEVIL_TFT_SPI_HOST=SPI3_HOST -DEVIL_UI_SCALE_BY_WIDTH \
-DEVIL_TFT_SCLK=18 -DEVIL_TFT_MOSI=23 -DEVIL_TFT_MISO=19 -DEVIL_TFT_CS=17 -DEVIL_TFT_DC=16 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=32 -DEVIL_TFT_BL_ON=true \
-DEVIL_TFT_WIDTH=240 -DEVIL_TFT_HEIGHT=320 -DEVIL_TFT_OFFX=0 -DEVIL_TFT_OFFY=0 -DEVIL_TFT_ROT=2 -DEVIL_TFT_SETROT=0 -DEVIL_TFT_INVERT=false -DEVIL_TFT_RGBORDER=false \
-DEVIL_SD_CS=14 -DEVIL_SD_SCK=18 -DEVIL_SD_MISO=19 -DEVIL_SD_MOSI=23 \
-DEVIL_TOUCH_LGFX -DEVIL_TOUCH_CS=21 -DEVIL_TOUCH_IRQ=-1 \
-DEVIL_TOUCH_INVX -DEVIL_TOUCH_XMIN=245 -DEVIL_TOUCH_XMAX=3835 -DEVIL_TOUCH_YMIN=300 -DEVIL_TOUCH_YMAX=3760 \
-DEVIL_TOUCH_YUP=1453 -DEVIL_TOUCH_YDN=2607 -DEVIL_TOUCH_XMID=2040 \
-DEVIL_GPS_RX=4 -DEVIL_GPS_TX=13 -DEVIL_GPS_BAUD=115200"
    ;;
  generic-awok-c5-mini)
    # AWOK Dual C5 Mini (screen/white chip): ESP32-C5 (RISC-V, DUAL-BAND 2.4+5GHz), 8MB flash, PSRAM.
    # Pins from DAG's canonical awokxdag board_pins.h (github.com/dagnazty/awokxdag). Display = ST7735
    # 128x128 (greentab), shared SPI SCK6/MISO2/MOSI7, CS23/DC24/RST-1, backlight GPIO5 ACTIVE-LOW.
    # Input = 5 discrete buttons (NOT a joystick, but the same active-low 5-way handling): UP=4 DOWN=9
    # LEFT=0 RIGHT=8 CENTER=1 (internal pull-ups). GPS UART1 RX14/TX13 @115200. SD CS10 on the shared
    # SPI bus. The orange "bridge" C5 (ESP-NOW radio co-processor) is a separate flash (generic-awok-
    # c5-bridge, TODO). 5GHz scanning is native to the C5 -> verify V2's scanner enables band 2 on HW.
    # BLE ON: the esp32c5 core ships NimBLE, so V2's BLE modules compile directly (no core patch, no
    # EVIL_BLE_DISABLED) -> restores the V1 AWOK BLE capability, and dual-band + BLE together.
    FQBN="esp32:esp32:esp32c5:FlashSize=8M,PartitionScheme=custom,PSRAM=enabled"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_PANEL_ST7735S -DEVIL_HAS_LFS -DEVIL_DUALBAND -DEVIL_SMALL_UI -DEVIL_CATMENU_ZOOM=4 \
-DEVIL_TFT_SCLK=6 -DEVIL_TFT_MOSI=7 -DEVIL_TFT_MISO=2 -DEVIL_TFT_CS=23 -DEVIL_TFT_DC=24 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=5 -DEVIL_TFT_BL_ON=false \
-DEVIL_TFT_WIDTH=128 -DEVIL_TFT_HEIGHT=128 -DEVIL_TFT_OFFX=2 -DEVIL_TFT_OFFY=31 -DEVIL_TFT_ROT=2 -DEVIL_TFT_SETROT=0 -DEVIL_TFT_INVERT=false -DEVIL_TFT_RGBORDER=false -DEVIL_TFT_FREQ=20000000 \
-DEVIL_SD_CS=10 -DEVIL_SD_SCK=6 -DEVIL_SD_MISO=2 -DEVIL_SD_MOSI=7 \
-DEVIL_JOY_UP=4 -DEVIL_JOY_DOWN=9 -DEVIL_JOY_LEFT=0 -DEVIL_JOY_RIGHT=8 -DEVIL_JOY_CENTER=1 \
-DEVIL_GPS_RX=14 -DEVIL_GPS_TX=13 -DEVIL_GPS_BAUD=115200"
    ;;
  generic-awok-c5-touch)
    # AWOK Dual C5 Touch (screen/white chip): ESP32-C5 (RISC-V, DUAL-BAND 2.4+5GHz), 8MB flash, PSRAM.
    # Pins from DAG's canonical awokxdag board_pins.h. Display = ILI9341 240x320 (genuine -> vendored
    # Panel_ILI9341_evil), shared SPI SCK6/MISO2/MOSI7, CS23/DC24/RST-1, backlight GPIO8 ACTIVE-HIGH.
    # Input = XPT2046 resistive touch on the SAME SPI bus, CS3 -> EVIL_TOUCH_LGFX (lgfx driver, not
    # bit-bang). Calibration = DAG's confirmed C5 portrait extents. GPS UART1 RX14/TX13 @115200. SD
    # CS10 shared bus. Orange bridge C5 = separate flash (TODO). 5GHz native -> verify on HW. BLE ON
    # (esp32c5 core ships NimBLE -> V2 BLE modules compile directly, no core patch).
    FQBN="esp32:esp32:esp32c5:FlashSize=8M,PartitionScheme=custom,PSRAM=enabled"
    BOARDDEF="-DBOARD_GENERIC -DEVIL_PANEL_ILI9341_REAL -DEVIL_HAS_LFS -DEVIL_DUALBAND -DEVIL_UI_SCALE_BY_WIDTH \
-DEVIL_TFT_SCLK=6 -DEVIL_TFT_MOSI=7 -DEVIL_TFT_MISO=2 -DEVIL_TFT_CS=23 -DEVIL_TFT_DC=24 -DEVIL_TFT_RST=-1 -DEVIL_TFT_BL=8 -DEVIL_TFT_BL_ON=true \
-DEVIL_TFT_WIDTH=240 -DEVIL_TFT_HEIGHT=320 -DEVIL_TFT_OFFX=0 -DEVIL_TFT_OFFY=0 -DEVIL_TFT_ROT=2 -DEVIL_TFT_SETROT=0 -DEVIL_TFT_INVERT=false -DEVIL_TFT_RGBORDER=false \
-DEVIL_SD_CS=10 -DEVIL_SD_SCK=6 -DEVIL_SD_MISO=2 -DEVIL_SD_MOSI=7 \
-DEVIL_TOUCH_LGFX -DEVIL_TOUCH_CS=3 -DEVIL_TOUCH_IRQ=-1 \
-DEVIL_TOUCH_INVX -DEVIL_TOUCH_XMIN=245 -DEVIL_TOUCH_XMAX=3835 -DEVIL_TOUCH_YMIN=300 -DEVIL_TOUCH_YMAX=3760 \
-DEVIL_TOUCH_YUP=1453 -DEVIL_TOUCH_YDN=2607 -DEVIL_TOUCH_XMID=2040 \
-DEVIL_GPS_RX=14 -DEVIL_GPS_TX=13 -DEVIL_GPS_BAUD=115200"
    ;;
  tab5)
    # M5Stack Tab5 = ESP32-P4 (RISC-V) + C6 radio over ESP-Hosted SDIO. Needs the SEPARATE P4
    # toolchain (core m5stack:esp32 3.3.9 + patched libespressif__esp_hosted.a with SDIO RX in
    # PSRAM). Building with the default ~/.arduino15 core 3.3.10 compiles but is NOT the validated
    # stack, so the env is forced here. Backend = boards/core2 (M5Unified), guarded BOARD_TAB5.
    P4TC="$HOME/cyber/dev/hardware/toolchain-p4"
    export ARDUINO_DIRECTORIES_DATA="$P4TC/data" ARDUINO_DIRECTORIES_DOWNLOADS="$P4TC/downloads" ARDUINO_DIRECTORIES_USER="$P4TC/user"
    FQBN="m5stack:esp32:m5stack_tab5:PartitionScheme=custom,PSRAM=enabled"
    BOARDDEF="-DBOARD_TAB5"
    ;;
  corep4x)
    # M5Stack CoreP4X = ESP32-P4 (RISC-V) + C6 radio (SDIO) + IP101GRI Ethernet PHY.
    # 2.64" 480x480 MIPI-DSI, touch CST3530, IMU LSM6DS3TR-C, 3x USB, IR TX/RX.
    # Same P4 arch as Tab5. Board def in core 3.3.10 (m5stack_corep4x variant).
    FQBN="m5stack:esp32:m5stack_corep4x:FlashSize=16M,PartitionScheme=custom,PSRAM=enabled"
    BOARDDEF="-DBOARD_COREP4X -DBOARD_TAB5 -DEVIL_HAS_LFS -DEVIL_CATMENU_ZOOM=1"
    ;;
  papermono)
    # M5Stack PaperMono (C153): ESP32-S3R8 (16MB flash, 8MB OPI PSRAM), 3.97" e-paper 480x800
    # SSD1677 (monochrome, 4-level grayscale). LoRa SX1262 + NFC ST25R3916 onboard. Touch
    # FT6336G, 2 buttons (A=G2, B=G3), buzzer, IMU, microSD on the native 4-bit slot.
    # Backend = boards/core2 (M5Unified). Same S3 arch as Cardputer/CoreS3.
    FQBN="m5stack:esp32:m5stack_papermono:FlashSize=16M,PartitionScheme=custom,PSRAM=opi"
    BOARDDEF="-DBOARD_PAPERMONO -DEVIL_HAS_LFS -DEVIL_LORA_NSS=41 -DEVIL_LORA_IRQ=5 -DEVIL_LORA_RST=-1 -DEVIL_LORA_BUSY=21 -DEVIL_LORA_LDO=true"
    ;;
  cardputer|*)
    FQBN="m5stack:esp32:m5stack_cardputer:FlashSize=8M,PartitionScheme=custom,PSRAM=disabled"
    # EVIL_HAS_LFS: the Cardputer HAS an SD slot, but its 8MB custom table already reserves a 4MB
    # "spiffs" partition (0x410000, see the default partition case below). Linking LittleFS lets a
    # card-less Cardputer fall back to that internal flash for the whole /evil tree (portal page,
    # wordlists, config, logs) -> parity with every other board. With a card present storage() uses
    # SD and ignores LittleFS, so the normal case is byte-identical. App ~3.79MB + ~31KB LittleFS
    # still fits the 4MB app0 partition.
    BOARDDEF="-DBOARD_CARDPUTER -DEVIL_HAS_LFS"
    ;;
esac

# NimBLE lib swap (classic ESP32): set EVIL_BLE_NIMBLE=1 to drop -DEVIL_BLE_DISABLED and
# re-enable the ~15 BLE modules on Core2/CoreFire/StickC+1.1/+2/CYD. Requires the core's
# esp32-libs/3.3.10 to be a NimBLE build (CONFIG_BT_NIMBLE_ENABLED=y); the stock core ships
# Bluedroid which does NOT compile the NimBLE-only module APIs. Default (unset) keeps the
# Bluedroid-safe disabled build. See memory evil-v2-control-accessibility (NimBLE swap).
[ -n "$EVIL_BLE_NIMBLE" ] && BOARDDEF="${BOARDDEF//-DEVIL_BLE_DISABLED/}"

# Vendored core-library fixes (idempotent). The stock M5Stack/arduino-esp32 BLE
# library reboots on BLE scanning (unbounded accumulation in parseAdvertisement);
# patches/ holds the fix, applied here so builds are reproducible on a fresh core.
CORE="$HOME/.arduino15/packages/m5stack/hardware/esp32/3.3.10"
BLEADV="$CORE/libraries/BLE/src/BLEAdvertisedDevice.cpp"
if [ -f "$BLEADV" ] && ! grep -q 'parse each advertisement independently' "$BLEADV"; then
  patch -p1 -d "$CORE" < "$ROOT/patches/ble-advertiseddevice-no-accumulate.patch" >/dev/null && echo "[build] applied BLE no-accumulate patch"
fi

# M5GFX 0.2.24 Cardputer-ADV autodetect fix (idempotent): when an expansion HAT
# pulls GPIO5 & GPIO6 HIGH at boot, M5GFX overwrites the GPIO bitmask `result`
# during the VAMeter I2C probe, clearing bits 2..3 (G8/G9) and misidentifying
# Cardputer-ADV (hw=24) as legacy Cardputer (hw=14).
M5GFX_DIR=""
if [ -n "${ARDUINO_DIRECTORIES_USER:-}" ] && [ -f "$ARDUINO_DIRECTORIES_USER/libraries/M5GFX/src/M5GFX.cpp" ]; then
  M5GFX_DIR="$ARDUINO_DIRECTORIES_USER/libraries/M5GFX"
else
  USER_SKETCH="$("$ACLI" config get directories.user 2>/dev/null || true)"
  for _d in "$USER_SKETCH" "$HOME/Arduino" "$HOME/Documents/Arduino"; do
    if [ -n "$_d" ] && [ -f "$_d/libraries/M5GFX/src/M5GFX.cpp" ]; then
      M5GFX_DIR="$_d/libraries/M5GFX"
      break
    fi
  done
fi
if [ -n "$M5GFX_DIR" ] && grep -q 'result = (m5gfx::i2c::transactionWrite(1, 0x40' "$M5GFX_DIR/src/M5GFX.cpp"; then
  patch -p1 -d "$M5GFX_DIR" < "$ROOT/patches/m5gfx-cardputer-adv-autodetect.patch" >/dev/null && echo "[build] applied M5GFX Cardputer-ADV autodetect patch"
fi

# SSH Shell needs LibSSH-ESP32 (real SSH session in src/modules/net/ssh_backend.cpp).
# Install it into the toolchain sketchbook once, idempotently.
if ! "$ACLI" lib list 2>/dev/null | grep -qi 'LibSSH-ESP32'; then
  "$ACLI" lib install "LibSSH-ESP32" >/dev/null 2>&1 && echo "[build] installed LibSSH-ESP32"
fi

# Boot MP3 (V1 startup sound) uses the vendored header-only minimp3 decoder
# (boards/cardputer/minimp3.h) -> M5.Speaker.playRaw; no library to install
# (ESP8266Audio pulls the legacy I2S driver, which aborts at startup).
# USB-CDC-on-boot stays off: the T-Deck display only comes up with CDC_ON_BOOT=0 (enabling the
# USB-CDC console gave a black panel, likely a USB re-enumeration / init-order clash). The serial
# console on the T-Deck is therefore on UART0 (GPIO43), reachable with a USB-UART adapter.
LIT="-mtext-section-literals -DARDUINO_USB_CDC_ON_BOOT=0 $BOARDDEF"
# Tab5: -mtext-section-literals is an Xtensa-only flag (invalid on RISC-V), and the serial console
# (shot/menu/run/state, c6flashstream) lives on the P4 USB-Serial-JTAG -> CDC on boot must stay on.
[ "$BOARD" = "tab5" ] && LIT="-DARDUINO_USB_CDC_ON_BOOT=1 $BOARDDEF"
[ "$BOARD" = "corep4x" ] && LIT="-DARDUINO_USB_CDC_ON_BOOT=1 $BOARDDEF"
# AWOK Dual C5 (ESP32-C5, RISC-V): same Xtensa-flag exclusion as the Tab5. CDC stays OFF on boot
# (DAG's AWOK C5 build disables USB-CDC; the serial console is on UART0) -> console via USB-UART.
case "$BOARD" in generic-awok-c5-*) LIT="-DARDUINO_USB_CDC_ON_BOOT=0 $BOARDDEF";; esac
# Sketch dir: when EVIL_SKETCH_DIR is set, reuse a STABLE path so arduino-cli's
# per-sketch-path object cache (~/.cache/arduino/sketches/<hash>) is reused and
# only changed files recompile. cp --preserve=timestamps keeps unchanged files'
# mtimes older than their cached .o so the compiler skips them. Default (unset):
# a fresh mktemp dir, i.e. the original always-clean behavior.
if [ -n "$EVIL_SKETCH_DIR" ]; then B="$EVIL_SKETCH_DIR/EvilV2"; else B="$(mktemp -d)/EvilV2"; fi
mkdir -p "$B/src"
INO=$(ls "$ROOT"/*.ino | head -1)
cp --preserve=timestamps "$INO" "$B/EvilV2.ino"
[ -d "$ROOT/src" ] && cp -r --preserve=timestamps "$ROOT/src/." "$B/src/"
# The generic-cardputer HW-test target reuses the boards/generic sources.
BOARDDIR="$BOARD"; case "$BOARD" in generic-*) BOARDDIR="generic";; cores3|stickc|stickc_plus|stickc_plus2|sticks3|corefire|tab5|corep4x|papermono) BOARDDIR="core2";; esac
[ -d "$ROOT/boards/$BOARDDIR" ] && { mkdir -p "$B/src/board"; cp -r --preserve=timestamps "$ROOT/boards/$BOARDDIR/." "$B/src/board/"; }
# Tab5 / CoreP4X: embed the ESP32-C6 "evil" slave firmware in flash .rodata so the host can
# auto-flash it on first boot (src/core/c6_update.cpp). .incbin reads the committed .bin directly;
# the size+sha comment makes the .S text change when the .bin does, so incremental builds recompile it.
# Not generated (and the symbols not referenced) on any other board.
case "$BOARD" in
  tab5|corep4x)
    C6BIN="$ROOT/boards/core2/c6_slave.bin"
    if [ -f "$C6BIN" ]; then
      C6SHA="$(sha256sum "$C6BIN" | cut -c1-16)"; C6SZ="$(stat -c%s "$C6BIN")"
      cat > "$B/src/core/c6_fw.S" <<C6ASM
/* evil ESP32-C6 slave firmware: $C6SZ bytes, sha256 $C6SHA */
  .section .rodata.evil_c6_fw,"a"
  .global evil_c6_fw
  .global evil_c6_fw_end
  .balign 16
evil_c6_fw:
  .incbin "$C6BIN"
evil_c6_fw_end:
C6ASM
    else
      echo "[build] WARNING: $C6BIN missing - C6 auto-flash disabled" >&2
      printf '  .section .rodata.evil_c6_fw,"a"\n  .global evil_c6_fw\n  .global evil_c6_fw_end\n  .balign 16\nevil_c6_fw:\nevil_c6_fw_end:\n' > "$B/src/core/c6_fw.S"
    fi
    ;;
esac
# Partition table. Default is the 8MB layout (Cardputer/Core2: 4MB app). The CYD
# (and other 4MB-flash boards) need a table that fits 4MB, or the bootloader rejects
# it ("partition ... exceeds flash chip size") and loops -> black screen.
case "$BOARD" in
  generic-cyd|generic-cyd2|generic-cyd-auto)
    # 4MB flash. BLE pushes the app to ~3.64MB (EVIL_LITE), over the old 0x340000 (3.40MB) app ->
    # bootloop ("Image length doesn't fit in partition"). Enlarge app to 0x390000 (3.69MB) by
    # shrinking LittleFS to 0x60000 (384KB, enough for the card-less /evil essentials: portal page +
    # config) and dropping coredump. When an SD card is present storage() uses it and ignores LittleFS.
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x390000,
spiffs,   data, spiffs,  0x3A0000, 0x60000,
CSV
    ;;
  generic-awok-c5-mini|generic-awok-c5-touch)
    # AWOK Dual C5 = ESP32-C5, 8MB flash. The C5 app is ~3.95MB (bigger than the classic AWOK's 3.3MB:
    # the C5 core pulls more WiFi/PHY), so give it a 4.5MB app0 slot for headroom (BLE/feature growth)
    # + LittleFS for the /evil tree (card-less fallback; SD present on CS10) + coredump.
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x480000,
spiffs,   data, spiffs,  0x490000, 0x360000,
coredump, data, coredump,0x7F0000, 0x10000,
CSV
    ;;
  generic-tdeck|generic-tpager|generic-awok-mini|generic-awok-touch)
    # LilyGo T-Deck / T-LoRa Pager / AWOK Dual v2 = 16MB flash. 4MB app (app ~3.9MB) + large LittleFS for the /evil
    # tree (both have an SD slot, but LittleFS gives a card-less fallback), + coredump.
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x400000,
spiffs,   data, spiffs,  0x410000, 0xBE0000,
coredump, data, coredump,0xFF0000, 0x10000,
CSV
    ;;
  tab5)
    # Tab5 = 16MB flash. 6MB app (P4 build ~3.9MB, room to grow) + large LittleFS + coredump.
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x600000,
spiffs,   data, spiffs,  0x610000, 0x9E0000,
coredump, data, coredump,0xFF0000, 0x10000,
CSV
    ;;
  corep4x)
    # CoreP4X = 16MB flash (Stamp-P4X module). Same layout as Tab5.
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x600000,
spiffs,   data, spiffs,  0x610000, 0x9E0000,
coredump, data, coredump,0xFF0000, 0x10000,
CSV
    ;;
  papermono)
    # PaperMono = 16MB flash (read back from the real unit). The app is already 3.9MB, so use the Tab5
    # layout: 6MB app + large LittleFS + coredump.
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x600000,
spiffs,   data, spiffs,  0x610000, 0x9E0000,
coredump, data, coredump,0xFF0000, 0x10000,
CSV
    ;;
  stickc|stickc_plus)
    # StickC (2020) / StickC-Plus v1.1 = 4MB flash, NO SD -> needs a LittleFS ("spiffs"-labelled)
    # partition for the /evil tree. App is ~3.2MB (BLE off); give it 3.25MB, LittleFS 640KB,
    # coredump 64KB. Identical 4MB layout for both boards.
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x340000,
spiffs,   data, spiffs,  0x350000, 0xA0000,
coredump, data, coredump,0x3F0000, 0x10000,
CSV
    ;;
  *)
    cat > "$B/partitions.csv" <<CSV
nvs,      data, nvs,     0x9000,   0x5000,
otadata,  data, ota,     0xe000,   0x2000,
app0,     app,  ota_0,   0x10000,  0x400000,
spiffs,   data, spiffs,  0x410000, 0x3E0000,
coredump, data, coredump,0x7F0000, 0x10000,
CSV
    ;;
esac
ARGS=(compile --fqbn "$FQBN" --build-property "compiler.c.extra_flags=$LIT" --build-property "compiler.cpp.extra_flags=$LIT" --build-property "compiler.c.elf.extra_flags=-Wl,-zmuldefs")
[ -n "$OUTDIR" ] && ARGS+=(--output-dir "$OUTDIR")
[ -n "$PORT" ] && ARGS+=(--upload -p "$PORT")
echo "[build] board=$BOARD sketch=$B"
"$ACLI" "${ARGS[@]}" "$B"
