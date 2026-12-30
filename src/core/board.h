#pragma once
// Board descriptor: the single place that captures what differs between devices
// (SoC, display geometry, input kind, pins, capabilities). The Kernel reads it
// at boot and adapts; modules query board().caps to self-gate. Generalized from
// the AWOK awok_config.h prototype.
#include <cstdint>
#include "display.h"
#include "input.h"
#include "module.h"  // Cap

namespace evil {

struct Pins {
  int8_t sd_cs   = -1;
  int8_t sd_sck  = -1;
  int8_t sd_miso = -1;
  int8_t sd_mosi = -1;
  int8_t led     = -1;
  int8_t ir_tx   = -1;
  int8_t ir_active_low = 0;  // 1 = IR LED driven active-low (e.g. StickC-Plus 1.1); mark = pin LOW
  int8_t hat_a   = -1;   // Grove/HAT bus pin A
  int8_t hat_b   = -1;   // Grove/HAT bus pin B
  // ESP32-C5 slave UART (dedicated, separate from the GNSS UART so GPS + C5 run together).
  // Cardputer-ADV rev: C5 on its own UART1 (S3 RX G6 <- C5 TX GPIO7 ; S3 TX G5 -> C5 RX GPIO6).
  // -1 = not present -> the C5 module falls back to hat_a/hat_b, then Grove RX1/TX2 (legacy).
  int8_t c5_rx   = -1;   // S3 input  <- C5 TX (C5 GPIO7 is a strap pin w/ 10k pull-up: keep as RX, never drive low)
  int8_t c5_tx   = -1;   // S3 output -> C5 RX
  int8_t c5_rst  = -1;   // optional open-drain C5 reset (left released/high-Z; never held low)
  // GNSS UART on Port A (the red HY2.0-4P Grove port where the M5 GPS unit plugs in);
  // board-declared, overrides the gps_pins_mode fallback. Cardputer-ADV: RX15/TX13.
  int8_t gps_rx  = -1;   // S3 input  <- GNSS TX   (Port A primary)
  int8_t gps_tx  = -1;   // S3 output -> GNSS RX   (Port A primary)
  // Optional secondary UART-capable Grove port (Port C, blue) where the board has one. M5 ships
  // the GPS unit for Port C, so GPS Diagnostics also probes this pair when it is set. -1 = none.
  int8_t gps_alt_rx = -1;
  int8_t gps_alt_tx = -1;
};

struct Board {
  const char* id       = "unknown";  // "cardputer", "atoms3r", ...
  uint32_t    caps     = CAP_NONE;    // bitwise Cap
  Display*    display  = nullptr;
  Input*      input    = nullptr;
  Pins        pins;
  bool hasCap(Cap c) const { return (caps & c) != 0; }
};

// Each board provides these (boards/<board>/board_<board>.cpp):
void   boardBegin();   // init hardware (M5.begin, display, input)
Board& board();        // the active board singleton
int    boardBattery(); // 0-100, or -1 if unknown/no battery

// Short audible feedback (the V1 M5.Speaker.tone calls that modules relied on
// for alerts and discovery beeps). No-op on boards without CAP_SPEAKER, so a
// module can call it unconditionally. Non-blocking where the backend allows.
void   boardBeep(uint16_t freqHz, uint16_t ms);

// Addressable RGB LED feedback: the V1 Adafruit_NeoPixel `pixels` blinks modules
// used for discovery/attack cues (red on deauth/probe, blue on credential capture,
// green on EAPOL). Honors the V1 `ledOn` setting (config key "ledOn", default on).
// No-op on boards without an addressable LED. Non-blocking: boardLedBlink sets the
// colour now and boardLedPoll() (called every kernel loop) clears it when ms elapse,
// so it is safe to call from a WiFi/promiscuous callback without delay().
void   boardLed(uint8_t r, uint8_t g, uint8_t b);                 // set now
void   boardLedOff();                                            // clear now
void   boardLedBlink(uint8_t r, uint8_t g, uint8_t b, uint16_t ms); // set + auto-clear
void   boardLedPoll();                                           // clear a due blink; call each loop

// Dump the current framebuffer over Serial as hex rows between SHOT_BEGIN/SHOT_END
// markers (dev/CI aid: lets the host reconstruct the exact screen as an image to
// check pixel fidelity without a camera). No-op if the panel cannot be read back.
void   boardScreenshotDump();

// Register a callback that redraws the CURRENT screen into the display's active draw target. Lets the
// generic board screenshot a DIRECT-mode (unreadable) panel by re-rendering off-screen. Generic board only.
void   boardSetShotRedraw(void (*fn)());

// Read a rectangle of the live framebuffer as RGB565 into buf (w*h uint16_t). Used by
// the captive portal /nav-screen remote screen. Returns false if the panel cannot be
// read back. Screen geometry is boardWidth()/boardHeight().
bool   boardReadRect(int x, int y, int w, int h, uint16_t* buf);
uint32_t boardDirectClearCount(bool reset);   // DIRECT-mode full-screen clears (flicker probe)
int    boardWidth();
#if defined(BOARD_PAPERMONO)
bool   boardSdInserted();   // card detect switch of the microSD slot
void   boardNfcPower(bool on);   // ST25R3916 reader, on the internal I2C bus
// Raw access to a chip on that bus. head = the register or opcode bytes sent first.
bool   boardI2cWrite(uint8_t addr, const uint8_t* head, size_t hn, const uint8_t* data, size_t n);
bool   boardI2cRead(uint8_t addr, const uint8_t* head, size_t hn, uint8_t* out, size_t n);
#endif
int    boardHeight();

// Live brightness (0-100). Weak no-op on boards without a backlight control.
void   boardSetBrightness(int pct);

// Live screen rotation (0-3). Rebuilds the display canvas after rotation change.
void   boardSetRotation(int rot);

// Panel sleep/wake for menu-idle light sleep (V1 parity). Puts the display
// controller to sleep (extra power saving on top of brightness 0) and wakes it.
// Weak no-op on boards without a controllable panel.
void   boardDisplaySleep();
void   boardDisplayWake();

// V1 GPS wiring auto-detect: default gps_pins_mode for this board (1 = Cardputer-ADV
// GNSS/LoRa HAT RX15/TX13, 0 = normal Cardputer Grove RX1). Settings "Switch GPS Pins"
// still overrides when the user sets gps_pins_mode explicitly. Weak default: 1.
int    boardGpsDefaultMode();

// DEBUG/diagnostic: the raw M5Unified board enum (M5.getBoard()) where applicable, else -1.
// Used to tell the Cardputer-ADV (new ST7789V2 240x135 panel) apart from a mis-detection.
int    boardHwId();

// DIAGNOSTIC (stick boards): inject a synthetic button chord for `ms` ms (default 150) into the
// raw-GPIO read path, so the button-only nav + glyph keyboard can be driven and screenshotted
// over serial without a physical press. mask bit0=UP bit1=DOWN bit2=SELECT. Weak no-op elsewhere.
void   boardStickInject(uint8_t mask, uint32_t ms);

// Parse a JPEG's pixel size from its SOF marker, so boardBootImage can scale a fixed-size startup
// image (made for the Cardputer 240x135) to CONTAIN-fit + centre on any panel instead of drawing it
// native-size top-left (which only looked right on the Cardputer). Returns false if no SOF is found.
static inline bool jpgDims(const uint8_t* d, size_t n, int& w, int& h) {
  if (n < 4 || d[0] != 0xFF || d[1] != 0xD8) return false;        // SOI
  size_t i = 2;
  while (i + 9 < n) {
    if (d[i] != 0xFF) { i++; continue; }
    uint8_t m = d[i + 1];
    if (m == 0xFF) { i++; continue; }                            // fill byte
    if (m == 0xD8 || m == 0xD9 || m == 0x01 || (m >= 0xD0 && m <= 0xD7)) { i += 2; continue; }  // no length
    size_t len = ((size_t)d[i + 2] << 8) | d[i + 3];
    if (m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC) {   // SOF0/1/2/...
      h = ((int)d[i + 5] << 8) | d[i + 6]; w = ((int)d[i + 7] << 8) | d[i + 8]; return (w > 0 && h > 0);
    }
    i += 2 + len;
  }
  return false;
}

// Boot sequence helpers (V1 setup() parity). boardBootImage draws a full-screen
// JPG from the mounted SD and returns true if it was shown; boardBootSound plays
// the short startup melody. Both are no-ops where the hardware is absent.
bool   boardBootImage(const char* sdPath);
void   boardBootSound();
void   boardPlayMp3(const char* sdPath);   // play an MP3 from SD (V1 play()); no-op without a speaker
void   boardSetVolume(int vol0to255);      // speaker volume (V1 config volume 0-255); no-op without a speaker

}  // namespace evil
