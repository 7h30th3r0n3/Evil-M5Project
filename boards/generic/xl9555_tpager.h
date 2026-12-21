// ============================================================================
//  xl9555_tpager.h  -  XL9555 / TCA9555 16-bit I2C I/O expander power-up driver
//  Target: LilyGo T-LoRa Pager (ESP32-S3), expander at I2C 0x20 on SDA=3/SCL=2
//
//  On this board the XL9555 gates the power/reset of nearly every peripheral
//  (display, LoRa, GPS, NFC, keyboard, SD, audio amp, haptic). It MUST be
//  initialized and driven HIGH before those peripherals respond.
//
//  Header-only, dependency-free (just <Wire.h>). Namespace evil.
//
//  ---------------------------------------------------------------------------
//  Reference: Xinyuan-LilyGO/LilyGoLib (github.com/Xinyuan-LilyGO/LilyGoLib)
//    - src/LilyGo_LoRa_Pager.cpp, LilyGoLoRaPager::begin():
//        if (io.begin(Wire, 0x20)) { ... }                    // addr 0x20
//        for (auto pin : expands) {                            // expands[] =
//            io.pinMode(pin, OUTPUT);                          //   KB_RST,
//            io.digitalWrite(pin, HIGH);                       //   LORA_EN,
//            delay(1);                                         //   GPS_EN,
//        }                                                     //   DRV_EN,
//        io.pinMode(EXPANDS_SD_PULLEN, INPUT);                 //   AMP_EN,
//        #ifdef EXPANDS_DISP_RST                               //   NFC_EN,
//        io.digitalWrite(EXPANDS_DISP_RST, LOW);               //   GPS_RST,
//        delay(50);                                            //   KB_EN,
//        io.digitalWrite(EXPANDS_DISP_RST, HIGH);              //   GPIO_EN,
//        #endif                                                //   SD_EN
//      lightSleep(): io.digitalWrite(EXPANDS_GPS_RST, LOW) before sleep,
//                    io.digitalWrite(EXPANDS_GPS_RST, HIGH) after wake.
//    - variants/lilygo_tlora_pager/pins_arduino.h:
//        #define USING_XL9555_EXPANDS
//        SDA=3, SCL=2
//        EXPANDS_DRV_EN 0, AMP_EN 1, KB_RST 2, LORA_EN 3, GPS_EN 4, NFC_EN 5,
//        GPS_RST 7, KB_EN 8, GPIO_EN 9, SD_DET 10, SD_PULLEN 11, SD_EN 12
//        #define DISP_RST (-1)      // display RST is NOT wired to the expander
//
//  DIVERGENCES from LilyGoLib begin() (intentional, per port requirements):
//    * SD_PULLEN (pin 11): LilyGoLib leaves it INPUT; here it is driven OUTPUT
//      HIGH to assert the SD-card pull-ups.
//    * DRV_EN (pin 0, haptic): LilyGoLib drives it HIGH; here it is left LOW
//      (haptic power kept off at boot). Enable on demand with
//      tpagerExpanderSet(XL9555_DRV_EN, true).
//    * KB_RST / GPS_RST: LilyGoLib's begin() only drives them HIGH (= release).
//      Here they are held LOW (reset asserted) while the peripheral rails are
//      enabled, then released HIGH, giving a deterministic power-on reset
//      pulse. Release polarity (HIGH = run) matches LilyGoLib exactly; the
//      LOW->delay->HIGH shape mirrors LilyGoLib's own GPS_RST toggle in
//      lightSleep().
// ============================================================================
#ifndef EVIL_XL9555_TPAGER_H
#define EVIL_XL9555_TPAGER_H

#include <Arduino.h>
#include <Wire.h>

namespace evil {

// --- XL9555 / TCA9555 register map (standard) -------------------------------
//   0/1 input port 0/1, 2/3 output port 0/1, 4/5 polarity, 6/7 config (dir).
//   Config bit: 1 = input, 0 = output. Pins 0-7 = port0, 8-15 = port1.
static const uint8_t XL9555_REG_INPUT0  = 0x00;
static const uint8_t XL9555_REG_INPUT1  = 0x01;
static const uint8_t XL9555_REG_OUTPUT0 = 0x02;
static const uint8_t XL9555_REG_OUTPUT1 = 0x03;
static const uint8_t XL9555_REG_CONFIG0 = 0x06;
static const uint8_t XL9555_REG_CONFIG1 = 0x07;

// --- Expander-local pin map (T-LoRa Pager) ----------------------------------
enum {
    XL9555_DRV_EN    = 0,   // haptic (DRV2605L) power enable
    XL9555_AMP_EN    = 1,   // audio amp enable
    XL9555_KB_RST    = 2,   // keyboard reset (active low)
    XL9555_LORA_EN   = 3,   // LoRa radio enable
    XL9555_GPS_EN    = 4,   // GPS enable
    XL9555_NFC_EN    = 5,   // NFC enable
    XL9555_GPS_RST   = 7,   // GPS reset (active low)
    XL9555_KB_EN     = 8,   // keyboard enable
    XL9555_GPIO_EN   = 9,   // GPIO rail enable
    XL9555_SD_DET    = 10,  // SD card detect (INPUT)
    XL9555_SD_PULLEN = 11,  // SD pull-up enable
    XL9555_SD_EN     = 12,  // SD power enable
};

// Display-RST path. On the T-LoRa Pager the ST7796 reset is NOT an expander
// pin: variant pins_arduino.h defines DISP_RST = -1 (EXPANDS_DISP_RST is not
// defined for this board), so the panel relies on power-on reset + the ST7796
// software-reset command (0x01) in its init table. tpagerDisplayReset() is
// therefore a no-op. (On sibling LilyGo boards that DO wire DISP_RST to the
// expander, LilyGoLib pulses it LOW -> 50 ms -> HIGH.)
static const int XL9555_DISP_RST_PIN = -1;  // -1 = not expander-gated

// --- Shared bus state (header-safe single instance via inline function) -----
struct TpagerExpState { TwoWire* wire; uint8_t addr; };
inline TpagerExpState& _tpagerState() {
    static TpagerExpState s{ &Wire, 0x20 };
    return s;
}

// --- Low-level register access ----------------------------------------------
inline bool _tpagerReadReg(uint8_t reg, uint8_t& val) {
    TpagerExpState& s = _tpagerState();
    s.wire->beginTransmission(s.addr);
    s.wire->write(reg);
    if (s.wire->endTransmission(false) != 0) return false;   // repeated start
    if (s.wire->requestFrom((uint16_t)s.addr, (uint8_t)1) != 1) return false;
    val = (uint8_t)s.wire->read();
    return true;
}

inline bool _tpagerWriteReg(uint8_t reg, uint8_t val) {
    TpagerExpState& s = _tpagerState();
    s.wire->beginTransmission(s.addr);
    s.wire->write(reg);
    s.wire->write(val);
    return s.wire->endTransmission() == 0;
}

// --- Public helpers ---------------------------------------------------------

// Drive one expander pin HIGH/LOW (read-modify-write of the output latch).
inline void tpagerExpanderSet(uint8_t pin, bool level) {
    uint8_t reg = (pin < 8) ? XL9555_REG_OUTPUT0 : XL9555_REG_OUTPUT1;
    uint8_t bit = (uint8_t)(pin & 7);
    uint8_t v = 0;
    if (!_tpagerReadReg(reg, v)) return;
    if (level) v |= (uint8_t)(1u << bit);
    else       v &= (uint8_t)~(1u << bit);
    _tpagerWriteReg(reg, v);
}

// Read one expander pin's input level.
inline bool tpagerExpanderGet(uint8_t pin) {
    uint8_t reg = (pin < 8) ? XL9555_REG_INPUT0 : XL9555_REG_INPUT1;
    uint8_t v = 0;
    if (!_tpagerReadReg(reg, v)) return false;
    return ((v >> (pin & 7)) & 1u) != 0;
}

// Display reset. No-op on the T-LoRa Pager: the ST7796 RST is not on the
// expander (see XL9555_DISP_RST_PIN above). Kept for API symmetry / portability.
inline void tpagerDisplayReset() {
    if (XL9555_DISP_RST_PIN < 0) return;              // power-on reset only
    tpagerExpanderSet((uint8_t)XL9555_DISP_RST_PIN, false);
    delay(50);
    tpagerExpanderSet((uint8_t)XL9555_DISP_RST_PIN, true);
}

// Configure directions and power up the board. Returns false if the expander
// does not ACK on I2C.
inline bool tpagerExpanderBegin(TwoWire& w = Wire, uint8_t addr = 0x20) {
    TpagerExpState& s = _tpagerState();
    s.wire = &w;
    s.addr = addr;

    // ACK check.
    s.wire->beginTransmission(addr);
    if (s.wire->endTransmission() != 0) return false;

    // 1) Pre-load output latches LOW (while pins are still inputs, this only
    //    sets the latch, nothing is driven yet) -> glitch-free power-up.
    _tpagerWriteReg(XL9555_REG_OUTPUT0, 0x00);
    _tpagerWriteReg(XL9555_REG_OUTPUT1, 0x00);

    // 2) Set directions. Outputs: 0-5,7 (port0) and 8,9,11,12 (port1).
    //    Inputs (config bit = 1): pin6 unused, pin10 SD_DET, pins13-15 unused.
    //      config0 = 0b01000000 = 0x40   (pin6 input)
    //      config1 = 0b11100100 = 0xE4   (pins10,13,14,15 input)
    //    All output pins now drive LOW: EN rails off, KB_RST/GPS_RST asserted.
    _tpagerWriteReg(XL9555_REG_CONFIG0, 0x40);
    _tpagerWriteReg(XL9555_REG_CONFIG1, 0xE4);

    // 3) Enable peripheral rails HIGH, 1 ms each (LilyGoLib ordering/pacing).
    //    DRV_EN deliberately left LOW (see header note).
    tpagerExpanderSet(XL9555_LORA_EN,   true); delay(1);
    tpagerExpanderSet(XL9555_GPS_EN,    true); delay(1);
    tpagerExpanderSet(XL9555_AMP_EN,    true); delay(1);
    tpagerExpanderSet(XL9555_NFC_EN,    true); delay(1);
    tpagerExpanderSet(XL9555_KB_EN,     true); delay(1);
    tpagerExpanderSet(XL9555_GPIO_EN,   true); delay(1);
    tpagerExpanderSet(XL9555_SD_EN,     true); delay(1);
    tpagerExpanderSet(XL9555_SD_PULLEN, true); delay(1);

    // 4) Reset pulses. KB_RST and GPS_RST have been held LOW (asserted) since
    //    step 2 while the rails came up; release them HIGH to run. This is the
    //    LOW -> delay -> HIGH power-on reset; HIGH = run matches LilyGoLib.
    delay(10);                                 // hold reset while rails settle
    tpagerExpanderSet(XL9555_KB_RST,  true);   // release keyboard reset
    tpagerExpanderSet(XL9555_GPS_RST, true);   // release GPS reset
    delay(10);

    // SD_DET (pin 10) stays INPUT; display RST is not expander-gated.
    return true;
}

} // namespace evil

#endif // EVIL_XL9555_TPAGER_H
