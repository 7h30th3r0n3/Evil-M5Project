#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// rf_bus.h — Clean-room shared SPI arbitration and contention-free CC1101 HAT
// auto-detection for Evil-M5Project V2.
//
// License: MIT (same as Evil-M5Project)
// Host-testable: pure C++17 core with zero Arduino dependency when !ARDUINO.
// ─────────────────────────────────────────────────────────────────────────────

#include <cstdint>

namespace evil {
namespace rfbus {

// TI CC1101 (SWRS061I) register & strobe addresses
constexpr uint8_t kCcRegIocfg2   = 0x00;
constexpr uint8_t kCcRegIocfg1   = 0x01;
constexpr uint8_t kCcRegIocfg0   = 0x02;
constexpr uint8_t kCcStrobeSres  = 0x30;
constexpr uint8_t kCcStrobeSidle = 0x36;
constexpr uint8_t kCcStrobeSpwd  = 0x39;
constexpr uint8_t kCcStatusPart  = 0x30;
constexpr uint8_t kCcStatusVer   = 0x31;

// TI CC1101 SWRS061I Table 41 GDOx_CFG: 0x2E = High-impedance (3-state)
constexpr uint8_t kCcIocfgHiz = 0x2E;

enum class SubGhzPinout : uint8_t {
  NONE     = 0,
  STD_CS5  = 1,  // CS=5,  GDO0=15, RFSW=13 (standard Cardputer-ADV Cap layout)
  ALT_CS13 = 2,  // CS=13, GDO0=5,  RFSW=15 (alternate dual-radio Cap layout)
  CUSTOM   = 3,
};

struct SubGhzPins {
  SubGhzPinout pinout = SubGhzPinout::NONE;
  int          sck    = 40;
  int          miso   = 39;
  int          mosi   = 14;
  int          cs     = 5;
  int          gdo0   = 15;
  int          rfsw   = 13;
  uint8_t      ver    = 0;
};

// Validate CC1101 identity with double-read VERSION check to reject floating-bus noise.
inline constexpr bool isValidCc1101Identity(uint8_t partnum, uint8_t ver1, uint8_t ver2) {
  if (ver1 == 0x00 || ver1 == 0xFF || ver1 != ver2) {
    return false;
  }
  if (partnum == 0xFF) {
    return false;
  }
  return (partnum == 0x00) || (ver1 == 0x14) || (ver1 == 0x04);
}

// Safely park nRF24L01+ pins on a shared SPI bus:
//   CSN -> OUTPUT HIGH (deasserted)
//   CE  -> driven LOW first, then returned to INPUT when ceReturnInput is true
//          (keeps GPIO4 released for HATs that do not use GPIO4 as CE).
template <typename Hal>
inline void parkNrf24(Hal& hal, int csnPin, int cePin, bool ceReturnInput) {
  if (csnPin >= 0) {
    hal.pinModeOutput(csnPin, true);
  }
  if (cePin >= 0) {
    hal.pinModeOutput(cePin, false);
    if (ceReturnInput) {
      hal.pinModeInput(cePin);
    }
  }
}

// Isolate shared SPI peers before accessing CC1101 on Cardputer / Cardputer-ADV.
template <typename Hal>
inline void isolateCardputerPeers(Hal& hal, int activeCs, int activeGdo0, int sdCs = 12,
                                  int nrfCsn = 6, int nrfCe = 4) {
  if (sdCs >= 0 && sdCs != activeCs && sdCs != activeGdo0) {
    hal.pinModeOutput(sdCs, true);
  }
  const int safeNrfCsn = (nrfCsn >= 0 && nrfCsn != activeCs && nrfCsn != activeGdo0) ? nrfCsn : -1;
  const int safeNrfCe  = (nrfCe  >= 0 && nrfCe  != activeCs && nrfCe  != activeGdo0) ? nrfCe  : -1;
  parkNrf24(hal, safeNrfCsn, safeNrfCe, true);
}

// Probe a single CC1101 CS candidate without touching RFSW until identity is verified.
// On success: leaves CC1101 in SIDLE with GDO0/GDO1 tri-stated (0x2E) and CS HIGH.
// On failure: releases CS back to INPUT immediately.
template <typename Hal>
inline bool probeCc1101Candidate(Hal& hal, int csPin, int gdo0Pin, uint8_t* outVer = nullptr) {
  if (csPin < 0) return false;
  if (gdo0Pin >= 0) {
    hal.pinModeInput(gdo0Pin);
  }
  hal.pinModeOutput(csPin, true);
  hal.ccReset(csPin);
  hal.delayMs(5);

  const uint8_t part = hal.ccReadStatus(csPin, kCcStatusPart);
  const uint8_t ver1 = hal.ccReadStatus(csPin, kCcStatusVer);
  const uint8_t ver2 = hal.ccReadStatus(csPin, kCcStatusVer);
  if (!isValidCc1101Identity(part, ver1, ver2)) {
    hal.pinModeInput(csPin);
    return false;
  }

  // Silence default IOCFG0=0x3F (135.4 kHz XOSC/192) & MISO before leaving probe.
  hal.ccStrobe(csPin, kCcStrobeSidle);
  hal.ccWriteReg(csPin, kCcRegIocfg0, kCcIocfgHiz);
  hal.ccWriteReg(csPin, kCcRegIocfg1, kCcIocfgHiz);
  hal.digitalWritePin(csPin, true);
  if (outVer) *outVer = ver1;
  return true;
}

// Contention-free Cardputer-ADV CC1101 auto-detection (0 ms push-pull contention):
//   - All candidate EXT pins (G5, G13, G15) are set INPUT BEFORE any CS is driven,
//     and RFSW is NEVER driven during probing.
//   - Shared SPI peers isolated: SD_CS(12)=HIGH, NRF_CSN(6)=HIGH, NRF_CE(4)=LOW->INPUT.
//   - Probe CS=13 (GDO0=5, RFSW=15) FIRST:
//       * On CS=13 layouts: G13 is CC1101 CSn, G5 (GDO0) stays INPUT -> 0 contention.
//       * On CS=5 layouts:  G13 is BGS13SN8 V2 (high-Z CMOS input) and G5 (CSn) stays
//         INPUT (pulled HIGH on PCB) -> 0 contention, clean miss -> G13=INPUT.
//       * On UART/GPS caps: G13 is UART RX input (high-Z) -> 0 contention, clean miss.
//   - Probe CS=5 (GDO0=15, RFSW=13) SECOND:
//       * Only reached if CS=13 is absent -> G5 cannot contend with an active GDO0 output.
template <typename Hal>
inline bool probeCardputerSubGhz(Hal& hal, SubGhzPins& out) {
  out = SubGhzPins{};
  out.sck = 40; out.miso = 39; out.mosi = 14;

  // Step 0: isolate peers and float all EXT candidates before driving any CS pin.
  hal.pinModeInput(5);
  hal.pinModeInput(13);
  hal.pinModeInput(15);
  isolateCardputerPeers(hal, -1, -1, 12, 6, 4);

  // Step 1: Probe alternate layout (CS=13, GDO0=5, RFSW=15)
  uint8_t ver = 0;
  if (probeCc1101Candidate(hal, 13, 5, &ver)) {
    out.pinout = SubGhzPinout::ALT_CS13;
    out.cs     = 13;
    out.gdo0   = 5;
    out.rfsw   = 15;
    out.ver    = ver;
    return true;
  }

  // Step 2: Release G13=INPUT and probe standard layout (CS=5, GDO0=15, RFSW=13)
  hal.pinModeInput(13);
  if (probeCc1101Candidate(hal, 5, 15, &ver)) {
    out.pinout = SubGhzPinout::STD_CS5;
    out.cs     = 5;
    out.gdo0   = 15;
    out.rfsw   = 13;
    out.ver    = ver;
    return true;
  }

  // Absent: return all candidate pins (including G6 & G4) to safe INPUT state while
  // preserving SD_CS HIGH (G4 was already parked LOW->INPUT in Step 0).
  hal.pinModeInput(5);
  hal.pinModeInput(13);
  hal.pinModeInput(15);
  hal.pinModeInput(6);
  hal.pinModeInput(4);
  out.pinout = SubGhzPinout::NONE;
  return false;
}

enum class HostRfBoard : uint8_t {
  CARDPUTER_ADV = 0,
  STICKS3       = 1,
  STICKC_PLUS2  = 2,
  OTHER         = 3,
};

// Note: BOARD_STICKC (2020) & BOARD_STICKC_PLUS (v1.1) intentionally resolve to OTHER
// because their 4 MB lite builds exclude HAT RF modules AND StickC-Plus STK_UP_PIN is
// GPIO0 (which would conflict with Stick RF 424 SCK=GPIO0 if driven as SPI_MODE0 idle-LOW).
// Unrecognized/future board macros also fail-closed to OTHER (never auto-probing
// Cardputer pins such as GPIO6 on classic ESP32).
inline constexpr HostRfBoard currentHostRfBoard() {
#if defined(BOARD_STICKS3)
  return HostRfBoard::STICKS3;
#elif defined(BOARD_STICKC_PLUS2)
  return HostRfBoard::STICKC_PLUS2;
#elif defined(BOARD_CARDPUTER)
  return HostRfBoard::CARDPUTER_ADV;
#else
  return HostRfBoard::OTHER;
#endif
}

struct SubGhzBoardDefault {
  int  sck                = -1;
  int  miso               = -1;
  int  mosi               = -1;
  int  cs                 = -1;
  int  gdo0               = -1;
  int  rfsw               = -1;
  bool autoProbeCardputer = false;
  bool releasePinsOnClose = false;  // true when a physical slide switch shares CS/GDO0 with nRF24
  int  defaultBandPref    = 0;      // 0 = unset/wide, 433 = narrow 433 MHz default
};

struct Nrf24BoardDefault {
  int  sck                = -1;
  int  miso               = -1;
  int  mosi               = -1;
  int  csn                = -1;
  int  ce                 = -1;
  bool ceReturnInput      = false;  // release CE back to INPUT on exit (G4 on ADV, G25 on StickC+2)
  bool csnReturnInputExit = false;  // release CSN back to INPUT on exit (G26 shared switch on StickC+2)
};

inline constexpr SubGhzBoardDefault defaultSubGhzLayout(HostRfBoard b) {
  switch (b) {
    case HostRfBoard::CARDPUTER_ADV:
      return {40, 39, 14, 5, 15, 13, true, false, 0};
    case HostRfBoard::STICKS3:
      // Default HAT pinout matches PINGEQUA RF Pack (CC1101 + nRF24 + microSD on shared SPI 5/4/6).
      return {5, 4, 6, 2, 3, -1, false, false, 0};
    case HostRfBoard::STICKC_PLUS2:
      // Default pinout matches PINGEQUA Stick RF 424 (physical CC1101/nRF24 slide switch on G26/G25).
      return {0, 33, 32, 26, 25, -1, false, true, 433};
    case HostRfBoard::OTHER:
    default:
      return {-1, -1, -1, -1, -1, -1, false, false, 0};
  }
}

inline constexpr Nrf24BoardDefault defaultNrf24Layout(HostRfBoard b) {
  switch (b) {
    case HostRfBoard::CARDPUTER_ADV:
      return {40, 39, 14, 6, 4, true, false};
    case HostRfBoard::STICKS3:
      // Default HAT pinout matches PINGEQUA RF Pack (CSN=8, CE=1; keep CE LOW & CSN HIGH when seated).
      return {5, 4, 6, 8, 1, false, false};
    case HostRfBoard::STICKC_PLUS2:
      // Default pinout matches PINGEQUA Stick RF 424 (shares G26/G25 with CC1101 via slide switch).
      return {0, 33, 32, 26, 25, true, true};
    case HostRfBoard::OTHER:
    default:
      return {-1, -1, -1, -1, -1, false, false};
  }
}

// Strict SPI SD CMD0 (GO_IDLE_STATE) R1 validation (SD Physical Layer Spec §7.3.2.1):
// A freshly powered SPI SD card answers 0x01 (IN_IDLE_STATE, bit 7 clear, no error bits).
// Rejects both 0xFF (pulled-up/open MISO) and 0x00 (floating-low/grounded MISO on bare boards).
inline constexpr bool isSdCmd0IdleResponse(uint8_t r1) {
  return r1 == 0x01;
}

inline constexpr bool isCardputerSpiBus(int sck, int miso, int mosi) {
  return sck == 40 && miso == 39 && mosi == 14;
}

inline constexpr bool isStickS3SpiBus(int sck, int miso, int mosi) {
  return sck == 5 && miso == 4 && mosi == 6;
}

inline constexpr bool isActiveStickS3Bus(HostRfBoard b, int sck, int miso, int mosi) {
  return b == HostRfBoard::STICKS3 && isStickS3SpiBus(sck, miso, mosi);
}

// Isolate shared SPI peers on StickS3 HAT bus (SCK=5, MISO=4, MOSI=6) before CC1101 access:
//   - sdMounted==true  (HAT confirmed): SD_CS=7 OUTPUT HIGH, NRF_CSN=8 OUTPUT HIGH, NRF_CE=1 OUTPUT LOW
//   - sdMounted==false (bare or SD-less HAT): SD_CS=7 INPUT_PULLUP, NRF_CSN=8 INPUT_PULLUP, NRF_CE=1 OUTPUT LOW
template <typename Hal>
inline void isolateStickS3PeersForCc1101(Hal& hal, int activeCs, int activeGdo0,
                                         bool sdMounted,
                                         int sdCs = 7, int nrfCsn = 8, int nrfCe = 1) {
  if (sdCs >= 0 && sdCs != activeCs && sdCs != activeGdo0) {
    if (sdMounted) hal.pinModeOutput(sdCs, true);
    else           hal.pinModeInputPullup(sdCs);
  }
  const int safeNrfCsn = (nrfCsn >= 0 && nrfCsn != activeCs && nrfCsn != activeGdo0) ? nrfCsn : -1;
  const int safeNrfCe  = (nrfCe  >= 0 && nrfCe  != activeCs && nrfCe  != activeGdo0) ? nrfCe  : -1;
  if (safeNrfCsn >= 0) {
    if (sdMounted) hal.pinModeOutput(safeNrfCsn, true);
    else           hal.pinModeInputPullup(safeNrfCsn);
  }
  if (safeNrfCe >= 0) {
    hal.pinModeOutput(safeNrfCe, false);
  }
}

// Isolate shared SPI peers on StickS3 HAT bus before nRF24 access:
//   - sdMounted==true  (HAT confirmed): SD_CS=7 OUTPUT HIGH, CC_CS=2 OUTPUT HIGH (preserves 25 MHz SD immunity)
//   - sdMounted==false (bare or SD-less HAT): SD_CS=7 INPUT_PULLUP, CC_CS=2 INPUT_PULLUP
template <typename Hal>
inline void isolateStickS3PeersForNrf24(Hal& hal, int activeCsn, int activeCe,
                                        bool sdMounted,
                                        int sdCs = 7, int ccCs = 2) {
  if (sdCs >= 0 && sdCs != activeCsn && sdCs != activeCe) {
    if (sdMounted) hal.pinModeOutput(sdCs, true);
    else           hal.pinModeInputPullup(sdCs);
  }
  if (ccCs >= 0 && ccCs != activeCsn && ccCs != activeCe) {
    if (sdMounted) hal.pinModeOutput(ccCs, true);
    else           hal.pinModeInputPullup(ccCs);
  }
}

// Contention-free peer prep BEFORE non-blocking CMD0 soft-probe on optional StickS3 HAT microSD:
//   - CC_CS=2 & NRF_CSN=8 -> INPUT_PULLUP (silences HAT radios without hard-driving bare header pins)
//   - NRF_CE=1            -> OUTPUT LOW   (holds nRF24 idle during boot probe)
template <typename Hal>
inline void prepareStickS3SdProbePeers(Hal& hal, int sdCs = 7, int ccCs = 2,
                                       int nrfCsn = 8, int nrfCe = 1) {
  if (ccCs >= 0 && ccCs != sdCs)     hal.pinModeInputPullup(ccCs);
  if (nrfCsn >= 0 && nrfCsn != sdCs) hal.pinModeInputPullup(nrfCsn);
  if (nrfCe >= 0 && nrfCe != sdCs)   hal.pinModeOutput(nrfCe, false);
}

// Once optional StickS3 HAT microSD answers CMD0 (HAT confirmed seated):
// upgrade CC_CS=2 & NRF_CSN=8 to strong OUTPUT HIGH against high-speed SPI crosstalk.
template <typename Hal>
inline void lockStickS3SdPeers(Hal& hal, int sdCs = 7, int ccCs = 2,
                               int nrfCsn = 8, int nrfCe = 1) {
  if (ccCs >= 0 && ccCs != sdCs)     hal.pinModeOutput(ccCs, true);
  if (nrfCsn >= 0 && nrfCsn != sdCs) hal.pinModeOutput(nrfCsn, true);
  if (nrfCe >= 0 && nrfCe != sdCs)   hal.pinModeOutput(nrfCe, false);
}

// Release StickS3 HAT pins when NO SD and NO RF chip is present (bare StickS3):
//   - SD_CS/CC_CS/NRF_CSN -> INPUT (zero driven pins on bare headers)
//   - NRF_CE (G1)         -> INPUT_PULLDOWN (weakly holds CE LOW if an SD-less RF Pack is seated,
//                            while remaining high-Z safe on bare StickS3 headers)
template <typename Hal>
inline void releaseStickS3SdProbePeers(Hal& hal, int sdCs = 7, int ccCs = 2,
                                       int nrfCsn = 8, int nrfCe = 1) {
  if (sdCs >= 0)   hal.pinModeInput(sdCs);
  if (ccCs >= 0)   hal.pinModeInput(ccCs);
  if (nrfCsn >= 0) hal.pinModeInput(nrfCsn);
  if (nrfCe >= 0)  hal.pinModeInputPulldown(nrfCe);
}

#if defined(ARDUINO)
#include <Arduino.h>
#include <SPI.h>

struct ArduinoSpiHal {
  SPIClass* spi     = &SPI;
  uint32_t  ccHz    = 500000UL;
  int       misoPin = -1;

  void pinModeInput(int pin) {
    if (pin >= 0) pinMode(pin, INPUT);
  }
  void pinModeInputPullup(int pin) {
    if (pin >= 0) pinMode(pin, INPUT_PULLUP);
  }
  void pinModeInputPulldown(int pin) {
    if (pin >= 0) pinMode(pin, INPUT_PULLDOWN);
  }
  void pinModeOutput(int pin, bool high) {
    if (pin >= 0) {
      digitalWrite(pin, high ? HIGH : LOW);
      pinMode(pin, OUTPUT);
      digitalWrite(pin, high ? HIGH : LOW);
    }
  }
  void digitalWritePin(int pin, bool high) {
    if (pin >= 0) digitalWrite(pin, high ? HIGH : LOW);
  }
  void delayMs(uint32_t ms) { delay(ms); }

  bool waitMisoLow(uint32_t timeoutUs = 5000UL) const {
    if (misoPin < 0) return true;
    const uint32_t t0 = micros();
    while (digitalRead(misoPin) != LOW) {
      if ((uint32_t)(micros() - t0) >= timeoutUs) return false;
    }
    return true;
  }

  // TI CC1101 SWRS061I §10.1 manual power-on/SLEEP wake + SRES sequence:
  // CSn wake pulse -> pull CSn LOW -> wait SO(MISO) LOW (XOSC ready) -> SRES -> wait SO LOW -> CSn HIGH.
  void ccReset(int csPin) {
    if (!spi || csPin < 0) return;
    digitalWrite(csPin, HIGH);
    delayMicroseconds(10);
    digitalWrite(csPin, LOW);
    delayMicroseconds(10);
    digitalWrite(csPin, HIGH);
    delayMicroseconds(45);
    spi->beginTransaction(SPISettings(ccHz, MSBFIRST, SPI_MODE0));
    digitalWrite(csPin, LOW);
    if (waitMisoLow(5000UL)) {
      spi->transfer(kCcStrobeSres);
      waitMisoLow(5000UL);
    }
    digitalWrite(csPin, HIGH);
    spi->endTransaction();
  }

  uint8_t ccStrobe(int csPin, uint8_t cmd) {
    if (!spi || csPin < 0) return 0xFF;
    spi->beginTransaction(SPISettings(ccHz, MSBFIRST, SPI_MODE0));
    digitalWrite(csPin, LOW);
    uint8_t r = spi->transfer(cmd);
    digitalWrite(csPin, HIGH);
    spi->endTransaction();
    return r;
  }
  void ccWriteReg(int csPin, uint8_t addr, uint8_t val) {
    if (!spi || csPin < 0) return;
    spi->beginTransaction(SPISettings(ccHz, MSBFIRST, SPI_MODE0));
    digitalWrite(csPin, LOW);
    spi->transfer(addr);
    spi->transfer(val);
    digitalWrite(csPin, HIGH);
    spi->endTransaction();
  }
  uint8_t ccReadStatus(int csPin, uint8_t addr) {
    if (!spi || csPin < 0) return 0xFF;
    spi->beginTransaction(SPISettings(ccHz, MSBFIRST, SPI_MODE0));
    digitalWrite(csPin, LOW);
    spi->transfer((uint8_t)(addr | 0xC0));
    uint8_t r = spi->transfer(0);
    digitalWrite(csPin, HIGH);
    spi->endTransaction();
    return r;
  }
};
#endif  // ARDUINO

}  // namespace rfbus
}  // namespace evil
