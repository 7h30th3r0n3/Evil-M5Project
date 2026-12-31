#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// Minimal nRF24L01+ driver on the shared Cap SPI bus (PINGEQUA Hydra RF, or the
// cardputer-adv-cc1101-nrf24-auto-switch DIY design). RX-only primitives:
//   - RPD carrier scan (2.4 GHz channel-energy visualizer)
//   - promiscuous RX scaffolding (for later MouseJack / sniff work)
// PROJECT RULE [[no-jamming]]: this driver NEVER transmits a blocking/continuous
// carrier. No jamming, ever. Scanner / visualizer / sniff / MouseJack only.
// ─────────────────────────────────────────────────────────────────────────────
#include <Arduino.h>
#include <SPI.h>
#include "../../core/evilpins.h"
#include "../../core/rf_bus.h"
#include "../../core/storage.h"

namespace nrf24 {

// Defaults = PINGEQUA Hydra RF on Cardputer ADV: shared SPI SCK40/MISO39/MOSI14,
// CSN=G6, CE=G4. /evil/evilpins.conf "NRF24_Pins" (cs=CSN, io0=CE) overrides these.
static int N_SCK = 40, N_MISO = 39, N_MOSI = 14, N_CSN = 6, N_CE = 4;

// Registers
enum { R_CONFIG=0x00, R_EN_AA=0x01, R_EN_RXADDR=0x02, R_SETUP_AW=0x03, R_SETUP_RETR=0x04,
       R_RF_CH=0x05, R_RF_SETUP=0x06, R_STATUS=0x07, R_RPD=0x09, R_RX_ADDR_P0=0x0A,
       R_TX_ADDR=0x10, R_RX_PW_P0=0x11, R_DYNPD=0x1C, R_FEATURE=0x1D };
// Commands
enum { C_R_RX_PAYLOAD=0x61, C_R_RX_PL_WID=0x60, C_FLUSH_RX=0xE2, C_FLUSH_TX=0xE1, C_NOP=0xFF };

static inline void csn(bool hi){ digitalWrite(N_CSN, hi ? HIGH : LOW); }
static inline void ce (bool hi){ digitalWrite(N_CE,  hi ? HIGH : LOW); }
static inline void beginTx(){ SPI.beginTransaction(SPISettings(8000000, MSBFIRST, SPI_MODE0)); csn(false); }
static inline void endTx  (){ csn(true); SPI.endTransaction(); }

static uint8_t wReg(uint8_t r, uint8_t v){ beginTx(); uint8_t s=SPI.transfer(0x20|(r&0x1F)); SPI.transfer(v); endTx(); return s; }
static uint8_t rReg(uint8_t r){ beginTx(); SPI.transfer(r&0x1F); uint8_t v=SPI.transfer(0xFF); endTx(); return v; }
static void    wBuf(uint8_t r, const uint8_t* b, uint8_t n){ beginTx(); SPI.transfer(0x20|(r&0x1F)); for(uint8_t i=0;i<n;i++) SPI.transfer(b[i]); endTx(); }
static void    rCmd(uint8_t cmd, uint8_t* b, uint8_t n){ beginTx(); SPI.transfer(cmd); for(uint8_t i=0;i<n;i++) b[i]=SPI.transfer(0xFF); endTx(); }
static uint8_t strobe(uint8_t c){ beginTx(); uint8_t s=SPI.transfer(c); endTx(); return s; }

inline void loadPins(){
  const auto def = evil::rfbus::defaultNrf24Layout(evil::rfbus::currentHostRfBoard());
  N_SCK = def.sck; N_MISO = def.miso; N_MOSI = def.mosi; N_CSN = def.csn; N_CE = def.ce;
  if (evilpins::raw().length() == 0) evilpins::reload();
  evilpins::loadNrf24(N_SCK, N_MISO, N_MOSI, N_CSN, N_CE);
}

inline void releasePins(bool csnReturnInput){
  const auto hostBoard = evil::rfbus::currentHostRfBoard();
  const auto def = evil::rfbus::defaultNrf24Layout(hostBoard);
  const bool sdMounted = evil::storage().sdOk() ||
                         (evil::storage().sdStatus() == evil::Storage::SdStatus::Unreadable);
  const bool stickS3Bus = evil::rfbus::isActiveStickS3Bus(hostBoard, N_SCK, N_MISO, N_MOSI);

  if (N_CE >= 0) {
    digitalWrite(N_CE, LOW); pinMode(N_CE, OUTPUT); digitalWrite(N_CE, LOW);
  }
  if (N_CSN >= 0) {
    wReg(R_CONFIG, 0x00);
    csn(true);
    if (csnReturnInput || def.csnReturnInputExit) {
      if (stickS3Bus && sdMounted) {
        // HAT microSD is active on the shared bus: keep CSN strongly HIGH against 25 MHz crosstalk.
        csn(true);
      } else {
        pinMode(N_CSN, INPUT);
      }
    }
  }
  if (stickS3Bus && csnReturnInput && !sdMounted) {
    // Bare StickS3 (no SD, no nRF24): release SPI & header pins with zero driven residue.
    SPI.end();
    evil::rfbus::ArduinoSpiHal hal{&SPI, 8000000UL, N_MISO};
    evil::rfbus::releaseStickS3SdProbePeers(hal);
    return;
  }
  if (def.csnReturnInputExit && !sdMounted) {
    // Release Grove/HAT SPI on StickC-Plus2 so GPS or CC1101 via slide switch starts cleanly.
    SPI.end();
  }
  if (N_CE >= 0 && (N_CE == 4 || def.ceReturnInput)) {
    pinMode(N_CE, INPUT);  // release G4 on Cardputer-ADV or shared switch G25 on StickC-Plus2
  }
}

// Init the shared SPI bus + control pins. Returns true if an nRF24 answers
// (write/read-back of the 2-bit SETUP_AW field). Reuses the global SPI object on
// purpose (a second SPIClass(HSPI) starves the SD controller -- see cap_subghz).
inline bool begin(){
  loadPins();
  if (N_SCK < 0 || N_MISO < 0 || N_MOSI < 0 || N_CSN < 0 || N_CE < 0) return false;
  const auto hostBoard = evil::rfbus::currentHostRfBoard();
  const bool sdMounted = evil::storage().sdOk() ||
                         (evil::storage().sdStatus() == evil::Storage::SdStatus::Unreadable);
  // Isolate shared SPI peers BEFORE touching SPI.begin():
  //   - Cardputer-ADV (40/39/14): SD_CS=12 HIGH, candidate CC1101 CS (13/5) INPUT_PULLUP
  //   - StickS3 RF Pack (5/4/6):  strong OUTPUT HIGH on SD_CS=7 & CC_CS=2 when SD mounted,
  //                               gentle INPUT_PULLUP when SD absent (safe on bare header)
  if (hostBoard == evil::rfbus::HostRfBoard::CARDPUTER_ADV &&
      evil::rfbus::isCardputerSpiBus(N_SCK, N_MISO, N_MOSI)) {
    if (12 != N_CSN && 12 != N_CE) { digitalWrite(12, HIGH); pinMode(12, OUTPUT); digitalWrite(12, HIGH); }
    if (13 != N_CSN && 13 != N_CE) { pinMode(13, INPUT_PULLUP); }
    if (5  != N_CSN && 5  != N_CE) { pinMode(5,  INPUT_PULLUP); }
  } else if (evil::rfbus::isActiveStickS3Bus(hostBoard, N_SCK, N_MISO, N_MOSI)) {
    evil::rfbus::ArduinoSpiHal hal{&SPI, 8000000UL, N_MISO};
    evil::rfbus::isolateStickS3PeersForNrf24(hal, N_CSN, N_CE, sdMounted);
  }
  digitalWrite(N_CSN, HIGH); pinMode(N_CSN, OUTPUT); digitalWrite(N_CSN, HIGH);
  digitalWrite(N_CE, LOW);   pinMode(N_CE, OUTPUT);  digitalWrite(N_CE, LOW);
  SPI.begin(N_SCK, N_MISO, N_MOSI, -1);
  delay(5);
  wReg(R_CONFIG, 0x00);                       // power down, known state
  wReg(R_SETUP_AW, 0x03); bool a = (rReg(R_SETUP_AW) == 0x03);
  wReg(R_SETUP_AW, 0x02); bool b = (rReg(R_SETUP_AW) == 0x02);
  wReg(R_SETUP_AW, 0x03);
  if (!(a && b)) {
    releasePins(/*csnReturnInput=*/true);
    return false;
  }
  return true;
}

// RX, CRC off, no auto-ack, wide RX bandwidth -> ready for per-channel RPD scanning.
inline void scanBegin(){
  ce(false);
  wReg(R_EN_AA,      0x00);
  wReg(R_EN_RXADDR,  0x01);
  wReg(R_SETUP_AW,   0x03);
  wReg(R_SETUP_RETR, 0x00);
  wReg(R_RF_SETUP,   0x0E);   // 2 Mbps (widest RX), 0 dBm
  wReg(R_STATUS,     0x70);   // clear IRQ flags
  strobe(C_FLUSH_RX);
  wReg(R_CONFIG,     0x03);   // PWR_UP=1, PRIM_RX=1, CRC off
  delayMicroseconds(1500);    // Tpd2stby
}

// True if a carrier > ~-64 dBm is present on channel ch (0..125 -> 2400..2525 MHz).
// RX only: sets the channel, listens for `dwellUs`, reads the Received Power Detector.
inline bool rpd(uint8_t ch, uint16_t dwellUs = 160){
  ce(false);
  wReg(R_RF_CH, ch);
  ce(true);
  delayMicroseconds(dwellUs);  // >= Tstby2a (130us) so RPD is valid
  ce(false);
  return (rReg(R_RPD) & 0x01);
}

inline void powerDown(){ releasePins(/*csnReturnInput=*/false); }

}  // namespace nrf24
