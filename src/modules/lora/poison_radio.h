#pragma once
// Shared SX1262 TX/RX layer for the two LoRa pentest launchers (PoisonMesh /
// PoisonCore). V2 port of the V1 src/poison_radio.h wrapper, reworked to ride
// the global SPI bus that storage().begin() already brought up on the Cardputer
// HAT pins (SCK=40 MISO=39 MOSI=14) - exactly like cap_lorawan.h's RX path. It
// therefore does NOT re-begin SPI and does NOT disturb Cap LoRaWAN; only one
// SX1262 owner is live at a time (created on tool entry, destroyed on toolExit).
//
// This is the TX half the V2 Poison stubs were missing: V1 poison_radio.h had
// poisonRadioTx(); the V2 launchers had RX wiring only (via cap_lorawan) and a
// phase-2 stub for everything else. plora::tx() closes that gap.
//
// NEEDS: RadioLib (the same dependency cap_lorawan.h already declares).
#include <Arduino.h>
#include <SPI.h>
#include <RadioLib.h>
#include "../../core/evilpins.h"   // optional /evil/evilpins.conf LoRa pin override

namespace evil {
namespace plora {

// Cap LoRa-1262 control pins, identical to lw:: in cap_lorawan.h. The SPI data
// pins (SCK/MISO/MOSI) are owned by the global SPI bus (board sd_* pins == HAT
// bus on the Cardputer ADV), already begun by storage().begin().
// Runtime (not constexpr) so /evil/evilpins.conf "LoRa_Pins" can remap them; defaults
// are the Cardputer-ADV HAT values, so a board without the file is unchanged.
// Boards with an onboard SX1262 (LilyGo T-Deck) override via -DEVIL_LORA_* (build.sh).
#ifndef EVIL_LORA_NSS
#define EVIL_LORA_NSS 5
#endif
#ifndef EVIL_LORA_IRQ
#define EVIL_LORA_IRQ 4
#endif
#ifndef EVIL_LORA_RST
#define EVIL_LORA_RST 3
#endif
#ifndef EVIL_LORA_BUSY
#define EVIL_LORA_BUSY 6
#endif
static int   NSS = EVIL_LORA_NSS, IRQ = EVIL_LORA_IRQ, RST = EVIL_LORA_RST, BUSY = EVIL_LORA_BUSY;
// TCXO control voltage: 3.0V matches the proven-working cap_lorawan.h RX path on
// this exact HAT. (V1 src/poison_radio.h used 1.6f; cap_lorawan.h, validated on
// HW in V2, uses 3.0f, so we follow the proven value.)
#ifndef EVIL_LORA_LDO
#define EVIL_LORA_LDO false   // true = LDO regulator, for a board wired without the radio's DC-DC converter
#endif
constexpr float TCXO = 3.0f;

// RadioLib's hardware wrapper is the global ::Module (distinct from evil::Module).
static SX1262*       s_sx  = nullptr;
static ::Module*     s_mod = nullptr;
static volatile bool s_irq = false;
static bool          s_on  = false;
static bool          s_rx  = false;
static void IRAM_ATTR isr() { s_irq = true; }

// Fast RadioLib-free presence probe (reg 0x0740 LoRaSyncWord triple-read) so a
// missing HAT fails instantly instead of hanging 5-10 s inside begin().
inline bool probe() {
  pinMode(NSS, OUTPUT); digitalWrite(NSS, HIGH);
  auto rd = [&]() -> uint16_t {
    SPI.beginTransaction(SPISettings(2000000, MSBFIRST, SPI_MODE0));
    digitalWrite(NSS, LOW);
    SPI.transfer(0x1D); SPI.transfer(0x07); SPI.transfer(0x40);  // ReadRegister 0x0740
    uint8_t m = SPI.transfer(0x00), l = SPI.transfer(0x00);
    digitalWrite(NSS, HIGH); SPI.endTransaction();
    return ((uint16_t)m << 8) | l;
  };
  uint16_t a = rd(), b = rd(), c = rd();
  return (a == b && b == c && a != 0x0000 && a != 0xFFFF);
}

inline void end() {
  if (s_sx) { s_sx->standby(); detachInterrupt(digitalPinToInterrupt(IRQ)); delete s_sx; s_sx = nullptr; }
  if (s_mod) { delete s_mod; s_mod = nullptr; }
  s_on = false; s_rx = false; s_irq = false;
}

// Bring the radio up. syncWord: 0x2B for Meshtastic, 0x12 (PRIVATE) for MeshCore.
inline bool begin(float freqMHz, float bwKHz, uint8_t sf, uint8_t cr,
                  uint8_t syncWord, int8_t txPower,
                  uint16_t preamble = 16, uint8_t crcMode = 2) {
  end();
  evilpins::loadLora(NSS, IRQ, RST, BUSY);   // apply /evil/evilpins.conf override before probe
  Serial.printf("[PLORA] pins NSS=%d IRQ=%d RST=%d BUSY=%d\n", NSS, IRQ, RST, BUSY);
  if (!probe()) return false;
  s_mod = new (std::nothrow) ::Module(NSS, IRQ, RST, BUSY, SPI);
  if (!s_mod) return false;
  s_sx = new (std::nothrow) SX1262(s_mod);
  if (!s_sx) { delete s_mod; s_mod = nullptr; return false; }
  if (txPower > 22) txPower = 22;
  if (txPower < -9) txPower = -9;
  int16_t st = s_sx->begin(freqMHz, bwKHz, sf, cr, syncWord, txPower, preamble, TCXO, EVIL_LORA_LDO);
  if (st != RADIOLIB_ERR_NONE) { end(); return false; }
  s_sx->setDio2AsRfSwitch(true);
  s_sx->setCurrentLimit(140.0f);
  s_sx->setCRC(crcMode);
  s_sx->setDio1Action(isr);
  s_on = true; s_irq = false;
  return true;
}

inline bool on() { return s_on; }

inline bool startRx() {
  if (!s_on || !s_sx) return false;
  s_irq = false;
  if (s_sx->startReceive() != RADIOLIB_ERR_NONE) return false;
  s_rx = true;
  return true;
}

// Blocking single-packet transmit (V1 poisonRadioTx semantics). Returns 0 on
// success, else the RadioLib error code. One LoRa frame blocks the caller for
// the packet airtime; the Poison runners rate-limit so this never fires every
// frame. After TX we return to RX if we were receiving, so the catalog keeps
// discovering nodes in the background.
inline int tx(const uint8_t* data, size_t len) {
  if (!s_on || !s_sx || len == 0) return -100;
  bool wasRx = s_rx;
  int16_t st = s_sx->transmit(const_cast<uint8_t*>(data), len);
  if (wasRx) startRx(); else s_rx = false;
  return (st == RADIOLIB_ERR_NONE) ? 0 : st;
}

inline bool available() { return s_on && s_irq; }

// Read a pending RX packet. Returns length (>0) or <=0 if none / error.
inline int read(uint8_t* buf, size_t maxLen, int* rssi) {
  if (!s_on || !s_sx || !s_irq) return -1;
  s_irq = false;
  size_t n = s_sx->getPacketLength();
  if (n == 0 || n > maxLen) { s_sx->startReceive(); return -1; }
  int16_t st = s_sx->readData(buf, n);
  if (rssi) *rssi = (int)s_sx->getRSSI();
  s_sx->startReceive();
  if (st == RADIOLIB_ERR_NONE || st == RADIOLIB_ERR_CRC_MISMATCH) return (int)n;
  return -1;
}

}  // namespace plora
}  // namespace evil
