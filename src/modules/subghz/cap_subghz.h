#pragma once
// Cap Sub-GHz - CC1101 HAT sub-GHz transceiver + Flipper-style decoders.
// Faithful port of V1 subGhzMenu()/cc_* (ino:45626-49000). ONE module with the
// 12-item sub-menu. The CC1101 HAL, the 35-protocol table-driven decoder, the
// Garage37 decoder, raw capture, Flipper .sub save/load and OOK TX are byte-exact
// from V1. Big buffers are heap-alloc on enter() / freed on exit() (0 boot RAM;
// the firmware already carries 100+ resident modules).
//
// SCOPE of this pass (honest): HAL + table decoders (35 protos) + the 5 custom
// bit-level decoders (bitlevel.h) + 11 rolling-gate decoders (rf_gate.h) +
// ProtoPirate (protopirate.h) + 35 TPMS decoders (tpms.h) + Garage37 + OpenSesame
// De Bruijn/DIP + the OOK encoder (cc_encode_signal) are live. All 12 menu modes
// dispatch to a distinct handler:
//   Brute Force (mode 7) = iterate EVERY code of a chosen fixed-code protocol
//     (cc_proto_table entry, or the dedicated 1024-code Garage DIP sweep). This is
//     NOT OpenSesame: OpenSesame (mode 11) is the garage De Bruijn/DIP attack.
//     Earlier builds wrongly aliased mode 7 to OpenSesame - fixed here.
// UI DEPTH (round-2 deep-mirror, now at V1 parity): every mode is a faithful
//   port of V1 subGhzMenu()'s screens/wording/coords/controls, driven as a
//   blocking modal loop via board().input (same primitive other V2 modules use)
//   and drawn through the Display facade (multi-device, no raw M5.Display):
//     Read/ProtoPirate/Gates = navigable 25-entry history list + ENTER detail +
//       C=config popup (cc_config_popup) + ;/. select + SD CSV log (cc_hist_push/
//       cc_hist_log_sd); Read detail S=re-TX + ENTER=save .sub; ProtoPirate detail
//       K=on-demand crack (PSA TEA / Renault V1 HITAG2) + S=Send/Resend editor
//       (button + counter offset, pp_encode_next) + E=save; Gates = read-only list.
//     Freq Analyzer = 6 bands {300,315,390,433.92,868,915} + 5-ch 868 sub-sweep +
//       adjustable RSSI floor (,/.) + detection/"no signal" + R=reset.
//     Spectrum = 240px + ENTER zoom + ,/. pan + dB gridlines + peak hold.
//     Waterfall = 240px + zoom/pan + adjustable noise floor (+/-) + SDR gradient +
//       spectrum-peak curve overlay.
//     TPMS = multi-sensor list (tpms_store) + F=freq(433.92/315) + TAB=preset
//       (FM476/FM238/AM650) + ENTER detail + E=spoof (tpms_spoof_encode) + WDT feed.
//     Read RAW = SD-streaming capture + live waveform + post-capture send screen.
//     Saved = folder-aware browser (N=mkdir / D=delete) + detail/resend page.
//     Analyze = offline .sub decode through all decoders -> list/detail/send/save.
//   Helpers ported INTO this file (V1 lives only in the monolith): cc_config_popup,
//   cc_hist_push, cc_hist_log_sd, cc_tx_on_capture, cc_draw_decoded_detail,
//   cc_send_raw_fsk, cc_save_sub_key, cc_load_sub_malloc, cc_start_rx. The car-key
//   encoder/crack (pp_encode_next/pp_button_name/pp_has_encoder/pp_bf_*) and the
//   TPMS multi-sensor store/spoof already live in protopirate.h / tpms.h.
// NOTE jamming rule: V1's Sub-GHz menu has NO jammer mode; nothing excluded.
//
// BOARD: CC1101 is on the Cap HAT via SPI. V1 pins (Cardputer ADV):
//   CS=5 MOSI=14 MISO=39 SCLK=40 GDO0=15 RFSW0=13.
// TODO(board): add pins.hat_sck/miso/mosi/cs + hat_irq (GDO0) + hat_gpio (RFSW0)
// to board.h and pass them here; for now they are constants below (V1 values).
#include <Arduino.h>
#include <SPI.h>
#include <esp_timer.h>
#include <esp_task_wdt.h>
#include <esp_heap_caps.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/board.h"      // board().input - V1 kp()/keyRelease() via Input facade
#include "../../core/storage.h"
#include "../../core/evilpins.h"   // optional /evil/evilpins.conf CC1101 pin override
#include "../../core/rf_bus.h"     // contention-free CC1101 auto-detection & SPI peer isolation
#include "../../core/theme.h"
#include "tpms.h"          // evil::tpms::decodeAll - 35 TPMS decoders
#include "protopirate.h"   // evil::pp::decode - car-key/PSA/ARF decoders
#include "bitlevel.h"      // evil::sgbit::decode - KeeLoq/Hormann/Bett/Holtek/Chamberlain
#include "rf_gate.h"       // evil::rfgate::decode - Somfy/Nice/SecPlus/Hormann/Marantec/Dooya/CAME rolling
#include "../../core/layout.h"  // responsive lay:: helpers (byte-identical on the Cardputer)

namespace evil {
namespace subghz {

// ---- CC1101 Cap HAT pins (Cardputer ADV defaults) ----
// Runtime (not constexpr) so /evil/evilpins.conf can override them for boards whose
// CC1101 is wired differently (e.g. Pingequa Hydra RF). cc_load_pins() refreshes
// these from the "CC1101_Pins" block on module enter; absent file -> defaults kept.
static int CC_CS = 5, CC_MOSI = 14, CC_MISO = 39, CC_SCLK = 40;
static int CC_GDO0 = 15, CC_RFSW0 = 13;
static bool cc_explicit_pins = false;

static bool cc_has_explicit_pins() {
  if (evilpins::raw().length() == 0) evilpins::tried() = false;
  evilpins::ensureLoaded();
  const String& s = evilpins::raw();
  if (s.length() == 0) return false;
  int ds = 0, de = s.length(), gs = 0, ge = 0, os = 0, oe = 0;
  String mac = evilpins::macStr();
  if      (evilpins::findObj(s, 0, mac.c_str(), gs, ge)) { ds = gs; de = ge; }
  else if (evilpins::findObj(s, 0, "*",         gs, ge)) { ds = gs; de = ge; }
  return evilpins::findObj(s, ds, "CC1101_Pins", os, oe) && (os < de);
}

// Apply board-level CC1101 defaults (Cardputer-ADV / StickS3 RF Pack / StickC-Plus2 Stick RF 424),
// then override with /evil/evilpins.conf "CC1101_Pins" when present. On Cardputer-ADV without
// explicit overrides, cc_open() runs contention-free auto-detection (CS=13 -> CS=5).
static void cc_load_pins() {
  const rfbus::SubGhzBoardDefault def = rfbus::defaultSubGhzLayout(rfbus::currentHostRfBoard());
  CC_SCLK = def.sck; CC_MISO = def.miso; CC_MOSI = def.mosi;
  CC_CS = def.cs; CC_GDO0 = def.gdo0; CC_RFSW0 = def.rfsw;
  cc_explicit_pins = cc_has_explicit_pins();
  if (cc_explicit_pins) {
    CC_SCLK  = evilpins::pin("CC1101_Pins", "sck",  CC_SCLK);
    CC_MISO  = evilpins::pin("CC1101_Pins", "miso", CC_MISO);
    CC_MOSI  = evilpins::pin("CC1101_Pins", "mosi", CC_MOSI);
    CC_CS    = evilpins::pin("CC1101_Pins", "cs",   CC_CS);
    CC_GDO0  = evilpins::pinAlias("CC1101_Pins", "io0", "gdo0", CC_GDO0);  // accept io0 or gdo0
    CC_RFSW0 = evilpins::pin("CC1101_Pins", "rfsw", CC_RFSW0);
    Serial.printf("[CAPSUBGHZ] explicit pins SCLK=%d MISO=%d MOSI=%d CS=%d GDO0=%d RFSW=%d\n",
                  CC_SCLK, CC_MISO, CC_MOSI, CC_CS, CC_GDO0, CC_RFSW0);
  }
}

static bool cc_sd_present() {
  return storage().sdOk() || (storage().sdStatus() == Storage::SdStatus::Unreadable);
}

static void cc_isolate_bus_peers(rfbus::ArduinoSpiHal& hal) {
  const rfbus::HostRfBoard hostBoard = rfbus::currentHostRfBoard();
  if (hostBoard == rfbus::HostRfBoard::CARDPUTER_ADV &&
      rfbus::isCardputerSpiBus(CC_SCLK, CC_MISO, CC_MOSI)) {
    rfbus::isolateCardputerPeers(hal, CC_CS, CC_GDO0);
  } else if (rfbus::isActiveStickS3Bus(hostBoard, CC_SCLK, CC_MISO, CC_MOSI)) {
    rfbus::isolateStickS3PeersForCc1101(hal, CC_CS, CC_GDO0, cc_sd_present());
  }
}

// Fast-GPIO set/clear for the (now runtime) GDO0 pin in the bit-bang TX engine.
// out_w1ts/w1tc cover GPIO 0-31; out1_w1ts/w1tc cover 32-48 on the ESP32-S3. For
// the default GDO0=15 these resolve to out_w1ts/w1tc with mask 1<<15, i.e. the TX
// path stays byte-identical to V1; a config'd GDO0>=32 keeps working too.
// RISC-V SoCs (ESP32-P4 Tab5, ESP32-C5 AWOK Dual C5) expose GPIO.out_w1ts/w1tc as register STRUCTS,
// not uint32_t, and none of them can host a CC1101 HAT -> stub the fast-GPIO bit-bang TX there.
#if defined(BOARD_TAB5) || defined(CONFIG_IDF_TARGET_ESP32P4) || defined(CONFIG_IDF_TARGET_ESP32C5)
#define EVIL_SUBGHZ_NO_FASTGPIO 1
#endif
#if defined(EVIL_SUBGHZ_NO_FASTGPIO)
// ESP32-P4/C5: the GPIO out_w1ts/w1tc registers are distinct structs (not uint32_t) and Sub-GHz is a
// CC1101-HAT-only module these boards cannot host, so the fast-GPIO path is stubbed (writes go nowhere).
static volatile uint32_t cc_gdo0_dummy_;
static inline volatile uint32_t* cc_gdo0_set()  { return &cc_gdo0_dummy_; }
static inline volatile uint32_t* cc_gdo0_clr()  { return &cc_gdo0_dummy_; }
#else
static inline volatile uint32_t* cc_gdo0_set()  { return (CC_GDO0 < 32) ? &GPIO.out_w1ts : &GPIO.out1_w1ts.val; }
static inline volatile uint32_t* cc_gdo0_clr()  { return (CC_GDO0 < 32) ? &GPIO.out_w1tc : &GPIO.out1_w1tc.val; }
#endif
static inline uint32_t           cc_gdo0_mask() { return (CC_GDO0 < 32) ? (1UL << CC_GDO0) : (1UL << (CC_GDO0 - 32)); }

// strobes
enum { CC_SRES=0x30, CC_SRX=0x34, CC_STX=0x35, CC_SIDLE=0x36, CC_SPWD=0x39, CC_SFRX=0x3A, CC_SFTX=0x3B };
// status regs
enum { CC_RSSI=0x34, CC_MARCSTATE=0x35, CC_RXBYTES=0x3B, CC_VERSION=0x31 };
// config regs
enum { CC_IOCFG2=0x00, CC_IOCFG1=0x01, CC_IOCFG0=0x02, CC_FIFOTHR=0x03, CC_PKTLEN=0x06, CC_PKTCTRL1=0x07,
       CC_PKTCTRL0=0x08, CC_FSCTRL1=0x0B, CC_FREQ2=0x0D, CC_FREQ1=0x0E, CC_FREQ0=0x0F,
       CC_MDMCFG4=0x10, CC_MDMCFG3=0x11, CC_MDMCFG2=0x12, CC_MDMCFG1=0x13, CC_MDMCFG0=0x14,
       CC_DEVIATN=0x15, CC_MCSM1=0x17, CC_MCSM0=0x18, CC_FOCCFG=0x19, CC_FREND0=0x22,
       CC_FIFO=0x3F, CC_PA_TABLE=0x3E };
static constexpr uint32_t CC_FOSC = 26000000UL;

// ---- SPI driver (verbatim from V1 cc_*) ----
// V1 (ino:45586) shares the GLOBAL SPI object with the SD card: CC1101 and the Cardputer
// microSD are on the SAME pins (SCLK40/MISO39/MOSI14), so one peripheral drives the bus and
// the CS lines (CC_CS=5 vs SD_CS=12) pick the chip. V2 had wrongly used a SEPARATE
// `new SPIClass(HSPI)`: its begin() re-routed those GPIOs to the HSPI peripheral, starving the
// SD controller (on FSPI) -> every SD access while in Sub-GHz hung (cc_hist_log_sd on a decoded
// known code; Saved loading a .sub), AND the routing was never handed back, so SD stayed broken
// app-wide after one visit. Point cc_spi at the global SPI like V1; beginTransaction/endTransaction
// around each register access serialize against the SD library's own transactions.
static SPIClass* cc_spi = &SPI;
static bool  cc_opened = false;
static float cc_freq_mhz = 433.92f;

static inline void cc_spi_begin() { cc_spi->beginTransaction(SPISettings(500000, MSBFIRST, SPI_MODE0)); digitalWrite(CC_CS, LOW); }
static inline void cc_spi_end()   { digitalWrite(CC_CS, HIGH); cc_spi->endTransaction(); }
static uint8_t cc_strobe(uint8_t cmd){ cc_spi_begin(); uint8_t r=cc_spi->transfer(cmd); cc_spi_end(); return r; }
static void cc_write_reg(uint8_t a, uint8_t v){ cc_spi_begin(); cc_spi->transfer(a); cc_spi->transfer(v); cc_spi_end(); }
static uint8_t cc_read_reg(uint8_t a){ cc_spi_begin(); cc_spi->transfer(a|0x80); uint8_t r=cc_spi->transfer(0); cc_spi_end(); return r; }
static uint8_t cc_read_status(uint8_t a){ cc_spi_begin(); cc_spi->transfer(a|0xC0); uint8_t r=cc_spi->transfer(0); cc_spi_end(); return r; }
static void cc_write_burst(uint8_t a, const uint8_t* d, int n){ cc_spi_begin(); cc_spi->transfer(a|0x40); for(int i=0;i<n;i++) cc_spi->transfer(d[i]); cc_spi_end(); }

struct CCPresetPatch { uint8_t addr, val; };
struct CCPreset { const char* name; const char* sub_name; bool is_ook; const CCPresetPatch* patches; uint8_t patch_count; uint8_t pa_table[8]; };
static const CCPresetPatch AM650_p[]={{0x02,0x0D},{0x03,0x07},{0x08,0x32},{0x0B,0x06},{0x10,0x17},{0x11,0x32},{0x12,0x30},{0x13,0x00},{0x14,0x00},{0x18,0x18},{0x19,0x18},{0x1B,0x07},{0x1C,0x00},{0x1D,0x91},{0x20,0xFB},{0x21,0xB6},{0x22,0x11},{0x2C,0x81},{0x2D,0x35},{0x2E,0x09}};
static const CCPresetPatch AM270_p[]={{0x02,0x0D},{0x03,0x47},{0x08,0x32},{0x0B,0x06},{0x10,0x67},{0x11,0x32},{0x12,0x30},{0x13,0x00},{0x14,0x00},{0x18,0x18},{0x19,0x18},{0x1B,0x03},{0x1C,0x00},{0x1D,0x40},{0x20,0xFB},{0x21,0xB6},{0x22,0x11},{0x2C,0x81},{0x2D,0x35},{0x2E,0x09}};
static const CCPresetPatch FM238_p[]={{0x02,0x0D},{0x07,0x04},{0x08,0x32},{0x0B,0x06},{0x10,0x67},{0x11,0x83},{0x12,0x04},{0x13,0x02},{0x14,0x00},{0x15,0x04},{0x18,0x18},{0x19,0x16},{0x1B,0x07},{0x1C,0x00},{0x1D,0x91},{0x20,0xFB},{0x21,0x56},{0x22,0x10},{0x2C,0x81},{0x2D,0x35},{0x2E,0x09}};
static const CCPresetPatch FM476_p[]={{0x02,0x0D},{0x07,0x04},{0x08,0x32},{0x0B,0x06},{0x10,0x67},{0x11,0x83},{0x12,0x04},{0x13,0x02},{0x14,0x00},{0x15,0x47},{0x18,0x18},{0x19,0x16},{0x1B,0x07},{0x1C,0x00},{0x1D,0x91},{0x20,0xFB},{0x21,0x56},{0x22,0x10},{0x2C,0x81},{0x2D,0x35},{0x2E,0x09}};
static CCPreset cc_presets[]={
  {"AM650","OOK650Async",true,AM650_p,20,{0x00,0xC0,0,0,0,0,0,0}},
  {"AM270","OOK270Async",true,AM270_p,20,{0x00,0xC0,0,0,0,0,0,0}},
  {"FM238","2FSKDev238Async",false,FM238_p,21,{0xC0,0,0,0,0,0,0,0}},
  {"FM476","2FSKDev476Async",false,FM476_p,21,{0xC0,0,0,0,0,0,0,0}},
};
static int cc_preset_idx = 0;
static uint32_t cc_frequencies[]={300000,303875,304250,310000,315000,318000,390000,418000,433075,433420,433920,434420,434775,438900,868350,868950,915000,925000};
static int cc_freq_idx = 10;

// Dual-control BGS13SN8 SP3T RF switch truth table (V2 = RFSW GPIO, V1 = CC1101 GDO2 via IOCFG2):
//   < 360 MHz   (315 MHz)       -> V2=LOW,  V1=HIGH (IOCFG2=0x6F) -> RF1 (avoids (0,0) All-OFF isolation)
//   360..600MHz (433.92 MHz)    -> V2=HIGH, V1=LOW  (IOCFG2=0x2F) -> RF2
//   > 600 MHz   (868 / 915 MHz) -> V2=HIGH, V1=HIGH (IOCFG2=0x6F) -> RF3
static void cc_set_rf_switch(float f){
  if (CC_RFSW0 < 0) return;
  const float freq = (f > 0.0f) ? f : 433.92f;
  const bool rfsw_hi = (freq >= 360.0f);
  const uint8_t iocfg2 = (freq >= 360.0f && freq <= 600.0f) ? 0x2F : 0x6F;
  digitalWrite(CC_RFSW0, rfsw_hi ? HIGH : LOW);
  pinMode(CC_RFSW0, OUTPUT);
  digitalWrite(CC_RFSW0, rfsw_hi ? HIGH : LOW);
  if (CC_CS >= 0) cc_write_reg(CC_IOCFG2, iocfg2);
}
static void cc_set_pa(float f){ uint8_t pa=(f>800.0f)?0xC2:0xC0; const CCPreset& p=cc_presets[cc_preset_idx]; uint8_t t[8]; memcpy(t,p.pa_table,8); if(p.is_ook)t[1]=pa; else t[0]=pa; cc_write_burst(CC_PA_TABLE,t,8); }
static void cc_apply_preset(int idx){ cc_strobe(CC_SIDLE); const CCPreset& p=cc_presets[idx]; for(int i=0;i<p.patch_count;i++) cc_write_reg(p.patches[i].addr,p.patches[i].val); cc_preset_idx=idx; cc_set_pa(cc_freq_mhz); }
static void cc_set_frequency(float f){ cc_freq_mhz=f; cc_strobe(CC_SIDLE); uint32_t hz=(uint32_t)(f*1e6f); uint32_t w=(uint32_t)((uint64_t)hz*65536ULL/CC_FOSC); cc_write_reg(CC_FREQ2,(w>>16)&0xFF); cc_write_reg(CC_FREQ1,(w>>8)&0xFF); cc_write_reg(CC_FREQ0,w&0xFF); cc_strobe(0x33); delay(2); cc_set_rf_switch(f); cc_set_pa(f); }
static bool cc_open(){
  if (cc_opened) return true;
  const rfbus::HostRfBoard hostBoard = rfbus::currentHostRfBoard();
  const rfbus::SubGhzBoardDefault def = rfbus::defaultSubGhzLayout(hostBoard);
  rfbus::ArduinoSpiHal hal{cc_spi, 500000UL, CC_MISO};
  uint8_t v = 0;
  if (!cc_explicit_pins && def.autoProbeCardputer) {
    rfbus::SubGhzPins det;
    if (!rfbus::probeCardputerSubGhz(hal, det)) {
      Serial.println("[CAPSUBGHZ] CC1101 auto-detect absent (tried CS=13, CS=5)");
      return false;
    }
    CC_SCLK = det.sck; CC_MISO = det.miso; CC_MOSI = det.mosi;
    CC_CS = det.cs; CC_GDO0 = det.gdo0; CC_RFSW0 = det.rfsw;
    v = det.ver;
    Serial.printf("[CAPSUBGHZ] auto-detected CC1101 (CS=%d GDO0=%d RFSW=%d ver=0x%02X OK)\n",
                  CC_CS, CC_GDO0, CC_RFSW0, v);
  } else {
    if (CC_CS < 0 || CC_GDO0 < 0 || CC_SCLK < 0 || CC_MISO < 0 || CC_MOSI < 0) {
      Serial.println("[CAPSUBGHZ] no valid CC1101 pins for this board (set /evil/evilpins.conf)");
      return false;
    }
    cc_isolate_bus_peers(hal);
    if (!rfbus::probeCc1101Candidate(hal, CC_CS, CC_GDO0, &v)) {
      if (hostBoard == rfbus::HostRfBoard::CARDPUTER_ADV &&
          rfbus::isCardputerSpiBus(CC_SCLK, CC_MISO, CC_MOSI) && CC_CS != 6 && CC_GDO0 != 6) {
        hal.pinModeInput(6);
      } else if (def.releasePinsOnClose) {
        if (CC_GDO0 >= 0) hal.pinModeInput(CC_GDO0);
        if (CC_CS >= 0)   hal.pinModeInput(CC_CS);
      }
      Serial.printf("[CAPSUBGHZ] CC1101 absent on %s CS=%d\n",
                    cc_explicit_pins ? "explicit" : "board-default", CC_CS);
      return false;
    }
    Serial.printf("[CAPSUBGHZ] CC1101 %s CS=%d GDO0=%d RFSW=%d ver=0x%02X OK\n",
                  cc_explicit_pins ? "explicit" : "board-default", CC_CS, CC_GDO0, CC_RFSW0, v);
  }
  if (CC_RFSW0 >= 0) pinMode(CC_RFSW0, OUTPUT);
  cc_apply_preset(cc_preset_idx);
  cc_set_frequency(cc_freq_mhz);
  cc_opened = true;
  return true;
}
static void cc_close(){
  if (!cc_opened) return;
  cc_strobe(CC_SIDLE);
  cc_write_reg(CC_IOCFG0, 0x2E);  // tri-state GDO0 (silence 135.4 kHz XOSC/192 output)
  cc_write_reg(CC_IOCFG1, 0x2E);  // tri-state GDO1
  cc_write_reg(CC_IOCFG2, 0x2E);  // tri-state GDO2 before SPWD
  cc_strobe(CC_SPWD);
  digitalWrite(CC_CS, HIGH);
  if (CC_RFSW0 >= 0) {
    digitalWrite(CC_RFSW0, LOW);
    pinMode(CC_RFSW0, OUTPUT);
    digitalWrite(CC_RFSW0, LOW);
    pinMode(CC_RFSW0, INPUT);
  }
  if (rfbus::defaultSubGhzLayout(rfbus::currentHostRfBoard()).releasePinsOnClose) {
    // Release shared slide-switch pins (Stick RF 424 G26/G25); SPI.end() runs on module exit only
    // so returning from sub-modes to the Sub-GHz menu keeps the SPI bus alive for re-entry.
    if (CC_GDO0 >= 0) pinMode(CC_GDO0, INPUT);
    if (CC_CS >= 0)   pinMode(CC_CS, INPUT);
  }
  cc_opened = false;
}
static float cc_get_rssi(){ uint8_t r=cc_read_status(CC_RSSI); return (r>=128)?((r-256)/2.0f-74.0f):(r/2.0f-74.0f); }

// ---- GDO0 edge-capture ISR (heap ring only while RX runs) ----
#define CC_ISR_BUF_SIZE 1024
#define CC_MAX_PULSES  2048   // V1 cc_raw_pulses[2048] capture/replay depth
struct CcEdge { bool level; int32_t dur; };
static volatile CcEdge* cc_isr_buf = nullptr;
static volatile uint16_t cc_isr_head = 0, cc_isr_tail = 0;
static volatile uint32_t cc_isr_last_us = 0;
static void IRAM_ATTR cc_gdo0_isr(){ if(!cc_isr_buf) return; uint32_t now=(uint32_t)esp_timer_get_time(); uint32_t dur=now-cc_isr_last_us; cc_isr_last_us=now; if(dur<80||dur>200000) return; bool level=!digitalRead(CC_GDO0); uint16_t nx=(cc_isr_head+1)%CC_ISR_BUF_SIZE; if(nx!=cc_isr_tail){ cc_isr_buf[cc_isr_head].level=level; cc_isr_buf[cc_isr_head].dur=(int32_t)dur; cc_isr_head=nx; } }
static bool cc_isr_read(bool* lv, int32_t* du){ if(!cc_isr_buf) return false; if(cc_isr_tail==cc_isr_head) return false; *lv=cc_isr_buf[cc_isr_tail].level; *du=cc_isr_buf[cc_isr_tail].dur; cc_isr_tail=(cc_isr_tail+1)%CC_ISR_BUF_SIZE; return true; }
static void cc_isr_start(){ if(!cc_isr_buf){ cc_isr_buf=(volatile CcEdge*)malloc(sizeof(CcEdge)*CC_ISR_BUF_SIZE); if(!cc_isr_buf) return; } cc_isr_head=cc_isr_tail=0; cc_isr_last_us=(uint32_t)esp_timer_get_time(); attachInterrupt(digitalPinToInterrupt(CC_GDO0),cc_gdo0_isr,CHANGE); }
static void cc_isr_stop(){ detachInterrupt(digitalPinToInterrupt(CC_GDO0)); delayMicroseconds(200); volatile CcEdge* b=cc_isr_buf; cc_isr_buf=nullptr; free((void*)b); }
static void cc_set_raw_rx(){ cc_strobe(CC_SIDLE); cc_write_reg(CC_IOCFG0,0x0D); cc_write_reg(CC_PKTCTRL0,0x32); uint8_t m=cc_read_reg(CC_MDMCFG2); cc_write_reg(CC_MDMCFG2,m&0xF8); cc_strobe(CC_SFRX); cc_strobe(CC_SRX); }

// ---- Table-driven decoders (35 protocols, byte-exact) ----
struct SubGhzDecoded { const char* protocol; uint64_t data; int bit_count; uint32_t serial; uint8_t btn; uint16_t cnt; int te; bool valid; bool is_rolling; uint64_t data_2; uint32_t cap_freq_hz; uint8_t cap_preset; };
#define DURATION_DIFF(a,b) abs((int32_t)(a)-(int32_t)(b))
enum : uint8_t { STYLE_CAME=0, STYLE_PRINCETON=1 };
struct SubGhzProto { const char* name; uint8_t style; int16_t te_short, te_long, te_delta; uint8_t min_bits, header_mult, header_delta_mult; bool has_start_bit, need_two_frames, is_rolling, invert_bits; };
struct SubGhzDecState { uint8_t step; uint64_t data; uint16_t bits; int32_t te_last; uint64_t last_data; };

static bool cc_feed_came(const SubGhzProto& p, SubGhzDecState& s, bool level, int32_t dur, SubGhzDecoded& out){
  switch(s.step){
  case 0: if(!level && DURATION_DIFF(dur,(int32_t)p.te_short*p.header_mult)<(int32_t)p.te_delta*p.header_delta_mult){ s.step=p.has_start_bit?1:2; s.data=0; s.bits=0; } return false;
  case 1: if(!level) return false; if(DURATION_DIFF(dur,p.te_short)<p.te_delta){ s.step=2; s.data=0; s.bits=0; } else s.step=0; return false;
  case 2: if(!level){ if(dur>=(int32_t)p.te_short*4 && s.bits>=p.min_bits){ out={p.name,s.data,(int)s.bits,0,0,0,p.te_short,true,p.is_rolling,0,0,0}; s.step=p.has_start_bit?1:0; return true; } s.te_last=dur; s.step=3; } else s.step=0; return false;
  case 3: if(level){ uint8_t bsl=p.invert_bits?1:0, bls=p.invert_bits?0:1; if(DURATION_DIFF(s.te_last,p.te_short)<p.te_delta && DURATION_DIFF(dur,p.te_long)<p.te_delta){ s.data=(s.data<<1)|bsl; s.bits++; s.step=2; } else if(DURATION_DIFF(s.te_last,p.te_long)<p.te_delta && DURATION_DIFF(dur,p.te_short)<p.te_delta){ s.data=(s.data<<1)|bls; s.bits++; s.step=2; } else s.step=0; } else s.step=0; return false;
  }
  return false;
}
static bool cc_feed_princeton(const SubGhzProto& p, SubGhzDecState& s, bool level, int32_t dur, SubGhzDecoded& out){
  switch(s.step){
  case 0: if(!level && DURATION_DIFF(dur,(int32_t)p.te_short*p.header_mult)<(int32_t)p.te_delta*p.header_delta_mult){ s.step=1; s.data=0; s.bits=0; } return false;
  case 1: if(level){ s.te_last=dur; s.step=2; } else s.step=0; return false;
  case 2: if(!level){ if(dur>=(int32_t)p.te_long*2){ s.step=1; if(s.bits==p.min_bits||(!p.need_two_frames && s.bits>=p.min_bits)){ if(p.need_two_frames){ if(s.last_data==s.data && s.last_data!=0){ out={p.name,s.data,(int)s.bits,(uint32_t)(s.data>>4)&0xFFFFF,(uint8_t)(s.data&0xF),0,p.te_short,true,p.is_rolling,0,0,0}; s.last_data=0; s.data=0; s.bits=0; s.step=0; return true; } s.last_data=s.data; } else { out={p.name,s.data,(int)s.bits,0,0,0,p.te_short,true,p.is_rolling,0,0,0}; s.data=0; s.bits=0; s.step=1; return true; } } s.data=0; s.bits=0; s.step=1; return false; } if(DURATION_DIFF(s.te_last,p.te_short)<p.te_delta && DURATION_DIFF(dur,p.te_long)<p.te_delta*3){ s.data=(s.data<<1); s.bits++; s.step=1; } else if(DURATION_DIFF(s.te_last,p.te_long)<p.te_delta*3 && DURATION_DIFF(dur,p.te_short)<p.te_delta){ s.data=(s.data<<1)|1; s.bits++; s.step=1; } else s.step=0; } else s.step=0; return false;
  }
  return false;
}
static const SubGhzProto cc_proto_table[]={
  {"Holtek",STYLE_CAME,430,870,100,40,36,36,true,false,false,false},
  {"CAME",STYLE_CAME,320,640,150,12,56,63,true,false,false,false},
  {"Nice FLO",STYLE_CAME,700,1400,200,12,36,36,true,false,false,false},
  {"Gate TX",STYLE_CAME,350,700,100,24,47,47,true,false,false,false},
  {"Ansonic",STYLE_CAME,555,1111,120,12,35,35,true,false,false,true},
  {"Legrand",STYLE_CAME,375,1125,150,18,16,8,true,false,false,false},
  {"Phoenix V2",STYLE_CAME,427,853,100,52,60,30,true,false,true,false},
  {"Doitrand",STYLE_CAME,400,1100,150,37,62,30,true,false,false,false},
  {"Princeton",STYLE_PRINCETON,390,1170,300,24,36,36,false,true,false,false},
  {"Faac SLH",STYLE_PRINCETON,255,595,100,64,36,3,false,false,true,false},
  {"Linear",STYLE_PRINCETON,500,1500,350,10,42,15,false,false,false,false},
  {"Linear D3",STYLE_PRINCETON,500,2000,150,8,70,24,false,true,false,false},
  {"Clemsa",STYLE_PRINCETON,385,2695,150,18,51,25,false,false,false,false},
  {"Dooya",STYLE_PRINCETON,366,733,120,40,13,20,false,false,false,false},
  {"Marantec 24",STYLE_PRINCETON,800,1600,200,24,36,4,false,false,false,false},
  {"Roger",STYLE_PRINCETON,500,1000,270,28,19,5,false,false,false,false},
  {"SMC5326",STYLE_PRINCETON,300,900,200,25,24,12,false,false,false,false},
  {"Elplast",STYLE_PRINCETON,230,1550,160,18,36,13,false,false,false,false},
  {"Feron",STYLE_PRINCETON,350,750,150,32,36,4,false,false,false,false},
  {"GangQi",STYLE_PRINCETON,500,1200,200,34,36,3,false,false,false,false},
  {"Hay21",STYLE_PRINCETON,300,700,150,21,36,3,false,false,false,false},
  {"Hollarm",STYLE_PRINCETON,200,1000,200,42,12,2,false,false,false,false},
  {"iDo",STYLE_PRINCETON,450,1450,150,48,10,5,false,false,false,false},
  {"Keyfinder",STYLE_PRINCETON,400,1200,150,24,10,5,false,false,false,false},
  {"Magellan",STYLE_PRINCETON,200,400,100,32,36,20,false,false,false,false},
  {"Mastercode",STYLE_PRINCETON,1072,2145,150,36,15,15,false,false,false,false},
  {"Nero Radio",STYLE_PRINCETON,200,400,80,56,36,20,false,false,false,false},
  {"Nero Sketch",STYLE_PRINCETON,330,660,150,40,36,20,false,false,false,false},
  {"Nord Ice",STYLE_PRINCETON,300,800,150,33,25,11,false,false,false,false},
  {"Treadmill37",STYLE_PRINCETON,300,900,150,37,20,4,false,false,false,false},
  {"Vauno 8822",STYLE_PRINCETON,500,1940,150,42,36,20,false,false,false,false},
  {"X10",STYLE_PRINCETON,600,1800,100,32,16,7,false,false,false,false},
  {"Firefly",STYLE_PRINCETON,600,4000,300,18,50,5,false,false,false,false},
  {"Honeywell WDB",STYLE_PRINCETON,160,320,60,48,3,20,false,false,false,false},
};
#define CC_NUM_TABLE_PROTOS (sizeof(cc_proto_table)/sizeof(cc_proto_table[0]))

// Garage 433 (static 37-bit PWM, Te=317us) - byte-exact.
struct GarageState { uint8_t synced; uint64_t data; uint8_t bits; bool skip_start; };
static bool cc_feed_garage37(GarageState& g, bool level, int32_t dur, SubGhzDecoded& out){
  const int Te=317,TOL1=110,TOL2=150;
  if(!level){ if(dur>5000){ bool ok=(g.synced&&g.bits==37); uint64_t code=g.data; g.synced=1; g.skip_start=true; g.data=0; g.bits=0; if(ok){ out.protocol="Garage37"; out.data=code; out.bit_count=37; out.is_rolling=false; out.te=Te; out.valid=true; return true; } return false; } if(dur>950){ g.synced=0; g.bits=0; g.data=0; } return false; }
  if(!g.synced) return false; if(g.skip_start){ g.skip_start=false; return false; }
  int b; if(DURATION_DIFF(dur,Te)<TOL1) b=0; else if(DURATION_DIFF(dur,2*Te)<TOL2) b=1; else { g.synced=0; g.bits=0; g.data=0; return false; }
  g.data=(g.data<<1)|(uint64_t)b; g.bits++; if(g.bits>37){ g.synced=0; g.bits=0; g.data=0; } return false;
}
static uint64_t cc_reverse_key(uint64_t k,int n){ uint64_t r=0; for(int i=0;i<n;i++) r|=((k>>i)&1ULL)<<(n-1-i); return r; }
static void cc_extract_fields(SubGhzDecoded& d){
  const char* name=d.protocol; uint64_t data=d.data; int bits=d.bit_count;
  if(!strcmp(name,"Ansonic")){ d.btn=(data>>1)&0x3; d.cnt=(uint16_t)(data&0xFFF); }   // V1 ino:46468 (was dropped)
  else if(!strcmp(name,"Gate TX")){ uint32_t rev=(uint32_t)cc_reverse_key(data,bits); d.serial=((rev&0xFF)<<12)|(((rev>>8)&0xFF)<<4)|((rev>>20)&0x0F); d.btn=(rev>>16)&0x0F; }
  else if(!strcmp(name,"Holtek")){ d.serial=(uint32_t)cc_reverse_key((data>>16)&0xFFFFF,20); uint16_t br=data&0xFFFF; if((br&0xF)!=0xA) d.btn=0x10|(br&0xF); else if(((br>>4)&0xF)!=0xA) d.btn=0x20|((br>>4)&0xF); else if(((br>>8)&0xF)!=0xA) d.btn=0x30|((br>>8)&0xF); else if(((br>>12)&0xF)!=0xA) d.btn=0x40|((br>>12)&0xF); else d.btn=0; }
  else if(!strcmp(name,"Doitrand")){ d.btn=(data>>18)&0x3; d.cnt=(uint16_t)((data>>24)|((data>>15)&0x1)); }
  else if(!strcmp(name,"Princeton")){ uint8_t lo=data&0xFF; if(lo==0x30||lo==0xC0){ d.serial=(uint32_t)(data>>8); d.btn=lo; } else if(lo==0x03||lo==0x0C){ d.serial=(uint32_t)(data>>8); d.btn=lo|0xF0; } else { d.serial=(uint32_t)(data>>4); d.btn=data&0xF; } }
  else if(!strcmp(name,"Clemsa")){ d.serial=(uint32_t)((data>>2)&0xFFFF); d.btn=data&0x03; }
  else if(!strcmp(name,"Linear")){ d.cnt=(uint16_t)(~data&0x3FF); }
  else if(!strcmp(name,"Magellan")){ uint32_t rev=(uint32_t)cc_reverse_key((data>>8)&0xFFFFFF,24); d.serial=rev&0xFFFF; d.btn=(rev>>16)&0xFF; }
  else if(!strcmp(name,"Honeywell WDB")){ d.serial=(uint32_t)((data>>28)&0xFFFFF); d.btn=(data>>20)&0x3; }
}

// ---- Flipper .sub save/load + OOK TX (byte-exact) ----
static bool cc_save_sub(const char* path, uint32_t freq_hz, const char* preset, int32_t* pulses, int count){
  fs::File f = storage().open(path, "w", true); if(!f) return false;
  f.println("Filetype: Flipper SubGhz RAW File"); f.println("Version: 1");
  f.printf("Frequency: %lu\n", (unsigned long)freq_hz); f.printf("Preset: FuriHalSubGhzPreset%s\n", preset);
  f.println("Protocol: RAW"); f.print("RAW_Data:");
  for(int i=0;i<count;i++){ f.printf(" %d", pulses[i]); if((i+1)%512==0 && i+1<count) f.print("\nRAW_Data:"); }
  f.println(); f.close(); return true;
}
static int cc_load_sub(const char* path, uint32_t* freq_hz, int32_t* pulses, int max_pulses){
  fs::File f = storage().open(path, "r", false); if(!f) return 0; int count=0; *freq_hz=433920000;
  while(f.available() && count<max_pulses){ String line=f.readStringUntil('\n'); line.trim();
    if(line.startsWith("Frequency:")) *freq_hz=(uint32_t)line.substring(11).toInt();
    else if(line.startsWith("RAW_Data:")){ String data=line.substring(10); int pos=0; while(pos<(int)data.length()&&count<max_pulses){ while(pos<(int)data.length()&&data[pos]==' ')pos++; int end=pos; while(end<(int)data.length()&&data[end]!=' ')end++; if(end>pos) pulses[count++]=data.substring(pos,end).toInt(); pos=end; } } }
  f.close(); return count;
}
// V1 cc_send_raw TX setup (ino:46720+): before STX it forces a fast data rate so short
// OOK pulses are reproduced faithfully (the RX preset's slow DRATE smears sub-ms pulses
// and nothing decodes on-air), sets the OOK PA table, routes the RF switch to TX, flushes
// the TX FIFO and calibrates, then restores the preset+freq afterwards. V2 had omitted all
// of this, relying on the RX-tuned preset, so every OOK TX path risked not radiating cleanly.
static void cc_ook_tx_begin(){
  cc_strobe(CC_SIDLE); delay(1);
  cc_write_reg(CC_IOCFG0,0x2E); cc_write_reg(CC_PKTCTRL0,0x32); cc_write_reg(CC_MDMCFG2,0x30); cc_write_reg(CC_FREND0,0x11);
  cc_write_reg(CC_MDMCFG4,0x5B); cc_write_reg(CC_MDMCFG3,0xF8);                 // fast TX DRATE (V1)
  uint8_t pa_ook[8] = {0x00, (cc_freq_mhz>800.0f)?(uint8_t)0xC2:(uint8_t)0xC0, 0,0,0,0,0,0};
  cc_write_burst(CC_PA_TABLE, pa_ook, 8);                                       // OOK PA: off=0x00, on=index1 (FREND0=0x11)
  cc_set_rf_switch(cc_freq_mhz);                                                // TX antenna path
  pinMode(CC_GDO0, OUTPUT); digitalWrite(CC_GDO0, LOW);
  cc_strobe(CC_SFTX); cc_strobe(0x33); delay(2);                               // flush TX FIFO + calibrate synth
  cc_strobe(CC_STX); delayMicroseconds(400);
}
static void cc_ook_tx_end(){
  cc_strobe(CC_SIDLE); pinMode(CC_GDO0, INPUT);
  cc_apply_preset(cc_preset_idx); cc_set_frequency(cc_freq_mhz);                // restore RX state (V1)
}
// Sign-honoring OOK TX (V1 cc_send_raw / cc_brute_force bit-bang, byte-exact):
// +value = carrier ON (GDO0 HIGH), -value = gap (LOW). V1 had ONE send that
// drove the level from each pulse's sign; every caller here passes signed trains
// (raw/.sub captures carry level in sign; cc_encode_signal table trains start
// with a negative header; garage/TPMS are strictly +first-alternating so are
// identical either way), so honoring the sign is correct for all of them and
// fixes replay (modeRead S=send, Saved SD/RAM, .sub, cc_tx_on_capture) that the
// earlier alternate-from-HIGH version inverted on gap-first trains.
// V1-exact bit-bang (ino:46623): direct GPIO register writes + ABSOLUTE-deadline
// busy-wait so per-pulse jitter never accumulates across a frame, a 2ms carrier-off
// pre-roll, and NO inter-rep delay so the N repeats radiate as back-to-back frames
// (what a Flipper locks onto). The earlier delayMicroseconds + digitalWrite + per-rep
// delay(10) drifted more on long frames -> short CAME decoded but Nice FLO/Ansonic/
// Linear (te_long>=1.1ms) did not. CC_GDO0=15 (<32) so out_w1ts/w1tc is valid.
// [TX] diag print is RATE-LIMITED: brute-force calls this (cc_send_raw_signed) per code
// (thousands of codes) -> an unconditional print floods serial and stalls the sweep.
static uint32_t s_tx_log_ms = 0;
static bool cc_send_raw(int32_t* pulses, int count, int repeat){
  if(count==0) return false;
  cc_ook_tx_begin();
  volatile uint32_t* txset = cc_gdo0_set();
  volatile uint32_t* txclr = cc_gdo0_clr();
  const uint32_t gdo0_mask = cc_gdo0_mask();
  if(repeat<1) repeat=1;
  uint32_t nowm=(uint32_t)millis(); if(nowm-s_tx_log_ms>800){ s_tx_log_ms=nowm; Serial.printf("[TX] %d pulses x%d MARC=0x%02X\n", count, repeat, cc_read_status(CC_MARCSTATE)&0x1F); }
  *txclr = gdo0_mask; delayMicroseconds(2000);                        // carrier off settle (V1)
  for(int r=0;r<repeat;r++){
    uint32_t t=(uint32_t)esp_timer_get_time();
    for(int i=0;i<count;i++){
      int32_t d=pulses[i]; int32_t du=d<0?-d:d; if(du<10)du=10; if(du>200000)du=200000;
      if(d>0) *txset=gdo0_mask; else *txclr=gdo0_mask;
      t+=(uint32_t)du; while((uint32_t)esp_timer_get_time()<t) ;
    }
  }
  *txclr=gdo0_mask; delayMicroseconds(500);
  cc_ook_tx_end();
  return true;
}

// ---- Garage brute-force (OpenSesame De Bruijn / DIP), byte-exact V1 garage_brute.h ----
// Fixed-code garages (Linear/Stanley/Chamberlain/MooreMatic) - NOT rolling, NOT jamming:
// emits every possible code on your own garage (Samy Kamkar OpenSesame algorithm).
struct GarageProto { const char* name; uint8_t bits; uint32_t def_hz; };
static const GarageProto GARAGE_PROTOS[] = {
    { "Linear Multicode 10b", 10, 310000000 }, { "Stanley Multicode 10b", 10, 310000000 },
    { "Chamberlain 9b (US)", 9, 390000000 },   { "Chamberlain 9b (CA)", 9, 315000000 },
    { "Chamberlain 8b", 8, 390000000 },        { "Chamberlain 7b", 7, 390000000 },
    { "Linear MooreMatic 8b", 8, 310000000 },
};
static const int GARAGE_PROTO_COUNT = (int)(sizeof(GARAGE_PROTOS) / sizeof(GARAGE_PROTOS[0]));
static const uint32_t GARAGE_FREQS[] = { 300000000, 310000000, 315000000, 390000000, 433920000, 868350000 };
static const int GARAGE_FREQ_COUNT = (int)(sizeof(GARAGE_FREQS) / sizeof(GARAGE_FREQS[0]));
struct GbDbState { uint8_t a[16]; uint8_t* seq; int s; int n; };
static void gb_db(GbDbState* st, int t, int p) {
  if (t > st->n) { if (st->n % p == 0) for (int j = 1; j <= p; j++) st->seq[st->s++] = st->a[j]; }
  else { st->a[t] = st->a[t - p]; gb_db(st, t + 1, p);
         for (int j = st->a[t - p] + 1; j <= 1; j++) { st->a[t] = (uint8_t)j; gb_db(st, t + 1, t); } }
}
static int gb_debruijn(int n, uint8_t* seq) {
  GbDbState st; memset(st.a, 0, sizeof(st.a)); st.seq = seq; st.s = 0; st.n = n;
  gb_db(&st, 1, 1); for (int i = 0; i < n - 1; i++) seq[st.s++] = 0; return st.s;
}
static int gb_bits_to_pulses(const uint8_t* seq, int len, int32_t* pulses, int cap) {
  int k = 0; for (int i = 0; i < len && k + 2 <= cap; i++) {
    if (seq[i]) { pulses[k++] = 1500; pulses[k++] = -500; } else { pulses[k++] = 500; pulses[k++] = -1500; } }
  return k;
}
static int gb_code_to_pulses(uint32_t code, int n, int32_t* pulses, int cap) {
  int k = 0; for (int b = n - 1; b >= 0 && k + 2 <= cap; b--) {
    if ((code >> b) & 1) { pulses[k++] = 1500; pulses[k++] = -500; } else { pulses[k++] = 500; pulses[k++] = -1500; } }
  return k;
}

// ---- OOK encoder (V1 cc_encode_signal, byte-exact) ----
// SubGhzDecoded -> pulse train. Used by Brute Force (iterate every code of a
// chosen protocol) and by the Garage DIP sweep. Returns pulse count, or 0 when
// not encodable (rolling / unknown protocol / te<=0). Pulse sign is meaningful:
// +value = carrier ON, -value = gap (carrier OFF) -> emit with cc_send_raw_signed.
static int cc_encode_signal(const SubGhzDecoded& sig, int32_t* pulses, int max_pulses) {
  if (sig.is_rolling || sig.te <= 0) return 0;
  // Garage 433 (static 37-bit code) - not in cc_proto_table, dedicated encode.
  if (!strcmp(sig.protocol, "Garage37")) {
    int Te = sig.te > 0 ? sig.te : 317;
    int pos = 0;
    pulses[pos++] = Te;                                          // START pulse (1.Te high)
    for (int i = sig.bit_count - 1; i >= 0 && pos < max_pulses - 3; i--) {
      bool bit = (sig.data >> i) & 1;
      if (bit) { pulses[pos++] = -Te;     pulses[pos++] = 2 * Te; }  // short gap + long pulse
      else     { pulses[pos++] = -2 * Te; pulses[pos++] = Te;     }  // long gap + short pulse
    }
    if (pos < max_pulses) pulses[pos++] = -33800;                // inter-frame gap
    return pos;
  }
  const SubGhzProto* cfg = nullptr;
  for (int i = 0; i < (int)CC_NUM_TABLE_PROTOS; i++)
    if (!strcmp(cc_proto_table[i].name, sig.protocol)) { cfg = &cc_proto_table[i]; break; }
  if (!cfg) return 0;
  int pos = 0, ts = cfg->te_short, tl = cfg->te_long;
  int hdr_mult = cfg->header_mult;                               // CAME: bit-count dependent
  if (!strcmp(cfg->name, "CAME")) {
    if (sig.bit_count == 24 || sig.bit_count == 42) hdr_mult = 76;
    else if (sig.bit_count <= 18) hdr_mult = 47;
    else if (sig.bit_count == 25) hdr_mult = 36;
    else hdr_mult = 16;
  }
  pulses[pos++] = -(ts * hdr_mult);
  if (cfg->has_start_bit && cfg->style == STYLE_CAME) pulses[pos++] = ts;
  for (int i = sig.bit_count - 1; i >= 0 && pos < max_pulses - 4; i--) {
    bool bit = ((sig.data >> i) & 1) ^ (cfg->invert_bits ? 1 : 0);
    if (cfg->style == STYLE_CAME) { pulses[pos++] = bit ? -(tl) : -(ts); pulses[pos++] = bit ? ts : tl; }
    else                         { pulses[pos++] = bit ? tl : ts;        pulses[pos++] = bit ? -(ts) : -(tl); }
  }
  return pos;  // no footer: next repeat's header provides inter-frame silence
}

// Signed OOK TX (const overload of cc_send_raw): honours pulse sign (+=carrier
// ON, -=OFF). Kept as a distinct name for the brute-force table-proto path that
// passes a const buffer; behaviour is identical to cc_send_raw.
static bool cc_send_raw_signed(const int32_t* pulses, int count, int repeat) {
  if (count == 0) return false;
  cc_ook_tx_begin();   // same V1 TX setup (DRATE/PA/RF-switch/SFTX/SCAL) as cc_send_raw
  volatile uint32_t* txset = cc_gdo0_set();
  volatile uint32_t* txclr = cc_gdo0_clr();
  const uint32_t gdo0_mask = cc_gdo0_mask();
  if (repeat < 1) repeat = 1;
  uint32_t nowm=(uint32_t)millis(); if(nowm-s_tx_log_ms>800){ s_tx_log_ms=nowm; Serial.printf("[TX] %d pulses x%d MARC=0x%02X (signed)\n", count, repeat, cc_read_status(CC_MARCSTATE)&0x1F); }  // rate-limited (brute = per-code)
  *txclr = gdo0_mask; delayMicroseconds(2000);                        // V1-exact engine (see cc_send_raw)
  for (int r = 0; r < repeat; r++) {
    uint32_t t = (uint32_t)esp_timer_get_time();
    for (int i = 0; i < count; i++) {
      int32_t d = pulses[i]; int32_t du = d < 0 ? -d : d; if (du < 10) du = 10; if (du > 200000) du = 200000;
      if (d > 0) *txset = gdo0_mask; else *txclr = gdo0_mask;
      t += (uint32_t)du; while ((uint32_t)esp_timer_get_time() < t) ;
    }
  }
  *txclr = gdo0_mask; delayMicroseconds(500);
  cc_ook_tx_end();
  return true;
}

// Garage DIP (MM53200 / Prastel / DOITRAND MPSTF2E): only 10 of the 37 bits are
// DIP-driven; the other 27 are fixed framing. Sweep 2^10=1024 codes in a fixed
// "Garage37" template (All-0 capture = 0x82FFF). V1 cc_brute_garage_dip, verbatim.
static const uint8_t GB_DIP_BITS[10] = {36, 35, 34, 33, 32, 31, 30, 29, 25, 15};
static const uint64_t GB_DIP_TPL = 0x82FFFULL;

// =====================================================================
// V1 UI-depth helpers ported into this file (they live only in the
// monolithic V1 .ino). All drawing is via the Display facade; all input is
// via board().input (same primitive other V2 modules use for blocking modal
// sub-screens, e.g. casting.h). V1's blocking while(true) loops map 1:1:
//   kp(';')=UP kp('.')=DOWN kp(',')=LEFT kp('/')=RIGHT ENTER=SELECT BACK=BACK,
//   letters/'\t' via nextChar(); keyRelease()/delay(120) -> the edge-based
//   Input already debounces (one event per next()), so no explicit release.
// =====================================================================

// Raw-RX start used by the sweep/analyzer modes (V1 cc_start_rx).
static void cc_start_rx() { cc_strobe(CC_SIDLE); cc_strobe(CC_SFRX); cc_strobe(CC_SRX); }

// Per-frame input snapshot (V1 kp() set). nav = one logical action, ch = one char.
struct SgKey { Nav nav; char ch; };
static inline SgKey sg_key() {
  SgKey k{Nav::NONE, 0};
  Input* in = board().input; if (!in) return k;
  in->update();
  k.ch  = in->nextChar();
  k.nav = in->next();
  return k;
}

// FSK async TX (V1 cc_send_raw_fsk, byte-exact). Restores current RF on exit.
static bool cc_send_raw_fsk(int32_t* pulses, int count, int repeat, uint8_t deviatn) {
  if (count == 0) return false;
  cc_strobe(CC_SIDLE); delay(1);
  cc_write_reg(CC_IOCFG0, 0x2E); cc_write_reg(CC_PKTCTRL0, 0x32);
  cc_write_reg(CC_MDMCFG2, 0x00); cc_write_reg(CC_DEVIATN, deviatn);
  cc_write_reg(CC_FREND0, 0x10); cc_write_reg(CC_MDMCFG4, 0x67); cc_write_reg(CC_MDMCFG3, 0x32);
  uint8_t pa_fsk[8] = {0xC0, 0xC0, 0, 0, 0, 0, 0, 0}; cc_write_burst(CC_PA_TABLE, pa_fsk, 8);
  cc_set_rf_switch(cc_freq_mhz);
  pinMode(CC_GDO0, OUTPUT); digitalWrite(CC_GDO0, LOW);
  cc_strobe(CC_SFTX); cc_strobe(0x33); delay(2); cc_strobe(CC_STX); delay(1);
  if (repeat < 1) repeat = 1;
  uint32_t gdo0_mask = (1UL << CC_GDO0);
#if !defined(EVIL_SUBGHZ_NO_FASTGPIO)
  GPIO.out_w1tc = gdo0_mask;
#endif
  delayMicroseconds(2000);
  for (int r = 0; r < repeat; r++) {
    uint32_t t = (uint32_t)esp_timer_get_time();
    for (int i = 0; i < count; i++) {
      int32_t dur = pulses[i] < 0 ? -pulses[i] : pulses[i];
      if (dur < 10) dur = 10; if (dur > 200000) dur = 200000;
#if !defined(EVIL_SUBGHZ_NO_FASTGPIO)
      if (pulses[i] > 0) GPIO.out_w1ts = gdo0_mask; else GPIO.out_w1tc = gdo0_mask;
#endif
      t += (uint32_t)dur; while ((uint32_t)esp_timer_get_time() < t) ;
    }
  }
#if !defined(EVIL_SUBGHZ_NO_FASTGPIO)
  GPIO.out_w1tc = gdo0_mask;
#endif
  delayMicroseconds(500);
  cc_strobe(CC_SIDLE); pinMode(CC_GDO0, INPUT);
  cc_apply_preset(cc_preset_idx); cc_set_frequency(cc_freq_mhz);
  return true;
}

// Flipper .sub Key File (decoded, not RAW) - V1 cc_save_sub_key, via storage().
static bool cc_save_sub_key(const char* path, uint32_t freq_hz, const SubGhzDecoded& d) {
  fs::File f = storage().open(path, "w", true); if (!f) return false;
  f.println("Filetype: Flipper SubGhz Key File"); f.println("Version: 1");
  f.printf("Frequency: %lu\n", (unsigned long)freq_hz);
  f.printf("Preset: FuriHalSubGhzPreset%s\n", cc_presets[cc_preset_idx].sub_name);
  f.printf("Protocol: %s\n", d.protocol ? d.protocol : "?");
  f.printf("Bit: %d\n", d.bit_count);
  int nb = d.bit_count > 0 ? (d.bit_count + 7) / 8 : 1; if (nb < 1) nb = 1;
  f.print("Key: ");
  uint64_t mask = d.data & ((d.bit_count < 64) ? ((1ULL << d.bit_count) - 1) : 0xFFFFFFFFFFFFFFFFULL);
  for (int i = nb - 1; i >= 0; i--) f.printf("%02X ", (uint8_t)(mask >> (i * 8)));
  f.println();
  if (d.te > 0) f.printf("TE: %d\n", d.te);
  f.close(); return true;
}

// Adaptive-cap .sub loader -> malloc'd pulse buffer (V1 cc_load_sub_malloc).
static int32_t* cc_load_sub_malloc(const char* path, uint32_t* freq_hz, int* out_count) {
  fs::File f = storage().open(path, "r", false);
  if (!f) { *out_count = 0; return nullptr; }
  *freq_hz = 433920000; int total = 0;
  while (f.available()) {
    String line = f.readStringUntil('\n'); line.trim();
    if (line.startsWith("Frequency:")) *freq_hz = (uint32_t)line.substring(11).toInt();
    else if (line.startsWith("RAW_Data:")) {
      String data = line.substring(10); int pos = 0;
      while (pos < (int)data.length()) {
        while (pos < (int)data.length() && data[pos] == ' ') pos++;
        int end = pos; while (end < (int)data.length() && data[end] != ' ') end++;
        if (end > pos) total++; pos = end;
      }
    }
  }
  if (total == 0) { f.close(); *out_count = 0; return nullptr; }
  int maxpulses = (int)(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) / (sizeof(int32_t) * 2));
  if (maxpulses < 64) maxpulses = 64;
  if (total > maxpulses) total = maxpulses;
  int32_t* buf = (int32_t*)malloc(total * sizeof(int32_t));
  if (!buf) { f.close(); *out_count = 0; return nullptr; }
  f.seek(0); int idx = 0;
  while (f.available() && idx < total) {
    String line = f.readStringUntil('\n'); line.trim();
    if (line.startsWith("RAW_Data:")) {
      String data = line.substring(10); int pos = 0;
      while (pos < (int)data.length() && idx < total) {
        while (pos < (int)data.length() && data[pos] == ' ') pos++;
        int end = pos; while (end < (int)data.length() && data[end] != ' ') end++;
        if (end > pos) buf[idx++] = data.substring(pos, end).toInt(); pos = end;
      }
    }
  }
  f.close(); *out_count = idx; return buf;
}

// Durable CSV log of a capture (V1 cc_hist_log_sd), via storage().
static void cc_hist_log_sd(const SubGhzDecoded& e, uint32_t freq_hz) {
  storage().mkdirs("/evil/subghz");
  fs::File f = storage().open("/evil/subghz/captures.csv", "a", true); if (!f) return;
  if (f.size() == 0) f.println("proto,key,bits,serial,btn,cnt,te,rolling,freq_hz,ms");
  uint64_t mask = e.data & ((e.bit_count < 64) ? ((1ULL << e.bit_count) - 1) : 0xFFFFFFFFFFFFFFFFULL);
  f.printf("%s,%llX,%d,%X,%X,%u,%d,%d,%lu,%lu\n",
           e.protocol ? e.protocol : "?", (unsigned long long)mask, e.bit_count,
           (unsigned)e.serial, (unsigned)e.btn, (unsigned)e.cnt, e.te,
           e.is_rolling ? 1 : 0, (unsigned long)freq_hz, (unsigned long)millis());
  f.close();
}

// History ring (V1 cc_hist_push): dedup by proto/data/bits/serial/cnt -> +1 hit.
// Returns true only when the capture is NEW (not a dedup repeat), so callers can log
// it to SD once instead of on every frame.
static bool cc_hist_push(std::vector<SubGhzDecoded>& h, std::vector<uint16_t>& n,
                         const SubGhzDecoded& d, int maxn, int& sel, bool follow,
                         uint32_t cap_freq, uint8_t cap_preset) {
  SubGhzDecoded e = d; e.cap_freq_hz = cap_freq; e.cap_preset = cap_preset;
  for (size_t i = 0; i < h.size(); i++) {
    if (h[i].protocol && e.protocol && strcmp(h[i].protocol, e.protocol) == 0 &&
        h[i].data == e.data && h[i].bit_count == e.bit_count &&
        h[i].serial == e.serial && h[i].cnt == e.cnt) {
      if (n[i] < 65535) n[i]++; h[i] = e; if (follow) sel = (int)i; return false;   // repeat
    }
  }
  h.push_back(e); n.push_back(1);
  if ((int)h.size() > maxn) { h.erase(h.begin()); n.erase(n.begin()); if (sel > 0) sel--; }
  if (follow) sel = (int)h.size() - 1;
  return true;   // new capture
}

// TX on the CAPTURE freq+modulation, then restore current RF (V1 cc_tx_on_capture).
static bool cc_tx_on_capture(int32_t* pulses, int n, const SubGhzDecoded& e,
                             uint32_t cur_freq_hz, int cur_preset, bool enc_fsk, int repeats) {
  if (e.cap_freq_hz) cc_set_frequency(e.cap_freq_hz / 1000000.0f);
  cc_apply_preset(e.cap_preset);
  bool fsk = enc_fsk || (e.cap_preset >= 2);
  if (fsk) cc_send_raw_fsk(pulses, n, repeats, 0x47);
  else     cc_send_raw(pulses, n, repeats);
  cc_set_frequency(cur_freq_hz / 1000000.0f); cc_apply_preset(cur_preset);
  return fsk;
}

// Decoded-detail body (V1 cc_draw_decoded_detail): Protocol/Key/Yek/Bits+Te/Sn+Btn/
// Rolling|Cnt. Draws from y=22 down; caller owns header + footer.
static void cc_draw_decoded_detail(Display& d, const SubGhzDecoded& e) {
  char l[56];
  d.setText(color::Green, color::Black, 1.0f);
  snprintf(l, sizeof l, "Protocol: %s", e.protocol ? e.protocol : "?"); d.text(10, 22, l);
  int nb = (e.bit_count + 7) / 8; if (nb < 3) nb = 3;
  uint64_t mask = e.data & ((e.bit_count < 64) ? ((1ULL << e.bit_count) - 1) : 0xFFFFFFFFFFFFFFFFULL);
  uint64_t yek = 0; for (int b = 0; b < e.bit_count; b++) yek |= ((mask >> b) & 1ULL) << (e.bit_count - 1 - b);
  snprintf(l, sizeof l, "Key:0x%0*llX", nb * 2, (unsigned long long)mask); d.text(10, 35, l);
  d.setText(color::DarkGreen, color::Black, 1.0f);
  snprintf(l, sizeof l, "Yek:0x%0*llX", nb * 2, (unsigned long long)yek); d.text(10, 47, l);
  d.setText(color::Green, color::Black, 1.0f);
  snprintf(l, sizeof l, "Bits: %d  Te: %dus", e.bit_count, e.te); d.text(10, 59, l);
  int info_y = 71;
  const char* bn = pp::pp_button_name(e.protocol, e.btn);
  d.setText(color::White, color::Black, 1.0f);
  if (e.serial) {
    if (bn) snprintf(l, sizeof l, "Sn:0x%05lX Btn:%X (%s)", (unsigned long)e.serial, e.btn, bn);
    else    snprintf(l, sizeof l, "Sn:0x%05lX Btn:%X", (unsigned long)e.serial, e.btn);
    d.text(10, info_y, l); info_y += 12;
  } else if (e.btn) {
    if (bn) snprintf(l, sizeof l, "Btn:%X (%s)", e.btn, bn); else snprintf(l, sizeof l, "Btn:%X", e.btn);
    d.text(10, info_y, l); info_y += 12;
  }
  if (e.is_rolling) { d.setText(color::Red, color::Black, 1.0f); d.text(10, info_y, "Rolling code"); info_y += 12; }
  if (e.cnt && !e.is_rolling) { d.setText(color::Yellow, color::Black, 1.0f); snprintf(l, sizeof l, "Cnt: %d", e.cnt); d.text(10, info_y, l); }
}

// Config RF popup (V1 cc_config_popup): Freq + Modulation. Blocking; returns true
// if something changed (caller re-inits RX). UP/DOWN=field, LEFT/RIGHT=-/+, BACK=apply.
static bool cc_config_popup(Display& d, int& freq_idx, int& preset_idx) {
  const int W = d.width(), H = d.height();
  int field = 0; bool changed = false, redraw = true;
  while (true) {
    SgKey k = sg_key();
    if (k.nav == Nav::BACK) break;
    if (k.nav == Nav::UP || k.nav == Nav::DOWN) { field ^= 1; redraw = true; }
    if (k.nav == Nav::LEFT)  { if (field == 0) freq_idx = freq_idx > 0 ? freq_idx - 1 : 0; else preset_idx = (preset_idx + 3) % 4; changed = true; redraw = true; }
    if (k.nav == Nav::RIGHT) { if (field == 0) freq_idx = freq_idx < 17 ? freq_idx + 1 : 17; else preset_idx = (preset_idx + 1) % 4; changed = true; redraw = true; }
    // SELECT cycles the focused field forward (freq wraps): the 2-button StickS3 has no LEFT/RIGHT,
    // and this popup's only exit is BACK, so SELECT is free to serve as the nav-floor value control.
    if (k.nav == Nav::SELECT) { if (field == 0) freq_idx = freq_idx < 17 ? freq_idx + 1 : 0; else preset_idx = (preset_idx + 1) % 4; changed = true; redraw = true; }
    if (!redraw) { delay(10); continue; }
    redraw = false;
    char l[40];
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841); d.drawFastHLine(0, lay::px(d, 14), W, 0xFC00);
    d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "Config RF");
    float mhz = cc_frequencies[freq_idx] / 1000.0f;
    d.setText(field == 0 ? color::Green : color::White, field == 0 ? color::Navy : color::Black, lay::body(d));
    snprintf(l, sizeof l, " Freq : %.3f MHz ", mhz); d.text(lay::px(d, 10), lay::px(d, 38), l);
    d.setText(field == 1 ? color::Green : color::White, field == 1 ? color::Navy : color::Black, lay::body(d));
    snprintf(l, sizeof l, " Mod  : %s ", cc_presets[preset_idx].name); d.text(lay::px(d, 10), lay::px(d, 60), l);
    d.setText(0x5AEB, color::Black, lay::body(d));
    d.text(lay::px(d, 6), lay::px(d, 92), ";/. field   ,// = -/+"); d.text(lay::px(d, 6), H - lay::px(d, 14), "BACK = apply");
    d.flush();
  }
  return changed;
}

// Generic persisted default band preference stored via storage().cfgInt("subghz_band", 0)
enum : int {
  CC_BAND_UNSET = 0,
  CC_BAND_ALL   = 1,
  CC_BAND_433   = 433,
  CC_BAND_868   = 868,
  CC_BAND_915   = 915,
};
static int cc_band_pref = CC_BAND_UNSET;

static constexpr int cc_band_to_freq_idx(int bandPref) {
  return (bandPref == CC_BAND_868) ? 14 : (bandPref == CC_BAND_915) ? 16 : 10;
}
static constexpr int cc_band_to_spectrum_idx(int bandPref) {
  return (bandPref == CC_BAND_868) ? 2 : (bandPref == CC_BAND_915) ? 3 : 1;
}
static constexpr int cc_band_to_waterfall_idx(int bandPref) {
  return (bandPref == CC_BAND_868) ? 3 : (bandPref == CC_BAND_915) ? 4 : 1;
}
// Quick cycle across the 4 major ISM frequencies in cc_frequencies[]:
//   315.00 (4) <-> 433.92 (10) <-> 868.35 (14) <-> 915.00 (16)
static constexpr int cc_cycle_quick_freq_idx(int currentIdx, int dir) {
  constexpr int kQuick[4] = {4, 10, 14, 16};
  const int step = (dir < 0) ? 3 : 1;
  for (int i = 0; i < 4; ++i) {
    if (kQuick[i] == currentIdx) return kQuick[(i + step) % 4];
  }
  if (dir < 0) {
    for (int i = 3; i >= 0; --i) {
      if (kQuick[i] < currentIdx) return kQuick[i];
    }
    return kQuick[3];
  }
  for (int i = 0; i < 4; ++i) {
    if (kQuick[i] > currentIdx) return kQuick[i];
  }
  return kQuick[0];
}

// On-demand default Sub-GHz band selector (persisted in config "subghz_band").
// Returns true only when the user confirms with SELECT; BACK keeps existing state untouched.
static bool cc_band_picker_popup(Display& d, int currentBand, int& outBand) {
  static const char* kLabels[4] = {
    "433 MHz",
    "868 MHz",
    "915 MHz",
    "All Bands (433 def)"
  };
  static const int kVals[4] = {
    CC_BAND_433, CC_BAND_868, CC_BAND_915, CC_BAND_ALL
  };
  int sel = 0;
  for (int i = 0; i < 4; ++i) if (kVals[i] == currentBand) sel = i;
  const int W = d.width(), H = d.height();
  bool redraw = true;
  while (true) {
    evilWdtFeed();
    SgKey k = sg_key();
    if (k.nav == Nav::UP)   { sel = (sel + 3) % 4; redraw = true; }
    if (k.nav == Nav::DOWN) { sel = (sel + 1) % 4; redraw = true; }
    if (k.nav == Nav::SELECT) { outBand = kVals[sel]; return true; }
    if (k.nav == Nav::BACK)   return false;
    if (!redraw) { delay(10); continue; }
    redraw = false;
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841); d.drawFastHLine(0, lay::px(d, 14), W, 0xFC00);
    d.setText(0xFC00, 0x0841, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 3), "Default Sub-GHz Band");
    for (int i = 0; i < 4; ++i) {
      int y = lay::px(d, 22) + i * lay::px(d, 20);
      bool f = (i == sel);
      if (f) d.fillRect(lay::px(d, 4), y - 2, W - lay::px(d, 8), lay::px(d, 16), color::Navy);
      d.setText(f ? color::Green : color::White, f ? color::Navy : color::Black, lay::body(d));
      d.text(lay::px(d, 10), y, kLabels[i]);
    }
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
    d.setText(0x5AEB, 0x0841, lay::body(d));
    d.text(lay::px(d, 4), H - lay::px(d, 12), ";/. pick  ENT=save  BACK=keep");
    d.flush();
  }
}

}  // namespace subghz

// =====================================================================
class CapSubGhzModule : public Module {
 public:
  const char* name() const override { return "Cap Sub-GHz"; }
  uint32_t    caps() const override { return CAP_HAT_BUS | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    using namespace subghz;
    Display& d = ctx.display;
    // The CC1101 HAT and the Cardputer microSD are on the SAME SPI bus (SCLK40/MISO39/MOSI14),
    // shared via the global SPI object (see cc_spi above). Drop the off-screen canvas on entry to
    // free the ~32K it would hold: V1 had no canvas here and draws direct, and this frees the heap
    // the module's buffers need (same class of fix as bleInit() dropping the canvas). Modules draw direct.
    Serial.println("[CAPSUBGHZ] enter: drop canvas");
    d.setAutoBuffer(false);
    d.endBuffer();
    raw_ = (int32_t*)malloc(CC_MAX_PULSES * sizeof(int32_t));
    states_ = (SubGhzDecState*)calloc(CC_NUM_TABLE_PROTOS, sizeof(SubGhzDecState));
    if (!raw_ || !states_) { freeAll(); return false; }
    // cc_spi IS the global SPI (shared with SD). Re-bind that one bus to the HAT pins, exactly
    // like Cap NFC does (cap_nfc.h:118) - proven to leave SD working afterward. This does NOT
    // create a second peripheral (the removed `new SPIClass(HSPI)` was the SD-hang bug); it only
    // asserts the pin routing so cc_open()'s first transfer reaches the CC1101. CC_CS is driven
    // manually by cc_spi_begin/end.
    cc_load_pins();   // apply board defaults + /evil/evilpins.conf CC1101 overrides (if any)
    const rfbus::HostRfBoard hostBoard = rfbus::currentHostRfBoard();
    const rfbus::SubGhzBoardDefault boardDef = rfbus::defaultSubGhzLayout(hostBoard);
    if (CC_SCLK >= 0 && CC_MISO >= 0 && CC_MOSI >= 0 && CC_CS >= 0 && CC_GDO0 >= 0) {
      // Isolate shared SPI peers (SD_CS / nRF24) BEFORE re-binding the global SPI bus.
      rfbus::ArduinoSpiHal preHal{cc_spi, 500000UL, CC_MISO};
      cc_isolate_bus_peers(preHal);
      Serial.println("[CAPSUBGHZ] enter: bind global SPI bus to HAT pins (shared with SD)");
      // Pass -1 for SS so SPI.begin does not drive G5 before contention-free auto-probe.
      SPI.begin(CC_SCLK, CC_MISO, CC_MOSI, -1);
    }
    Serial.println("[CAPSUBGHZ] enter: cc_open");
    d.clear(color::Black);
    d.setText(color::Orange, color::Black, 1.0f);
    d.text(10, 50, "Opening CC1101...");
    d.flush();
    if (!cc_open()) {
      if (rfbus::isActiveStickS3Bus(hostBoard, CC_SCLK, CC_MISO, CC_MOSI) && !cc_sd_present()) {
        // Bare StickS3 (no SD card, no CC1101): release SPI & header pins with zero driven residue.
        SPI.end();
        rfbus::ArduinoSpiHal relHal{cc_spi, 500000UL, CC_MISO};
        rfbus::releaseStickS3SdProbePeers(relHal);
      } else if (boardDef.releasePinsOnClose && !cc_sd_present()) {
        SPI.end();
      }
      d.setText(color::Red, color::Black, 1.0f);
      if (hostBoard == rfbus::HostRfBoard::STICKS3) {
        d.text(10, 70, "CC1101 not found! Check RF Pack");
      } else if (hostBoard == rfbus::HostRfBoard::STICKC_PLUS2) {
        d.text(10, 68, "CC1101 not found! Check Stick RF");
        d.text(10, 82, "Set switch=CC1101 or evilpins");
      } else {
        d.text(10, 70, "CC1101 not found! Check Cap HAT");
      }
      d.flush(); delay(1500); freeAll(); return false;
    }
    cc_band_pref = storage().cfgInt("subghz_band", CC_BAND_UNSET);
    if (cc_band_pref == CC_BAND_UNSET && boardDef.defaultBandPref != 0) {
      cc_band_pref = boardDef.defaultBandPref;
    }
    if (cc_band_pref != CC_BAND_UNSET) {
      cc_freq_idx = cc_band_to_freq_idx(cc_band_pref);
      cc_set_frequency(cc_frequencies[cc_freq_idx] / 1000.0f);
    }
    st_ = MENU; sel_ = 0; top_ = 0; dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace subghz;
    if (st_ == MENU) return menuLoop(ctx);
    return modeLoop(ctx);
  }

  void exit(Context& ctx) override {
    using namespace subghz;
    (void)ctx;
    if (ppCracking_) { pp::pp_bf_cancel(); pp::pp_bf_clear(); ppCracking_ = false; }
    if (rx_) { cc_isr_stop(); rx_ = false; }
    cc_close();
    if (rfbus::defaultSubGhzLayout(rfbus::currentHostRfBoard()).releasePinsOnClose && !cc_sd_present()) {
      // Release Grove/HAT SPI on StickC-Plus2 upon full module exit so GPS or nRF24 starts cleanly.
      SPI.end();
    }
    freeAll();
    pp::pp_decoders_free();   // reclaim the 25 ProtoPirate decoder structs (SAST persistent-leak fix)
  }

 private:
  enum St { MENU, RUN };
  // V1 items[] + ccModeMap verbatim.
  static constexpr int NITEMS = 12;
  const char* items_[NITEMS] = {"Read","Read RAW","Analyze","Saved","Freq Analyzer",
                                "Spectrum Analyzer","Waterfall SDR","Brute Force",
                                "TPMS Scan","ProtoPirate","Gates","OpenSesame"};
  const int modeMap_[NITEMS] = {1,2,12,3,4,5,6,7,8,9,10,11};

  void freeAll() {
    using namespace subghz;
    if (raw_) { free(raw_); raw_ = nullptr; }
    if (states_) { free(states_); states_ = nullptr; }
    if (wf_) { free(wf_); wf_ = nullptr; }
    gbFreeTx();
  }

  // ---- Menu (pixel-exact: orange taskbar title, lineH16 listY18) ----
  Tick menuLoop(Context& ctx) {
    Display& d = ctx.display;
    switch (ctx.nav) {
      case Nav::BACK: return Tick::DONE;
      case Nav::UP:   sel_ = (sel_ - 1 + NITEMS) % NITEMS; dirty_ = true; break;
      case Nav::DOWN: sel_ = (sel_ + 1) % NITEMS; dirty_ = true; break;
      case Nav::SELECT: mode_ = modeMap_[sel_]; st_ = RUN; runEnter_ = true; return Tick::CONTINUE;
      default: break;
    }
    if (ctx.key == 'b' || ctx.key == 'B') {
      int picked = subghz::cc_band_pref;
      if (subghz::cc_band_picker_popup(d, subghz::cc_band_pref, picked)) {
        subghz::cc_band_pref = picked;
        storage().cfgSetInt("subghz_band", subghz::cc_band_pref);
        subghz::cc_freq_idx = subghz::cc_band_to_freq_idx(subghz::cc_band_pref);
        subghz::cc_freq_mhz = subghz::cc_frequencies[subghz::cc_freq_idx] / 1000.0f;
        if (subghz::cc_opened) subghz::cc_set_frequency(subghz::cc_freq_mhz);
      }
      dirty_ = true;
    }
    if (!dirty_) return Tick::CONTINUE;
    dirty_ = false;
    const int W = d.width(), H = d.height(), lineH = lay::px(d, 16), listY = lay::px(d, 18);
    int maxVis = (H - listY - lay::px(d, 14)) / lineH;
    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + maxVis) top_ = sel_ - maxVis + 1;
    d.fillRect(0, 0, W, H, theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 16), theme().taskbarBg);
    d.drawFastHLine(0, lay::px(d, 16), W, 0xFC00);
    d.setText(0xFC00, theme().taskbarBg, lay::title(d)); d.text(lay::px(d, 50), lay::px(d, 2), "Cap Sub-GHz");
    for (int i = 0; i < maxVis && top_ + i < NITEMS; ++i) {
      int idx = top_ + i, y = listY + i * lineH;
      bool f = (idx == sel_);
      if (f) d.fillRect(0, y, W, lineH, theme().menuSelBg);
      d.setText(f ? theme().menuTextFocus : theme().menuTextUnfoc, f ? theme().menuSelBg : theme().menuBg, lay::title(d));
      d.text(lay::px(d, 10), y + lay::px(d, 2), items_[idx]);
    }
    d.setText(color::DarkGray, color::Black, lay::body(d));
    char ft[48]; snprintf(ft, sizeof ft, "%.2fMHz %s  B=band", subghz::cc_freq_mhz, subghz::cc_presets[subghz::cc_preset_idx].name);
    d.text(lay::px(d, 4), H - lay::px(d, 11), ft);
    d.flush();
    return Tick::CONTINUE;
  }

  // ---- Modes ----
  Tick modeLoop(Context& ctx) {
    using namespace subghz;
    if (!cc_opened && !cc_open()) { toMenu(); return Tick::CONTINUE; }
    switch (mode_) {
      case 1:  return modeRead(ctx);
      case 2:  return modeReadRaw(ctx);
      case 12: return modeAnalyze(ctx);
      case 3:  return modeSaved(ctx);
      case 4:  return modeFreqAnalyzer(ctx);
      case 5:  return modeSpectrum(ctx);
      case 6:  return modeWaterfall(ctx);
      case 8:  return modeTpms(ctx);
      case 9:  return modeProtoPirate(ctx);
      case 10: return modeBitlevel(ctx);
      case 7:  return modeBruteForce(ctx);    // Brute Force: iterate every code of a protocol
      case 11: return modeGarageBrute(ctx);   // OpenSesame: garage De Bruijn / DIP
      default: toMenu(); return Tick::CONTINUE;  // all 12 modes mapped; unreachable
    }
  }

  // ---- SubGhzDecoded converters (unify pp/gate/bitlevel into one struct) ----
  static subghz::SubGhzDecoded ppToDec(const pp::SubGhzDecoded& p) {
    subghz::SubGhzDecoded d{}; d.protocol = p.protocol; d.data = p.data; d.bit_count = p.bit_count;
    d.serial = p.serial; d.btn = p.btn; d.cnt = p.cnt; d.te = p.te; d.valid = p.valid;
    d.is_rolling = p.is_rolling; d.data_2 = p.data_2; return d;
  }
  static subghz::SubGhzDecoded gateToDec(const rfgate::GateCode& g) {
    subghz::SubGhzDecoded d{}; d.protocol = g.protocol; d.data = g.key; d.bit_count = g.Bit;
    d.serial = g.serial; d.btn = g.btn; d.cnt = g.cnt; d.te = g.te; d.is_rolling = true; d.valid = true; return d;
  }
  static subghz::SubGhzDecoded sgToDec(const sgbit::Result& s) {
    subghz::SubGhzDecoded d{}; d.protocol = s.protocol; d.data = s.data; d.bit_count = s.bit_count;
    d.serial = s.serial; d.btn = s.btn; d.cnt = s.cnt; d.te = s.te; d.is_rolling = s.is_rolling; d.valid = true; return d;
  }
  void toMenu() { st_ = MENU; dirty_ = true; runEnter_ = false; }

  // Small blocking text prompt (V1 getUserInput, used by Saved N=new folder).
  String promptName(Display& d, const char* title) {
    String s; Input* in = board().input; if (in) in->setTextMode(true);
    bool redraw = true;
    while (true) {
      if (redraw) {
        d.clear(color::Black); d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 8), title);
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 34), ("> " + s + "_").c_str());
        d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "ENTER=ok  BACK=cancel");
        d.flush(); redraw = false;
      }
      if (in) in->update();
      char c = in ? in->nextChar() : 0;
      if (c == '\b') { if (s.length()) { s.remove(s.length() - 1); redraw = true; } continue; }
      if (c >= ' ' && c < 127) { s += c; redraw = true; continue; }
      Nav n = in ? in->next() : Nav::NONE;
      if (n == Nav::SELECT) { if (in) in->setTextMode(false); return s; }
      if (n == Nav::BACK)   { if (in) in->setTextMode(false); return String(""); }
      delay(8);
    }
  }

  // Common header for the live RX decode modes (Read/PP/Gates).
  void drawRxHeader(Display& d, const char* tag) {
    char l[48]; int W = d.width();
    d.fillRect(0, 0, W, 14, 0x0841); d.drawFastHLine(0, 14, W, 0xFC00);
    d.setText(0xFC00, 0x0841, 1.0f);
    snprintf(l, sizeof l, "%s %s %.3fMHz", tag, subghz::cc_presets[subghz::cc_preset_idx].name,
             subghz::cc_frequencies[subghz::cc_freq_idx] / 1000.0f);
    d.text(2, 3, l);
    snprintf(l, sizeof l, "%.0fdBm", subghz::cc_get_rssi()); d.text(W - 55, 3, l);
  }

  // ───────────────────── Read (mode 1): history + detail + config + TX + save ──
  Tick modeRead(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    uint32_t freq_hz = cc_frequencies[cc_freq_idx] * 1000;
    cc_set_frequency(freq_hz / 1000000.0f); cc_apply_preset(cc_preset_idx);
    cc_set_raw_rx();
    memset(states_, 0, CC_NUM_TABLE_PROTOS * sizeof(SubGhzDecState)); garage_ = {0,0,0,false};
    cc_isr_start(); rx_ = true;
    std::vector<SubGhzDecoded> hist; std::vector<uint16_t> hits;
    int sel = 0, listStart = 0; bool detail = false, follow = true;
    unsigned long last_draw = 0;
    uint32_t lastSig = 0xFFFFFFFFu;   // flicker fix: repaint only when shown content changes
    int drawnMode = -1, drawnSel = -1;   // flicker fix: clear body only on view/record transition
    std::vector<int32_t> gbuf; gbuf.reserve(768);
    unsigned long last_edge = millis();
    const int HMAX = 25;
    auto pushHit = [&](const SubGhzDecoded& dd) {
      // #89 FREEZE FIX: only log to SD when the capture is NEW. Logging every repeated
      // frame did an open/append/close per frame, and a continuously-transmitting code
      // starved the loop on SD I/O (user: "freeze a la seconde ou un code arrive").
      if (cc_hist_push(hist, hits, dd, HMAX, sel, follow && !detail, freq_hz, (uint8_t)cc_preset_idx))
        cc_hist_log_sd(dd, freq_hz);
    };
    auto burstDecode = [&]() {
      sgbit::Result sg{}; rfgate::GateCode g{};
      if (sgbit::decode(gbuf.data(), (int)gbuf.size(), sg)) pushHit(sgToDec(sg));
      else if (rfgate::decode(gbuf.data(), (int)gbuf.size(), g)) pushHit(gateToDec(g));
      gbuf.clear();
    };

    while (true) {
      evilWdtFeed();   // #89: feed the loop WDT every pass (same pattern as modeTpms)
      bool level; int32_t dur; int drain = 0;
      while (cc_isr_read(&level, &dur)) {
        SubGhzDecoded out{}; bool hit = false;
        if (cc_feed_garage37(garage_, level, dur, out)) hit = true;
        else for (int i = 0; i < (int)CC_NUM_TABLE_PROTOS; ++i) {
          const SubGhzProto& p = cc_proto_table[i];
          if (p.style == STYLE_CAME ? cc_feed_came(p, states_[i], level, dur, out)
                                    : cc_feed_princeton(p, states_[i], level, dur, out)) { cc_extract_fields(out); hit = true; break; }
        }
        if (hit && out.valid) pushHit(out);
        if (dur > 60 && dur < 50000) gbuf.push_back(level ? dur : -dur);
        last_edge = millis();
        if (gbuf.size() >= 700) burstDecode();
        // #89: a Flipper transmitting continuously refills the ISR ring as fast as
        // we drain it; cap the drain per pass so the outer loop (and WDT feed) always
        // runs. The leftover edges are handled on the next pass.
        if (++drain >= 600) break;
      }
      if (gbuf.size() >= 40 && (millis() - last_edge) > 20) burstDecode();

      unsigned long now = millis();
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { if (detail) { detail = false; last_draw = 0; } else { cc_isr_stop(); rx_ = false; toMenu(); return Tick::CONTINUE; } }
      if (k.ch == 'c' || k.ch == 'C') { cc_isr_stop(); rx_ = false;
        if (cc_config_popup(d, cc_freq_idx, cc_preset_idx)) { freq_hz = cc_frequencies[cc_freq_idx] * 1000; cc_set_frequency(freq_hz / 1000000.0f); cc_apply_preset(cc_preset_idx); }
        memset(states_, 0, CC_NUM_TABLE_PROTOS * sizeof(SubGhzDecState)); garage_ = {0,0,0,false}; gbuf.clear();
        cc_set_raw_rx(); cc_isr_start(); rx_ = true; lastSig = 0xFFFFFFFFu; last_draw = 0; }

      if (!detail) {
        if (k.nav == Nav::LEFT || k.nav == Nav::RIGHT) {
          cc_isr_stop(); rx_ = false;
          cc_freq_idx = cc_cycle_quick_freq_idx(cc_freq_idx, (k.nav == Nav::LEFT) ? -1 : 1);
          freq_hz = cc_frequencies[cc_freq_idx] * 1000;
          cc_set_frequency(freq_hz / 1000000.0f); cc_apply_preset(cc_preset_idx);
          memset(states_, 0, CC_NUM_TABLE_PROTOS * sizeof(SubGhzDecState)); garage_ = {0,0,0,false}; gbuf.clear();
          cc_set_raw_rx(); cc_isr_start(); rx_ = true; lastSig = 0xFFFFFFFFu; last_draw = 0;
        }
        if (k.nav == Nav::UP)   { if (sel > 0) sel--; follow = false; last_draw = 0; }
        if (k.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; if (sel >= (int)hist.size() - 1) follow = true; last_draw = 0; }
        if (k.nav == Nav::SELECT && !hist.empty()) { detail = true; last_draw = 0; }
      } else {
        if (k.nav == Nav::UP)   { if (sel > 0) sel--; last_draw = 0; }
        if (k.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; last_draw = 0; }
        if (!hist.empty() && (k.ch == 's' || k.ch == 'S')) {
          int32_t enc[256]; int nc = cc_encode_signal(hist[sel], enc, 256);
          if (nc > 0) {
            char l[48]; d.fillRect(10, 95, W - 20, 20, color::Black); d.setText(color::Cyan, color::Black, 1.0f);
            snprintf(l, sizeof l, "Sending %s @%.3f...", hist[sel].protocol, (hist[sel].cap_freq_hz ? hist[sel].cap_freq_hz : freq_hz) / 1000000.0f);
            d.text(10, 95, l); d.flush();
            cc_isr_stop(); rx_ = false;
            cc_tx_on_capture(enc, nc, hist[sel], freq_hz, cc_preset_idx, false, 3);
            cc_set_raw_rx(); cc_isr_start(); rx_ = true;
          }
          last_draw = 0;
        }
        if (!hist.empty() && k.nav == Nav::SELECT) {
          storage().mkdirs("/evil/subghz");
          char fn[72]; snprintf(fn, sizeof fn, "/evil/subghz/%s_%lu.sub", hist[sel].protocol ? hist[sel].protocol : "sig", (unsigned long)millis());
          int32_t enc[256]; int nc = cc_encode_signal(hist[sel], enc, 256);
          if (nc > 0) cc_save_sub(fn, freq_hz, cc_presets[cc_preset_idx].sub_name, enc, nc);
          else        cc_save_sub_key(fn, freq_hz, hist[sel]);
          d.fillRect(10, 100, W - 20, 12, color::Black); d.setText(color::Green, color::Black, 1.0f);
          d.text(10, 100, "Saved!"); d.flush(); delay(400); last_draw = 0;
        }
      }

      // Flicker fix: the body is cleared+redrawn each pass; on the canvas-less direct display
      // that flashes black. Repaint ONLY when the shown content actually changed (idle "Waiting
      // for signal..."/static list = no repaint = no flicker); still throttle bursts to ~8Hz.
      uint32_t sig = (uint32_t)hist.size() * 131u + (uint32_t)sel * 17u + (detail ? 1u : 0u) + (uint32_t)listStart * 7u;
      if (!hist.empty()) sig += (uint32_t)hits[sel] + (uint32_t)(hist[sel].data & 0xFFFFu);
      if (sig == lastSig) { delay(2); continue; }           // nothing changed -> no repaint
      if (now - last_draw < 120) { delay(2); continue; }    // coalesce bursts
      last_draw = now; lastSig = sig;
      drawRxHeader(d, "Read");
      // Flicker fix (reception): the canvas-less direct display flashes black on any body
      // clear. Clear the body ONLY on a view/record transition (list<->detail, sel change);
      // on plain reception the rows are overwritten IN PLACE with full-width opaque text,
      // so stable rows redraw identically (no clear -> no flicker) and changed rows paint over.
      int curMode = hist.empty() ? 2 : (detail ? 1 : 0);
      bool modeChanged = (curMode != drawnMode);
      // list: sel moving (follow mode) needs NO clear (rows overwrite in place);
      // detail: a sel change shows a different record, so it does.
      if (detail && !hist.empty()) {
        if (modeChanged || sel != drawnSel) { d.fillRect(0, 15, W, H - 30, color::Black); cc_draw_decoded_detail(d, hist[sel]); }
        char l[40]; d.setText(color::DarkGreen, color::Black, 1.0f);
        snprintf(l, sizeof l, "#%d/%d  vu x%-5u", sel + 1, (int)hist.size(), hits[sel]); d.text(2, 108, l);
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
        d.text(4, H - 12, ";/. prec/suiv S=TX ENT=save BACK");
      } else {
        if (hist.empty()) {
          if (modeChanged) d.fillRect(0, 15, W, H - 30, color::Black);
          d.setText(color::Yellow, color::Black, 1.0f); d.text(28, 55, "Waiting for signal...");
        } else {
          if (modeChanged) d.fillRect(0, 15, W, H - 30, color::Black);
          int lineH = 13, listY = 18, maxVis = (H - listY - 14) / lineH;
          if (sel < listStart) listStart = sel;
          if (sel >= listStart + maxVis) listStart = sel - maxVis + 1;
          int shown = 0;
          for (int i = 0; i < maxVis && (listStart + i) < (int)hist.size(); i++, shown++) {
            int idx = listStart + i; const SubGhzDecoded& e = hist[idx]; int y = listY + i * lineH; bool s = (idx == sel);
            int nb = (e.bit_count + 7) / 8; if (nb < 3) nb = 3; int hx = nb * 2 > 10 ? 10 : nb * 2;
            uint64_t mask = e.data & ((e.bit_count < 64) ? ((1ULL << e.bit_count) - 1) : 0xFFFFFFFFFFFFFFFFULL);
            char base[28]; snprintf(base, sizeof base, " %-9.9s %0*llX", e.protocol ? e.protocol : "?", hx, (unsigned long long)mask);
            char xn[8] = ""; int xlen = 0; if (hits[idx] > 1) xlen = snprintf(xn, sizeof xn, "x%u", hits[idx]);
            char line[44]; int cols = 39; if (xlen > cols) xlen = cols;   // full-width opaque = overwrites in place, no clear
            snprintf(line, sizeof line, "%-*.*s%s", cols - xlen, cols - xlen, base, xn);
            d.setText(s ? color::Green : color::White, s ? color::Navy : color::Black, 1.0f);
            d.text(0, y + 2, line);
          }
          // wipe rows below the list (only when the list is short; none once it fills)
          for (int i = shown; i < maxVis; i++) d.fillRect(0, listY + i * lineH, W, lineH, color::Black);
        }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
        d.text(4, H - 12, ";/. sel ,// freq C=cfg BACK");
      }
      drawnMode = curMode; drawnSel = sel;
      d.flush(); delay(2);
    }
  }

  // ───────────────────── ProtoPirate (mode 9): history+detail+K crack+S send+E save+C cfg ──
  Tick modeProtoPirate(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    uint32_t freq_hz = cc_frequencies[cc_freq_idx] * 1000;
    cc_preset_idx = 0; cc_apply_preset(0);
    cc_set_frequency(freq_hz / 1000000.0f);
    cc_set_raw_rx(); pp::pp_decoders_reset(); cc_isr_start(); rx_ = true;
    std::vector<SubGhzDecoded> hist; std::vector<uint16_t> hits;
    int sel = 0, listStart = 0; bool detail = false, follow = true;
    unsigned long last_draw = 0, pp_edges = 0, pp_hits = 0;
    uint32_t lastSig = 0xFFFFFFFFu; int drawnMode = -1, drawnSel = -1;  // flicker fix (as modeRead)
    uint32_t drawnDetSig = 0;   // detail record signature: re-render detail when the record itself changes (K-crack mutates hist[sel])
    const int HMAX = 25;

    while (true) {
      evilWdtFeed();   // #89: feed the loop WDT every pass (modeRead had this; this mode did not)
      bool level; int32_t dur; int drain = 0;
      while (cc_isr_read(&level, &dur)) {
        pp_edges++;
        pp::SubGhzDecoded pd{};
        if (pp::pp_decoders_feed(level, dur, pd)) { SubGhzDecoded dd = ppToDec(pd);
          if (cc_hist_push(hist, hits, dd, HMAX, sel, follow && !detail, freq_hz, (uint8_t)cc_preset_idx))  // #89: SD log only on NEW capture
            cc_hist_log_sd(dd, freq_hz);
          pp_hits++; }
        // #89 FREEZE FIX: a Flipper transmitting continuously refills the ISR ring as fast
        // as we drain it; without a cap this inner loop never returns, so BACK/the screen
        // (and the WDT feed above) are starved -> the device appears frozen until the signal
        // stops. Cap the drain per pass (same fix modeRead already had); leftover edges are
        // handled on the next outer pass. The SD write (cc_hist_log_sd) made it worse.
        if (++drain >= 600) break;
      }
      unsigned long now = millis();
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { if (detail) { detail = false; last_draw = 0; } else { cc_isr_stop(); rx_ = false; toMenu(); return Tick::CONTINUE; } }
      if (k.ch == 'c' || k.ch == 'C') { cc_isr_stop(); rx_ = false;
        if (cc_config_popup(d, cc_freq_idx, cc_preset_idx)) { freq_hz = cc_frequencies[cc_freq_idx] * 1000; cc_set_frequency(freq_hz / 1000000.0f); cc_apply_preset(cc_preset_idx); }
        cc_set_raw_rx(); pp::pp_decoders_reset(); cc_isr_start(); rx_ = true; last_draw = 0; }

      if (!detail) {
        if (k.nav == Nav::UP)   { if (sel > 0) sel--; follow = false; last_draw = 0; }
        if (k.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; if (sel >= (int)hist.size() - 1) follow = true; last_draw = 0; }
        if (k.nav == Nav::SELECT && !hist.empty()) { detail = true; last_draw = 0; }
      } else {
        // Button boards: SELECT (free in detail) fires the context primary (crack if needed, else send)
        if (k.nav == Nav::SELECT && !hist.empty()) {
          const SubGhzDecoded& se = hist[sel];
          bool kpsa = se.protocol && strncmp(se.protocol, "PSA", 3) == 0;
          bool krv1 = se.protocol && strstr(se.protocol, "Renault V1");
          bool kcrk = se.protocol && strstr(se.protocol, "(crack)");
          k.ch = (kpsa ? (se.serial == 0) : (krv1 ? !kcrk : false)) ? 'k' : 's';
        }
        if (k.nav == Nav::UP)   { if (sel > 0) sel--; last_draw = 0; }
        if (k.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; last_draw = 0; }

        // K = on-demand crypto crack (PSA TEA / Renault V1 HITAG2)
        bool is_rv1 = !hist.empty() && hist[sel].protocol && strcmp(hist[sel].protocol, "Renault V1") == 0;
        if ((k.ch == 'k' || k.ch == 'K') && !hist.empty() && (pp::pp_bf_available() || is_rv1)) {
          cc_isr_stop(); rx_ = false;
          bool armed = pp::pp_bf_available();
          if (!armed && is_rv1) armed = pp::pp_bf_arm_renault(hist[sel].data, hist[sel].data_2, hist[sel].serial, hist[sel].btn, hist[sel].cnt);
          const char* crk = is_rv1 ? "Renault V1 HITAG2 crack" : "PSA brute-force (TEA)";
          if (armed) {
            pp::pp_bf_start();
            while (pp::pp_bf_is_running()) {
              SgKey kk = sg_key(); if (kk.nav == Nav::BACK) pp::pp_bf_cancel();
              uint32_t cur = pp::pp_bf_progress(), tot = pp::pp_bf_total();
              int pct = tot ? (int)((uint64_t)cur * 100 / tot) : 0;
              char l[40]; d.clear(color::Black);
              d.fillRect(0, 0, W, 14, 0x0841); d.drawFastHLine(0, 14, W, 0xFC00);
              d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, crk);
              d.setText(color::Cyan, color::Black, 1.0f); snprintf(l, sizeof l, "Cracking: %d%%", pct); d.text(10, 38, l);
              d.setText(color::DarkGray, color::Black, 1.0f); snprintf(l, sizeof l, "%lu / %lu", (unsigned long)cur, (unsigned long)tot); d.text(10, 52, l);
              d.drawRect(10, 70, W - 20, 12, color::White); int bw = (int)((W - 22) * (pct / 100.0f)); if (bw > 0) d.fillRect(11, 71, bw, 10, color::Green);
              d.setText(0x5AEB, color::Black, 1.0f); d.text(10, 95, "BACK = cancel"); d.flush(); delay(60);
            }
            if (pp::pp_bf_status() == PSA_BF_STATUS_FOUND) {  // PSA_BF_STATUS_FOUND is a macro (=2)
              hist[sel].protocol = is_rv1 ? "Renault V1 (crack)" : "PSA (crack)";
              hist[sel].serial = pp::pp_bf_serial(); hist[sel].cnt = (uint16_t)pp::pp_bf_counter();
              hist[sel].btn = pp::pp_bf_button(); hist[sel].is_rolling = true;
            }
          } else {
            d.fillRect(0, 88, W, 18, color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(6, 90, "Frame not crackable"); d.flush(); delay(900);
          }
          pp::pp_bf_clear(); cc_apply_preset(cc_preset_idx);
          cc_set_raw_rx(); pp::pp_decoders_reset(); cc_isr_start(); rx_ = true; last_draw = 0;
        }

        // S = Send/Resend page (button + counter-offset editor)
        bool s_psa = !hist.empty() && hist[sel].protocol && strncmp(hist[sel].protocol, "PSA", 3) == 0;
        bool s_rv1 = !hist.empty() && hist[sel].protocol && strstr(hist[sel].protocol, "Renault V1");
        bool s_crk = !hist.empty() && hist[sel].protocol && strstr(hist[sel].protocol, "(crack)");
        bool s_ok  = !hist.empty() && (s_psa ? (hist[sel].serial != 0) : (s_rv1 ? (bool)s_crk : pp::pp_has_encoder(hist[sel].protocol)));
        if ((k.ch == 's' || k.ch == 'S') && s_ok) {
          cc_isr_stop(); rx_ = false;
          SubGhzDecoded e = hist[sel];
          int sel_btn = e.btn & 0x0F, cnt_off = 1, field = 0; bool redraw = true; const char* status = "";
          while (true) {
            SgKey ek = sg_key();
            if (ek.nav == Nav::BACK) break;
            if (ek.nav == Nav::UP || ek.nav == Nav::DOWN) { field ^= 1; redraw = true; }
            if (ek.nav == Nav::LEFT)  { if (field == 0) sel_btn = (sel_btn - 1) & 0x0F; else cnt_off = cnt_off > 1 ? cnt_off - 1 : 1; status = ""; redraw = true; }
            if (ek.nav == Nav::RIGHT) { if (field == 0) sel_btn = (sel_btn + 1) & 0x0F; else cnt_off = cnt_off < 255 ? cnt_off + 1 : 255; status = ""; redraw = true; }
            if (ek.nav == Nav::SELECT) {
              bool is_fsk = false; uint32_t tcnt = (uint32_t)e.cnt + cnt_off;
              int n = pp::pp_encode_next(e.protocol, e.serial, (uint8_t)sel_btn, tcnt, raw_, CC_MAX_PULSES, &is_fsk);
              if (n > 0) { bool txfsk = cc_tx_on_capture(raw_, n, e, freq_hz, cc_preset_idx, is_fsk, 3); status = txfsk ? "Sent x3 (FSK)" : "Sent x3 (OOK)"; }
              else status = "button n/a";
              redraw = true;
            }
            if (!redraw) { delay(10); continue; }
            redraw = false;
            char l[48]; d.clear(color::Black);
            d.fillRect(0, 0, W, 14, 0x0841); d.drawFastHLine(0, 14, W, 0xFC00);
            d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Send / Resend");
            d.setText(color::White, color::Black, 1.0f);
            snprintf(l, sizeof l, "Proto : %s", e.protocol); d.text(6, 20, l);
            snprintf(l, sizeof l, "Serial: 0x%08lX", (unsigned long)e.serial); d.text(6, 32, l);
            d.setText(field == 0 ? color::Green : color::White, field == 0 ? color::Navy : color::Black, 1.0f);
            { const char* bn = pp::pp_button_name(e.protocol, (uint8_t)sel_btn);
              if (bn) snprintf(l, sizeof l, " Button : %d (%s) ", sel_btn, bn); else snprintf(l, sizeof l, " Button : %-3d ", sel_btn); }
            d.text(6, 48, l);
            d.setText(field == 1 ? color::Green : color::White, field == 1 ? color::Navy : color::Black, 1.0f);
            snprintf(l, sizeof l, " Counter: +%-3d (next 0x%X) ", cnt_off, (unsigned)((e.cnt + cnt_off) & 0xFFFF)); d.text(6, 62, l);
            if (status[0]) { d.setText(color::Cyan, color::Black, 1.0f); d.text(6, 82, status); }
            d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
            d.text(4, H - 12, ";. field  ,/ value  ENT=send  BACK");
            d.flush();
          }
          cc_apply_preset(cc_preset_idx); cc_set_raw_rx(); pp::pp_decoders_reset(); cc_isr_start(); rx_ = true; last_draw = 0;
        }

        // E = save .sub + CSV log
        if ((k.ch == 'e' || k.ch == 'E') && !hist.empty()) {
          storage().mkdirs("/evil/subghz");
          char pn[24]; int pk = 0; const char* pp2 = hist[sel].protocol ? hist[sel].protocol : "PP";
          for (const char* c = pp2; *c && pk < 22; c++) pn[pk++] = (*c == ' ' || *c == '/' || *c == '(' || *c == ')') ? '_' : *c;
          pn[pk] = 0;
          char fn[88]; snprintf(fn, sizeof fn, "/evil/subghz/%s_%08lX_%lu.sub", pn, (unsigned long)hist[sel].serial, (unsigned long)millis());
          bool is_fsk = false;
          int n = pp::pp_encode_next(hist[sel].protocol, hist[sel].serial, hist[sel].btn, hist[sel].cnt, raw_, CC_MAX_PULSES, &is_fsk);
          bool ok;
          if (n > 0) ok = cc_save_sub(fn, freq_hz, is_fsk ? "2FSKDev238Async" : cc_presets[cc_preset_idx].sub_name, raw_, n);
          else       ok = cc_save_sub_key(fn, freq_hz, hist[sel]);
          cc_hist_log_sd(hist[sel], freq_hz);
          d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(ok ? color::Green : color::Red, 0x0841, 1.0f);
          d.text(4, H - 12, ok ? "Saved .sub + captures.csv" : "Save failed"); d.flush(); delay(800); last_draw = 0;
        }
      }

      // Flicker fix (same technique as modeRead): content-signature gate + in-place
      // opaque repaint, body cleared only on a view/record transition. The live
      // Edges/Hits counters repaint in place (fixed-width opaque) without any clear.
      uint32_t sig = (uint32_t)hist.size() * 131u + (uint32_t)sel * 17u + (detail ? 1u : 0u)
                     + (uint32_t)listStart * 7u + (uint32_t)(pp_edges & 0x3FFu);
      if (!hist.empty()) sig += (uint32_t)hits[sel] + (uint32_t)(hist[sel].serial & 0xFFFFu);
      if (sig == lastSig) { delay(2); continue; }
      if (now - last_draw < 150) { delay(2); continue; }
      last_draw = now; lastSig = sig;
      drawRxHeader(d, "PP");
      int curMode = hist.empty() ? 2 : (detail ? 1 : 0);
      bool modeChanged = (curMode != drawnMode);
      if (detail && !hist.empty()) {
        const SubGhzDecoded& e = hist[sel];
        uint32_t detSig = (uint32_t)e.serial ^ (uint32_t)e.data ^ (uint32_t)(uintptr_t)e.protocol ^ (e.is_rolling ? 0x8000u : 0u);
        if (modeChanged || sel != drawnSel || detSig != drawnDetSig) {
          d.fillRect(0, 15, W, H - 30, color::Black); cc_draw_decoded_detail(d, e); drawnDetSig = detSig;
        }
        bool is_psa = e.protocol && strncmp(e.protocol, "PSA", 3) == 0;
        bool is_rv1b = e.protocol && strstr(e.protocol, "Renault V1");
        bool cracked = e.protocol && strstr(e.protocol, "(crack)");
        bool sendable = is_psa ? (e.serial != 0) : (is_rv1b ? (bool)cracked : pp::pp_has_encoder(e.protocol));
        bool needK = is_psa ? (e.serial == 0) : (is_rv1b ? !cracked : false);
        if (needK) { d.setText(color::Orange, color::Black, 1.0f); d.text(6, 96, "K = crack (chiffre)"); }
        else if (sendable) { d.setText(color::Green, color::Black, 1.0f); d.text(6, 96, "S = SEND / resend"); }
        char l[40]; d.setText(color::DarkGreen, color::Black, 1.0f);
        snprintf(l, sizeof l, "#%d/%d vu x%-5u", sel + 1, (int)hist.size(), hits[sel]); d.text(2, 108, l);
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
        if (needK) d.text(4, H - 12, ";/. K=crack E=save C=cfg BACK");
        else if (sendable) d.text(4, H - 12, ";/. S=send E=save C=cfg BACK");
        else d.text(4, H - 12, ";/. E=save C=cfg BACK");
      } else {
        if (hist.empty()) {
          if (modeChanged) d.fillRect(0, 15, W, H - 30, color::Black);
          d.setText(color::Yellow, color::Black, 1.0f); d.text(20, 50, "Waiting for a key...");
          char l[32]; d.setText(0x5AEB, color::Black, 1.0f); snprintf(l, sizeof l, "%d decoders active", pp::PP_NUM_DECODERS); d.text(6, 70, l);
        } else {
          if (modeChanged) d.fillRect(0, 15, W, H - 30, color::Black);
          int lineH = 13, listY = 18, maxVis = (H - listY - 14) / lineH;
          if (sel < listStart) listStart = sel;
          if (sel >= listStart + maxVis) listStart = sel - maxVis + 1;
          int shown = 0;
          for (int i = 0; i < maxVis && (listStart + i) < (int)hist.size(); i++, shown++) {
            int idx = listStart + i; const SubGhzDecoded& e = hist[idx]; int y = listY + i * lineH; bool s = (idx == sel);
            char base[28]; snprintf(base, sizeof base, " %-12.12s %05lX", e.protocol ? e.protocol : "?", (unsigned long)(e.serial & 0xFFFFF));
            char xn[8] = ""; int xlen = 0; if (hits[idx] > 1) xlen = snprintf(xn, sizeof xn, "x%u", hits[idx]);
            char line[44]; int cols = 39; if (xlen > cols) xlen = cols;
            snprintf(line, sizeof line, "%-*.*s%s", cols - xlen, cols - xlen, base, xn);
            d.setText(s ? color::Green : color::White, s ? color::Navy : color::Black, 1.0f);
            d.text(0, y + 2, line);
          }
          for (int i = shown; i < maxVis; i++) d.fillRect(0, listY + i * lineH, W, lineH, color::Black);
        }
        char l[40]; d.setText(color::DarkGreen, color::Black, 1.0f);
        snprintf(l, sizeof l, "Edges:%-7lu Hits:%-5lu", pp_edges, pp_hits); d.text(2, 108, l);
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
        d.text(4, H - 12, ";/. sel ENT=detail C=config BACK");
      }
      drawnMode = curMode; drawnSel = sel;
      d.flush(); delay(1);
    }
  }

  // ───────────────────── Gates (mode 10): rolling list + detail + config ──
  Tick modeBitlevel(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    uint32_t freq_hz = cc_frequencies[cc_freq_idx] * 1000;
    cc_preset_idx = 1; cc_apply_preset(1);
    cc_set_frequency(freq_hz / 1000000.0f);
    cc_set_raw_rx(); cc_isr_start(); rx_ = true;
    std::vector<SubGhzDecoded> hist; std::vector<uint16_t> hits;
    int sel = 0, listStart = 0; bool detail = false, follow = true;
    std::vector<int32_t> gbuf; gbuf.reserve(768);
    unsigned long g_last_edge = millis(), last_draw = 0, g_edges = 0, g_hits = 0;
    const int HMAX = 25;
    auto pushGate = [&]() {
      rfgate::GateCode g{};
      if (rfgate::decode(gbuf.data(), (int)gbuf.size(), g)) { SubGhzDecoded dd = gateToDec(g);
        if (cc_hist_push(hist, hits, dd, HMAX, sel, follow && !detail, freq_hz, (uint8_t)cc_preset_idx))  // #89: SD log only on NEW capture
          cc_hist_log_sd(dd, freq_hz);
        g_hits++; }
      gbuf.clear();
    };
    while (true) {
      evilWdtFeed();   // #89: this RX loop had neither WDT feed nor drain cap
      bool level; int32_t dur; int drain = 0;
      while (cc_isr_read(&level, &dur)) {
        g_edges++;
        if (dur > 60 && dur < 50000) gbuf.push_back(level ? dur : -dur);
        g_last_edge = millis();
        if (gbuf.size() >= 700) pushGate();
        // #89 FREEZE FIX: cap the drain so a continuous incoming signal cannot starve
        // the outer BACK/screen/WDT pass (same fix as modeRead / the pp read mode).
        if (++drain >= 600) break;
      }
      if (gbuf.size() >= 40 && (millis() - g_last_edge) > 20) pushGate();
      unsigned long now = millis();
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { if (detail) { detail = false; last_draw = 0; } else { cc_isr_stop(); rx_ = false; toMenu(); return Tick::CONTINUE; } }
      if (k.ch == 'c' || k.ch == 'C') { cc_isr_stop(); rx_ = false;
        if (cc_config_popup(d, cc_freq_idx, cc_preset_idx)) { freq_hz = cc_frequencies[cc_freq_idx] * 1000; cc_set_frequency(freq_hz / 1000000.0f); cc_apply_preset(cc_preset_idx); }
        cc_set_raw_rx(); gbuf.clear(); cc_isr_start(); rx_ = true; last_draw = 0; }
      if (!detail) {
        if (k.nav == Nav::UP)   { if (sel > 0) sel--; follow = false; last_draw = 0; }
        if (k.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; if (sel >= (int)hist.size() - 1) follow = true; last_draw = 0; }
        if (k.nav == Nav::SELECT && !hist.empty()) { detail = true; last_draw = 0; }
      } else {
        if (k.nav == Nav::UP)   { if (sel > 0) sel--; last_draw = 0; }
        if (k.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; last_draw = 0; }
      }
      if (now - last_draw < 200) { delay(1); continue; }
      last_draw = now;
      d.clear(color::Black); drawRxHeader(d, "Gates");
      if (detail && !hist.empty()) {
        cc_draw_decoded_detail(d, hist[sel]);
        char l[40]; d.setText(color::DarkGreen, color::Black, 1.0f);
        snprintf(l, sizeof l, "#%d/%d vu x%u", sel + 1, (int)hist.size(), hits[sel]); d.text(2, 108, l);
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
        d.text(4, H - 12, ";/. prec/suiv  C=config  BACK");
      } else {
        if (hist.empty()) {
          d.setText(color::Yellow, color::Black, 1.0f); d.text(16, 50, "Waiting for a remote...");
          d.setText(0x5AEB, color::Black, 1.0f); d.text(6, 70, "Somfy/Nice/SecPlus/Hormann/CAME");
        } else {
          int lineH = 13, listY = 18, maxVis = (H - listY - 14) / lineH;
          if (sel < listStart) listStart = sel;
          if (sel >= listStart + maxVis) listStart = sel - maxVis + 1;
          for (int i = 0; i < maxVis && (listStart + i) < (int)hist.size(); i++) {
            int idx = listStart + i; const SubGhzDecoded& e = hist[idx]; int y = listY + i * lineH; bool s = (idx == sel);
            if (s) d.fillRect(0, y, W, lineH, color::Navy);
            d.setText(s ? color::Green : color::White, s ? color::Navy : color::Black, 1.0f);
            char l[40]; snprintf(l, sizeof l, "%-12.12s %05lX", e.protocol ? e.protocol : "?", (unsigned long)(e.serial & 0xFFFFF)); d.text(4, y + 2, l);
            if (hits[idx] > 1) { char x[8]; snprintf(x, sizeof x, "x%u", hits[idx]); d.text(W - 26, y + 2, x); }
          }
        }
        char l[40]; d.setText(color::DarkGreen, color::Black, 1.0f);
        snprintf(l, sizeof l, "Edges:%lu Hits:%lu", g_edges, g_hits); d.text(2, 108, l);
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
        d.text(4, H - 12, ";/. sel ENT=detail C=config BACK");
      }
      d.flush(); delay(1);
    }
  }

  // ───────────────────── Freq Analyzer (mode 4): 6 bands + 868 sub-sweep + threshold ──
  Tick modeFreqAnalyzer(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    uint32_t scan_f[] = {300000, 315000, 390000, 433920, 868000, 915000};
    const int NS = 6, IDX868 = 4;
    const uint32_t sub868[] = {868100, 868350, 868600, 868950, 869525}; const int N868 = 5;
    uint32_t best868_f = 868350;
    float pk[NS]; for (int i = 0; i < NS; i++) pk[i] = -130;
    cc_apply_preset(0);
    int rssi_floor = -90;
    while (true) {
      evilWdtFeed();   // #89: keep the loop WDT fed across the multi-band sweep
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { cc_set_frequency(cc_frequencies[cc_freq_idx] * 1000 / 1000000.0f); toMenu(); return Tick::CONTINUE; }
      if (k.ch == 'r' || k.ch == 'R') { for (int i = 0; i < NS; i++) pk[i] = -130; }
      if (k.nav == Nav::LEFT)  { if (rssi_floor > -120) rssi_floor -= 2; }
      if (k.nav == Nav::RIGHT) { if (rssi_floor < -40) rssi_floor += 2; }
      if (k.nav == Nav::DOWN)  { if (rssi_floor > -120) rssi_floor -= 2; }   // UP/DOWN (free) mirror L/R so StickS3 (no L/R) can set floor
      if (k.nav == Nav::UP)    { if (rssi_floor < -40) rssi_floor += 2; }
      float rs[NS]; float best = -130; int bi = 3;
      for (int i = 0; i < NS; i++) {
        if (i == IDX868) {
          float m = -130; uint32_t mf = sub868[0];
          for (int j = 0; j < N868; j++) { cc_set_frequency(sub868[j] / 1000.0f); cc_start_rx(); delay(20); float r = cc_get_rssi(); if (r > m) { m = r; mf = sub868[j]; } }
          rs[i] = m; best868_f = mf;
        } else { cc_set_frequency(scan_f[i] / 1000.0f); cc_start_rx(); delay(20); rs[i] = cc_get_rssi(); }
        if (rs[i] > best) { best = rs[i]; bi = i; }
        if (rs[i] > pk[i]) pk[i] = rs[i];
      }
      bool detected = (best >= rssi_floor);
      // Flicker fix: no full-body clear (it flashed black every ~200ms sweep). The two info
      // lines repaint over a small cleared strip; each bar column is fully repainted in place
      // (black above the bar + the bar itself), so the band refreshes without a full flash.
      char l[40];
      d.fillRect(0, 0, W, 14, 0x0841); d.drawFastHLine(0, 14, W, 0xFC00);
      d.setText(0xFC00, 0x0841, 1.0f); d.text(4, 3, "Freq Analyzer");
      snprintf(l, sizeof l, "thr %d dBm", rssi_floor); d.setText(0x5AEB, 0x0841, 1.0f); d.text(W - 86, 3, l);
      d.fillRect(0, 16, W, 30, color::Black);   // only the 2 info lines (text/length changes)
      if (detected) {
        uint32_t shownf = (bi == IDX868) ? best868_f : scan_f[bi];
        d.setText(0xFC00, color::Black, 1.0f); snprintf(l, sizeof l, "%.3f MHz", shownf / 1000.0f); d.text(60, 20, l);
        d.setText(color::White, color::Black, 1.0f); snprintf(l, sizeof l, "RSSI: %.0f dBm", best); d.text(60, 32, l);
      } else {
        d.setText(0x8410, color::Black, 1.0f); d.text(60, 20, "-- no signal --");
        snprintf(l, sizeof l, "peak %.0f < thr", best); d.text(60, 32, l);
      }
      int by = 48, bh = 55, bw = (W - 20) / NS - 2;
      for (int i = 0; i < NS; i++) {
        int x = 10 + i * (bw + 2);
        float nm = max(0.0f, min(1.0f, (rs[i] + 120) / 70.0f)); int h = (int)(nm * bh);
        Color c = (i == bi && detected) ? color::Green : 0x2104;
        d.fillRect(x, by, bw, bh - h, color::Black);                  // clear above the bar (in place)
        if (h > 0) d.fillRect(x, by + bh - h, bw, h, c);              // the bar
        float pn = max(0.0f, min(1.0f, (pk[i] + 120) / 70.0f)); int py = by + bh - (int)(pn * bh);
        if (pk[i] > -120) d.drawFastHLine(x, py, bw, color::Red);     // peak hold
        d.setText(0x5AEB, color::Black, 1.0f); char lab[8]; snprintf(lab, sizeof lab, "%d", (int)(scan_f[i] / 1000)); d.text(x, by + bh + 3, lab);
      }
      float fn = max(0.0f, min(1.0f, (rssi_floor + 120) / 70.0f)); int fy = by + bh - (int)(fn * bh);
      d.drawFastHLine(10, fy, W - 20, color::Yellow);                 // threshold (redrawn on top)
      d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ",// =thr R=Reset BACK=exit");
      d.flush();
    }
  }

  // ───────────────────── Spectrum Analyzer (mode 5): 240px + zoom/pan + gridlines ──
  Tick modeSpectrum(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    const int GY = 16, GH = 98, GB = GY + GH, NS_MAX = 240, NS = (W < 240) ? W : 240;  // narrow panels (AWOK Mini 128) shrink the sweep width; >=240 keeps 240 (reference-safe)
    struct SB { const char* name; float s; float e; };
    const SB bands[] = {{"315 MHz",310,320},{"433 MHz",425,445},{"868 MHz",860,875},{"915 MHz",905,925},{"Full",300,928}};
    int band = cc_band_to_spectrum_idx(cc_band_pref); float vs = bands[band].s, ve = bands[band].e; int cursor = NS / 2;
    static float rssi[NS_MAX], peak[NS_MAX];
    for (int i = 0; i < NS; i++) { rssi[i] = -130; peak[i] = -130; }
    float peak_f = 0, peak_db = -130; cc_apply_preset(0);
    while (true) {
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { cc_set_frequency(cc_frequencies[cc_freq_idx] * 1000 / 1000000.0f); toMenu(); return Tick::CONTINUE; }
      if (k.ch == '\t' || k.ch == 'b') { band = (band + 1) % 5; vs = bands[band].s; ve = bands[band].e; for (int i = 0; i < NS; i++) peak[i] = -130; peak_db = -130; }  // 'b' (PICKSET) alias: TAB is unreachable on button boards
      if (k.ch == '+' || k.ch == '=' || k.nav == Nav::UP)   cursor = min(cursor + 4, NS - 1);   // UP/DOWN (free here) so sticks move the cursor without '+'/'-'
      if (k.ch == '-' || k.ch == '_' || k.nav == Nav::DOWN) cursor = max(cursor - 4, 0);
      if (k.ch == 'r' || k.ch == 'R') { for (int i = 0; i < NS; i++) peak[i] = -130; peak_db = -130; }
      if (k.nav == Nav::LEFT)  { float sh = (ve - vs) * 0.2f; if (vs - sh >= 300.0f) { vs -= sh; ve -= sh; for (int i = 0; i < NS; i++) peak[i] = -130; peak_db = -130; } }
      if (k.nav == Nav::RIGHT) { float sh = (ve - vs) * 0.2f; if (ve + sh <= 928.0f) { vs += sh; ve += sh; for (int i = 0; i < NS; i++) peak[i] = -130; peak_db = -130; } }
      if (k.nav == Nav::SELECT) {
        float center = vs + (ve - vs) * cursor / (float)NS; float span = max(1.0f, (ve - vs) / 3.0f);
        vs = max(300.0f, center - span / 2); ve = min(928.0f, center + span / 2);
        for (int i = 0; i < NS; i++) peak[i] = -130; peak_db = -130; cursor = NS / 2;
      }
      float step = (ve - vs) / NS, sw_db = -130, sw_f = 0;
      for (int i = 0; i < NS; i++) { float f = vs + step * i; cc_set_frequency(f); cc_start_rx(); delayMicroseconds(1500);
        rssi[i] = cc_get_rssi(); if (rssi[i] > peak[i]) peak[i] = rssi[i]; if (rssi[i] > sw_db) { sw_db = rssi[i]; sw_f = f; } }
      if (sw_db > peak_db) { peak_db = sw_db; peak_f = sw_f; }
      char l[40]; d.clear(color::Black);
      d.fillRect(0, 0, W, GY, 0x0841); d.drawFastHLine(0, GY, W, 0xFC00);
      d.setText(0xFC00, 0x0841, 1.0f); snprintf(l, sizeof l, "Spectrum %s", bands[band].name); d.text(2, 4, l);
      float cf = vs + step * cursor; d.setText(color::Cyan, 0x0841, 1.0f); snprintf(l, sizeof l, "%.2fMHz %.0fdB", cf, rssi[cursor]); d.text(lay::rx(d, 130), 4, l);
      float dmin = -120, dmax = -30, drng = dmax - dmin;
      for (float gd = -90; gd <= -60; gd += 30) { int gy = GB - (int)(((gd - dmin) / drng) * GH);
        for (int x = 0; x < W; x += 4) d.drawPixel(x, gy, 0x2104);
        char g[6]; snprintf(g, sizeof g, "%d", (int)gd); d.setText(0x3186, color::Black, 1.0f); d.text(0, gy - 4, g); }
      for (int i = 0; i < NS; i++) {
        float n = max(0.0f, min(1.0f, (rssi[i] - dmin) / drng)); int bh = (int)(n * GH);
        if (bh > 1) { Color c = rssi[i] > -50 ? color::Yellow : (rssi[i] > -70 ? color::Green : 0x03E0); d.drawFastVLine(i, GB - bh, bh, c); }
        float pn = max(0.0f, min(1.0f, (peak[i] - dmin) / drng));
        if (peak[i] > -120) d.drawPixel(i, GB - (int)(pn * GH), color::Red);
      }
      d.drawFastVLine(cursor, GY + 1, GH, color::White);
      if (peak_db > -120) { d.setText(color::Red, color::Black, 1.0f); snprintf(l, sizeof l, "Pk:%.1fMHz", peak_f); d.text(W - 90, GY + 3, l);
        snprintf(l, sizeof l, "   %.0fdBm", peak_db); d.text(W - 90, GY + 13, l); }
      d.setText(0x5AEB, color::Black, 1.0f); snprintf(l, sizeof l, "%.1f", vs); d.text(2, GB + 2, l);
      snprintf(l, sizeof l, "%.1f", (vs + ve) / 2); d.text(W / 2 - 16, GB + 2, l);
      snprintf(l, sizeof l, "%.1f", ve); d.text(W - 36, GB + 2, l);
      d.fillRect(0, H - 12, W, 12, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(2, H - 10, "+/-=cur TAB=band ENT=zoom R=rst");
      d.flush();
    }
  }

  // ───────────────────── Waterfall SDR (mode 6): 240px + zoom/pan + noise floor + gradient ──
  Tick modeWaterfall(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    const int SPEC_H = 36, WF_Y = 16 + SPEC_H, WF_H = 106 - SPEC_H, WF_BOT = WF_Y + WF_H, NS_MAX = 240, NS = (W < 240) ? W : 240;  // narrow panels shrink sweep width; >=240 keeps 240 (reference-safe)
    struct WB { const char* name; float s; float e; };
    const WB bands[] = {{"315 MHz",310,320},{"433 MHz",425,445},{"433 Narrow",433,435},{"868 MHz",860,875},{"915 MHz",905,925},{"Full",300,928}};
    const int NB = 6; int band = cc_band_to_waterfall_idx(cc_band_pref); float vs = bands[band].s, ve = bands[band].e;
    uint8_t* buf = (uint8_t*)malloc(NS * WF_H); if (!buf) { toMenu(); return Tick::CONTINUE; }
    memset(buf, 0, NS * WF_H); int row = 0; float peak_f = 0, peak_db = -130; cc_apply_preset(0);
    float noise_floor = -100.0f; static float spec_peak[NS_MAX]; for (int i = 0; i < NS; i++) spec_peak[i] = -130.0f;
    auto rcolor = [&noise_floor](float db) -> Color {
      float above = db - noise_floor; if (above < 1.5f) return color::Black;
      float n = min(1.0f, above / 35.0f); int v = (int)(n * 1279);
      if (v < 160) return (Color)(v / 5);
      if (v < 320) { int b = 31, g = (v - 160) / 5; return (Color)((g << 5) | b); }
      if (v < 512) { int g = 32 + (v - 320) / 6; return (Color)(g << 5); }
      if (v < 768) { int r = (v - 512) / 8, g = 63; return (Color)((r << 11) | (g << 5)); }
      if (v < 1024) { int r = 31, g = 63 - (v - 768) / 4; return (Color)((r << 11) | (g << 5)); }
      { int r = 31, g = (v - 1024) / 4, b = (v - 1024) / 8; return (Color)((r << 11) | (g << 5) | b); }
    };
    while (true) {
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { free(buf); cc_set_frequency(cc_frequencies[cc_freq_idx] * 1000 / 1000000.0f); toMenu(); return Tick::CONTINUE; }
      if (k.ch == '\t' || k.ch == 'b') { band = (band + 1) % NB; vs = bands[band].s; ve = bands[band].e; memset(buf, 0, NS * WF_H); row = 0; peak_db = -130; }  // 'b' (PICKSET) alias for TAB (unreachable on button boards)
      if (k.nav == Nav::SELECT) { float center = (vs + ve) / 2, span = max(1.0f, (ve - vs) / 3.0f); vs = max(300.0f, center - span / 2); ve = min(928.0f, center + span / 2); memset(buf, 0, NS * WF_H); row = 0; peak_db = -130; }
      if (k.nav == Nav::LEFT)  { float sh = (ve - vs) * 0.2f; if (vs - sh >= 300.0f) { vs -= sh; ve -= sh; } memset(buf, 0, NS * WF_H); row = 0; }
      if (k.nav == Nav::RIGHT) { float sh = (ve - vs) * 0.2f; if (ve + sh <= 928.0f) { vs += sh; ve += sh; } memset(buf, 0, NS * WF_H); row = 0; }
      if (k.ch == '+' || k.ch == '=' || k.nav == Nav::UP)   noise_floor += 2.0f;   // UP/DOWN (free here) so sticks tune the noise floor without '+'/'-'
      if (k.ch == '-' || k.ch == '_' || k.nav == Nav::DOWN) noise_floor -= 2.0f;
      if (k.ch == 'r' || k.ch == 'R') { memset(buf, 0, NS * WF_H); row = 0; peak_db = -130; }
      float step = (ve - vs) / NS, sw = -130, sw_f = 0; int roff = (row % WF_H) * NS;
      for (int i = 0; i < NS; i++) { float f = vs + step * i; cc_set_frequency(f); cc_start_rx(); delayMicroseconds(1200);
        float db = cc_get_rssi(); int v = (int)((db + 120.0f) * (255.0f / 80.0f)); buf[roff + i] = (uint8_t)max(0, min(255, v)); if (db > sw) { sw = db; sw_f = f; } }
      if (sw > peak_db) { peak_db = sw; peak_f = sw_f; } row++;
      char l[40]; d.clear(color::Black);
      d.fillRect(0, 0, W, WF_Y, 0x0841); d.drawFastHLine(0, WF_Y, W, 0xFC00);
      d.setText(0xFC00, 0x0841, 1.0f); snprintf(l, sizeof l, "Waterfall %s", bands[band].name); d.text(2, 4, l);
      if (peak_db > -110) { d.setText(color::Cyan, 0x0841, 1.0f); snprintf(l, sizeof l, "Pk:%.2fMHz %.0fdB", peak_f, peak_db); d.text(lay::rx(d, 140), 4, l); }
      int spec_y = 16, spec_bot = spec_y + SPEC_H - 1; d.drawFastHLine(0, spec_y + SPEC_H, W, 0x2104);
      int last_row = ((row - 1) % WF_H) * NS;
      for (int x = 0; x < NS; x++) { float db = (float)buf[last_row + x] * 80.0f / 255.0f - 120.0f; if (db > spec_peak[x]) spec_peak[x] = db; }
      for (int x = 0; x < NS; x++) { float db = (float)buf[last_row + x] * 80.0f / 255.0f - 120.0f;
        float n = max(0.0f, min(1.0f, (db - noise_floor) / 15.0f)); int yp = spec_bot - (int)(n * (SPEC_H - 4));
        if (yp < spec_bot - 1) { int fh = spec_bot - yp; Color fc = 0x0120; if (n > 0.5f) fc = 0x0200; if (n > 0.8f) fc = 0x0320; d.drawFastVLine(x, yp, fh, fc); } }
      for (int x = 1; x < NS; x++) {
        float db0 = (float)buf[last_row + x - 1] * 80.0f / 255.0f - 120.0f, db1 = (float)buf[last_row + x] * 80.0f / 255.0f - 120.0f;
        float n0 = max(0.0f, min(1.0f, (db0 - noise_floor) / 15.0f)), n1 = max(0.0f, min(1.0f, (db1 - noise_floor) / 15.0f));
        int y0 = spec_bot - (int)(n0 * (SPEC_H - 4)), y1 = spec_bot - (int)(n1 * (SPEC_H - 4));
        Color lc = color::Green; if (n1 > 0.6f) lc = color::Yellow; if (n1 > 0.85f) lc = color::Red;
        d.drawLine(x - 1, y0, x, y1, lc); d.drawLine(x - 1, y0 - 1, x, y1 - 1, lc);
      }
      for (int x = 0; x < NS; x++) { float pn = max(0.0f, min(1.0f, (spec_peak[x] - noise_floor) / 15.0f)); int py = spec_bot - (int)(pn * (SPEC_H - 4));
        if (spec_peak[x] > noise_floor + 2.0f) { d.drawPixel(x, py, color::Red); d.drawPixel(x, py - 1, color::Red); } }
      int total_rows = min(row, WF_H);
      for (int y = 0; y < total_rows; y++) { int br = ((row - 1 - y) % WF_H) * NS;
        for (int x = 0; x < NS; x++) { float db = (float)buf[br + x] * 80.0f / 255.0f - 120.0f; Color c = rcolor(db); if (c != color::Black) d.drawPixel(x, WF_Y + 1 + y, c); } }
      d.setText(0x5AEB, color::Black, 1.0f); snprintf(l, sizeof l, "%.1f", vs); d.text(2, WF_BOT + 1, l);
      snprintf(l, sizeof l, "%.1f", (vs + ve) / 2); d.text(W / 2 - 16, WF_BOT + 1, l);
      snprintf(l, sizeof l, "%.1f", ve); d.text(W - 36, WF_BOT + 1, l);
      d.fillRect(0, H - 12, W, 12, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); snprintf(l, sizeof l, ",/=nav TAB=band ENT=zm +/-=flr:%.0f", noise_floor); d.text(2, H - 10, l);
      d.flush();
    }
  }

  // ───────────────────── TPMS Scan (mode 8): multi-sensor + F/TAB + detail + spoof ──
  Tick modeTpms(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    const float FREQS[] = { 433.92f, 315.0f }; int fidx = 0;
    const int PRESETS[] = { 3, 2, 0 }; const char* PNAMES[] = { "FM476", "FM238", "AM650" }; const int NPRESETS = 3; int pidx = 0;
    cc_apply_preset(PRESETS[pidx]); cc_set_frequency(FREQS[fidx]); cc_set_raw_rx(); cc_isr_start(); rx_ = true;
    static tpms::TpmsSensor sens[TPMS_MAX]; int sens_cnt = 0;
    std::vector<int> durbuf; durbuf.reserve(4096);
    unsigned long tpms_edges = 0, last_edge_ms = millis(), lastDraw = 0; int sel = 0, top = 0;
    auto rssiNow = []() -> int { return (int)((int8_t)cc_read_status(CC_RSSI) / 2 - 74); };
    auto pump = [&]() {
      bool level; int32_t dur; int guard = 0;
      while (cc_isr_read(&level, &dur)) {
        tpms_edges++;
        if (dur > 20 && dur < 20000) durbuf.push_back(level ? dur : -dur);
        last_edge_ms = millis();
        if (durbuf.size() >= 4000) { tpms::TpmsCode c; if (tpms::decodeAll(durbuf, c) >= 0) tpms::tpms_store(sens, sens_cnt, c, rssiNow(), millis(), FREQS[fidx]); durbuf.clear(); }
        if (++guard >= 4000) break;
      }
      if (durbuf.size() >= 40 && (millis() - last_edge_ms) > 25) { tpms::TpmsCode c; if (tpms::decodeAll(durbuf, c) >= 0) tpms::tpms_store(sens, sens_cnt, c, rssiNow(), millis(), FREQS[fidx]); durbuf.clear(); }
    };
    while (true) {
      pump(); evilWdtFeed();
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { cc_isr_stop(); rx_ = false; toMenu(); return Tick::CONTINUE; }
      if (k.ch == 'f' || k.ch == 'F') { cc_isr_stop(); fidx = (fidx + 1) % 2; cc_set_frequency(FREQS[fidx]); cc_set_raw_rx(); cc_isr_start(); durbuf.clear(); lastDraw = 0; }
      if (k.ch == '\t' || k.ch == 'b') { cc_isr_stop(); pidx = (pidx + 1) % NPRESETS; cc_apply_preset(PRESETS[pidx]); cc_set_raw_rx(); cc_isr_start(); durbuf.clear(); lastDraw = 0; }  // 'b' (PICKSET) alias for TAB (unreachable on button boards)
      if (k.nav == Nav::UP)   { if (sel > 0) sel--; lastDraw = 0; }
      if (k.nav == Nav::DOWN) { if (sel < sens_cnt - 1) sel++; lastDraw = 0; }

      if (k.nav == Nav::SELECT && sens_cnt > 0) {
        int dscroll = 0; uint32_t dDraw = 0;
        while (true) {
          pump(); evilWdtFeed();
          SgKey dk = sg_key();
          if (dk.nav == Nav::BACK) break;
          if (dk.nav == Nav::UP)   { if (dscroll > 0) dscroll--; dDraw = 0; }
          if (dk.nav == Nav::DOWN) { dscroll++; dDraw = 0; }
          if (dk.nav == Nav::LEFT)  { if (sel > 0) { sel--; dscroll = 0; } dDraw = 0; }
          if (dk.nav == Nav::RIGHT) { if (sel < sens_cnt - 1) { sel++; dscroll = 0; } dDraw = 0; }
          if (dk.nav == Nav::SELECT) dk.ch = 'e';   // button boards: SELECT (free in detail) = open spoof editor
          if (dk.ch == 'e' || dk.ch == 'E') {
            tpms::TpmsSensor& s0 = sens[sel];
            float ekpa = s0.kpa; int etemp = s0.temp, erep = 3, efield = 0;
            bool fskP = (s0.preset && strncmp(s0.preset, "2FSK", 4) == 0);
            uint32_t eDraw = 0; const char* est = "";
            while (true) {
              SgKey sk = sg_key();
              if (sk.nav == Nav::BACK) break;
              if (sk.nav == Nav::UP)   { efield = (efield + 2) % 3; eDraw = 0; }
              if (sk.nav == Nav::DOWN) { efield = (efield + 1) % 3; eDraw = 0; }
              if (sk.nav == Nav::LEFT)  { if (efield == 0) ekpa -= 5; else if (efield == 1) etemp -= 1; else erep = max(1, erep - 1); est = ""; eDraw = 0; }
              if (sk.nav == Nav::RIGHT || sk.ch == 'e' || sk.ch == 'E') { if (efield == 0) ekpa += 5; else if (efield == 1) etemp += 1; else erep = min(20, erep + 1); est = ""; eDraw = 0; }  // 'e' (PICKSET) = value+ so StickS3 (no LEFT/RIGHT) can set kPa/temp/rep; SELECT stays transmit
              if (sk.nav == Nav::SELECT) {
                bool fsk = false; int nn = tpms::tpms_spoof_encode(s0, ekpa, etemp, raw_, CC_MAX_PULSES, &fsk);
                if (nn <= 0) est = "encoder N/A (Toyota)";
                else { cc_isr_stop(); cc_set_frequency(s0.freq); cc_apply_preset(fsk ? 2 : 0);
                  if (fsk) cc_send_raw_fsk(raw_, nn, erep, 0x47); else cc_send_raw(raw_, nn, erep);
                  cc_apply_preset(PRESETS[pidx]); cc_set_frequency(FREQS[fidx]); cc_set_raw_rx(); cc_isr_start(); est = "SENT"; }
                eDraw = 0;
              }
              if (millis() - eDraw < 200) { delay(3); continue; }
              eDraw = millis();
              char l[48]; d.clear(color::Black);
              d.fillRect(0, 0, W, 16, 0x0841); d.drawFastHLine(0, 16, W, 0xFC00);
              d.setText(0xFC00, 0x0841, d.width() < 240 ? 1.0f : 1.5f); snprintf(l, sizeof l, "SPOOF %s %08lX", s0.proto ? s0.proto : "?", (unsigned long)s0.id); d.text(4, 2, l);
              d.setText(efield == 0 ? color::Green : color::White, efield == 0 ? color::Navy : color::Black, 1.0f);
              snprintf(l, sizeof l, " Pressure: %.0f kPa (%.2f bar) ", ekpa, ekpa / 100.0f); d.text(6, 28, l);
              d.setText(efield == 1 ? color::Green : color::White, efield == 1 ? color::Navy : color::Black, 1.0f);
              snprintf(l, sizeof l, " Temp    : %d C ", etemp); d.text(6, 42, l);
              d.setText(efield == 2 ? color::Green : color::White, efield == 2 ? color::Navy : color::Black, 1.0f);
              snprintf(l, sizeof l, " Repeat  : %d ", erep); d.text(6, 56, l);
              d.setText(0x5AEB, color::Black, 1.0f); snprintf(l, sizeof l, "Band %.2f MHz  %s", s0.freq, fskP ? "FSK" : "OOK"); d.text(6, 74, l);
              if (est[0]) { d.setText(color::Cyan, color::Black, 1.0f); d.text(6, 90, est); }
              d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(2, H - 12, ";. field  ,/ value  ENT=TX  BACK");
              d.flush(); delay(3);
            }
            dDraw = 0;
          }
          if (millis() - dDraw < 250) { delay(2); continue; }
          dDraw = millis();
          tpms::TpmsSensor& s = sens[sel];
          char L[16][40]; int n = 0;
          snprintf(L[n++], 40, "Proto : %s", s.proto ? s.proto : "?");
          snprintf(L[n++], 40, "Serial: 0x%08lX", (unsigned long)s.id);
          snprintf(L[n++], 40, "Press : %.2f bar", s.bar);
          snprintf(L[n++], 40, "        %.1f PSI / %.0f kPa", s.bar * 14.5038f, s.kpa);
          snprintf(L[n++], 40, "Temp  : %d C", s.temp);
          snprintf(L[n++], 40, "Btn/Fl: 0x%02X    Cnt: 0x%04X", s.btn, s.cnt);
          if (s.fix) snprintf(L[n++], 40, "Batt  : 0x%02X", (unsigned)s.fix);
          snprintf(L[n++], 40, "Bits  : %d    TE: %d us", s.Bit, s.te);
          snprintf(L[n++], 40, "Band  : %.2f MHz", s.freq);
          snprintf(L[n++], 40, "Preset: %s", s.preset ? s.preset : "?");
          snprintf(L[n++], 40, "RSSI  : %d dBm", s.rssi);
          snprintf(L[n++], 40, "Hits  : %lu", (unsigned long)s.hits);
          snprintf(L[n++], 40, "Age   : %lus  (first %lus)", (unsigned long)((millis() - s.last) / 1000), (unsigned long)((millis() - s.first) / 1000));
          int maxvis = (H - 16 - 14) / 12; if (dscroll > n - maxvis) dscroll = (n > maxvis) ? n - maxvis : 0; if (dscroll < 0) dscroll = 0;
          char l[48]; d.clear(color::Black);
          d.fillRect(0, 0, W, 16, 0x0841); d.drawFastHLine(0, 16, W, 0xFC00);
          d.setText(0xFC00, 0x0841, d.width() < 240 ? 1.0f : 1.5f); snprintf(l, sizeof l, "TPMS #%d/%d  %s", sel + 1, sens_cnt, s.proto ? s.proto : "?"); d.text(4, 2, l);
          int y = 20; for (int i = dscroll; i < n && y < H - 14; i++) { d.setText(color::Green, color::Black, 1.0f); d.text(4, y, L[i]); y += 12; }
          d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(2, H - 12, ";.scroll ,/sens E=spoof BACK");
          d.flush(); delay(2);
        }
        lastDraw = 0;
      }

      if (millis() - lastDraw > 300) {
        lastDraw = millis();
        const int listVis = (H - 16 - 14) / 12;
        if (sel < 0) sel = 0; if (sel > sens_cnt - 1) sel = sens_cnt - 1; if (sel < 0) sel = 0;
        if (sel < top) top = sel; if (sel >= top + listVis) top = sel - listVis + 1; if (sens_cnt == 0) top = 0;
        char l[48]; d.clear(color::Black);
        d.fillRect(0, 0, W, 16, 0x0841); d.drawFastHLine(0, 16, W, 0xFC00);
        d.setText(0xFC00, 0x0841, d.width() < 240 ? 1.0f : 1.5f); snprintf(l, sizeof l, "TPMS %s %.2f", PNAMES[pidx], FREQS[fidx]); d.text(4, 4, l);
        d.setText(0xFC00, 0x0841, 1.0f);
        char eb[12]; if (tpms_edges < 10000UL) snprintf(eb, sizeof eb, "%lu", tpms_edges); else if (tpms_edges < 10000000UL) snprintf(eb, sizeof eb, "%luk", tpms_edges / 1000UL); else snprintf(eb, sizeof eb, "%luM", tpms_edges / 1000000UL);
        snprintf(l, sizeof l, "#%d e%s", sens_cnt, eb); d.text(W - 78, 1, l);
        snprintf(l, sizeof l, "%d dBm", rssiNow()); d.text(W - 78, 9, l);
        int y = 20;
        for (int i = top; i < sens_cnt && y < H - 14; i++) { tpms::TpmsSensor& s = sens[i];
          if (i == sel) { d.fillRect(0, y - 1, W, 11, color::Navy); d.setText(color::Green, color::Navy, 1.0f); } else d.setText(color::Green, color::Black, 1.0f);
          snprintf(l, sizeof l, "%-7s %08lX %.2fb %dC %ddBm", s.proto ? s.proto : "?", (unsigned long)s.id, s.bar, s.temp, s.rssi); d.text(2, y, l); y += 12; }
        if (sens_cnt == 0) { d.setText(color::Yellow, color::Black, 1.0f); d.text(6, 52, "Listening... drive to wake sensors");
          d.setText(0x5AEB, color::Black, 1.0f); d.text(6, 66, "TAB: FM476/FM238/AM650  F: freq"); }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(2, H - 12, ";. sel ENT=detail F=frq TAB=AM/FM BACK");
        d.flush();
      }
      delay(2);
    }
  }

  // ───────────────────── Read RAW (mode 2): SD streaming + waveform + send screen ──
  Tick modeReadRaw(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    uint32_t freq_hz = cc_frequencies[cc_freq_idx] * 1000;
    cc_set_frequency(freq_hz / 1000000.0f); cc_apply_preset(cc_preset_idx); cc_set_raw_rx();
    storage().mkdirs("/evil/subghz");
    char fname[64]; snprintf(fname, sizeof fname, "/evil/subghz/raw_%lu.sub", (unsigned long)millis());
    fs::File raw_file = storage().open(fname, "w", true); bool has_sd = (bool)raw_file;
    if (has_sd) {
      raw_file.println("Filetype: Flipper SubGhz RAW File"); raw_file.println("Version: 1");
      raw_file.printf("Frequency: %lu\n", (unsigned long)freq_hz);
      raw_file.printf("Preset: FuriHalSubGhzPreset%s\n", cc_presets[cc_preset_idx].sub_name);
      raw_file.println("Protocol: RAW");
    }
    bool last_level = digitalRead(CC_GDO0); unsigned long last_edge = micros(), last_draw = 0, rec_start = millis(), last_activity = millis();
    bool recording = true; unsigned long total_pulses = 0;
    const int RAW_BUF = 256; int32_t raw_buf[RAW_BUF]; int buf_pos = 0;
    int cc_raw_count = 0;                      // RAM replay (raw_ ring, last CC_MAX_PULSES)
    int16_t wf_dur[240]; uint8_t wf_lvl[240]; int wf_pos = 0, wf_total = 0;
    while (recording) {
      evilWdtFeed();   // #89: the 150ms "continue" fast-path never yielded; feed the WDT every pass
      for (int _i = 0; _i < 5000; _i++) {
        bool cur = digitalRead(CC_GDO0);
        if (cur != last_level) {
          unsigned long now_us = micros(); int32_t dur = (int32_t)(now_us - last_edge);
          if (dur > 50 && dur < 200000) {
            int32_t pulse = last_level ? dur : -dur;
            if (buf_pos >= RAW_BUF) { if (has_sd) { raw_file.print("RAW_Data:"); for (int i = 0; i < RAW_BUF; i++) raw_file.printf(" %d", raw_buf[i]); raw_file.println(); } buf_pos = 0; } // #overflow: flush/reset BEFORE write so buf_pos never passes RAW_BUF (no-SD path never reset before)
            raw_buf[buf_pos++] = pulse; total_pulses++;
            raw_[cc_raw_count % CC_MAX_PULSES] = pulse; cc_raw_count++;
            last_activity = millis();
            wf_lvl[wf_pos] = last_level ? 1 : 0; wf_dur[wf_pos] = (int16_t)min((int32_t)3000, dur / 10); wf_pos = (wf_pos + 1) % 240; wf_total++;
          }
          last_edge = now_us; last_level = cur;
        }
      }
      if (buf_pos >= RAW_BUF && has_sd) { raw_file.print("RAW_Data:"); for (int i = 0; i < buf_pos; i++) raw_file.printf(" %d", raw_buf[i]); raw_file.println(); buf_pos = 0; }
      unsigned long now = millis(); if (now - last_draw < 150) continue; last_draw = now;
      SgKey k = sg_key(); if (k.nav == Nav::BACK) recording = false;
      if (total_pulses == 0 && (k.nav == Nav::LEFT || k.nav == Nav::RIGHT)) {
        cc_freq_idx = cc_cycle_quick_freq_idx(cc_freq_idx, (k.nav == Nav::LEFT) ? -1 : 1);
        freq_hz = cc_frequencies[cc_freq_idx] * 1000;
        cc_set_frequency(freq_hz / 1000000.0f); cc_apply_preset(cc_preset_idx); cc_set_raw_rx();
        if (has_sd) {
          raw_file.close();
          raw_file = storage().open(fname, "w", true);
          has_sd = (bool)raw_file;
          if (has_sd) {
            raw_file.println("Filetype: Flipper SubGhz RAW File"); raw_file.println("Version: 1");
            raw_file.printf("Frequency: %lu\n", (unsigned long)freq_hz);
            raw_file.printf("Preset: FuriHalSubGhzPreset%s\n", cc_presets[cc_preset_idx].sub_name);
            raw_file.println("Protocol: RAW");
          }
        }
        last_level = digitalRead(CC_GDO0);
        last_edge = micros();
      }
      float elapsed = (now - rec_start) / 1000.0f; char l[48];
      // Flicker fix: no full-body flash. The header/footer bars and the two stat lines repaint in
      // place with their own opaque backgrounds and FIXED-WIDTH text (so no stale chars and no
      // clear needed), and only the live waterfall strip is cleared+redrawn. The readout text no
      // longer flickers; only the scope area (which genuinely scrolls) updates.
      int wf_y = 46, wf_h = 70, wf_mid = wf_y + wf_h / 2;
      d.fillRect(0, 0, W, 14, 0x0841);                          // header bar (also erases the old REC dot)
      d.setText(0xFC00, 0x0841, 1.0f); snprintf(l, sizeof l, "REC RAW %s %.3fMHz", cc_presets[cc_preset_idx].name, freq_hz / 1000000.0f); d.text(2, 3, l);
      if ((now / 500) % 2 == 0) d.fillCircle(W - 10, 7, 4, color::Red);
      d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Pulses: %-10lu", total_pulses); d.text(4, 18, l);
      bool active = (now - last_activity < 200); d.setText(active ? color::Green : color::DarkGreen, color::Black, 1.0f); d.text(lay::rx(d, 140), 18, active ? "SIGNAL" : "idle  ");
      d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Time: %6.1fs  %-6s", elapsed, has_sd ? "SD OK" : "NO SD"); d.text(4, 30, l);
      d.fillRect(0, wf_y - 2, W, wf_h + 4, color::Black); d.drawFastHLine(0, wf_mid, W, 0x2104);
      if (wf_total > 0) {
        int drawn = min(wf_total, 240); int start = (wf_total >= 240) ? wf_pos : 0; int x = W - 1;
        for (int i = drawn - 1; i >= 0 && x >= 0; i--) { int idx = (start + i) % 240; int bar_w = max(1, min(4, wf_dur[idx] / 30)); bool high = (wf_lvl[idx] == 1);
          int y1 = high ? (wf_mid - wf_h / 3) : (wf_mid + 2); Color c = high ? color::Green : 0x03E0;
          d.fillRect(max(0, x - bar_w + 1), y1, wf_h / 3, bar_w > 1 ? bar_w : 1, c); x -= bar_w; }
      }
      d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, total_pulses == 0 ? ",// freq  BACK=stop" : "BACK=stop"); d.flush();
    }
    if (buf_pos > 0 && has_sd) { raw_file.print("RAW_Data:"); for (int i = 0; i < buf_pos; i++) raw_file.printf(" %d", raw_buf[i]); raw_file.println(); }
    if (has_sd) raw_file.close();
    if (cc_raw_count > CC_MAX_PULSES) {
      int start = cc_raw_count % CC_MAX_PULSES;
      if (start != 0) { int32_t* tmp = (int32_t*)malloc(CC_MAX_PULSES * sizeof(int32_t));
        if (tmp) { for (int i = 0; i < CC_MAX_PULSES; i++) tmp[i] = raw_[(start + i) % CC_MAX_PULSES]; memcpy(raw_, tmp, CC_MAX_PULSES * sizeof(int32_t)); free(tmp); } }
      cc_raw_count = CC_MAX_PULSES;
    }
    // Result screen
    char l[48]; d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Capture Complete");
    d.setText(color::Green, color::Black, 1.0f);
    snprintf(l, sizeof l, "Total: %lu pulses", total_pulses); d.text(10, 22, l);
    snprintf(l, sizeof l, "RAM: %d (for replay)", cc_raw_count); d.text(10, 36, l);
    if (has_sd) { snprintf(l, sizeof l, "SD: %s", fname + 13); d.text(10, 50, l); } else d.text(10, 50, "No SD card");
    d.setText(color::Yellow, color::Black, 1.0f); d.text(10, 72, "ENTER=Send  BACK=menu"); d.flush();
    while (true) {
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { cc_close(); toMenu(); return Tick::CONTINUE; }
      if (k.nav == Nav::SELECT && cc_raw_count > 0) {
        d.setText(color::Cyan, color::Black, 1.0f);
        uint32_t rfhz; int rcnt; int32_t* rdata = has_sd ? cc_load_sub_malloc(fname, &rfhz, &rcnt) : nullptr;
        if (rdata && rcnt > 0) { snprintf(l, sizeof l, "Sending %d pulses (SD)...", rcnt); d.text(10, 90, l); d.flush(); cc_send_raw(rdata, rcnt, 10); free(rdata); }
        else { snprintf(l, sizeof l, "Sending %d pulses (RAM)...", cc_raw_count); d.text(10, 90, l); d.flush(); cc_send_raw(raw_, min(cc_raw_count, (int)CC_MAX_PULSES), 10); }
        d.setText(color::Green, color::Black, 1.0f); d.text(10, 104, "Done!"); d.flush(); delay(1000);
      }
      delay(10);
    }
  }

  // ───────────────────── Analyze (mode 12): decode a .sub offline -> list/detail/send/save ──
  Tick modeAnalyze(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    uint32_t menu_freq = cc_frequencies[cc_freq_idx] * 1000;
    String afiles[40]; int afc = 0;
    { fs::File adir = storage().open("/evil/subghz", "r", true);
      if (adir) { fs::File e; while ((e = adir.openNextFile()) && afc < 40) { if (!e.isDirectory()) { String nm = e.name(); int sl = nm.lastIndexOf('/'); if (sl >= 0) nm = nm.substring(sl + 1); if (nm.endsWith(".sub")) afiles[afc++] = String("/evil/subghz/") + nm; } e.close(); } adir.close(); } }
    if (afc == 0) { d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(10, 55, "No .sub in /evil/subghz"); d.flush(); delay(1800); cc_close(); toMenu(); return Tick::CONTINUE; }
    int fsel = 0, fstart = 0; bool fdraw = true;
    while (true) {
      if (fdraw) {
        int lineH = 16, listY = 20, maxVis = (H - listY - 14) / lineH;
        if (fsel < fstart) fstart = fsel; if (fsel >= fstart + maxVis) fstart = fsel - maxVis + 1;
        char l[40]; d.clear(color::Black); d.fillRect(0, 0, W, 16, 0x0841); d.drawFastHLine(0, 16, W, 0xFC00);
        d.setText(0xFC00, 0x0841, d.width() < 240 ? 1.0f : 1.5f); snprintf(l, sizeof l, "Analyze (%d)", afc); d.text(4, 2, l);
        for (int i = 0; i < maxVis && (fstart + i) < afc; i++) {
          int idx = fstart + i, y = listY + i * lineH;
          if (idx == fsel) d.fillRect(0, y, W, lineH, color::Navy);
          d.setText(idx == fsel ? color::Green : color::White, idx == fsel ? color::Navy : color::Black, 1.5f);
          String fn = afiles[idx].substring(afiles[idx].lastIndexOf('/') + 1); if (fn.length() > 22) fn = fn.substring(0, 22); d.text(6, y + 1, fn.c_str());
        }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. ENT=decode BACK"); d.flush(); fdraw = false;
      }
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { cc_close(); toMenu(); return Tick::CONTINUE; }
      if (k.nav == Nav::UP)   { if (fsel > 0) fsel--; fdraw = true; }
      if (k.nav == Nav::DOWN) { if (fsel < afc - 1) fsel++; fdraw = true; }
      if (k.nav == Nav::SELECT) {
        uint32_t fhz = 433920000; int cnt = 0; int32_t* pul = cc_load_sub_malloc(afiles[fsel].c_str(), &fhz, &cnt);
        std::vector<SubGhzDecoded> hist; std::vector<uint16_t> hits; int sel = 0;
        if (pul && cnt > 0) {
          memset(states_, 0, CC_NUM_TABLE_PROTOS * sizeof(SubGhzDecState)); garage_ = {0,0,0,false}; pp::pp_decoders_reset();
          std::vector<int32_t> gb; gb.reserve(768);
          for (int i = 0; i < cnt; i++) {
            bool lvl = pul[i] > 0; int32_t dur = pul[i] > 0 ? pul[i] : -pul[i];
            SubGhzDecoded out{}; bool hit = false;
            if (cc_feed_garage37(garage_, lvl, dur, out)) hit = true;
            else for (int j = 0; j < (int)CC_NUM_TABLE_PROTOS; ++j) { const SubGhzProto& p = cc_proto_table[j];
              if (p.style == STYLE_CAME ? cc_feed_came(p, states_[j], lvl, dur, out) : cc_feed_princeton(p, states_[j], lvl, dur, out)) { cc_extract_fields(out); hit = true; break; } }
            if (hit && out.valid) cc_hist_push(hist, hits, out, 40, sel, false, fhz, (uint8_t)cc_preset_idx);
            pp::SubGhzDecoded pd{}; if (pp::pp_decoders_feed(lvl, dur, pd)) { SubGhzDecoded dd = ppToDec(pd); cc_hist_push(hist, hits, dd, 40, sel, false, fhz, (uint8_t)cc_preset_idx); }
            if (dur > 60 && dur < 50000) { gb.push_back(pul[i]);
              if (gb.size() >= 700) { rfgate::GateCode g; if (rfgate::decode(gb.data(), (int)gb.size(), g)) { SubGhzDecoded gd = gateToDec(g); cc_hist_push(hist, hits, gd, 40, sel, false, fhz, (uint8_t)cc_preset_idx); } gb.clear(); } }
          }
          // V1 Analyze fed cc_decoders_feed (incl. the 5 bit-level decoders); V2 Analyze had
          // only rfgate, so Holtek/KeeLoq/Chamberlain/Hormann/BETT frames showed "RAW". Run
          // sgbit first (its 5 decoders), fall back to rfgate's gate protocols.
          { sgbit::Result sg{}; rfgate::GateCode g;
            if (sgbit::decode(gb.data(), (int)gb.size(), sg)) { SubGhzDecoded gd = sgToDec(sg); cc_hist_push(hist, hits, gd, 40, sel, false, fhz, (uint8_t)cc_preset_idx); }
            else if (rfgate::decode(gb.data(), (int)gb.size(), g)) { SubGhzDecoded gd = gateToDec(g); cc_hist_push(hist, hits, gd, 40, sel, false, fhz, (uint8_t)cc_preset_idx); } }
        }
        if (pul) free(pul);
        int lstart = 0; bool detail = false, ldraw = true;
        while (true) {
          if (ldraw) {
            char l[40]; d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.drawFastHLine(0, 14, W, 0xFC00);
            d.setText(0xFC00, 0x0841, 1.0f); snprintf(l, sizeof l, "Analyze %.3fMHz", fhz / 1000000.0f); d.text(2, 3, l);
            if (hist.empty()) {
              d.setText(color::Red, color::Black, 1.0f); d.text(10, 50, "No protocol decoded");
              d.setText(0x8410, color::Black, 1.0f); d.text(10, 66, "(RAW non reconnu)");
              d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "BACK");
            } else if (detail) {
              cc_draw_decoded_detail(d, hist[sel]);
              d.setText(color::DarkGreen, color::Black, 1.0f); snprintf(l, sizeof l, "#%d/%d", sel + 1, (int)hist.size()); d.text(2, 108, l);
              d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f);
              d.text(4, H - 12, pp::pp_has_encoder(hist[sel].protocol) ? ";/. S=send E=save BACK" : ";/. E=save BACK");
            } else {
              int lineH = 13, listY = 18, maxVis = (H - listY - 14) / lineH;
              if (sel < lstart) lstart = sel; if (sel >= lstart + maxVis) lstart = sel - maxVis + 1;
              for (int i = 0; i < maxVis && (lstart + i) < (int)hist.size(); i++) { int idx = lstart + i; const SubGhzDecoded& e = hist[idx]; int y = listY + i * lineH; bool s = (idx == sel);
                if (s) d.fillRect(0, y, W, lineH, color::Navy); d.setText(s ? color::Green : color::White, s ? color::Navy : color::Black, 1.0f);
                uint64_t mask = e.data & (e.bit_count < 64 ? ((1ULL << e.bit_count) - 1) : 0xFFFFFFFFFFFFFFFFULL);
                snprintf(l, sizeof l, "%-11.11s %llX", e.protocol ? e.protocol : "?", (unsigned long long)mask); d.text(4, y + 2, l); }
              d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";/. ENT=detail BACK");
            }
            d.flush(); ldraw = false;
          }
          SgKey lk = sg_key();
          if (lk.nav == Nav::BACK) { if (detail) { detail = false; ldraw = true; } else break; }
          if (!hist.empty() && !detail) {
            if (lk.nav == Nav::UP)   { if (sel > 0) sel--; ldraw = true; }
            if (lk.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; ldraw = true; }
            if (lk.nav == Nav::SELECT) { detail = true; ldraw = true; }
          } else if (!hist.empty() && detail) {
            if (lk.nav == Nav::SELECT) lk.ch = 's';   // button boards: SELECT (free in detail) = send
            if (lk.nav == Nav::UP)   { if (sel > 0) sel--; ldraw = true; }
            if (lk.nav == Nav::DOWN) { if (sel < (int)hist.size() - 1) sel++; ldraw = true; }
            if ((lk.ch == 's' || lk.ch == 'S') && pp::pp_has_encoder(hist[sel].protocol)) {
              bool isfsk = false; int nn = pp::pp_encode_next(hist[sel].protocol, hist[sel].serial, hist[sel].btn, hist[sel].cnt + 1, raw_, CC_MAX_PULSES, &isfsk);
              if (nn > 0) { cc_tx_on_capture(raw_, nn, hist[sel], menu_freq, cc_preset_idx, isfsk, 3); }
              else { int32_t enc2[256]; int ec = cc_encode_signal(hist[sel], enc2, 256); if (ec > 0) cc_tx_on_capture(enc2, ec, hist[sel], menu_freq, cc_preset_idx, false, 3); }
              cc_set_raw_rx(); ldraw = true;
            }
            if (lk.ch == 'e' || lk.ch == 'E') { cc_hist_log_sd(hist[sel], fhz); d.fillRect(10, 100, W - 20, 12, color::Black); d.setText(color::Green, color::Black, 1.0f); d.text(10, 100, "Saved to captures.csv"); d.flush(); delay(600); ldraw = true; }
          }
          delay(5);
        }
        fdraw = true;
      }
      delay(5);
    }
  }

  // ───────────────────── Saved (mode 3): folder browser + mkdir/delete + detail/resend ──
  Tick modeSaved(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    runEnter_ = false;
    const String rootDir = "/evil/subghz"; String curDir = rootDir;
    std::vector<String> entries; int sel = 0, scroll = 0;
    auto baseName = [](const String& p) -> String { String q = p; if (q.endsWith("/")) q.remove(q.length() - 1); int s = q.lastIndexOf('/'); return (s >= 0) ? q.substring(s + 1) : q; };
    auto isDir = [](const String& e) { return e.endsWith("/"); };
    auto rescan = [&]() {
      entries.clear(); sel = 0; scroll = 0;
      if (curDir != rootDir) entries.push_back(String(".."));
      std::vector<String> ds, fls;
      fs::File dir = storage().open(curDir.c_str(), "r", true);
      if (dir) { fs::File entry; while ((entry = dir.openNextFile())) { String nm = entry.name(); int sl = nm.lastIndexOf('/'); if (sl >= 0) nm = nm.substring(sl + 1);
            if (entry.isDirectory()) ds.push_back(curDir + "/" + nm + "/"); else if (nm.endsWith(".sub")) fls.push_back(curDir + "/" + nm); entry.close(); } dir.close(); }
      for (auto& a : ds) entries.push_back(a); for (auto& a : fls) entries.push_back(a);
    };
    auto goUp = [&]() { int s = curDir.lastIndexOf('/'); String parent = (s > 0) ? curDir.substring(0, s) : rootDir; if (parent.length() < rootDir.length()) parent = rootDir; curDir = parent; rescan(); };
    if (!storage().exists(rootDir.c_str())) storage().mkdirs(rootDir.c_str());
    rescan();
    bool draw = true;
    while (true) {
      int count = (int)entries.size();
      if (sel >= count) sel = count ? count - 1 : 0; if (scroll > sel) scroll = sel;
      int visible = min(count - scroll, 7);
      if (draw) {
        char l[48]; d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.drawFastHLine(0, 14, W, 0xFC00);
        d.setText(0xFC00, 0x0841, 1.0f);
        { String rel = curDir.substring(rootDir.length()); if (rel.length() == 0) rel = "/"; if (rel.length() > 16) rel = "..." + rel.substring(rel.length() - 13);
          snprintf(l, sizeof l, "SubGHz%s (%d)", rel.c_str(), count); d.text(2, 3, l); }
        if (count == 0) { d.setText(color::DarkGreen, color::Black, 1.0f); d.text(4, 40, "(empty - N=new folder)"); }
        for (int i = 0; i < visible; i++) { int idx = scroll + i; bool s = (idx == sel); String e = entries[idx], label;
          if (e == "..") label = "[..]"; else if (isDir(e)) label = "[" + baseName(e) + "]"; else label = baseName(e);
          if (label.length() > 30) label = label.substring(0, 30);
          d.setText(s ? color::Green : color::DarkGreen, color::Black, 1.0f); d.text(4, 18 + i * 14, (String(s ? "> " : "  ") + label).c_str()); }
        d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, ";. nav ENT=open N=mkdir D=del");
        d.flush(); draw = false;
      }
      SgKey k = sg_key();
      if (k.nav == Nav::BACK) { if (curDir != rootDir) { goUp(); draw = true; } else { cc_close(); toMenu(); return Tick::CONTINUE; } }
      if (k.ch == 'n' || k.ch == 'N') { String nm = promptName(d, "New folder name:"); nm.trim(); nm.replace("/", "_"); if (nm.length()) storage().mkdirs((curDir + "/" + nm).c_str()); rescan(); draw = true; }
      if (count > 0 && k.nav == Nav::DOWN) { sel = (sel + 1) % count; if (sel >= scroll + 7) scroll = sel - 6; if (sel < scroll) scroll = sel; draw = true; }
      if (count > 0 && k.nav == Nav::UP) { sel = (sel - 1 + count) % count; if (sel < scroll) scroll = sel; if (sel >= scroll + 7) scroll = sel - 6; draw = true; }
      if (count > 0 && k.nav == Nav::SELECT) {
        String e = entries[sel];
        if (e == "..") { goUp(); draw = true; }
        else if (isDir(e)) { curDir = e.substring(0, e.length() - 1); rescan(); draw = true; }
        else {
          uint32_t fhz = 433920000; int cnt = 0; int32_t* sub_data = cc_load_sub_malloc(e.c_str(), &fhz, &cnt);
          if (sub_data && cnt > 0) {
            memset(states_, 0, CC_NUM_TABLE_PROTOS * sizeof(SubGhzDecState)); garage_ = {0,0,0,false}; pp::pp_decoders_reset();
            SubGhzDecoded dec{}; bool decoded = false; std::vector<int32_t> gb; gb.reserve(768);
            for (int i = 0; i < cnt; i++) { bool lvl = sub_data[i] > 0; int32_t dur = sub_data[i] > 0 ? sub_data[i] : -sub_data[i];
              SubGhzDecoded out{}; bool hit = false;
              if (cc_feed_garage37(garage_, lvl, dur, out)) hit = true;
              else for (int j = 0; j < (int)CC_NUM_TABLE_PROTOS; ++j) { const SubGhzProto& p = cc_proto_table[j]; if (p.style == STYLE_CAME ? cc_feed_came(p, states_[j], lvl, dur, out) : cc_feed_princeton(p, states_[j], lvl, dur, out)) { cc_extract_fields(out); hit = true; break; } }
              if (hit && out.valid) { dec = out; decoded = true; }
              pp::SubGhzDecoded pd{}; if (pp::pp_decoders_feed(lvl, dur, pd)) { dec = ppToDec(pd); decoded = true; }
              if (dur > 60 && dur < 50000) gb.push_back(sub_data[i]); }
            // V1 Saved fed cc_decoders_feed too; run the 5 bit-level decoders (sgbit) first,
            // then rfgate, so a stored Holtek/KeeLoq/Chamberlain/Hormann/BETT .sub decodes.
            { sgbit::Result sg{}; rfgate::GateCode g;
              if (sgbit::decode(gb.data(), (int)gb.size(), sg)) { dec = sgToDec(sg); decoded = true; }
              else if (rfgate::decode(gb.data(), (int)gb.size(), g)) { dec = gateToDec(g); decoded = true; } }
            String fn = baseName(e); bool ddraw = true;
            while (true) {
              if (ddraw) {
                char l[48]; d.clear(color::Black); d.fillRect(0, 0, W, 14, 0x0841); d.drawFastHLine(0, 14, W, 0xFC00);
                d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Saved"); snprintf(l, sizeof l, "%.3fMHz", fhz / 1000000.0f); d.text(W - 62, 3, l);
                if (decoded) { cc_draw_decoded_detail(d, dec); d.setText(color::DarkGreen, color::Black, 1.0f); { String s = fn; if (s.length() > 28) s = s.substring(0, 28); d.text(2, 96, s.c_str()); } }
                else { d.setText(color::White, color::Black, 1.0f); { String s = fn; if (s.length() > 30) s = s.substring(0, 30); d.text(4, 24, s.c_str()); }
                  d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Freq  : %.3f MHz", fhz / 1000000.0f); d.text(4, 44, l); snprintf(l, sizeof l, "Pulses: %d", cnt); d.text(4, 58, l);
                  d.setText(0x8410, color::Black, 1.0f); d.text(4, 78, "RAW (rejouable, non decode)"); }
                d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, H - 12, "ENTER/S = RESEND   BACK"); d.flush(); ddraw = false;
              }
              SgKey dk = sg_key();
              if (dk.nav == Nav::BACK) break;
              if (dk.nav == Nav::SELECT || dk.ch == 's' || dk.ch == 'S') {
                char l[48]; cc_set_frequency(fhz / 1000000.0f);
                d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(color::Green, 0x0841, 1.0f); snprintf(l, sizeof l, "Sending %d pulses...", cnt); d.text(4, H - 12, l); d.flush();
                cc_send_raw(sub_data, cnt, 10);
                d.fillRect(0, H - 14, W, 14, 0x0841); d.setText(color::Yellow, 0x0841, 1.0f); d.text(4, H - 12, "Done! ENTER/S=re-send BACK"); d.flush(); delay(400); ddraw = false;
              }
              delay(10);
            }
            free(sub_data);
          } else { d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(10, 50, "Failed to load file"); d.flush(); delay(1000); }
          draw = true;
        }
      }
      if (count > 0 && (k.ch == 'd' || k.ch == 'D')) {
        String e = entries[sel];
        if (!(e == ".." || isDir(e))) {
          String fn_del = baseName(e);
          d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f); d.text(10, 40, "Delete this file?");
          d.setText(color::White, color::Black, 1.0f); d.text(10, 60, fn_del.c_str());
          d.setText(color::Yellow, color::Black, 1.0f); d.text(10, 90, "ENTER=Yes  BACK=No"); d.flush();
          bool confirmed = false;
          board().input->setConfirmMode(true);   // touch: tap left half = Yes, right half = No
          while (true) { SgKey ck = sg_key();
            if (ck.nav == Nav::SELECT || ck.nav == Nav::LEFT)  { confirmed = true; break; }
            if (ck.nav == Nav::BACK   || ck.nav == Nav::RIGHT) break; delay(10); }
          board().input->setConfirmMode(false);
          if (confirmed) { storage().remove(e.c_str()); rescan(); }
        }
        draw = true;
      }
      delay(8);
    }
  }

  void gbFreeTx() { if (gbSeq_) { free(gbSeq_); gbSeq_ = nullptr; } if (gbPul_) { free(gbPul_); gbPul_ = nullptr; } gbPlen_ = 0; }

  // Garage brute-force (OpenSesame): proto picker -> config -> De Bruijn/DIP TX. Byte-exact V1.
  Tick modeGarageBrute(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display;
    if (runEnter_) { runEnter_ = false; gbScreen_ = 0; gbProto_ = 0; gbTop_ = 0; gbFreqIdx_ = -1; gbDeb_ = true; gbDraw_ = true; }

    if (gbScreen_ == 0) {   // proto picker
      if (ctx.nav == Nav::BACK) { gbFreeTx(); cc_close(); st_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      if (ctx.nav == Nav::UP && gbProto_ > 0) { gbProto_--; gbDraw_ = true; }
      if (ctx.nav == Nav::DOWN && gbProto_ < GARAGE_PROTO_COUNT - 1) { gbProto_++; gbDraw_ = true; }
      if (ctx.nav == Nav::SELECT) { gbFreqIdx_ = -1; gbScreen_ = 1; gbDraw_ = true; }
      if (gbDraw_) { gbDraw_ = false;
        const int lineH = 18, listY = 20, maxVis = (d.height() - listY - 14) / lineH;
        if (gbProto_ < gbTop_) gbTop_ = gbProto_;
        if (gbProto_ >= gbTop_ + maxVis) gbTop_ = gbProto_ - maxVis + 1;
        d.clear(theme().menuBg);
        d.fillRect(0, 0, d.width(), 16, theme().taskbarBg); d.drawFastHLine(0, 16, d.width(), 0xFC00);
        d.setText(0xFC00, theme().taskbarBg, d.width() < 240 ? 1.0f : 1.5f); d.text(4, 2, "OpenSesame garage");
        for (int i = 0; i < maxVis && (gbTop_ + i) < GARAGE_PROTO_COUNT; i++) {
          int idx = gbTop_ + i, y = listY + i * lineH;
          if (idx == gbProto_) { d.fillRect(0, y, d.width(), lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, 1.5f); }
          else d.setText(theme().menuTextUnfoc, theme().menuBg, 1.5f);
          d.text(6, y + 2, GARAGE_PROTOS[idx].name);
        }
        d.fillRect(0, d.height() - 16, d.width(), 16, theme().taskbarBg);
        d.setText(0x5AEB, theme().taskbarBg, 1.0f); d.text(4, d.height() - 12, ";/. ENT=config BACK");
        d.flush();
      }
      return Tick::CONTINUE;
    }

    const GarageProto& P = GARAGE_PROTOS[gbProto_];
    uint32_t fhz = (gbFreqIdx_ < 0) ? P.def_hz : GARAGE_FREQS[gbFreqIdx_];
    char l[44];

    if (gbScreen_ == 1) {   // config
      if (ctx.nav == Nav::BACK) { gbScreen_ = 0; gbDraw_ = true; return Tick::CONTINUE; }
      // LEFT/RIGHT and UP/DOWN both cycle frequency so the 2-button StickS3 (no LEFT/RIGHT) can change it.
      if (ctx.nav == Nav::LEFT  || ctx.nav == Nav::UP)   { int c = (gbFreqIdx_ < 0 ? 0 : gbFreqIdx_); gbFreqIdx_ = (c + GARAGE_FREQ_COUNT - 1) % GARAGE_FREQ_COUNT; gbDraw_ = true; }
      if (ctx.nav == Nav::RIGHT || ctx.nav == Nav::DOWN) { int c = (gbFreqIdx_ < 0 ? 0 : gbFreqIdx_); gbFreqIdx_ = (c + 1) % GARAGE_FREQ_COUNT; gbDraw_ = true; }
      if (ctx.key == '\t' || ctx.key == 'b') { gbDeb_ = !gbDeb_; gbDraw_ = true; }  // 'b' (PICKSET) alias for TAB (De Bruijn toggle), unreachable on button boards
      if (ctx.nav == Nav::SELECT) {
        int n = P.bits;
        cc_set_frequency(fhz / 1000000.0f); cc_apply_preset(0);   // AM650 = OOK/ASK
        gbPass_ = 0; gbCode_ = 0; gbTotal_ = (1UL << n); gbT0_ = millis(); gbSlen_ = 0;
        if (gbDeb_) {
          int seqcap = (1 << n) + n + 2;
          gbSeq_ = (uint8_t*)malloc(seqcap);
          gbPul_ = (int32_t*)malloc((size_t)2 * seqcap * sizeof(int32_t));
          if (gbSeq_ && gbPul_) { gbSlen_ = gb_debruijn(n, gbSeq_); gbPlen_ = gb_bits_to_pulses(gbSeq_, gbSlen_, gbPul_, 2 * seqcap); }
          else gbFreeTx();
        }
        gbScreen_ = 2; gbDraw_ = true;
        return Tick::CONTINUE;
      }
      if (gbDraw_) { gbDraw_ = false;
        d.clear(color::Black);
        d.fillRect(0, 0, d.width(), 14, 0x0841); d.drawFastHLine(0, 14, d.width(), 0xFC00);
        d.setText(0xFC00, 0x0841, d.width() < 240 ? 1.0f : 1.5f); d.text(2, 3, "OpenSesame config");
        d.setText(color::White, color::Black, 1.0f);
        snprintf(l, sizeof l, "Proto : %s", P.name); d.text(6, 24, l);
        snprintf(l, sizeof l, "Bits  : %d  (codes=%ld)", P.bits, (long)(1L << P.bits)); d.text(6, 40, l);
        d.setText(color::Green, color::Black, 1.0f); snprintf(l, sizeof l, "Freq  : %.3f MHz", fhz / 1000000.0f); d.text(6, 56, l);
        d.setText(color::Cyan, color::Black, 1.0f); snprintf(l, sizeof l, "Mode  : %s", gbDeb_ ? "De Bruijn (rapide)" : "DIP (sequentiel)"); d.text(6, 72, l);
        d.setText(color::Gray, color::Black, 1.0f); d.text(6, 90, ",// freq  TAB mode");
        d.fillRect(0, d.height() - 14, d.width(), 14, 0x0841);
        d.setText(0x5AEB, 0x0841, 1.0f); d.text(4, d.height() - 12, "ENT=START  BACK=list");
        d.flush();
      }
      return Tick::CONTINUE;
    }

    // screen 2: TX (De Bruijn continuous passes, or DIP code sweep)
    if (ctx.nav == Nav::BACK) { gbFreeTx(); cc_set_raw_rx(); gbScreen_ = 1; gbDraw_ = true; return Tick::CONTINUE; }
    if (gbDeb_) {
      if (gbPul_ && gbPlen_ > 0) { evilWdtFeed(); cc_send_raw(gbPul_, gbPlen_, 1); gbPass_++; }   // one De Bruijn pass ~1s: feed the WDT (same fix as the RX loops at 882/1013/...)
      d.clear(color::Black);
      d.fillRect(0, 0, d.width(), 14, 0x0841); d.drawFastHLine(0, 14, d.width(), 0xFC00);
      d.setText(0xFC00, 0x0841, d.width() < 240 ? 1.0f : 1.5f); d.text(2, 3, "De Bruijn TX");
      d.setText(color::Green, color::Black, 1.0f); d.text(6, 30, P.name);
      snprintf(l, sizeof l, "%.3f MHz  %d sym", fhz / 1000000.0f, gbSlen_); d.text(6, 46, l);
      d.setText(color::Cyan, color::Black, 1.0f); snprintf(l, sizeof l, "Passes: %lu  (%lus)", gbPass_, (millis() - gbT0_) / 1000); d.text(6, 66, l);
      d.setText(0x5AEB, color::Black, 1.0f); d.text(6, 92, "BACK = stop"); d.flush();
    } else {
      uint32_t end = gbCode_ + 64; if (end > gbTotal_) end = gbTotal_;
      // 64 codes/batch (~4-5s of blocking TX) was the one garage-TX loop the #89 WDT fix missed -> it
      // was rebooting on the task watchdog. Feed the WDT per code so the batch can run to its CONTINUE.
      for (; gbCode_ < end; gbCode_++) { evilWdtFeed(); int k = gb_code_to_pulses(gbCode_, P.bits, raw_, CC_MAX_PULSES); cc_send_raw(raw_, k, 2); delayMicroseconds(12000); }
      int pct = (int)((uint64_t)gbCode_ * 100 / (gbTotal_ ? gbTotal_ : 1));
      d.clear(color::Black);
      d.fillRect(0, 0, d.width(), 14, 0x0841); d.drawFastHLine(0, 14, d.width(), 0xFC00);
      d.setText(0xFC00, 0x0841, d.width() < 240 ? 1.0f : 1.5f); d.text(2, 3, "DIP brute TX");
      d.setText(color::Green, color::Black, 1.0f); d.text(6, 30, P.name);
      snprintf(l, sizeof l, "%.3f MHz", fhz / 1000000.0f); d.text(6, 46, l);
      d.setText(color::Cyan, color::Black, 1.0f); snprintf(l, sizeof l, "%lu / %lu (%d%%)", (unsigned long)gbCode_, (unsigned long)gbTotal_, pct); d.text(6, 62, l);
      d.drawRect(10, 78, d.width() - 20, 12, color::White);
      int bw = (int)((d.width() - 22) * (pct / 100.0f)); if (bw > 0) d.fillRect(11, 79, bw, 10, color::Green);
      d.setText(0x5AEB, color::Black, 1.0f); d.text(6, 100, "BACK = stop"); d.flush();
      if (gbCode_ >= gbTotal_) { cc_set_raw_rx(); gbScreen_ = 1; gbDraw_ = true; }
    }
    return Tick::CONTINUE;
  }

  // Brute Force (V1 mode 7): pick a fixed-code protocol -> iterate every code and
  // TX it. Distinct from OpenSesame. The protocol list = cc_proto_table entries
  // that are non-rolling with min_bits<=16, plus BETT (18b) and the dedicated
  // Garage DIP sweep (MPSTF2E). TX uses the current menu freq (,/. in Read) + OOK.
  Tick modeBruteForce(Context& ctx) {
    using namespace subghz;
    Display& d = ctx.display;
    char l[48];

    if (runEnter_) {
      runEnter_ = false; bfScreen_ = 0; bfSel_ = 0; bfTop_ = 0; bfDraw_ = true; bfDone_ = false;
      // Build list: table protos (non-rolling, <=16 bits) + BETT + Garage DIP.
      bfCount_ = 0;
      for (int i = 0; i < (int)CC_NUM_TABLE_PROTOS && bfCount_ < 18; i++)
        if (!cc_proto_table[i].is_rolling && cc_proto_table[i].min_bits <= 16) {
          bfName_[bfCount_] = cc_proto_table[i].name;
          bfBits_[bfCount_] = cc_proto_table[i].min_bits;
          bfTe_[bfCount_] = cc_proto_table[i].te_short; bfCount_++;
        }
      bfName_[bfCount_] = "BETT"; bfBits_[bfCount_] = 18; bfTe_[bfCount_] = 340; bfCount_++;
      bfName_[bfCount_] = "Garage DIP MPSTF2E"; bfBits_[bfCount_] = 10; bfTe_[bfCount_] = 317; bfCount_++;
    }

    if (bfScreen_ == 0) {   // protocol picker
      if (ctx.nav == Nav::BACK) { cc_close(); st_ = MENU; dirty_ = true; return Tick::CONTINUE; }
      if (ctx.nav == Nav::UP)   { bfSel_ = (bfSel_ - 1 + bfCount_) % bfCount_; bfDraw_ = true; }
      if (ctx.nav == Nav::DOWN) { bfSel_ = (bfSel_ + 1) % bfCount_; bfDraw_ = true; }
      if (ctx.nav == Nav::SELECT) {
        bfIsGarage_ = !strcmp(bfName_[bfSel_], "Garage DIP MPSTF2E");
        bfBitsCur_ = bfBits_[bfSel_]; bfTeCur_ = bfTe_[bfSel_]; bfNameCur_ = bfName_[bfSel_];
        bfErr_ = !bfIsGarage_ && (bfBitsCur_ > 16 || bfBitsCur_ < 1);
        bfCode_ = 0; bfSent_ = 0; bfDone_ = false; bfTotal_ = bfIsGarage_ ? 1024UL : (1UL << bfBitsCur_);
        bfT0_ = millis();
        cc_set_frequency(cc_freq_mhz); cc_apply_preset(0);   // AM650 = OOK/ASK
        bfScreen_ = 1; bfDraw_ = true;
        return Tick::CONTINUE;
      }
      if (bfDraw_) { bfDraw_ = false;
        const int lineH = 13, listY = 18, maxVis = (d.height() - listY - 14) / lineH;
        if (bfSel_ < bfTop_) bfTop_ = bfSel_;
        if (bfSel_ >= bfTop_ + maxVis) bfTop_ = bfSel_ - maxVis + 1;
        d.clear(color::Black);
        d.fillRect(0, 0, d.width(), 14, 0x0841);
        d.setText(0xFC00, 0x0841, 1.0f); d.text(2, 3, "Brute Force");
        for (int i = 0; i < maxVis && (bfTop_ + i) < bfCount_; i++) {
          int idx = bfTop_ + i, y = listY + i * lineH;
          d.setText(idx == bfSel_ ? color::Green : color::DarkGreen, color::Black, 1.0f);
          snprintf(l, sizeof l, "%s %s %d-bit (%ld)", idx == bfSel_ ? ">" : " ",
                   bfName_[idx], bfBits_[idx], (long)(1L << bfBits_[idx]));
          d.text(4, y + 2, l);
        }
        d.fillRect(0, d.height() - 14, d.width(), 14, 0x0841);
        d.setText(0x5AEB, 0x0841, 1.0f);
        snprintf(l, sizeof l, ";=up .=dn ENT=start  %.3fMHz", cc_freq_mhz); d.text(4, d.height() - 12, l);
        d.flush();
      }
      return Tick::CONTINUE;
    }

    // screen 1: TX sweep
    if (ctx.nav == Nav::BACK) { cc_set_raw_rx(); bfScreen_ = 0; bfDraw_ = true; return Tick::CONTINUE; }

    if (bfErr_) {   // protocol too wide to brute (e.g. BETT 18-bit)
      if (bfDraw_) { bfDraw_ = false;
        d.clear(color::Black); d.setText(color::Red, color::Black, 1.0f);
        snprintf(l, sizeof l, "Can't brute %d bits", bfBitsCur_); d.text(10, 50, l);
        snprintf(l, sizeof l, "(%lu codes)", (unsigned long)bfTotal_); d.text(10, 64, l);
        d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, d.height() - 11, "BACK"); d.flush();
      }
      return Tick::CONTINUE;
    }

    if (!bfDone_) {
      // Send a batch of codes this tick (keeps BACK responsive). 3 reps each,
      // matching V1 (cc_brute_force / cc_brute_garage_dip both send x3).
      uint32_t end = bfCode_ + (bfIsGarage_ ? 16 : 32); if (end > bfTotal_) end = bfTotal_;
      for (; bfCode_ < end; bfCode_++) {
        evilWdtFeed();   // batch of 16/32 codes x3 reps is borderline vs the task WDT on longer frames; feed per code (same fix as 882/1013/...)
        SubGhzDecoded sig{}; sig.protocol = bfNameCur_; sig.bit_count = bfBitsCur_;
        sig.te = bfTeCur_; sig.is_rolling = false;
        if (bfIsGarage_) {
          uint64_t word = GB_DIP_TPL;                          // place 10 DIP bits into 37-bit word
          for (int j = 0; j < 10; j++) if ((bfCode_ >> j) & 1) word |= (1ULL << GB_DIP_BITS[j]);
          sig.protocol = "Garage37"; sig.bit_count = 37; sig.te = 317; sig.data = word;
          int n = cc_encode_signal(sig, raw_, CC_MAX_PULSES);
          if (n > 0) { cc_send_raw(raw_, n, 3); bfSent_++; }   // garage: alternate-from-HIGH, train starts +Te
        } else {
          sig.data = (uint64_t)bfCode_;
          int n = cc_encode_signal(sig, raw_, CC_MAX_PULSES);
          if (n > 0) { cc_send_raw_signed(raw_, n, 3); bfSent_++; }  // table proto: honour pulse sign
        }
      }
      if (bfCode_ >= bfTotal_) { bfDone_ = true; cc_set_raw_rx(); }
    }

    // draw progress / done
    int pct = (int)((uint64_t)bfCode_ * 100 / (bfTotal_ ? bfTotal_ : 1));
    unsigned long el = (millis() - bfT0_) / 1000;
    d.clear(color::Black);
    d.fillRect(0, 0, d.width(), 14, 0x0841);
    d.setText(0xFC00, 0x0841, 1.0f);
    if (bfIsGarage_) d.text(2, 3, "Garage DIP brute (MPSTF2E)");
    else { snprintf(l, sizeof l, "Brute %s %d-bit", bfNameCur_, bfBitsCur_); d.text(2, 3, l); }
    if (bfDone_) {
      d.setText(color::Green, color::Black, 1.0f);
      snprintf(l, sizeof l, "Done! %lu codes sent", (unsigned long)bfSent_); d.text(10, 50, l);
      snprintf(l, sizeof l, "%lus total", el); d.text(10, 70, l);
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, d.height() - 11, "BACK=menu");
    } else {
      unsigned long eta = bfCode_ ? (unsigned long)((float)el / bfCode_ * (bfTotal_ - bfCode_)) : 0;
      d.setText(color::Green, color::Black, 1.0f);
      if (bfIsGarage_) snprintf(l, sizeof l, "DIP: %03lX / 3FF", (unsigned long)bfCode_);
      else             snprintf(l, sizeof l, "Code: 0x%lX / 0x%lX", (unsigned long)bfCode_, (unsigned long)(bfTotal_ - 1));
      d.text(10, 22, l);
      d.fillRect(10, 42, 220, 12, 0x2104); d.fillRect(10, 42, pct * 220 / 100, 12, color::Green);
      snprintf(l, sizeof l, "%d%% - %lu sent", pct, (unsigned long)bfSent_); d.text(10, 60, l);
      snprintf(l, sizeof l, "Elapsed: %lus  ETA: %lus", el, eta); d.text(10, 76, l);
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(4, d.height() - 11, "BACK=stop");
    }
    d.flush();
    return Tick::CONTINUE;
  }

  // state
  St st_ = MENU;
  int sel_ = 0, top_ = 0, mode_ = 0, sel2_ = 0, nFiles_ = 0;
  bool dirty_ = true, runEnter_ = false, rx_ = false;
  int32_t* raw_ = nullptr; int nRaw_ = 0;
  unsigned long readLastEdge_ = 0;   // Read burst-gap timer (rolling-gate/bit-level)
  // Garage brute-force (OpenSesame) state
  int gbScreen_ = 0, gbProto_ = 0, gbTop_ = 0, gbFreqIdx_ = -1, gbSlen_ = 0, gbPlen_ = 0;
  bool gbDeb_ = true, gbDraw_ = true;
  unsigned long gbPass_ = 0, gbT0_ = 0;
  uint32_t gbCode_ = 0, gbTotal_ = 0;
  uint8_t* gbSeq_ = nullptr; int32_t* gbPul_ = nullptr;
  // Brute Force (mode 7, distinct from OpenSesame) state
  int bfScreen_ = 0, bfSel_ = 0, bfTop_ = 0, bfCount_ = 0, bfBitsCur_ = 0, bfTeCur_ = 0;
  bool bfDraw_ = true, bfDone_ = false, bfIsGarage_ = false, bfErr_ = false;
  uint32_t bfCode_ = 0, bfTotal_ = 0, bfSent_ = 0;
  unsigned long bfT0_ = 0;
  const char* bfNameCur_ = nullptr;
  const char* bfName_[20] = {nullptr}; int bfBits_[20] = {0}; int bfTe_[20] = {0};
  subghz::SubGhzDecState* states_ = nullptr;
  subghz::GarageState garage_ = {0,0,0,false};
  const char* lastProto_ = nullptr; int nSig_ = 0;
  uint32_t cnt_ = 0; int hist_[48] = {0};
  int rssi_[18] = {0}, peak_[18] = {0};
  String files_[40];
  // Spectrum / Waterfall / crack state
  float specR_[120] = {0}, specP_[120] = {0}, specVS_ = 0, specVE_ = 0, specPkDb_ = 0, specPkF_ = 0;
  int   specBand_ = 1, specCur_ = 0;
  uint8_t* wf_ = nullptr; int wfRow_ = 0, wfBand_ = 1;
  bool  ppCracking_ = false;
};

}  // namespace evil
