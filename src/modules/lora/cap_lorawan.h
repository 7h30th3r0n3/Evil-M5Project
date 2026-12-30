#pragma once
// Cap LoRaWAN - single-channel LoRaWAN sniffer + MAC parser on the Cap LoRa-1262
// (Semtech SX1262 HAT). Faithful V2 port of V1 src/lorawan_sniff.h + the
// lorawanSnifferMenu() UI. RX only, passive. The parser and radio control are
// byte-for-byte from V1; the UI is redrawn through the device-agnostic Display.
//
// HAT PINS (TODO move to board.h pins): the SX1262 sits on the HAT SPI bus with
// NSS=5, DIO1(IRQ)=4, RST=3, BUSY=6, TCXO=3.0V - identical to the V1 totem block.
// A fast SPI probe fails cleanly when no HAT is attached (no 5-10s freeze).
//
// NEEDS: RadioLib (arduino-cli lib install RadioLib) - NOT in the V2 libs yet.
#include <Arduino.h>
#include <SPI.h>
#include <RadioLib.h>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/layout.h"
#include "../../core/evilpins.h"   // optional /evil/evilpins.conf LoRa pin override

namespace evil {
namespace lw {

// Cap LoRa-1262 pin map. Runtime (not constexpr) so /evil/evilpins.conf "LoRa_Pins"
// can remap it; defaults are the Cardputer-ADV HAT (V1) values -> stock unchanged.
// A board with an ONBOARD SX1262 (e.g. LilyGo T-Deck: NSS9/DIO1 45/RST17/BUSY13)
// overrides these at compile time via -DEVIL_LORA_* in tools/build.sh.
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
#ifndef EVIL_LORA_LDO
#define EVIL_LORA_LDO false   // true = LDO regulator, for a board wired without the radio's DC-DC converter
#endif
constexpr float TCXO = 3.0f;
constexpr uint8_t SYNC = 0x34;          // public LoRaWAN sync word
static const float EU868_CH[] = {868.1f, 868.3f, 868.5f, 867.1f, 867.3f,
                                 867.5f, 867.7f, 867.9f, 869.525f};
constexpr int NCH = sizeof(EU868_CH) / sizeof(EU868_CH[0]);

struct RawFrame {
  uint32_t t_ms; float freq; uint8_t sf; int16_t rssi; int8_t snr;
  uint8_t len; uint8_t data[64];
};
enum { MT_JOIN_REQ = 0, MT_JOIN_ACC = 1, MT_UNCONF_UP = 2, MT_UNCONF_DN = 3,
       MT_CONF_UP = 4, MT_CONF_DN = 5, MT_REJOIN = 6, MT_PROP = 7 };
struct Parsed {
  bool ok; uint8_t mtype, major; bool uplink, encrypted;
  uint8_t joinEUI[8], devEUI[8]; uint16_t devNonce;
  uint32_t devAddr; uint8_t fctrl; bool adr, adrAckReq, ack, classB_fpending;
  uint8_t foptsLen; uint16_t fcnt; bool hasFPort; uint8_t fport;
  uint16_t frmLen; uint32_t mic;
};

static inline const char* mtype_str(uint8_t m) {
  switch (m) {
    case MT_JOIN_REQ: return "Join-Request"; case MT_JOIN_ACC: return "Join-Accept";
    case MT_UNCONF_UP: return "Unconf Up";   case MT_UNCONF_DN: return "Unconf Down";
    case MT_CONF_UP: return "Conf Up";       case MT_CONF_DN: return "Conf Down";
    case MT_REJOIN: return "Rejoin-Req";     default: return "Proprietary";
  }
}
static inline const char* mtype_short(uint8_t m) {
  switch (m) {
    case MT_JOIN_REQ: return "JREQ";  case MT_JOIN_ACC: return "JACC";
    case MT_UNCONF_UP: return "U-UP"; case MT_UNCONF_DN: return "U-DN";
    case MT_CONF_UP: return "C-UP";   case MT_CONF_DN: return "C-DN";
    case MT_REJOIN: return "RJN";     default: return "PROP";
  }
}

// Pure LoRaWAN MAC parser (no allocation), byte-for-byte from V1 lw_parse.
static bool parse(const uint8_t* p, uint8_t len, Parsed& out) {
  memset(&out, 0, sizeof(out));
  if (len < 5) return false;
  out.mtype = (p[0] >> 5) & 0x07; out.major = p[0] & 0x03;
  out.uplink = (out.mtype == MT_JOIN_REQ || out.mtype == MT_REJOIN ||
                out.mtype == MT_UNCONF_UP || out.mtype == MT_CONF_UP);
  if (out.mtype == MT_JOIN_REQ) {
    if (len != 23) return false;
    for (int i = 0; i < 8; i++) { out.joinEUI[i] = p[8 - i]; out.devEUI[i] = p[16 - i]; }
    out.devNonce = (uint16_t)p[17] | ((uint16_t)p[18] << 8);
    out.mic = (uint32_t)p[19] | ((uint32_t)p[20] << 8) | ((uint32_t)p[21] << 16) | ((uint32_t)p[22] << 24);
    out.ok = true; return true;
  }
  if (out.mtype == MT_JOIN_ACC) { out.encrypted = true; out.ok = (len == 17 || len == 33); return out.ok; }
  if (out.mtype == MT_PROP) { out.ok = true; return true; }
  if (len < 1 + 7 + 4) return false;
  const uint8_t* mac = p + 1; int macLen = len - 1 - 4;
  if (macLen < 7) return false;
  out.devAddr = (uint32_t)mac[0] | ((uint32_t)mac[1] << 8) | ((uint32_t)mac[2] << 16) | ((uint32_t)mac[3] << 24);
  out.fctrl = mac[4]; out.foptsLen = out.fctrl & 0x0F;
  out.adr = out.fctrl & 0x80; out.adrAckReq = out.fctrl & 0x40;
  out.ack = out.fctrl & 0x20; out.classB_fpending = out.fctrl & 0x10;
  out.fcnt = (uint16_t)mac[5] | ((uint16_t)mac[6] << 8);
  int fhdrLen = 7 + out.foptsLen; if (fhdrLen > macLen) return false;
  int rem = macLen - fhdrLen;
  if (rem > 0) { out.hasFPort = true; out.fport = mac[fhdrLen]; out.frmLen = rem - 1; }
  out.mic = (uint32_t)p[len - 4] | ((uint32_t)p[len - 3] << 8) | ((uint32_t)p[len - 2] << 16) | ((uint32_t)p[len - 1] << 24);
  out.ok = true; return true;
}
static void eui_str(const uint8_t* e, char* buf, size_t n) {
  snprintf(buf, n, "%02X%02X%02X%02X%02X%02X%02X%02X", e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]);
}

// ---- Radio control: single owner, created on start, destroyed on stop ----
// RadioLib's hardware wrapper is ::Module (global) - distinct from evil::Module.
static SX1262*  s_sx  = nullptr;
static ::Module* s_mod = nullptr;
static volatile bool s_irq = false;
static void IRAM_ATTR isr() { s_irq = true; }

static bool probe() {
  pinMode(NSS, OUTPUT); digitalWrite(NSS, HIGH);
  auto rd = [&]() -> uint16_t {
    SPI.beginTransaction(SPISettings(2000000, MSBFIRST, SPI_MODE0));
    digitalWrite(NSS, LOW);
    SPI.transfer(0x1D); SPI.transfer(0x03); SPI.transfer(0x20);
    uint8_t m = SPI.transfer(0x00), l = SPI.transfer(0x00);
    digitalWrite(NSS, HIGH); SPI.endTransaction();
    return ((uint16_t)m << 8) | l;
  };
  uint16_t a = rd(), b = rd(), c = rd();
  if (a != b || b != c || a == 0x0000 || a == 0xFFFF) {
    Serial.printf("[LWSNIFF] no SX1262 (id=%04X/%04X/%04X)\n", a, b, c);
    return false;
  }
  return true;
}
static bool start(float freq, uint8_t sf, float bw) {
  if (s_sx) return true;
  evilpins::loadLora(NSS, IRQ, RST, BUSY);   // apply /evil/evilpins.conf override before probe
  Serial.printf("[LWSNIFF] pins NSS=%d IRQ=%d RST=%d BUSY=%d\n", NSS, IRQ, RST, BUSY);
  if (!probe()) return false;
  s_mod = new (std::nothrow) ::Module(NSS, IRQ, RST, BUSY, SPI);
  if (!s_mod) return false;
  s_sx = new (std::nothrow) SX1262(s_mod);
  if (!s_sx) { delete s_mod; s_mod = nullptr; return false; }
  int16_t st = s_sx->begin(freq, bw, sf, 5, SYNC, 2, 8, TCXO, EVIL_LORA_LDO);  // RadioLib 7.x API
  if (st != RADIOLIB_ERR_NONE) {
    Serial.printf("[LWSNIFF] begin err %d\n", st);
    delete s_sx; delete s_mod; s_sx = nullptr; s_mod = nullptr; return false;
  }
  s_sx->setDio2AsRfSwitch(true);
  s_sx->setCurrentLimit(140.0);
  s_sx->explicitHeader();
  s_sx->setCRC(2);
  s_sx->setDio1Action(isr);
  s_irq = false;
  s_sx->startReceive();
  Serial.printf("[LWSNIFF] up %.1fMHz SF%d BW%.0f sync0x34\n", freq, sf, bw);
  return true;
}
static void stop() {
  if (s_sx) { s_sx->standby(); delete s_sx; s_sx = nullptr; }
  if (s_mod) { delete s_mod; s_mod = nullptr; }
  s_irq = false;
}
static void retune(float freq, uint8_t sf, float bw) {
  if (!s_sx) return;
  s_sx->standby(); s_sx->setFrequency(freq); s_sx->setSpreadingFactor(sf);
  s_sx->setBandwidth(bw); s_irq = false; s_sx->startReceive();
}
static bool poll(RawFrame& f, float freq, uint8_t sf) {
  if (!s_sx || !s_irq) return false;
  s_irq = false;
  size_t plen = s_sx->getPacketLength();
  if (plen == 0 || plen > 255) { s_sx->startReceive(); return false; }
  uint8_t buf[256];
  int16_t st = s_sx->readData(buf, plen);
  float rssi = s_sx->getRSSI(), snr = s_sx->getSNR();
  s_sx->startReceive();
  if (st != RADIOLIB_ERR_NONE) return false;
  f.t_ms = millis(); f.freq = freq; f.sf = sf;
  f.rssi = (int16_t)rssi; f.snr = (int8_t)snr;
  uint8_t n = (plen > sizeof(f.data)) ? sizeof(f.data) : (uint8_t)plen;
  f.len = n;   // cap to what we actually copied into f.data[64] so parse() never reads past the buffer
  memcpy(f.data, buf, n);
  if (n < sizeof(f.data)) memset(f.data + n, 0, sizeof(f.data) - n);
  return true;
}
static bool logFrame(const RawFrame& f, const Parsed& pr) {
  char hex[2 * 64 + 1]; int n = (f.len > 64) ? 64 : f.len;
  for (int i = 0; i < n; i++) snprintf(hex + 2 * i, 3, "%02X", f.data[i]);
  hex[2 * n] = 0;
  char line[320];
  snprintf(line, sizeof(line),
           "{\"t\":%lu,\"freq\":%.3f,\"sf\":%u,\"rssi\":%d,\"snr\":%d,\"mtype\":%u,\"dir\":\"%s\",\"raw\":\"%s\"}",
           (unsigned long)f.t_ms, f.freq, f.sf, f.rssi, f.snr,
           pr.ok ? pr.mtype : 255, pr.uplink ? "up" : "dn", hex);
  return storage().appendLine("/evil/lorawan.jsonl", line);
}

}  // namespace lw

class CapLoRaWANModule : public Module {
 public:
  const char* name() const override { return "Cap LoRaWAN"; }
  uint32_t    caps() const override { return CAP_LORA | CAP_SD; }   // CAP_LORA = HAT LoRa-1262 cap OR onboard SX1262 (T-Deck)
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    using namespace lw;
    ring_ = (RawFrame*)malloc(sizeof(RawFrame) * CAP);
    if (!ring_) return false;
    chIdx_ = 0; sf_ = SFMIN; bw_ = 125.0f; scan_ = false; logging_ = false;
    freq_ = EU868_CH[chIdx_];
    stored_ = 0; writeIdx_ = 0; rxTotal_ = 0; logged_ = 0; sel_ = 0;
    detail_ = false; top_ = 0; lastHop_ = millis();
    WiFi.mode(WIFI_OFF); delay(30);
    noHat_ = !start(freq_, sf_, bw_);
    drawFull(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace lw;
    if (noHat_) {               // no HAT: any key / BACK exits
      if (ctx.nav != Nav::NONE || ctx.key) return Tick::DONE;
      return Tick::CONTINUE;
    }
    bool redraw = false;

    RawFrame nf;
    if (poll(nf, freq_, sf_)) {
      ring_[writeIdx_] = nf; writeIdx_ = (writeIdx_ + 1) % CAP;
      if (stored_ < CAP) stored_++;
      rxTotal_++;
      if (sel_ > 0 && !detail_) sel_++;
      if (sel_ > stored_ - 1) sel_ = stored_ - 1;
      if (logging_) { Parsed pr; parse(nf.data, nf.len, pr); if (logFrameOk(nf, pr)) logged_++; }
      if (!detail_) redraw = true;
    }
    if (scan_ && millis() - lastHop_ >= SCAN_DWELL) {
      lastHop_ = millis(); chIdx_ = (chIdx_ + 1) % NCH; freq_ = EU868_CH[chIdx_];
      retune(freq_, sf_, bw_); if (!detail_) redraw = true;
    }

    // input: nav cluster + typed letters
    if (ctx.nav == Nav::BACK) {
      if (detail_) { detail_ = false; redraw = true; } else return Tick::DONE;
    } else if (detail_) {
      if (ctx.nav != Nav::NONE || ctx.key) { detail_ = false; redraw = true; }
    } else {
      switch (ctx.nav) {
        case Nav::UP:    if (sel_ > 0) sel_--; redraw = true; break;
        case Nav::DOWN:  if (sel_ < stored_ - 1) sel_++; redraw = true; break;
        case Nav::LEFT:  scan_ = false; freq_ -= 0.1f; if (freq_ < 863.0f) freq_ = 863.0f; retune(freq_, sf_, bw_); redraw = true; break;
        case Nav::RIGHT: scan_ = false; freq_ += 0.1f; if (freq_ > 870.0f) freq_ = 870.0f; retune(freq_, sf_, bw_); redraw = true; break;
        case Nav::SELECT: if (stored_ > 0) { detail_ = true; drawDetail(ctx); } break;
        default: break;
      }
      char k = ctx.key | 0x20;   // case-insensitive
      if (k == 'f') { scan_ = false; chIdx_ = (chIdx_ + 1) % NCH; freq_ = EU868_CH[chIdx_]; retune(freq_, sf_, bw_); redraw = true; }
      else if (k == 's') { sf_ = (sf_ >= SFMAX) ? SFMIN : sf_ + 1; retune(freq_, sf_, bw_); redraw = true; }
      else if (k == 'b' || k == 'w') { bw_ = (bw_ < 200.0f) ? 250.0f : (bw_ < 400.0f) ? 500.0f : 125.0f; retune(freq_, sf_, bw_); redraw = true; }  // 'w' alias: 'b' is outside the stick PICKSET
      else if (k == 'h') { scan_ = !scan_; lastHop_ = millis(); redraw = true; }
      else if (k == 'l' || k == 'o') { logging_ = !logging_; redraw = true; }  // 'o' alias: 'l' is outside the stick PICKSET
    }
    if (redraw && !detail_) drawList(ctx);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx; lw::stop(); if (ring_) { free(ring_); ring_ = nullptr; }
    Serial.printf("[LWSNIFF] exit rx=%lu logged=%lu\n", (unsigned long)rxTotal_, (unsigned long)logged_);
  }

 private:
  static constexpr int CAP = 48;
  static constexpr uint8_t SFMIN = 7, SFMAX = 12;
  static constexpr uint32_t SCAN_DWELL = 1500;

  lw::RawFrame& frameAt(int s) { int idx = (writeIdx_ - 1 - s + CAP * 4) % CAP; return ring_[idx]; }
  bool logFrameOk(const lw::RawFrame& f, const lw::Parsed& pr) { return lw::logFrame(f, pr); }

  void drawFull(Context& ctx) {
    if (noHat_) {
      Display& d = ctx.display; const int W = d.width();
      d.clear(0x0000); d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
      d.setText(0x07FF, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "Cap LoRaWAN");
      d.setText(0xF800, 0x0000, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 48), "No SX1262 detected");
      d.setText(0x8410, 0x0000, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 66), d.width() < 240 ? "Attach LoRa-1262 HAT" : "Attach the Cap LoRa-1262 HAT");
      d.text(lay::px(d, 8), lay::px(d, 82), "press any key");
      d.flush();
    } else {
      drawList(ctx);
    }
  }

  void cfgStrip(Display& d) {
    d.fillRect(0, lay::px(d, 14), d.width(), lay::px(d, 12), 0x0000);
    int x = lay::px(d, 2), y = lay::px(d, 15); char seg[16];
    snprintf(seg, sizeof(seg), "%.1f", freq_);
    d.setText(0xFFE0, 0x0000, lay::body(d)); d.text(x, y, seg); x += d.textWidth(seg);
    snprintf(seg, sizeof(seg), " SF%d", sf_);
    d.setText(0x07FF, 0x0000, lay::body(d)); d.text(x, y, seg); x += d.textWidth(seg);
    snprintf(seg, sizeof(seg), " B%d", (int)bw_);
    d.setText(0xFD20, 0x0000, lay::body(d)); d.text(x, y, seg); x += d.textWidth(seg);
    const char* sc = (d.width() < 240) ? (scan_ ? " SC" : " PK") : (scan_ ? " SCAN" : " PARK");
    d.setText(scan_ ? 0x07E0 : 0x8410, 0x0000, lay::body(d)); d.text(x, y, sc); x += d.textWidth(sc);
    const char* lg = (d.width() < 240) ? (logging_ ? " L" : " -") : (logging_ ? " LOG" : " ---");
    d.setText(logging_ ? 0xFD20 : 0x8410, 0x0000, lay::body(d)); d.text(x, y, lg);
  }

  void drawList(Context& ctx) {
    using namespace lw;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    d.clear(0x0000);
    d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
    d.setText(0x07FF, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "Cap LoRaWAN");
    char hdr[20]; snprintf(hdr, sizeof(hdr), "rx %lu", (unsigned long)rxTotal_);
    d.setText(0xFFFF, 0x0841, lay::body(d)); d.text(W - lay::px(d, 56), lay::px(d, 3), hdr);
    cfgStrip(d);

    int lineH = lay::px(d, 13), listY = lay::px(d, 28), maxVis = (H - listY - lay::px(d, 14)) / lineH;
    if (sel_ < 0) sel_ = 0; if (sel_ > stored_ - 1) sel_ = stored_ - 1; if (sel_ < 0) sel_ = 0;
    if (sel_ < top_) top_ = sel_; if (sel_ >= top_ + maxVis) top_ = sel_ - maxVis + 1;
    if (stored_ == 0) { d.setText(0x8410, 0x0000, lay::body(d)); d.text(lay::px(d, 8), listY + lay::px(d, 16), "listening..."); }
    Parsed pr;
    for (int i = 0; i < maxVis && (top_ + i) < stored_; i++) {
      int s = top_ + i, y = listY + i * lineH;
      RawFrame& f = frameAt(s); parse(f.data, f.len, pr);
      bool hl = (s == sel_);
      if (hl) d.fillRect(0, y, W, lineH, 0x000F);
      uint16_t tc = 0xFFFF;
      if (pr.ok) {
        if (pr.mtype == MT_JOIN_REQ) tc = 0xF81F;
        else if (pr.mtype == MT_JOIN_ACC) tc = 0x780F;
        else if (pr.uplink) tc = 0x07E0; else tc = 0x07FF;
      }
      uint16_t bg = hl ? 0x000F : 0x0000;
      d.setText(tc, bg, lay::body(d)); d.text(lay::px(d, 3), y + lay::px(d, 1), pr.ok ? mtype_short(pr.mtype) : "????");
      char mid[26];
      if (!pr.ok) snprintf(mid, sizeof(mid), "len%u", f.len);
      else if (pr.mtype == MT_JOIN_REQ) snprintf(mid, sizeof(mid), "dev..%02X%02X%02X n%u", pr.devEUI[5], pr.devEUI[6], pr.devEUI[7], pr.devNonce);
      else if (pr.mtype == MT_JOIN_ACC) snprintf(mid, sizeof(mid), "enc len%u", f.len);
      else snprintf(mid, sizeof(mid), "%08lX f%u", (unsigned long)pr.devAddr, pr.fcnt);
      { int midMax = (W - lay::px(d, 34) - lay::px(d, 44)) / 6; if (midMax >= 0 && (int)strlen(mid) > midMax) mid[midMax] = 0; }  // clip before rssi col (no-op >=240)
      d.setText(hl ? 0xFFFF : 0xCE79, bg, lay::body(d)); d.text(lay::px(d, 44), y + lay::px(d, 1), mid);
      char rs[8]; snprintf(rs, sizeof(rs), "%d", f.rssi);
      d.setText(hl ? 0xFFFF : 0x8410, bg, lay::body(d)); d.text(W - lay::px(d, 34), y + lay::px(d, 1), rs);
    }
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
    d.setText(0x5AEB, 0x0841, lay::body(d)); d.text(lay::px(d, 3), H - lay::px(d, 12), d.width() < 240 ? "F=f /=fq S=sf H=sc" : "F=ch ,//=fq S=sf B=bw H=scan");
    d.flush();
  }

  void drawDetail(Context& ctx) {
    using namespace lw;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    RawFrame& f = frameAt(sel_); Parsed pr; parse(f.data, f.len, pr);
    d.clear(0x0000); d.fillRect(0, 0, W, lay::px(d, 14), 0x0841);
    d.setText(0x07FF, 0x0841, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), pr.ok ? mtype_str(pr.mtype) : "Unknown frame");
    int y = lay::px(d, 17); const int lh = lay::px(d, 12);
    auto row = [&](uint16_t col, const char* s) { d.setText(col, 0x0000, lay::body(d)); char t[48]; snprintf(t, sizeof(t), "%.*s", (int)((W - lay::px(d, 4)) / 6), s); d.text(lay::px(d, 4), y, t); y += lh; };  // clip to width (no-op >=240)
    char b[48];
    snprintf(b, sizeof(b), "%.1fMHz SF%d  %ddBm %ddB", f.freq, f.sf, f.rssi, f.snr); row(0xFFE0, b);
    if (!pr.ok) { snprintf(b, sizeof(b), "raw len %u (no decode)", f.len); row(0x8410, b); }
    else if (pr.mtype == MT_JOIN_REQ) {
      char e[20]; eui_str(pr.joinEUI, e, sizeof(e)); snprintf(b, sizeof(b), "JoinEUI %s", e); row(0xFFFF, b);
      eui_str(pr.devEUI, e, sizeof(e)); snprintf(b, sizeof(b), "DevEUI  %s", e); row(0xFFFF, b);
      snprintf(b, sizeof(b), "DevNonce %u  MIC %08lX", pr.devNonce, (unsigned long)pr.mic); row(0x07FF, b);
      row(0x8410, "AppKey -> decrypt (Phase 2)");
    } else if (pr.mtype == MT_JOIN_ACC) {
      row(0xFD20, "Encrypted with AppKey");
      snprintf(b, sizeof(b), "ciphertext %u bytes", f.len - 1); row(0xFFFF, b);
    } else {
      snprintf(b, sizeof(b), "DevAddr %08lX  %s", (unsigned long)pr.devAddr, pr.uplink ? "UP" : "DOWN"); row(0x07E0, b);
      snprintf(b, sizeof(b), "FCnt %u  FPort %s%d", pr.fcnt, pr.hasFPort ? "" : "-", pr.hasFPort ? pr.fport : 0); row(0xFFFF, b);
      snprintf(b, sizeof(b), "ADR%d ACK%d %s%d FOpts%u", pr.adr ? 1 : 0, pr.ack ? 1 : 0, pr.uplink ? "ClB" : "FPd", pr.classB_fpending ? 1 : 0, pr.foptsLen); row(0x07FF, b);
      snprintf(b, sizeof(b), "FRM %u B  MIC %08lX", pr.frmLen, (unsigned long)pr.mic); row(0xCE79, b);
      if (pr.hasFPort && pr.fport == 0) row(0xFD20, "FPort0: MAC cmds (NwkSKey)");
    }
    d.setText(0x8410, 0x0000, lay::body(d));
    int n = f.len > 32 ? 32 : f.len, col = lay::px(d, 4); y += lay::px(d, 2);
    for (int i = 0; i < n; i++) {
      char hx[4]; snprintf(hx, sizeof(hx), "%02X", f.data[i]);
      d.text(col, y, hx); col += lay::px(d, 15);
      if (col > W - lay::px(d, 15)) { col = lay::px(d, 4); y += lay::px(d, 10); }
    }
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), 0x0841);
    d.setText(0x5AEB, 0x0841, lay::body(d)); d.text(lay::px(d, 3), H - lay::px(d, 12), d.width() < 240 ? "BACK = list" : "BACK / any key = list");
    d.flush();
  }

  lw::RawFrame* ring_ = nullptr;
  int chIdx_ = 0; uint8_t sf_ = SFMIN; float bw_ = 125.0f, freq_ = 868.1f;
  bool scan_ = false, logging_ = false, detail_ = false, noHat_ = false;
  int stored_ = 0, writeIdx_ = 0, sel_ = 0, top_ = 0;
  uint32_t rxTotal_ = 0, logged_ = 0, lastHop_ = 0;
};

}  // namespace evil
