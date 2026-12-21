#pragma once
// WiFi Radar (DragonRadar) - FAITHFUL port of V1 src/wifi_radar.h wifiRadarMenu().
// Passive 2.4GHz 802.11 scouter: scope with blips (angle = MAC hash, radius =
// RSSI), fine frame classification (mgmt/ctrl/data/attack), deauth/disassoc
// detection, EAPOL M1-M4 tracking, per-type and per-channel histograms, device
// list + detail, live pcap stream to Wireshark over USB-CDC. Pixel-exact to V1
// (240x135): same scope centre/rings/sweep, same palette, same layouts.
//
// Ported to the V2 Module contract + Display facade (device-agnostic). The V1
// BLE view (RDRV_BLE) is a SEPARATE feature (bleRadarMenu), not part of
// wifiRadarMenu(), so it is not included here. Logic (callback, classification,
// device table, hop, pcap) is kept verbatim.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <freertos/queue.h>
#include <math.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/board.h"    // boardBeep: V1 deauth/disassoc alert tone (M5.Speaker.tone)
#include "../../core/theme.h"    // menuTextUnfoc/menuBg for the V1 waitAndReturnToMenu exit screen
#include "../../core/layout.h"   // responsive layout helpers (lay::px / body / title / scale)
#include "../../core/wifi_bands.h" // dual-band hop so the radar sees 5GHz devices on the C5 Mini

namespace evil {
namespace rdr {

// ---- config (verbatim) ----
static constexpr int   RDR_MAX_DEV     = 32;
static constexpr int   RDR_DEV_TIMEOUT = 12000;
static constexpr int   RDR_CHAN_MIN    = 1;
static constexpr int   RDR_CHAN_MAX    = 13;
static constexpr int   RDR_RAW         = 96;
static constexpr int   RDR_PCAP_CAP    = 512;
static constexpr int   RDR_QDEPTH      = 64;
static constexpr int   RDR_PCAPQ       = 16;
static constexpr float RDR_DEG2RAD     = 0.017453292f;
static constexpr int   RDR_W = 240, RDR_H = 135;

// scouter palette (RGB565) - exact V1 values
static constexpr Color C_BG=0x0000, C_GRID=0x0320, C_RING=0x05E0, C_FG=0x07E0,
    C_DIM=0x03E0, C_BEACON=0x07E0, C_PROBE=0x07FF, C_DATA=0xFFE0, C_CTRL=0x7BEF,
    C_MGMT=0xFFFF, C_ATTACK=0xF800, C_SEL=0xFD20, C_LISTSEL=0x1082;

struct RdrFrame {
  int8_t rssi; uint8_t channel, type, subtype;
  bool hasSrc; uint8_t src[6];
  bool hasTarget; uint8_t target[6];
  uint8_t enc; uint16_t rawLen; uint8_t raw[RDR_RAW];
};
struct RdrPcap { uint16_t caplen, origlen; int8_t rssi; uint8_t channel; uint8_t data[RDR_PCAP_CAP]; };
struct RdrDev {
  uint8_t mac[6]; float angle, rssi; uint8_t channel, apChannel;
  uint32_t last_seen, frames; uint16_t fam[4]; uint8_t lastType, lastSub;
  char ssid[33]; bool attack, active, hidden, eapol; uint8_t eapolMsgs, enc;
  bool hasTarget; uint8_t target[6];
};
enum RdrView : uint8_t { RDRV_SPLASH, RDRV_SCOPE, RDRV_TYPES, RDRV_LIST, RDRV_CHANS, RDRV_DETAIL };

// ---- state (file-static, single-instance module) ----
static QueueHandle_t s_queue = nullptr;
static QueueHandle_t s_pcapQ = nullptr;
static RdrDev*  s_dev = nullptr;
static int      s_devCount = 0;
static uint32_t s_sub[3][16];
static uint32_t s_totalFrames = 0, s_attackCount = 0;
static uint8_t  s_channel = 1;
static bool     s_chanLock = false;
static uint32_t s_attackFlashUntil = 0;
static uint32_t s_fpsWin = 0, s_fps = 0, s_fpsT0 = 0;
static volatile uint32_t s_dropped = 0, s_pcapDropped = 0, s_interestUntil = 0;
static bool     s_alertOn = false;        // V1 rdr_alertOn: deauth beep, OFF by default
static volatile bool s_beepPending = false;  // V1 rdr_beepPending: deferred alert tone
static uint32_t s_chanFrames[14] = {}, s_chanAtk[14] = {};
// s_chanFrames/s_chanAtk are sized for 2.4 GHz (1-13). A 5GHz channel (36..165, dual-band hop below)
// must NOT index them directly -> map it to slot 0 so the dwell heuristic stays in bounds (no overflow).
static inline int rdrChIdx(uint8_t ch) { return (ch >= 1 && ch <= 13) ? (int)ch : 0; }
static int      s_minRssi = -99;
static bool     s_paused = false;
static bool     s_ctrlCapture = false;
static volatile bool s_dropEncData = true;
static volatile bool s_pcapStream = false, s_pcapHdrSent = false;
static RdrView  s_view = RDRV_SPLASH, s_prevView = RDRV_SCOPE;
static int      s_sel = 0;
static uint8_t  s_anchorMac[6] = {}; static bool s_haveAnchor = false;
static uint8_t  s_detailMac[6] = {}; static bool s_haveDetail = false;
static uint32_t s_splashUntil = 0;
static int      s_order[RDR_MAX_DEV]; static int s_orderCount = 0;

// ---- classification (verbatim) ----
static inline bool isAttack(uint8_t t, uint8_t s) { return t == 0 && (s == 12 || s == 10); }
static inline int  family(uint8_t t, uint8_t s) {
  if (isAttack(t, s)) return 3;
  return (t == 1) ? 1 : (t == 2) ? 2 : 0;
}
static const char* encName(uint8_t e) {
  switch (e) { case 1: return "OPEN"; case 2: return "WEP"; case 3: return "WPA"; case 4: return "WPA2"; default: return "?"; }
}
static Color famColor(uint8_t t, uint8_t s) {
  if (isAttack(t, s)) return C_ATTACK;
  if (t == 1) return C_CTRL;
  if (t == 2) return C_DATA;
  if (t == 0 && s == 8) return C_BEACON;
  if (t == 0 && (s == 4 || s == 5)) return C_PROBE;
  return C_MGMT;
}

// ---- sniffer callback (WiFi task context) - verbatim logic ----
static void sniffer_cb(void* buf, wifi_promiscuous_pkt_type_t) {
  const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
  const uint8_t* p = pkt->payload;
  int len = pkt->rx_ctrl.sig_len;
  if (len < 10 || !s_queue) return;
  uint16_t fc = p[0] | (p[1] << 8);
  uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xF;
  if (s_dropEncData && type == 2 && (fc & 0x4000)) return;
  RdrFrame f = {};
  f.rssi = pkt->rx_ctrl.rssi; f.channel = pkt->rx_ctrl.channel;
  f.type = type; f.subtype = sub;
  bool hasTA = !(type == 1 && (sub == 12 || sub == 13));
  if (hasTA && len >= 16) { memcpy(f.src, p + 10, 6); f.hasSrc = true; }
  if (isAttack(type, sub) && len >= 10) { memcpy(f.target, p + 4, 6); f.hasTarget = true; }
  if (type == 0 && (sub == 8 || sub == 5) && len >= 36) {
    int scan = (len >= 4) ? len - 4 : len; uint8_t enc = 0; bool priv = (p[34] & 0x10); int i = 36;
    while (i + 2 <= scan) {
      uint8_t tag = p[i], tl = p[i + 1];
      if (i + 2 + tl > scan) break;
      if (tag == 48) enc = 4;
      else if (tag == 221 && tl >= 4 && enc < 4 && p[i+2]==0x00 && p[i+3]==0x50 && p[i+4]==0xF2 && p[i+5]==0x01) enc = 3;
      i += 2 + tl;
    }
    if (enc == 0) enc = priv ? 2 : 1;
    f.enc = enc;
  }
  uint16_t n = (len < RDR_RAW) ? (uint16_t)len : RDR_RAW;
  memcpy(f.raw, p, n); f.rawLen = n;
  if (xQueueSend(s_queue, &f, 0) != pdTRUE) s_dropped++;
  if (s_pcapStream && s_pcapQ) {
    uint16_t flen = (len >= 4) ? (uint16_t)(len - 4) : (uint16_t)len;
    RdrPcap pf; pf.origlen = flen; pf.caplen = (flen < RDR_PCAP_CAP) ? flen : RDR_PCAP_CAP;
    pf.rssi = pkt->rx_ctrl.rssi; pf.channel = pkt->rx_ctrl.channel;
    memcpy(pf.data, p, pf.caplen);
    if (xQueueSend(s_pcapQ, &pf, 0) != pdTRUE) s_pcapDropped++;
  }
}

// ---- device table (verbatim) ----
static uint32_t macHash(const uint8_t* m) {
  uint32_t h = 2166136261u;
  for (int i = 0; i < 6; i++) { h ^= m[i]; h *= 16777619u; }
  return h;
}
static int findDev(const uint8_t* mac) {
  for (int i = 0; i < s_devCount; i++) if (memcmp(s_dev[i].mac, mac, 6) == 0) return i;
  int idx = -1;
  if (s_devCount < RDR_MAX_DEV) idx = s_devCount++;
  else {
    uint32_t oldest = 0xFFFFFFFF, oldestAnyT = 0xFFFFFFFF; int oldestAny = 0;
    for (int i = 0; i < s_devCount; i++) {
      if (s_dev[i].last_seen < oldestAnyT) { oldestAnyT = s_dev[i].last_seen; oldestAny = i; }
      if (!s_dev[i].attack && s_dev[i].last_seen <= oldest) { oldest = s_dev[i].last_seen; idx = i; }
    }
    if (idx < 0) idx = oldestAny;
  }
  memset(&s_dev[idx], 0, sizeof(RdrDev));
  memcpy(s_dev[idx].mac, mac, 6);
  s_dev[idx].angle = (macHash(mac) % 3600) / 10.0f;
  s_dev[idx].rssi = -99;
  return idx;
}
static void process(const RdrFrame& f) {
  s_totalFrames++; s_fpsWin++;
  s_sub[f.type > 2 ? 2 : f.type][f.subtype & 15]++;
  uint8_t ch = (f.channel >= 1 && f.channel <= 13) ? f.channel : 0;
  s_chanFrames[ch]++;
  bool attack = isAttack(f.type, f.subtype);
  if (attack) {   // V1 rdrTriggerAlert(): flash always, beep only if alert is armed
    s_attackCount++; s_chanAtk[ch]++; s_attackFlashUntil = millis() + 400; s_interestUntil = millis() + 500;
    if (s_alertOn) s_beepPending = true;
  }
  if (!f.hasSrc) return;
  int d = findDev(f.src); if (d < 0) return;
  RdrDev& dev = s_dev[d];
  dev.rssi = dev.frames ? (dev.rssi * 0.7f + f.rssi * 0.3f) : f.rssi;
  dev.channel = f.channel; dev.last_seen = millis(); dev.frames++;
  dev.fam[family(f.type, f.subtype)]++;
  dev.lastType = f.type; dev.lastSub = f.subtype; dev.active = true;
  const uint8_t* p = f.raw; int len = f.rawLen;
  if (f.enc) dev.enc = f.enc;
  if (f.type == 0 && (f.subtype == 8 || f.subtype == 5)) {
    int i = 36;
    while (i + 2 <= len) {
      uint8_t tag = p[i], tl = p[i + 1];
      if (i + 2 + tl > len) break;
      if (tag == 0) { if (tl == 0) dev.hidden = true; else { uint8_t k = tl > 32 ? 32 : tl; memcpy(dev.ssid, p + i + 2, k); dev.ssid[k] = 0; } }
      else if (tag == 3 && tl >= 1) { uint8_t apc = p[i + 2]; if (apc >= 1 && apc <= 14) dev.apChannel = apc; }
      i += 2 + tl;
    }
  }
  if (f.type == 2) {
    uint16_t fc = p[0] | (p[1] << 8);
    if (!(fc & 0x4000)) {
      int hl = 24;
      if ((fc & 0x0300) == 0x0300) hl += 6;
      if (f.subtype & 8) hl += 2;
      if (fc & 0x8000) hl += 4;
      if (len >= hl + 8) { const uint8_t* s = p + hl;
        if (s[0]==0xAA && s[1]==0xAA && s[2]==0x03 && s[6]==0x88 && s[7]==0x8E) {
          dev.eapol = true; s_interestUntil = millis() + 500;
          if (len >= hl + 15 && s[9] == 3) {
            uint16_t ki = (s[13] << 8) | s[14];
            if (ki & 0x0008) {
              bool ack = ki & 0x0080, mic = ki & 0x0100, sec = ki & 0x0200; int m;
              if (ack && !mic) m = 1; else if (ack && mic) m = 3; else if (!sec) m = 2; else m = 4;
              dev.eapolMsgs |= (1 << (m - 1));
            }
          }
        }
      }
    }
  }
  if (attack) { dev.attack = true; if (f.hasTarget) { memcpy(dev.target, f.target, 6); dev.hasTarget = true; } }
}
static void drainQueue() {
  if (!s_queue) return;
  RdrFrame f; int guard = 400;
  while (guard-- > 0 && xQueueReceive(s_queue, &f, 0) == pdTRUE) process(f);
  uint32_t now = millis();
  if (now - s_fpsT0 >= 1000) { s_fps = s_fpsWin; s_fpsWin = 0; s_fpsT0 = now; }
}

// ---- order / selection (verbatim) ----
static void rebuildOrder() {
  uint32_t now = millis(); s_orderCount = 0;
  for (int i = 0; i < s_devCount; i++) {
    if (now - s_dev[i].last_seen > RDR_DEV_TIMEOUT) { s_dev[i].active = false; continue; }
    s_dev[i].active = true;
    if (s_dev[i].rssi < s_minRssi) continue;
    s_order[s_orderCount++] = i;
  }
  for (int a = 0; a < s_orderCount; a++)
    for (int b = a + 1; b < s_orderCount; b++)
      if (s_dev[s_order[b]].rssi > s_dev[s_order[a]].rssi + 3) { int t = s_order[a]; s_order[a] = s_order[b]; s_order[b] = t; }
}
static void selAnchor() { if (s_orderCount > 0) { memcpy(s_anchorMac, s_dev[s_order[s_sel]].mac, 6); s_haveAnchor = true; } }
static void cycleSel(int dir) { if (s_orderCount == 0) { s_sel = 0; return; } s_sel = (s_sel + dir + s_orderCount) % s_orderCount; selAnchor(); }
static void selRecover() {
  if (s_haveAnchor) for (int oi = 0; oi < s_orderCount; oi++) if (!memcmp(s_dev[s_order[oi]].mac, s_anchorMac, 6)) { s_sel = oi; return; }
  if (s_sel >= s_orderCount) s_sel = s_orderCount > 0 ? s_orderCount - 1 : 0;
  if (s_sel < 0) s_sel = 0;
}

// ---- channel hop ---- (2.4 weighted sweep; on the dual-band C5 Mini the 5GHz plan is appended so the
// radar also tracks 5GHz APs/clients. Non-dual-band boards keep the verbatim 2.4 sequence.)
#if defined(EVIL_DUALBAND)
static const uint8_t HOP[] = { 1,6,11,2,1,6,11,3,1,6,11,4,1,6,11,5,1,6,11,7,1,6,11,8,1,6,11,9,1,6,11,10,1,6,11,12,1,6,11,13,
                               36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165 };
#else
static const uint8_t HOP[] = { 1,6,11,2,1,6,11,3,1,6,11,4,1,6,11,5,1,6,11,7,1,6,11,8,1,6,11,9,1,6,11,10,1,6,11,12,1,6,11,13 };
#endif
static constexpr int RDR_DWELL = 120;
static void hop() {
  static uint32_t last = 0; static int si = 0; static uint32_t framesAtEntry = 0;
  if (s_chanLock) return;
  uint32_t now = millis(); uint32_t dwell = RDR_DWELL;
  uint32_t seen = s_chanFrames[rdrChIdx(s_channel)] - framesAtEntry;
  if (seen > 25) dwell = RDR_DWELL * 2; else if (seen == 0 && now - last > 60) dwell = 100;
  if ((int32_t)(s_interestUntil - now) > 0 && (now - last) < 1500) return;
  if (now - last < dwell) return;
  last = now; si = (si + 1) % (int)sizeof(HOP);
  s_channel = HOP[si]; framesAtEntry = s_chanFrames[rdrChIdx(s_channel)];
  esp_wifi_set_channel(s_channel, WIFI_SECOND_CHAN_NONE);
}
static void setFilter() {
  wifi_promiscuous_filter_t filt = {};
  filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
  if (s_ctrlCapture) filt.filter_mask |= WIFI_PROMIS_FILTER_MASK_CTRL;
  esp_wifi_set_promiscuous_filter(&filt);
}
static void chanStep(int dir) {
#if defined(EVIL_DUALBAND)
  s_channel = (dir > 0) ? bands::next(s_channel) : bands::prev(s_channel);   // manual step walks the full 2.4+5GHz plan
#else
  int c = (int)s_channel + dir;
  if (c > RDR_CHAN_MAX) c = RDR_CHAN_MIN; if (c < RDR_CHAN_MIN) c = RDR_CHAN_MAX;
  s_channel = (uint8_t)c;
#endif
  s_chanLock = true;
  esp_wifi_set_channel(s_channel, WIFI_SECOND_CHAN_NONE);
}
static void lockToDev() {
  if (s_orderCount == 0) return;
  RdrDev& d = s_dev[s_order[s_sel]];
  uint8_t c = d.apChannel ? d.apChannel : d.channel;
#if defined(EVIL_DUALBAND)
  if (c >= RDR_CHAN_MIN) { s_channel = c; s_chanLock = true; esp_wifi_set_channel(s_channel, WIFI_SECOND_CHAN_NONE); }   // allow locking onto a 5GHz device
#else
  if (c >= RDR_CHAN_MIN && c <= RDR_CHAN_MAX) { s_channel = c; s_chanLock = true; esp_wifi_set_channel(s_channel, WIFI_SECOND_CHAN_NONE); }
#endif
}

// ---- pcap -> Wireshark over USB-CDC (verbatim) ----
static inline void le16(uint8_t* b, uint16_t v) { b[0]=v; b[1]=v>>8; }
static inline void le32(uint8_t* b, uint32_t v) { b[0]=v; b[1]=v>>8; b[2]=v>>16; b[3]=v>>24; }
static void pcapHeader() {
  uint8_t gh[24];
  le32(gh+0, 0xa1b2c3d4); le16(gh+4, 2); le16(gh+6, 4);
  le32(gh+8, 0); le32(gh+12, 0); le32(gh+16, RDR_PCAP_CAP + 13); le32(gh+20, 127);
  Serial.write(gh, 24);
}
static void pcapRecord(const RdrPcap& pf) {
  uint32_t ms = millis();
  static uint8_t buf[16 + 13 + RDR_PCAP_CAP];
  le32(buf+0, ms/1000); le32(buf+4, (ms%1000)*1000);
  le32(buf+8, 13 + pf.caplen); le32(buf+12, 13 + pf.origlen);
  uint8_t* rt = buf + 16;
  rt[0]=0; rt[1]=0; le16(rt+2, 13); le32(rt+4, 0x28);
  uint16_t ch = pf.channel >= 1 ? pf.channel : 1;
  le16(rt+8, 2412 + (ch-1)*5); le16(rt+10, 0x0080);
  rt[12] = (uint8_t)pf.rssi;
  memcpy(buf + 29, pf.data, pf.caplen);
  Serial.write(buf, 29 + pf.caplen);
}
static void pcapDrain() {
  if (!s_pcapStream || !s_pcapQ) return;
  if (!s_pcapHdrSent) { pcapHeader(); s_pcapHdrSent = true; }
  RdrPcap pf; int guard = 48;
  while (guard-- > 0 && xQueueReceive(s_pcapQ, &pf, 0) == pdTRUE) pcapRecord(pf);
}
static void pcapToggle() {
  if (s_pcapStream) { s_pcapStream = false; return; }
  if (!s_pcapQ) s_pcapQ = xQueueCreate(RDR_PCAPQ, sizeof(RdrPcap));
  if (!s_pcapQ) return;
  xQueueReset(s_pcapQ); s_pcapHdrSent = false; s_pcapStream = true;
}

static float rssiToFrac(float r) { float f = (-30.0f - r) / 60.0f; if (f < 0.08f) f = 0.08f; if (f > 1.0f) f = 1.0f; return f; }

// ---- drawing (Display facade, pixel-exact to V1) ----
static void put(Display& d, int x, int y, Color fg, const char* s) { d.setText(fg, C_BG, lay::body(d)); d.text(x, y, s); }

static void header(Display& d) {
  d.fillRect(0, 0, d.width(), lay::px(d, 11), C_BG);
  char b[48];
  const char* vn = s_view == RDRV_SCOPE ? "RADAR" : s_view == RDRV_TYPES ? "TYPES" :
                   s_view == RDRV_LIST ? "LIST" : s_view == RDRV_CHANS ? "CHANS" : "DETAIL";
  snprintf(b, sizeof(b), "%s ch%d%s fps%lu d%d", vn, s_channel, s_chanLock ? "*" : " ", (unsigned long)s_fps, s_orderCount);
  put(d, lay::px(d, 2), lay::px(d, 2), C_FG, b);
  if (millis() < s_attackFlashUntil) put(d, d.width() - lay::px(d, 30), lay::px(d, 2), C_ATTACK, "ATK");
  if (s_pcapStream) put(d, d.width() - lay::px(d, 60), lay::px(d, 2), C_ATTACK, "REC");
  d.drawFastHLine(0, lay::px(d, 10), d.width(), C_GRID);
}
static void footer(Display& d, const char* hint) {
  d.drawFastHLine(0, d.height() - lay::px(d, 10), d.width(), C_GRID);
  put(d, lay::px(d, 2), d.height() - lay::px(d, 8), C_DIM, hint);
}
static void drawScope(Display& d) {
  const int cx = lay::px(d, 62), cy = lay::px(d, 72); const float R = lay::px(d, 52);
  for (int k = 1; k <= 3; k++) d.drawCircle(cx, cy, (int)(R * k / 3), C_RING);
  d.drawFastHLine(cx - (int)R, cy, (int)(2 * R), C_GRID);
  d.drawFastVLine(cx, cy - (int)R, (int)(2 * R), C_GRID);
  float sweep = (millis() % 3000) / 3000.0f * 360.0f * RDR_DEG2RAD;
  d.drawLine(cx, cy, cx + (int)(sinf(sweep) * R), cy - (int)(cosf(sweep) * R), C_DIM);
  for (int oi = 0; oi < s_orderCount; oi++) {
    RdrDev& dv = s_dev[s_order[oi]];
    float a = dv.angle * RDR_DEG2RAD, frac = rssiToFrac(dv.rssi);
    int bx = cx + (int)(sinf(a) * frac * R), by = cy - (int)(cosf(a) * frac * R);
    Color col = dv.attack ? C_ATTACK : famColor(dv.lastType, dv.lastSub);
    if (oi == s_sel) { d.drawCircle(bx, by, lay::px(d, 4), C_SEL); d.fillCircle(bx, by, lay::px(d, 2), col); }
    else d.fillCircle(bx, by, lay::px(d, 2), col);
  }
  int x = lay::rx(d, 122), y = lay::px(d, 14); char b[32];
  snprintf(b, sizeof(b), "BEACON %lu", (unsigned long)s_sub[0][8]); put(d, x, y, C_BEACON, b);
  snprintf(b, sizeof(b), "PROBE  %lu", (unsigned long)(s_sub[0][4] + s_sub[0][5])); put(d, x, y + lay::px(d, 11), C_PROBE, b);
  snprintf(b, sizeof(b), "DATA   %lu", (unsigned long)(s_sub[2][0] + s_sub[2][8])); put(d, x, y + lay::px(d, 22), C_DATA, b);
  snprintf(b, sizeof(b), "MGMT   %lu", (unsigned long)(s_sub[0][11] + s_sub[0][13])); put(d, x, y + lay::px(d, 33), C_MGMT, b);
  snprintf(b, sizeof(b), "ATK    %lu", (unsigned long)s_attackCount); put(d, x, y + lay::px(d, 44), C_ATTACK, b);
  if (s_orderCount > 0) {
    RdrDev& dv = s_dev[s_order[s_sel]];
    const char* nm = dv.hidden ? "<hidden>" : (dv.ssid[0] ? dv.ssid : "");
    if (nm[0]) snprintf(b, sizeof(b), "%.12s", nm);
    else snprintf(b, sizeof(b), "%02X%02X%02X", dv.mac[3], dv.mac[4], dv.mac[5]);
    put(d, x, y + lay::px(d, 58), C_SEL, b);
    snprintf(b, sizeof(b), "%ddBm c%d", (int)dv.rssi, dv.apChannel ? dv.apChannel : dv.channel); put(d, x, y + lay::px(d, 69), C_FG, b);
    snprintf(b, sizeof(b), "%s%s%s", encName(dv.enc), dv.eapol ? " EAP" : "", dv.attack ? " !!" : ""); put(d, x, y + lay::px(d, 80), C_FG, b);
  }
  footer(d, ";. aim  ,/ ch  v:view  ent:info  bk:exit");
}
static void drawTypes(Display& d) {
  int y = lay::px(d, 14); char b[40];
  snprintf(b, sizeof(b), "Total %lu   Dropped %lu", (unsigned long)s_totalFrames, (unsigned long)s_dropped); put(d, lay::px(d, 2), y, C_FG, b);
  y += lay::px(d, 12);
  struct { const char* n; uint32_t v; Color c; } rows[] = {
    {"Beacon", s_sub[0][8], C_BEACON}, {"ProbeReq", s_sub[0][4], C_PROBE}, {"ProbeRsp", s_sub[0][5], C_PROBE},
    {"Auth/Asc", s_sub[0][11] + s_sub[0][0] + s_sub[0][1], C_MGMT}, {"Data", s_sub[2][0] + s_sub[2][8], C_DATA},
    {"Deauth", s_sub[0][12], C_ATTACK}, {"Disassoc", s_sub[0][10], C_ATTACK} };
  uint32_t mx = 1; for (auto& r : rows) if (r.v > mx) mx = r.v;
  for (auto& r : rows) {
    snprintf(b, sizeof(b), "%-9s%6lu", r.n, (unsigned long)r.v); put(d, lay::px(d, 2), y, r.c, b);
    int bw = (int)((d.width() - lay::px(d, 120)) * r.v / mx); d.fillRect(lay::px(d, 118), y, bw, lay::px(d, 7), r.c);
    y += lay::px(d, 11);
  }
  footer(d, "v:view  bk:back");
}
static void drawList(Display& d) {
  int rows = 9, top = s_sel - rows / 2;
  if (top > s_orderCount - rows) top = s_orderCount - rows;
  if (top < 0) top = 0;
  d.setText(C_FG, C_BG, lay::body(d));
  const int rh = d.fontHeight() + lay::px(d, 4);   // body 8 + 4 = 12 pitch on Cardputer
  for (int i = 0; i < rows; i++) {
    int oi = top + i; if (oi >= s_orderCount) break;
    RdrDev& dv = s_dev[s_order[oi]];
    int y = lay::px(d, 13) + i * rh; bool selrow = (oi == s_sel);
    if (selrow) d.fillRect(0, y - lay::px(d, 1), d.width(), lay::px(d, 11), C_LISTSEL);
    Color col = dv.attack ? C_ATTACK : famColor(dv.lastType, dv.lastSub);
    d.setText(selrow ? C_SEL : col, selrow ? C_LISTSEL : C_BG, lay::body(d));
    const char* nm = dv.hidden ? "<hidden>" : (dv.ssid[0] ? dv.ssid : "");
    char tag[13], b[48];
    if (nm[0]) snprintf(tag, sizeof(tag), "%.12s", nm);
    else snprintf(tag, sizeof(tag), "%02X:%02X:%02X:%02X", dv.mac[2], dv.mac[3], dv.mac[4], dv.mac[5]);
    snprintf(b, sizeof(b), "%-13s%4d c%-2d %-4s%s%s", tag, (int)dv.rssi, dv.apChannel ? dv.apChannel : dv.channel,
             encName(dv.enc), dv.eapol ? "E" : "", dv.attack ? "!" : "");
    d.text(lay::px(d, 2), y, b);
  }
  footer(d, ";. sel  ent:detail  v:view  bk:back");
}
static void drawChans(Display& d) {
  char b[40];
  snprintf(b, sizeof(b), "Channels  minRSSI %d  %s", s_minRssi, s_paused ? "PAUSED" : ""); put(d, lay::px(d, 2), lay::px(d, 13), C_FG, b);
  uint32_t mx = 1; for (int c = 1; c <= 13; c++) if (s_chanFrames[c] > mx) mx = s_chanFrames[c];
  int x0 = lay::px(d, 6), bw = lay::px(d, 16), base = d.height() - lay::px(d, 14);
  for (int c = 1; c <= 13; c++) {
    int x = x0 + (c - 1) * (bw + lay::px(d, 1));
    int h = (int)((base - lay::px(d, 28)) * s_chanFrames[c] / mx);
    d.fillRect(x, base - h, bw, h, s_chanAtk[c] ? C_ATTACK : C_RING);
    char n[4]; snprintf(n, sizeof(n), "%d", c);
    put(d, x, base + lay::px(d, 1), c == s_channel ? C_SEL : C_DIM, n);
  }
  footer(d, ";. rssi  ent:pause  c:ctrl  v:view");
}
static void drawDetail(Display& d) {
  int idx = -1;
  if (s_haveDetail) for (int i = 0; i < s_devCount; i++) if (!memcmp(s_dev[i].mac, s_detailMac, 6)) { idx = i; break; }
  if (idx < 0) { put(d, lay::px(d, 4), lay::px(d, 50), C_DIM, "device lost"); footer(d, "bk back"); return; }
  RdrDev& dv = s_dev[idx]; int y = lay::px(d, 14); char b[48];
  put(d, lay::px(d, 2), y, C_SEL, dv.hidden ? "<hidden>" : (dv.ssid[0] ? dv.ssid : "(no SSID)")); y += lay::px(d, 12);
  snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", dv.mac[0],dv.mac[1],dv.mac[2],dv.mac[3],dv.mac[4],dv.mac[5]); put(d, lay::px(d, 2), y, C_FG, b); y += lay::px(d, 11);
  snprintf(b, sizeof(b), "RSSI %ddBm  ch %d (rx%d)", (int)dv.rssi, dv.apChannel ? dv.apChannel : dv.channel, dv.channel); put(d, lay::px(d, 2), y, C_FG, b); y += lay::px(d, 11);
  snprintf(b, sizeof(b), "Enc %s   Frames %lu", encName(dv.enc), (unsigned long)dv.frames); put(d, lay::px(d, 2), y, C_FG, b); y += lay::px(d, 11);
  snprintf(b, sizeof(b), "mgmt %u ctrl %u data %u atk %u", dv.fam[0], dv.fam[1], dv.fam[2], dv.fam[3]); put(d, lay::px(d, 2), y, C_FG, b); y += lay::px(d, 11);
  if (dv.eapol) {
    snprintf(b, sizeof(b), "EAPOL M1%c M2%c M3%c M4%c", dv.eapolMsgs&1?'+':'-', dv.eapolMsgs&2?'+':'-', dv.eapolMsgs&4?'+':'-', dv.eapolMsgs&8?'+':'-');
    put(d, lay::px(d, 2), y, C_DATA, b); y += lay::px(d, 11);
  }
  if (dv.attack && dv.hasTarget) {
    snprintf(b, sizeof(b), "ATK -> %02X:%02X:%02X:%02X:%02X:%02X", dv.target[0],dv.target[1],dv.target[2],dv.target[3],dv.target[4],dv.target[5]);
    put(d, lay::px(d, 2), y, C_ATTACK, b);
  }
  footer(d, ";. next  ent lock  bk back");
}
static void drawSplash(Display& d) {
  if (d.width() < 240) {   // AWOK Mini: center so the title/subtitle fit the narrow screen
    lay::centered(d, "WiFi RADAR", lay::px(d, 48), C_FG, C_BG, lay::big(d));
    lay::centered(d, "passive 802.11 + BLE scouter", lay::px(d, 76), C_DIM, C_BG, lay::body(d));
    return;
  }
  d.setText(C_FG, C_BG, 2.0f * lay::scale(d)); d.text(lay::px(d, 44), lay::px(d, 48), "WiFi RADAR");
  put(d, lay::px(d, 40), lay::px(d, 76), C_DIM, "passive 802.11 + BLE scouter");
}
static void render(Display& d) {
  d.clear(C_BG);
  if (s_view != RDRV_SPLASH) header(d);
  switch (s_view) {
    case RDRV_SPLASH: drawSplash(d); break;
    case RDRV_SCOPE:  drawScope(d);  break;
    case RDRV_TYPES:  drawTypes(d);  break;
    case RDRV_LIST:   drawList(d);   break;
    case RDRV_CHANS:  drawChans(d);  break;
    case RDRV_DETAIL: drawDetail(d); break;
  }
  d.flush();
}
static void openDetail() {
  if (s_orderCount > 0) { memcpy(s_detailMac, s_dev[s_order[s_sel]].mac, 6); s_haveDetail = true; s_prevView = s_view; s_view = RDRV_DETAIL; }
}
static void cycleView() {
  switch (s_view) {
    case RDRV_SCOPE: s_view = RDRV_TYPES; break;
    case RDRV_TYPES: s_view = RDRV_LIST;  break;
    case RDRV_LIST:  s_view = RDRV_CHANS; break;
    case RDRV_CHANS: s_view = RDRV_SCOPE; break;
    default:         s_view = RDRV_SCOPE; break;
  }
}
static void resetCounters() {
  s_devCount = 0; s_totalFrames = 0; s_attackCount = 0;
  memset(s_sub, 0, sizeof(s_sub)); memset(s_chanFrames, 0, sizeof(s_chanFrames)); memset(s_chanAtk, 0, sizeof(s_chanAtk));
}

}  // namespace rdr

class WifiRadarModule : public Module {
 public:
  const char* name() const override { return "WiFi Radar"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 20; }   // 32*RdrDev + queues

  bool enter(Context& ctx) override {
    using namespace rdr;
    // Allocate the off-screen double-buffer FIRST, on the CLEAN menu heap: the 8bpp canvas
    // needs ~32K contiguous, and once the WiFi promiscuous stack is up it shatters the largest
    // free block to ~22K, so a beginBuffer AFTER WiFi fell back to direct mode and flickered.
    // beginBuffer(16) tries 16bpp (64K, won't fit) then 8bpp (32K), which DOES fit here
    // (largest free block ~37K at the menu). Flicker-free animated scope.
    ctx.display.beginBuffer(16);
    radio().acquire(Radio::WIFI);
    s_dev = (RdrDev*)calloc(RDR_MAX_DEV, sizeof(RdrDev));
    if (!s_dev) { ctx.display.endBuffer(); radio().release(); waitAndReturn(ctx, "WiFi Radar: out of memory"); return false; }  // V1 L896 (+release WiFi on OOM, like hs_deauth/karma)
    if (!s_queue) s_queue = xQueueCreate(RDR_QDEPTH, sizeof(RdrFrame));
    s_devCount = 0; s_orderCount = 0; s_sel = 0;
    s_totalFrames = s_attackCount = 0; s_dropped = s_pcapDropped = 0;
    memset(s_sub, 0, sizeof(s_sub)); memset(s_chanFrames, 0, sizeof(s_chanFrames)); memset(s_chanAtk, 0, sizeof(s_chanAtk));
    s_channel = 1; s_chanLock = false; s_paused = false; s_minRssi = -99;
    s_haveAnchor = s_haveDetail = false; s_pcapStream = false; s_beepPending = false;
    s_view = RDRV_SPLASH; s_splashUntil = millis() + 1500; s_fpsT0 = millis();
    WiFi.mode(WIFI_STA); WiFi.disconnect(); delay(60);
    bands::ensureDualBand();   // C5 Mini: HOP[] above includes 5GHz -> put the radio in dual-band mode
    setFilter();
    esp_wifi_set_promiscuous_rx_cb(sniffer_cb);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(s_channel, WIFI_SECOND_CHAN_NONE);
    lastDraw_ = 0;
    return true;   // double-buffer was set up at the top (before WiFi), see above
  }

  Tick loop(Context& ctx) override {
    using namespace rdr;
    // splash: any key/nav or timeout -> scope
    if (s_view == RDRV_SPLASH) {
      if (millis() > s_splashUntil || ctx.nav != Nav::NONE || ctx.key) s_view = RDRV_SCOPE;
    } else {
      if (!handleInput(ctx)) return Tick::DONE;
    }
    if (!s_paused) { hop(); drainQueue(); rebuildOrder(); selRecover(); }
    pcapDrain();
    if (s_beepPending) { s_beepPending = false; boardBeep(2000, 60); }  // V1 L924: M5.Speaker.tone(2000,60)
    uint32_t now = millis();
    // Dirty-gate the static views: a 32K canvas can't be allocated while WiFi promiscuous
    // is up on this PSRAM-less heap (it would starve the radio), so this runs in direct
    // mode where a full clear+redraw every 90ms flickers. SCOPE/SPLASH animate and must
    // refresh on the timer; the table views (TYPES/LIST/CHANS/DETAIL) only redraw when
    // their data/selection changes or on input - the trade-off that keeps WiFi working.
    bool animated = (s_view == RDRV_SCOPE || s_view == RDRV_SPLASH);
    uint32_t sig = ((uint32_t)s_view << 28) ^ (uint32_t)s_devCount
                 ^ ((uint32_t)s_orderCount << 8) ^ ((uint32_t)s_sel << 16);
    // The table views (TYPES/LIST/CHANS/DETAIL) display counters - frame totals, per-
    // channel bars, EAPOL flags - that keep changing WITHOUT changing sig, so gating
    // only on sig froze them once device discovery settled (user: "les views autre que
    // la vue radar arretent d'etre dynamiques apres un petit temps"). Give the non-
    // animated views a slow periodic refresh too; the canvas pre-allocated in enter()
    // keeps the full redraw flicker-free.
    bool periodic = !animated && (now - lastDraw_ >= 250);
    if (now - lastDraw_ >= 90 &&
        (animated || periodic || sig != lastSig_ || ctx.key || ctx.nav != Nav::NONE)) {
      lastDraw_ = now; lastSig_ = sig; render(ctx.display);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    using namespace rdr;
    ctx.display.endBuffer();   // release the off-screen canvas
    s_pcapStream = false;
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);
    if (s_queue) { vQueueDelete(s_queue); s_queue = nullptr; }
    if (s_pcapQ) { vQueueDelete(s_pcapQ); s_pcapQ = nullptr; }
    if (s_dev) { free(s_dev); s_dev = nullptr; }
    radio().release();
    waitAndReturn(ctx, "WiFi Radar stopped");   // V1 L945: message held before menu redraw
  }

 private:
  // V1 kp() letter commands now come through ctx.key; arrows/enter/back via Nav.
  bool handleInput(Context& ctx) {
    using namespace rdr;
    Nav n = ctx.nav; char k = ctx.key;
    // V1 used KEY_BACKSPACE for detail->prev / view->scope / scope->exit. On the
    // Cardputer the del/backspace key reaches modules as the char '\b' (ESC '`'
    // produces Nav::BACK); treat it as BACK so the 'bk:' footer hints stay true.
    if (k == '\b') n = Nav::BACK;
    if (n == Nav::BACK) {
      if (s_view == RDRV_DETAIL) { s_view = s_prevView; return true; }
      if (s_view != RDRV_SCOPE) { s_view = RDRV_SCOPE; return true; }
      return false;   // exit from scope
    }
    if (k == 'p') pcapToggle();
    if (k == 'a') s_alertOn = !s_alertOn;
    switch (s_view) {
      case RDRV_SCOPE:
        if (n == Nav::UP) cycleSel(-1);
        if (n == Nav::DOWN) cycleSel(+1);
        if (n == Nav::LEFT  || k == ',') chanStep(-1);   // ',' '/' (PICKSET) so StickS3 (no LEFT/RIGHT) can step channel
        if (n == Nav::RIGHT || k == '/') chanStep(+1);
        if (k == 'h') s_chanLock = false;
        if (k == 'r') resetCounters();
        if (n == Nav::SELECT) openDetail();
        if (k == 'v') cycleView();
        break;
      case RDRV_TYPES:
        if (n == Nav::SELECT || k == 'v') cycleView();
        break;
      case RDRV_LIST:
        if (n == Nav::UP) cycleSel(-1);
        if (n == Nav::DOWN) cycleSel(+1);
        if (n == Nav::SELECT) openDetail();
        if (k == 'v' || n == Nav::RIGHT) cycleView();
        break;
      case RDRV_CHANS:
        if (n == Nav::UP) { s_minRssi += 5; if (s_minRssi > -40) s_minRssi = -40; }
        if (n == Nav::DOWN) { s_minRssi -= 5; if (s_minRssi < -99) s_minRssi = -99; }
        if (k == 'c') { s_ctrlCapture = !s_ctrlCapture; setFilter(); }
        if (k == 'x') { s_dropEncData = !s_dropEncData; }
        if (n == Nav::SELECT) s_paused = !s_paused;
        if (k == 'v') cycleView();
        break;
      case RDRV_DETAIL:
        if (n == Nav::UP) { cycleSel(-1); if (s_orderCount > 0) memcpy(s_detailMac, s_dev[s_order[s_sel]].mac, 6); }
        if (n == Nav::DOWN) { cycleSel(+1); if (s_orderCount > 0) memcpy(s_detailMac, s_dev[s_order[s_sel]].mac, 6); }
        if (n == Nav::SELECT) lockToDev();
        break;
      default: break;
    }
    return true;
  }

  // V1 waitAndReturnToMenu(): clear, size 1.5, menuTextUnFocusedColor, message
  // word-wrapped + centred (charWidth 10), then held a fixed 1500ms before the
  // menu is redrawn by the Kernel. Single-line messages here, so no wrap needed.
  void waitAndReturn(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (d.width() - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10
    if (startX < 0) startX = 0;
    int startY = (d.height() - lay::px(d, 12)) / 2;         // V1: single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                            // V1: 1.5s hold then drawMenu()
  }

  uint32_t lastDraw_ = 0;
  uint32_t lastSig_ = 0xFFFFFFFFu;   // dirty-gate for the static table views
};

}  // namespace evil
