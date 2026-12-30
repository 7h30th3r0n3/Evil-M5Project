#pragma once
// Wardriving - faithful port of V1 wardrivingMode(). Promiscuous MGMT sniff +
// GPS + OOM-safe dedup (fixed sorted arrays + 8KB Bloom, exactly as V1, no
// std::vector -> no bad_alloc at ~512 AP) + unlimited Wigle CSV log + inline
// geofence check. Multi-page UI mirrors V1 exactly:
//   P1 radar/stats, P2 AP list (sort+open-filter), P3 channel bars, P4 GPS
//   detail, P5 session summary, P6 inline map (GPS track + AP dots + cursor,
//   =/- zoom). SD satellite TILES on P6 need an M5GFX drawJpg primitive the
//   abstract Display facade does not expose yet (see shared_needs): the inline
//   overlay/track/zoom is faithful, the tile bitmap is the only missing layer.
// On exit, V1 confirmPopup("List Open Networks?") -> createKarmaList (builds
// /evil/KarmaList.txt from the session's open networks). Ported below.
// All buffers are heap-allocated in enter() and freed in exit(): 0 boot RAM.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_task_wdt.h>
#include <algorithm>
#include <math.h>
#include <set>
#include <string>
#include "../../core/module.h"
#include "../../core/kernel.h"   // kernelRequestModule (V1 geofence zone action)
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/wifi_raw.h"
#include "../../core/layout.h"
#include "../../core/wifi_bands.h"   // dual-band hop plan (5GHz on EVIL_DUALBAND / C5 Mini)
#include "gps_core.h"

namespace evil {
namespace wd {

#define WD_CAPQ 24
#define WD_MAX 200
#define WD_EXACT_MAX 256
#define WD_BLOOM_BITS 65536u
#define WD_BLOOM_K 6
#define WD_HEAP_FLOOR 12000
struct WdCap { uint8_t bssid[6]; char ssid[33]; uint8_t ch; int8_t rssi; uint8_t auth; };
struct WdAp  { uint8_t bssid[6]; char ssid[34]; uint8_t ch; int8_t rssi; uint8_t auth; uint32_t first, last; float lat, lon; };
// Weighted 1/6/11 sweep of the 2.4 GHz band (unchanged on every non-dual-band board). On a native
// dual-band SoC (ESP32-C5, EVIL_DUALBAND) the full 5 GHz plan is appended AFTER the 2.4 weighted
// pass, so 2.4 stays heavily sampled (where most APs live) and 5 GHz is swept once per full cycle.
// esp_wifi_set_channel() accepts these 5 GHz channels once bands::ensureDualBand() has run (enter()).
#if defined(EVIL_DUALBAND)
static const uint8_t WD_CHSEQ[] = { 1,6,11, 2, 1,6,11, 3, 1,6,11, 4, 1,6,11, 5, 1,6,11, 7,
                                    1,6,11, 8, 1,6,11, 9, 1,6,11, 10, 1,6,11, 12, 1,6,11, 13,
                                    36,40,44,48,52,56,60,64,
                                    100,104,108,112,116,120,124,128,132,136,140,144,
                                    149,153,157,161,165 };
#else
static const uint8_t WD_CHSEQ[] = { 1,6,11, 2, 1,6,11, 3, 1,6,11, 4, 1,6,11, 5, 1,6,11, 7,
                                    1,6,11, 8, 1,6,11, 9, 1,6,11, 10, 1,6,11, 12, 1,6,11, 13 };
#endif
#define WD_CHSEQ_N ((int)(sizeof(WD_CHSEQ)/sizeof(WD_CHSEQ[0])))
static const char* WD_AUTH_SHORT[7] = { "OPN","WEP","WPA","WP2","EAP","WP3","OWE" };
static const char* WD_SORT_NAME[4]  = { "recent", "RSSI", "canal", "SSID" };
// V1 AUTHCOL[7] = { GRY,RED,ORG,GRN,CYN,MAG,WHITE } (0=open..6=OWE).
static inline uint16_t wdAuthCol(int a) {
  switch (a) { case 1: return color::Red; case 2: return color::Orange; case 3: return color::Green;
               case 4: return color::Cyan; case 5: return color::Magenta; case 6: return color::White;
               default: return color::DarkGray; }
}
// V1 mapview::deg2tilef (Web-Mercator tile coords); local copy keeps this module
// facade-pure (no M5GFX include) for the inline P6 track/AP overlay projection.
static inline void wdDeg2TileF(double lat, double lon, int z, double& xf, double& yf) {
  double n = (double)(1 << z);
  xf = (lon + 180.0) / 360.0 * n;
  yf = (1.0 - asinh(tan(lat * M_PI / 180.0)) / M_PI) / 2.0 * n;
}
static inline void wdTile2Deg(double xf, double yf, int z, double& lat, double& lon) {
  double n = (double)(1 << z);
  lon = xf / n * 360.0 - 180.0;
  lat = atan(sinh(M_PI * (1.0 - 2.0 * yf / n))) * 180.0 / M_PI;
}
// Centre lat/lon of the offline tile set under /evil/maps/<z>/ (so the map shows a loaded region
// even without a GPS fix). Picks the middle x column and its middle y tile. false = no tiles.
static inline bool wdMapCenter(int z, double& outLat, double& outLon) {
  char base[24]; snprintf(base, sizeof base, "/evil/maps/%d", z);
  if (!evilFS().exists(base)) return false;
  auto leaf = [](const char* nm) -> int { const char* s = strrchr(nm, '/'); return atoi(s ? s + 1 : nm); };
  int xmin = INT32_MAX, xmax = -1;
  File d = evilFS().open(base); if (!d) return false;
  for (File f = d.openNextFile(); f; f = d.openNextFile()) { if (f.isDirectory()) { int x = leaf(f.name()); if (x > 0) { if (x < xmin) xmin = x; if (x > xmax) xmax = x; } } f.close(); }
  d.close();
  if (xmax < 0) return false;
  int xmid = (xmin + xmax) / 2;
  char xp[40]; snprintf(xp, sizeof xp, "%s/%d", base, xmid);
  int ymin = INT32_MAX, ymax = -1;
  File dy = evilFS().open(xp);
  if (dy) { for (File f = dy.openNextFile(); f; f = dy.openNextFile()) { String b = f.name(); int s = b.lastIndexOf('/'); if (s >= 0) b = b.substring(s + 1); b.replace(".jpg", ""); int y = b.toInt(); if (y > 0) { if (y < ymin) ymin = y; if (y > ymax) ymax = y; } f.close(); } dy.close(); }
  double n2 = (double)(1 << z);
  double ymid = (ymax >= 0) ? ((ymin + ymax) / 2.0 + 0.5) : (n2 / 2.0);
  wdTile2Deg(xmid + 0.5, ymid, z, outLat, outLon);
  return true;
}

static volatile WdCap* wdQ = nullptr;
static volatile uint8_t wdHead = 0, wdTail = 0;
static volatile uint32_t wdSeen = 0, wdDrop = 0;

static uint8_t wdParseAuth(const uint8_t* f, int len, uint8_t* chOut, char* ssid, int ssidsz) {
  uint16_t cap = (len > 35) ? (f[34] | (f[35] << 8)) : 0;
  bool priv = cap & 0x0010, rsn = false, wpa = false, dsSeen = false; int akm = 2;
  if (ssidsz) ssid[0] = 0;
  int pp = 36;
  while (pp + 2 <= len) {
    uint8_t tag = f[pp], l = f[pp + 1]; if (pp + 2 + (int)l > len) break;
    const uint8_t* d = f + pp + 2;
    if (tag == 0 && ssidsz) { int c = (l < ssidsz - 1) ? l : ssidsz - 1; for (int k = 0; k < c; k++) ssid[k] = (d[k] >= 32 && d[k] < 127) ? d[k] : '.'; ssid[c] = 0; }
    else if (tag == 3 && l >= 1 && chOut && d[0] >= 1 && d[0] <= 14) { *chOut = d[0]; dsSeen = true; }
    else if (tag == 61 && l >= 1 && chOut && !dsSeen && d[0] >= 1 && d[0] <= 14) *chOut = d[0];
    else if (tag == 48 && l >= 8) { rsn = true; int o = 2 + 4; if (o + 2 <= l) { int pc = d[o] | (d[o + 1] << 8); o += 2 + 4 * pc; } if (o + 2 <= l) { int ac = d[o] | (d[o + 1] << 8); o += 2; if (ac >= 1 && o + 4 <= l) akm = d[o + 3]; } }
    else if (tag == 221 && l >= 4 && d[0] == 0x00 && d[1] == 0x50 && d[2] == 0xF2 && d[3] == 0x01) wpa = true;
    pp += 2 + l;
  }
  if (rsn) { if (akm == 8 || akm == 9) return 5; if (akm == 18) return 6; if (akm == 1 || akm == 3 || akm == 11 || akm == 13) return 4; return 3; }
  if (wpa) return 2;
  if (priv) return 1;
  return 0;
}
static void wdSnifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  wdSeen++;
  if (type != WIFI_PKT_MGMT || !wdQ) return;
  const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
  const uint8_t* f = pkt->payload; int len = pkt->rx_ctrl.sig_len;
  if (len < 36) return;
  uint8_t sub = (f[0] & 0xF0) >> 4;
  if (sub != 0x08 && sub != 0x05) return;
  uint8_t next = (wdHead + 1) % WD_CAPQ;
  if (next == wdTail) { wdDrop++; return; }
  volatile WdCap& c = wdQ[wdHead];
  memcpy((void*)c.bssid, f + 16, 6);
  c.ch = pkt->rx_ctrl.channel; c.rssi = pkt->rx_ctrl.rssi;
  c.auth = wdParseAuth(f, len, (uint8_t*)&c.ch, (char*)c.ssid, sizeof c.ssid);
  wdHead = next;
}
static void wdTxProbe() {
  uint8_t fr[160]; int n = 0;
  fr[n++] = 0x40; fr[n++] = 0x00; fr[n++] = 0x00; fr[n++] = 0x00;
  for (int i = 0; i < 6; i++) fr[n++] = 0xff;
  fr[n++] = 0x24; fr[n++] = 0x06; fr[n++] = 0x12;
  fr[n++] = (uint8_t)random(256); fr[n++] = (uint8_t)random(256); fr[n++] = (uint8_t)random(256);
  for (int i = 0; i < 6; i++) fr[n++] = 0xff;
  fr[n++] = 0x00; fr[n++] = 0x00;
  fr[n++] = 0x00; fr[n++] = 0x00;
  static const uint8_t rates[] = {0x01,0x08,0x02,0x04,0x0b,0x16,0x0c,0x12,0x18,0x24};
  memcpy(fr + n, rates, sizeof rates); n += sizeof rates;
  esp_wifi_80211_tx(WIFI_IF_STA, fr, n, false);
}
static inline bool wdBloomSeenThenAdd(uint8_t* bl, uint64_t id) {
  uint32_t a = 2166136261u; for (int i = 0; i < 6; i++) { a ^= (uint8_t)(id >> (8 * (5 - i))); a *= 16777619u; }
  uint32_t b = (uint32_t)(id ^ (id >> 32)); b ^= b << 13; b ^= b >> 17; b ^= b << 5; b |= 1u;
  bool seen = true;
  for (int i = 0; i < WD_BLOOM_K; i++) { uint32_t p = (a + (uint32_t)i * b) % WD_BLOOM_BITS; uint32_t idx = p >> 3; uint8_t m = (uint8_t)(1u << (p & 7));
    if (!(bl[idx] & m)) { seen = false; bl[idx] |= m; } }
  return seen;
}

// V1 'wdstat' live counters: global mirrors so the kernel's serial 'wdstat' can
// read them even though the module's members vanish on exit. Updated each ~1s tick.
inline volatile bool     g_wdRunning = false;
inline volatile uint32_t g_wdUniq = 0, g_wdTotal = 0, g_wdApDrop = 0;
inline volatile int      g_wdN = 0, g_wdDn = 0;

}  // namespace wd

class WardrivingModule : public Module {
 public:
  const char* name() const override { return "Wardriving"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 40; }

  bool enter(Context& ctx) override {
    using namespace wd;
    storage().mkdirs("/evil/wardriving");
    // next session index
    maxIndex_ = 0; fs::File root = storage().open("/evil/wardriving", "r", false);
    if (root) { fs::File e; while ((e = root.openNextFile())) { String nm = e.name(); int s = nm.indexOf('-') + 1, en = nm.indexOf('.'); if (s > 0 && en > s) { int fi = nm.substring(s, en).toInt(); if (fi > maxIndex_) maxIndex_ = fi; } e.close(); } root.close(); }
    path_ = "/evil/wardriving/wardriving-0" + String(maxIndex_ + 1) + ".csv";
    out_ = storage().open(path_.c_str(), "w", true);
    if (out_) { out_.println(gpsx::wiglePreHeader()); out_.println(gpsx::wigleHeader()); }

    geo_ = gpsx::geoLoad();
    aps_   = (WdAp*)malloc(sizeof(WdAp) * WD_MAX);
    wdQ    = (volatile WdCap*)malloc(sizeof(WdCap) * WD_CAPQ);
    dkey_  = (uint64_t*)malloc(sizeof(uint64_t) * WD_EXACT_MAX);
    dval_  = (uint16_t*)malloc(sizeof(uint16_t) * WD_EXACT_MAX);
    bloom_ = (uint8_t*)calloc(WD_BLOOM_BITS / 8, 1);
    ord_   = (uint16_t*)malloc(sizeof(uint16_t) * WD_MAX);
    trkLat_ = (float*)malloc(sizeof(float) * WD_TRK_MAX);
    trkLon_ = (float*)malloc(sizeof(float) * WD_TRK_MAX);
    if (!aps_ || !wdQ || !dkey_ || !dval_ || !bloom_ || !ord_ || !trkLat_ || !trkLon_) {
      // enter() returning false means the kernel SKIPS exit(), so release the SD descriptor + geo
      // buffer opened above here, or each failed open-under-pressure leaks one scarce FS handle.
      freeAll();
      if (out_) { out_.close(); }
      gpsx::geoFree(geo_);
      return false;
    }
    dn_ = wdN_ = 0; uniq_ = total_ = apDrop_ = 0;
    wd::g_wdRunning = true; wd::g_wdUniq = wd::g_wdTotal = wd::g_wdApDrop = 0; wd::g_wdN = wd::g_wdDn = 0;   // V1 wdstat live mirror
    memset(chanCount_, 0, sizeof chanCount_); memset(authCount_, 0, sizeof authCount_);
    wdHead = wdTail = 0; wdSeen = wd::wdDrop = 0;
    // V1 live-rate + track + session state
    t0_ = lastRate_ = flushT_ = millis(); ratePrev_ = perMin_ = 0;
    trkN_ = 0; trkDist_ = 0; ltSet_ = haveLast_ = false; ltLat_ = ltLon_ = lastLat_ = lastLon_ = 0;
    strncpy(lastSsid_, "?", sizeof lastSsid_); lastRssi_ = 0; lastAuth_ = 0; lastCh_ = 0;
    sortMode_ = 0; openOnly_ = false; sortDirty_ = true; lastSort_ = 0; ordN_ = 0; mapZ_ = 16;
    quitAsk_ = false; askDrawn_ = false;

    gps_.begin();
    // Dual-radio (opt-in cfg "c5_uart_ward", default off): read a wired C5's 5GHz AP stream on UART2
    // (GPS owns UART1) and merge it into THIS session's CSV/stats. Flag off -> c5ser_ never opens and
    // nothing below the sniffer path changes. Pins from c5_rx/c5_tx cfg or board pins.
    c5on_ = false;
    if (storage().cfgInt("c5_uart_ward", 0)) {
      int rx = storage().cfgInt("c5_rx", board().pins.c5_rx);
      int tx = storage().cfgInt("c5_tx", board().pins.c5_tx);
      if (rx >= 0) { c5ser_.setRxBufferSize(4096); c5ser_.begin(115200, SERIAL_8N1, rx, (tx >= 0 ? tx : -1)); c5pos_ = 0; c5on_ = true;
        // Kick the wired C5 into dual-band wardriving so it streams WARD AP lines regardless of its
        // prior state (the ESP32C5 Serial module may have left it STOPPED). All idempotent on the slave.
        delay(60); c5ser_.print("WARD ON\n"); delay(20); c5ser_.print("BAND ALL\n"); delay(20); c5ser_.print("START\n"); }
    }
    // NO double-buffer here: a 32K canvas grabbed before WiFi takes the contiguous block
    // the promiscuous sniffer needs on this PSRAM-less heap -> the sniffer captured nothing
    // (user-reported). Render goes direct (flickers, the accepted WiFi-screen trade-off) so
    // the radio keeps its heap and Wardriving reliably sniffs.
    radio().acquire(Radio::WIFI);
    WiFi.mode(WIFI_STA); WiFi.disconnect();
#if defined(EVIL_DUALBAND)
    // Native dual-band (C5 Mini): put the radio in AUTO band mode so esp_wifi_set_channel() accepts
    // the 5 GHz channels in WD_CHSEQ. Do NOT pin country to ch1-13 MANUAL here (that policy gates out
    // the entire 5 GHz band -> the 5 GHz half of the hop would capture nothing).
    bands::ensureDualBand();
#else
    // V1: pin country FR ch1-13 MANUAL so the hop sequence can dwell on 12/13
    // (otherwise regulatory gating on the default policy drops those channels and
    // their APs never show). The WiFi stack is already inited by the arbiter.
    { wifi_country_t ctry; memset(&ctry, 0, sizeof ctry); ctry.cc[0]='F'; ctry.cc[1]='R'; ctry.cc[2]=0;
      ctry.schan=1; ctry.nchan=13; ctry.policy=WIFI_COUNTRY_POLICY_MANUAL; esp_wifi_set_country(&ctry); }
#endif
    wifi_promiscuous_filter_t filt; filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
    esp_wifi_set_promiscuous_filter(&filt);
    esp_wifi_set_promiscuous_rx_cb(wd::wdSnifferCb);
    esp_wifi_set_promiscuous(true);
    ch_ = 1; chi_ = 0; chT_ = millis(); page_ = 0; apScroll_ = 0; active_ = false;
    dirty_ = true; lastDraw_ = 0;
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace wd;
    evilWdtFeed();
    gps_.feed();
    uint32_t now = millis();
    bool fix = gps_.fix();
    double lat = fix ? gps_.lat() : 0, lon = fix ? gps_.lon() : 0, alt = fix ? gps_.alt() : 0;
    float acc = fix && gps_.hdop() > 0 ? gps_.hdop() * 5.0f : 0;

    // V1 GPS track accumulation: cumulative distance (>=3m, <1000m) + a track
    // point every ~8m (cap WD_TRK_MAX), consumed by P4/P5/P6.
    if (fix) {
      if (haveLast_) { double dd = gpsx::geoDistM((float)lastLat_, (float)lastLon_, (float)lat, (float)lon); if (dd >= 3.0 && dd < 1000) trkDist_ += dd; }
      lastLat_ = lat; lastLon_ = lon; haveLast_ = true;
      if (!ltSet_ || gpsx::geoDistM((float)ltLat_, (float)ltLon_, (float)lat, (float)lon) >= 8.0) {
        if (trkN_ >= WD_TRK_MAX) { memmove(trkLat_, trkLat_ + 1, (WD_TRK_MAX - 1) * sizeof(float)); memmove(trkLon_, trkLon_ + 1, (WD_TRK_MAX - 1) * sizeof(float)); trkN_--; }
        trkLat_[trkN_] = (float)lat; trkLon_[trkN_] = (float)lon; trkN_++; ltLat_ = lat; ltLon_ = lon; ltSet_ = true;
      }
    }

    // channel hop (weighted 1/6/11 sequence)
    uint32_t dwell = newApThisDwell_ ? 260 : 140;
    if (now - chT_ > dwell) { chi_ = (chi_ + 1) % WD_CHSEQ_N; ch_ = WD_CHSEQ[chi_]; esp_wifi_set_channel(ch_, WIFI_SECOND_CHAN_NONE); chT_ = now; newApThisDwell_ = 0; if (active_) wd::wdTxProbe(); }

    // drain capture queue (dedup + CSV + geofence)
    int drained = 0;
    while (wdTail != wdHead && drained < 48) {
      WdCap c; memcpy(&c, (const void*)&wdQ[wdTail], sizeof(WdCap));
      wdTail = (wdTail + 1) % WD_CAPQ; drained++; total_++;
      strncpy(lastSsid_, c.ssid[0] ? c.ssid : "(hidden)", sizeof lastSsid_); lastSsid_[sizeof lastSsid_ - 1] = 0;
      lastRssi_ = c.rssi; lastAuth_ = c.auth < 7 ? c.auth : 0; lastCh_ = c.ch;
      uint64_t id = 0; for (int i = 0; i < 6; i++) id = (id << 8) | c.bssid[i];
      size_t lo = (size_t)(std::lower_bound(dkey_, dkey_ + dn_, id) - dkey_);
      if (lo < (size_t)dn_ && dkey_[lo] == id) {
        uint16_t slot = dval_[lo];
        if (slot != 0xFFFF) { WdAp& a = aps_[slot]; if (c.rssi > a.rssi) { a.rssi = c.rssi; if (fix) { a.lat = lat; a.lon = lon; } } a.last = now; }
        continue;
      }
      if (wd::wdBloomSeenThenAdd(bloom_, id)) continue;
      uniq_++; newApThisDwell_++;
      if (c.ch >= 1 && c.ch <= 14) chanCount_[c.ch]++; if (c.auth < 7) authCount_[c.auth]++;
      if (wdN_ < WD_MAX && dn_ < WD_EXACT_MAX) {
        WdAp& a = aps_[wdN_]; memcpy(a.bssid, c.bssid, 6); strncpy(a.ssid, c.ssid, sizeof a.ssid - 1); a.ssid[sizeof a.ssid - 1] = 0;
        a.ch = c.ch; a.rssi = c.rssi; a.auth = c.auth < 7 ? c.auth : 0; a.first = a.last = now; a.lat = fix ? lat : 0; a.lon = fix ? lon : 0;
        memmove(&dkey_[lo + 1], &dkey_[lo], (dn_ - lo) * sizeof(uint64_t));
        memmove(&dval_[lo + 1], &dval_[lo], (dn_ - lo) * sizeof(uint16_t));
        dkey_[lo] = id; dval_[lo] = (uint16_t)wdN_; dn_++; wdN_++;
      }
      if (fix && out_) {
        if (ESP.getFreeHeap() > WD_HEAP_FLOOR) {
          char mac[18]; snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", c.bssid[0],c.bssid[1],c.bssid[2],c.bssid[3],c.bssid[4],c.bssid[5]);
          out_.println(String(mac) + "," + String(c.ssid) + "," + gpsx::wdAuthWigle(c.auth) + "," + gps_.timeStr() + "," + String(c.ch) + "," + String(c.rssi) + "," + String(lat, 6) + "," + String(lon, 6) + "," + String(alt, 1) + "," + String(acc, 1) + ",WIFI");
          if (geo_.count > 0) { char zn[24], za[28]; int ev = gpsx::geoCheck(geo_, (float)lat, (float)lon, zn, sizeof zn, za, sizeof za);
            if (ev != 0) gpsx::geoLogEvent(zn, ev, (float)lat, (float)lon, gps_.timeStr().c_str());
            // V1 wardrivingMode: on zone ENTER with an action set, runByName(za). V2 cannot
            // resume this module after, so it requests the action and exits to it (checked below).
            if (ev > 0 && za[0]) { strncpy(pendingAction_, za, sizeof pendingAction_ - 1); pendingAction_[sizeof pendingAction_ - 1] = 0; } }
        } else apDrop_++;
      }
      dirty_ = true;
    }
    if (c5on_) drainC5(fix, lat, lon, alt, acc, now);   // dual-radio: merge the wired C5's 5GHz APs (opt-in)
    if (out_ && now - flushT_ > 3000) { out_.flush(); flushT_ = now; }
    if (now - lastRate_ >= 1000) { perMin_ = (uniq_ - ratePrev_) * 60; ratePrev_ = uniq_; lastRate_ = now;   // V1 +N/min
      wd::g_wdUniq = uniq_; wd::g_wdTotal = total_; wd::g_wdApDrop = apDrop_; wd::g_wdN = wdN_; wd::g_wdDn = dn_; }   // V1 wdstat mirror

    // V1 geofence zone action: launch the configured module on zone entry (exits wardriving).
    if (pendingAction_[0]) { kernelRequestModule(pendingAction_, ""); pendingAction_[0] = 0; return Tick::DONE; }

    // ---- exit confirm: V1 confirmPopup("List Open Networks?") -> createKarmaList ----
    if (quitAsk_) {
      if (!askDrawn_) { drawConfirm(ctx.display, "List Open Networks?"); askDrawn_ = true; return Tick::CONTINUE; }
      bool yes = (ctx.key == 'y') || ctx.nav == Nav::SELECT || ctx.nav == Nav::LEFT;  // LEFT=Y (V1 Y-left), RIGHT/other=N
      bool no  = (ctx.key == 'n') || ctx.nav == Nav::BACK;
      if (yes) { buildKarmaList(ctx.display); return Tick::DONE; }
      if (no)  return Tick::DONE;
      return Tick::CONTINUE;
    }

    // ---- navigation (V1: ENTER/DEL/`=quit on ALL pages; ,/=page; ;.=scroll) ----
    switch (ctx.nav) {
      case Nav::BACK:                                   // V1: DEL/` quit -> open-networks confirm
      case Nav::SELECT: quitAsk_ = true; askDrawn_ = false; return Tick::CONTINUE;   // V1: ENTER quits on every page
      // UP/DOWN = page prev/next (the primary nav), so a 1-axis rotary wheel (T-Pager) reaches every
      // page by a plain turn. LEFT/RIGHT do the secondary per-page action (AP-list scroll, or map zoom
      // on P6 -- wrapped so StickS3 reaches every zoom via the picker arrows).
      case Nav::UP:    page_ = (page_ + NPAGES - 1) % NPAGES; apScroll_ = 0; dirty_ = true; break;
      case Nav::DOWN:  page_ = (page_ + 1) % NPAGES; apScroll_ = 0; dirty_ = true; break;
      case Nav::LEFT:  if (page_ == 5) { if (mapZ_ > 13) mapZ_--; } else if (apScroll_ > 0) apScroll_--; dirty_ = true; break;
      case Nav::RIGHT: if (page_ == 5) { mapZ_ = (mapZ_ >= 17) ? 13 : mapZ_ + 1; } else apScroll_++; dirty_ = true; break;
      default: break;
    }
    // V1 letter/number keys
    switch (ctx.key) {
      case 'n': page_ = (page_ + 1) % NPAGES; apScroll_ = 0; dirty_ = true; break;   // 'n' (PICKSET) cycles pages so StickS3 (no LEFT/RIGHT, no keys 3-6) reaches P3-P6
      case 'm': active_ = !active_; dirty_ = true; break;
      case '1': page_ = 0; apScroll_ = 0; dirty_ = true; break;   // V1 '1'..'6' jump to pages 0..5
      case '2': page_ = 1; apScroll_ = 0; dirty_ = true; break;
      case '3': page_ = 2; apScroll_ = 0; dirty_ = true; break;
      case '4': page_ = 3; apScroll_ = 0; dirty_ = true; break;
      case '5': page_ = 4; apScroll_ = 0; dirty_ = true; break;
      case '6': page_ = 5; apScroll_ = 0; dirty_ = true; break;
      case 's': sortMode_ = (sortMode_ + 1) % 4; sortDirty_ = true; apScroll_ = 0; dirty_ = true; break;   // V1 AP-list sort
      case 'o': openOnly_ = !openOnly_; sortDirty_ = true; apScroll_ = 0; dirty_ = true; break;            // V1 open-only filter
      case '=': case '+': if (page_ == 5 && mapZ_ < 17) { mapZ_++; dirty_ = true; } break;                // V1 P6 zoom in (z13..17)
      case '-': case '_': if (page_ == 5 && mapZ_ > 13) { mapZ_--; dirty_ = true; } break;                // V1 P6 zoom out
      default: break;
    }

    // Redraw policy.
    //  - Stats pages (P1-P5): flicker-free transient canvas, refresh on change or every 500ms.
    //  - Map page (P6): the canvas is dropped so a ~20K JPEG tile can malloc, so every redraw
    //    re-blits 9 tiles DIRECT to the LCD and visibly flickers. The old code redrew every 1s
    //    whenever an AP was captured (dirty_), so the map re-blitted its tiles constantly even
    //    standing still (user: "les tuiles sont reecrites a chaque mouvement -> flicker").
    //    Instead redraw P6 ONLY when it actually changed: the map centre moved >= ~8px, the
    //    zoom/page changed, or a new AP dot appeared (rate-limited). A stationary map then
    //    stops re-blitting entirely (no idle flicker); a moving map re-blits in coarse ~8px
    //    steps, not on every GPS sub-pixel jitter.
    bool force = (page_ != lastPg_ || mapZ_ != lastZ_);
    if (force) { lastPg_ = page_; lastZ_ = mapZ_; lastDraw_ = 0; dirty_ = true; lastBarSig_ = 0xFFFFFFFFu; }  // #20: repaint P6 bars on page/zoom entry
    bool p6 = (page_ == 5);
    bool due;
    if (p6) {
      double cLat = 0, cLon = 0; bool haveC = false;   // same centre precedence as render()
      if (fix)         { cLat = lat;     cLon = lon;     haveC = true; }
      else if (ltSet_) { cLat = ltLat_;  cLon = ltLon_;  haveC = true; }
      else { if (mapCtrTry_ != mapZ_) { mapCtrSet_ = wd::wdMapCenter(mapZ_, mapCtrLat_, mapCtrLon_); mapCtrTry_ = mapZ_; }
             if (mapCtrSet_) { cLat = mapCtrLat_; cLon = mapCtrLon_; haveC = true; } }
      bool moved = false;
      if (haveC) { double xf, yf; wd::wdDeg2TileF(cLat, cLon, mapZ_, xf, yf);
        moved = (fabs(xf - lastMapXf_) * 256.0 >= 8.0) || (fabs(yf - lastMapYf_) * 256.0 >= 8.0);
        if (force || moved) { lastMapXf_ = xf; lastMapYf_ = yf; } }
      bool newAp = (wdN_ != lastMapN_) && (now - lastDraw_ > 1500);   // a new dot while ~stationary
      due = force || moved || newAp;
      if (due) lastMapN_ = wdN_;
    } else {
      due = dirty_ || now - lastDraw_ > 500;
    }
    if (due) { lastDraw_ = now; dirty_ = false; render(ctx.display, fix, lat, lon); }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx; using namespace wd;
    wd::g_wdRunning = false;   // V1 wdstat: mark stopped (final uniq/total stay readable)
    esp_wifi_set_promiscuous(false); esp_wifi_set_promiscuous_rx_cb(nullptr);
    if (out_) { out_.flush(); out_.close(); }
    if (c5on_) { c5ser_.end(); c5on_ = false; }   // dual-radio: release UART2
    gps_.end();
    freeAll();
    gpsx::geoFree(geo_);
    radio().release();
  }

 private:
  static constexpr int NPAGES = 6;   // P1..P6; P6 = inline GPS/AP map (tiles = shared_need)
  static constexpr int WD_TRK_MAX = 250;   // V1 track-point cap

  void freeAll() {
    using namespace wd;
    if (aps_) { free(aps_); aps_ = nullptr; }
    if (wdQ) { free((void*)wdQ); wdQ = nullptr; }
    if (dkey_) { free(dkey_); dkey_ = nullptr; }
    if (dval_) { free(dval_); dval_ = nullptr; }
    if (bloom_) { free(bloom_); bloom_ = nullptr; }
    if (ord_) { free(ord_); ord_ = nullptr; }
    if (trkLat_) { free(trkLat_); trkLat_ = nullptr; }
    if (trkLon_) { free(trkLon_); trkLon_ = nullptr; }
  }

  uint16_t rssiCol(int r) { return r >= -60 ? color::Green : (r >= -72 ? color::Yellow : (r >= -82 ? color::Orange : color::Red)); }

  // V1 confirmPopup: centered msg (size 1.5) + green Y @(60,110) / red N @(W-60,110).
  void drawConfirm(Display& d, const char* msg) {
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    int w = d.textWidth(msg);                       // measure at the live title size (== strlen*9 on Cardputer) so narrow panels don't go negative
    int sx = (d.width() - w) / 2; if (sx < 0) sx = 0;
    d.text(sx, d.height() / 2, msg);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(d.width() < 240 ? d.width() / 4 : lay::px(d, 60), lay::px(d, 110), "Y");          // only reflow Y/N on the 128 Mini; >=240 panels unchanged
    d.setText(color::Red, color::Black, lay::title(d));   d.text(d.width() < 240 ? d.width() * 3 / 4 : d.width() - lay::px(d, 60), lay::px(d, 110), "N");
    d.flush();
  }

  // V1 sigBars: 4-bar signal meter (DIM=0x4208 unfilled bars).
  void sigBars(Display& d, int x, int y, int rssi) {
    int lvl = rssi >= -55 ? 4 : rssi >= -67 ? 3 : rssi >= -78 ? 2 : rssi >= -88 ? 1 : 0;
    uint16_t col = rssiCol(rssi);
    for (int bb = 0; bb < 4; bb++) { int bh = lay::px(d, 2) + bb * lay::px(d, 2); d.fillRect(x + bb * lay::px(d, 4), y + lay::px(d, 8) - bh, lay::px(d, 3), bh, bb < lvl ? col : (uint16_t)0x4208); }
  }

  // V1 createKarmaList(maxIndex): build /evil/KarmaList.txt (union of existing +
  // this session's OPEN networks, deduped/sorted). Shown on exit confirm "yes".
  void buildKarmaList(Display& d) {
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height() / 2, "Saving Open Networks");
    d.text(lay::px(d, 5), d.height() / 2 + lay::px(d, 18), "  Please wait...");
    d.flush();
    std::set<std::string> uniqueSSIDs;
    fs::File kr = storage().open("/evil/KarmaList.txt", "r", false);
    if (kr) { while (kr.available()) { String s = kr.readStringUntil('\n'); s.trim(); if (s.length() > 0) uniqueSSIDs.insert(s.c_str()); } kr.close(); }
    fs::File f = storage().open(path_.c_str(), "r", false);
    if (f) { while (f.available()) { String line = f.readStringUntil('\n'); if (isNetworkOpen(line)) uniqueSSIDs.insert(extractSSID(line).c_str()); } f.close(); }
    fs::File kw = storage().open("/evil/KarmaList.txt", "w", true);
    if (kw) { for (const auto& s : uniqueSSIDs) kw.println(s.c_str()); kw.close(); }
  }
  // V1 nthIndexOf / isNetworkOpen / extractSSID (verbatim CSV parsing).
  static int nthIndexOf(const String& str, char toFind, int nth) {
    int found = 0, index = -1;
    while (found <= nth && index < (int)str.length()) { index = str.indexOf(toFind, index + 1); if (index == -1) break; found++; }
    return index;
  }
  static bool isNetworkOpen(const String& line) {
    int a = nthIndexOf(line, ',', 1) + 1, b = nthIndexOf(line, ',', 2);
    if (a <= 0 || b < a) return false;
    return line.substring(a, b).indexOf("[OPEN][ESS]") != -1;
  }
  static String extractSSID(const String& line) {
    int a = nthIndexOf(line, ',', 0) + 1, b = nthIndexOf(line, ',', 1);
    if (a <= 0 || b < a) return String("");
    return line.substring(a, b);
  }

  // ---------- Dual-radio (opt-in cfg "c5_uart_ward"): ingest a wired C5's 5GHz APs over UART ----------
  // Pure ADD: everything below only runs when c5on_ is true (the flag was set AND the port opened), so
  // the existing 2.4GHz sniffer/dedup/CSV path is byte-for-byte unchanged when the flag is off.
  static bool c5Field(const char* line, const char* key, char* out, size_t outsz) {
    const char* p = strstr(line, key); if (!p) return false;
    p += strlen(key); size_t i = 0;
    while (*p && *p != '|' && i + 1 < outsz) out[i++] = *p++;
    out[i] = 0; return true;
  }
  static bool c5ParseMac(const char* s, uint8_t* out) {
    unsigned v[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0],&v[1],&v[2],&v[3],&v[4],&v[5]) != 6) return false;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)v[i];
    return true;
  }
  static uint8_t c5EncToAuth(const char* e) {   // map the C5 enc string to V1 auth codes (0..6)
    if (!e || !e[0]) return 0;
    if (strstr(e, "OWE")) return 6;
    if (strstr(e, "WPA3") || strstr(e, "WP3") || strstr(e, "SAE")) return 5;
    if (strstr(e, "EAP") || strstr(e, "WPA2E") || strstr(e, "ENT")) return 4;
    if (strstr(e, "WPA2") || strstr(e, "WP2") || strstr(e, "RSN")) return 3;
    if (strstr(e, "WPA")) return 2;
    if (strstr(e, "WEP")) return 1;
    return 0;   // OPEN/OPN/unknown
  }
  // Mirror the sniffer drain path (dedup -> aps_ -> WiGLE CSV) for one parsed C5 AP line.
  void ingestC5Ap(bool fix, double lat, double lon, double alt, float acc, uint32_t now,
                  const uint8_t* bssid, const char* ssid, int ch, int rssi, uint8_t auth) {
    using namespace wd;
    total_++;
    strncpy(lastSsid_, ssid[0] ? ssid : "(hidden)", sizeof lastSsid_); lastSsid_[sizeof lastSsid_ - 1] = 0;
    lastRssi_ = rssi; lastAuth_ = auth < 7 ? auth : 0; lastCh_ = ch;
    uint64_t id = 0; for (int i = 0; i < 6; i++) id = (id << 8) | bssid[i];
    size_t lo = (size_t)(std::lower_bound(dkey_, dkey_ + dn_, id) - dkey_);
    if (lo < (size_t)dn_ && dkey_[lo] == id) {
      uint16_t slot = dval_[lo];
      if (slot != 0xFFFF) { WdAp& a = aps_[slot]; if (rssi > a.rssi) { a.rssi = (int8_t)rssi; if (fix) { a.lat = lat; a.lon = lon; } } a.last = now; }
      return;
    }
    if (wd::wdBloomSeenThenAdd(bloom_, id)) return;
    uniq_++;
    if (ch >= 1 && ch <= 14) chanCount_[ch]++;   // 5GHz (ch>14) stays out of the 2.4 bar -> no overflow
    if (auth < 7) authCount_[auth]++;
    if (wdN_ < WD_MAX && dn_ < WD_EXACT_MAX) {
      WdAp& a = aps_[wdN_]; memcpy(a.bssid, bssid, 6); strncpy(a.ssid, ssid, sizeof a.ssid - 1); a.ssid[sizeof a.ssid - 1] = 0;
      a.ch = (uint8_t)ch; a.rssi = (int8_t)rssi; a.auth = auth < 7 ? auth : 0; a.first = a.last = now; a.lat = fix ? lat : 0; a.lon = fix ? lon : 0;
      memmove(&dkey_[lo + 1], &dkey_[lo], (dn_ - lo) * sizeof(uint64_t));
      memmove(&dval_[lo + 1], &dval_[lo], (dn_ - lo) * sizeof(uint16_t));
      dkey_[lo] = id; dval_[lo] = (uint16_t)wdN_; dn_++; wdN_++;
    }
    if (fix && out_) {
      if (ESP.getFreeHeap() > WD_HEAP_FLOOR) {
        char mac[18]; snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", bssid[0],bssid[1],bssid[2],bssid[3],bssid[4],bssid[5]);
        out_.println(String(mac) + "," + String(ssid) + "," + gpsx::wdAuthWigle(auth) + "," + gps_.timeStr() + "," + String(ch) + "," + String(rssi) + "," + String(lat, 6) + "," + String(lon, 6) + "," + String(alt, 1) + "," + String(acc, 1) + ",WIFI");
      } else apDrop_++;
    }
    dirty_ = true;
  }
  // Drain the wired C5's line stream; log only "WARD|...|bssid=..|ssid=.." AP lines (ticks skipped).
  void drainC5(bool fix, double lat, double lon, double alt, float acc, uint32_t now) {
    int budget = 0;
    while (c5ser_.available() && budget < 400) {
      char c = (char)c5ser_.read(); budget++;
      if (c == '\r') continue;
      if (c == '\n') {
        c5line_[c5pos_] = 0;
        if (c5pos_ > 5 && strncmp(c5line_, "WARD|", 5) == 0) {
          char bssidS[20], ssidS[34], encS[16], chS[8], rssiS[8]; uint8_t mac[6];
          if (c5Field(c5line_, "|bssid=", bssidS, sizeof bssidS) && c5ParseMac(bssidS, mac)) {
            if (!c5Field(c5line_, "|ssid=", ssidS, sizeof ssidS)) ssidS[0] = 0;
            if (!c5Field(c5line_, "|enc=",  encS,  sizeof encS))  encS[0] = 0;
            if (!c5Field(c5line_, "|ap_ch=", chS, sizeof chS))    chS[0] = 0;
            if (!c5Field(c5line_, "|rssi=", rssiS, sizeof rssiS)) rssiS[0] = 0;
            ingestC5Ap(fix, lat, lon, alt, acc, now, mac, ssidS, atoi(chS), atoi(rssiS), c5EncToAuth(encS));
          }
        }
        c5pos_ = 0;
      } else if (c5pos_ + 1 < sizeof(c5line_)) c5line_[c5pos_++] = c; else c5pos_ = 0;
    }
  }

  void render(Display& d, bool fix, double lat, double lon) {
    using namespace wd;
    const int W = d.width();
    // The map page needs the big contiguous block free to malloc a JPEG tile (~15-21K): the full
    // 8bpp canvas (32K) leaves only ~13K, so every tile fails and the map is black. Drop the canvas
    // on P6 (direct draw) and restore it on the stats pages (which must stay flicker-free).
    bool wantMap = (page_ == 5);
    if (wantMap != mapMode_) { if (wantMap) { d.setAutoBuffer(false); d.endBuffer(); } else d.setAutoBuffer(true); mapMode_ = wantMap; }
    // P6 draws direct (canvas dropped) and repaints every region itself (tiles + HUD bars). A
    // full-screen clear here would flash black under the tiles on each redraw = the "flicker lent".
    // P1..P5 are buffered, so their clear is flush-atomic and flicker-free.
    if (!wantMap) d.clear(color::Black);
    // Top status bar, factored into a lambda so P6 can repaint it AFTER the map: a 256px
    // satellite tile overflows above y=14 and would otherwise cover the WARDRIVE header /
    // page dots / channel pill (user: "la map deborde/collisionne de partout").
    auto drawTopBar = [&]() {
      bool narrow = W < 240;
      d.fillRect(0, 0, W, lay::px(d, 14), color::Navy);
      d.setText(color::Green, color::Navy, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 4), narrow ? "WD" : "WARDRIVE");
      // Page dots: the Cardputer's px(72)+ positions fall UNDER the channel pill on the 128px Mini
      // (user: dots invisible / "mal positionne"), so on narrow panels start them right after the
      // short "WD" title and pack them tighter, clear of the pill on the right.
      int dotX0 = narrow ? lay::px(d, 20) : lay::px(d, 72);
      int dotSp = narrow ? lay::px(d, 8)  : lay::px(d, 9);
      for (int dd = 0; dd < NPAGES; dd++) d.fillCircle(dotX0 + dd * dotSp, lay::px(d, 7), dd == page_ ? lay::px(d, 3) : lay::px(d, 1), dd == page_ ? color::Green : color::DarkGray);
      char cm[16];
      if (narrow) snprintf(cm, sizeof cm, "C%d", ch_);                                 // 128px: mode (ACT/PASS) is shown by the pill colour, so drop the word to fit
      else        snprintf(cm, sizeof cm, "CH%d %s", ch_, active_ ? "ACT" : "PASS");
      int pw = (int)strlen(cm) * lay::px(d, 6) + lay::px(d, 8); uint16_t pc = active_ ? color::Orange : (uint16_t)0x2966;   // V1 PILLP passive pill
      d.fillRoundRect(W - pw - lay::px(d, 2), lay::px(d, 2), pw, lay::px(d, 11), lay::px(d, 3), pc); d.setText(active_ ? color::Black : color::White, pc, lay::body(d)); d.text(W - pw + lay::px(d, 2), lay::px(d, 4), cm);
    };
    // P1-P5 are buffered (atomic flush): paint the top bar now. P6 is direct and repaints
    // its HUD bars below only when their content changed, so skip it here (#20 OSD flicker).
    if (!wantMap) drawTopBar();

    const int H = d.height(); uint32_t now = millis(); char b[64];
    if (page_ == 0) {                                // ==== P1 : RADAR / STATS ====
      d.fillRoundRect(lay::px(d, 3), lay::px(d, 17), lay::px(d, 74), lay::px(d, 33), lay::px(d, 4), 0x1906);
      snprintf(b, sizeof b, "%lu", (unsigned long)uniq_);
      // On the 128px Mini lay::big is clamped to 1x (readability default), which leaves the headline
      // UNIQUE-AP count tiny in its big box (user: "trop petit"). The box is px(74)xpx(33): a 2x number
      // fits up to 5 digits, so draw it at 2x here. >=240 keeps the exact lay::big() the Cardputer had.
      float cntSz = (W < 240) ? 2.0f * lay::scale(d) : lay::big(d);
      d.setText(color::Green, 0x1906, cntSz); d.text(lay::px(d, 8), lay::px(d, 21), b);
      d.setText(color::DarkGray, 0x1906, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 40), "UNIQUE AP");
      snprintf(b, sizeof b, d.width() < 240 ? "+%lu/m" : "+%lu/min", (unsigned long)perMin_); d.setText(color::Cyan, color::Black, lay::body(d)); d.text(lay::px(d, 84), lay::px(d, 18), b);
      snprintf(b, sizeof b, d.width() < 240 ? "sn %lu" : "seen %lu", (unsigned long)total_); d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 84), lay::px(d, 30), b);
      snprintf(b, sizeof b, d.width() < 240 ? "dr %lu/%lu" : "drop %lu/%lu", (unsigned long)wd::wdDrop, (unsigned long)apDrop_); d.setText((wd::wdDrop || apDrop_) ? color::Orange : color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 84), lay::px(d, 42), b);
      d.fillCircle(lay::px(d, 8), lay::px(d, 58), lay::px(d, 3), fix ? color::Green : color::Red);
      if (W < 240) snprintf(b, sizeof b, "s%d %.4f,%.4f", gps_.sats(), fix ? lat : 0.0, fix ? lon : 0.0);   // 128px: sats + coords (hdop/speed live on P4) so the GPS point stays visible, not truncated off
      else         snprintf(b, sizeof b, "s%d h%.1f %.0fkm/h %.4f,%.4f", gps_.sats(), gps_.hdop(), gps_.kmph(), fix ? lat : 0.0, fix ? lon : 0.0);
      b[lay::fit((int)strlen(b), W / 6)] = 0;   // clamp to the chars that fit the live width (no-op >=240)
      d.setText(fix ? color::White : color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 16), lay::px(d, 54), b);
      // auth distribution bar (y68) + wrapping legend (y81)
      int bx = lay::px(d, 4), by = lay::px(d, 68), bw = W - lay::px(d, 8), bh = lay::px(d, 9); long tt = 0; for (int i = 0; i < 7; i++) tt += authCount_[i]; if (tt < 1) tt = 1;
      int cx = bx; for (int i = 0; i < 7; i++) { int sw = (int)((long)authCount_[i] * bw / tt); if (authCount_[i] && sw < lay::px(d, 2)) sw = lay::px(d, 2); d.fillRect(cx, by, sw, bh, wd::wdAuthCol(i)); cx += sw; }
      d.drawRoundRect(bx, by, bw, bh, lay::px(d, 2), color::DarkGray);
      int lx = lay::px(d, 4), ly = lay::px(d, 81); for (int i = 0; i < 7; i++) { if (!authCount_[i]) continue; snprintf(b, sizeof b, "%s:%lu", WD_AUTH_SHORT[i], (unsigned long)authCount_[i]); d.setText(wd::wdAuthCol(i), color::Black, lay::body(d)); d.text(lx, ly, b); lx += lay::px(d, 40); if (lx > W - lay::px(d, 34)) { lx = lay::px(d, 4); ly += lay::px(d, 11); } }
      sigBars(d, lay::px(d, 4), lay::px(d, 103), lastRssi_);
      if (W < 240) {
        // 128px: the channel + rssi must stay visible (user), so build them as a fixed tail and
        // truncate only the SSID to whatever room is left -- never clamp the channel off the end.
        int avail = (W - lay::px(d, 26)) / 6;
        char tail[16]; snprintf(tail, sizeof tail, " %ddBm c%d", lastRssi_, lastCh_);
        int smax = avail - (int)strlen(tail); if (smax < 1) smax = 1;
        snprintf(b, sizeof b, "%.*s%s", smax, lastSsid_[0] ? lastSsid_ : "(hidden)", tail);
      } else {
        snprintf(b, sizeof b, "%.22s %ddBm c%d", lastSsid_, lastRssi_, lastCh_); b[lay::fit((int)strlen(b), W / 6)] = 0;
      }
      d.setText(rssiCol(lastRssi_), color::Black, lay::body(d)); d.text(lay::px(d, 26), lay::px(d, 104), b);
    } else if (page_ == 1) {                          // ==== P2 : AP LIST (sort + open filter) ====
      if (sortDirty_ || now - lastSort_ > 1200) {
        ordN_ = 0;
        for (int i = 0; i < wdN_; i++) { if (openOnly_ && !(aps_[i].auth == 0 || aps_[i].auth == 6)) continue; ord_[ordN_++] = (uint16_t)i; }
        std::sort(ord_, ord_ + ordN_, [&](uint16_t a, uint16_t bi) {
          const WdAp& A = aps_[a]; const WdAp& B = aps_[bi];
          switch (sortMode_) { case 1: return A.rssi > B.rssi; case 2: return A.ch != B.ch ? A.ch < B.ch : A.rssi > B.rssi; case 3: return strncmp(A.ssid, B.ssid, 33) < 0; default: return A.last > B.last; } });
        sortDirty_ = false; lastSort_ = now;
      }
      int shown = ordN_;
      d.setText(color::DarkGray, color::Black, lay::body(d)); snprintf(b, sizeof b, "%d AP", shown); d.text(lay::px(d, 4), lay::px(d, 16), b);
      d.setText(color::Cyan, color::Black, lay::body(d)); snprintf(b, sizeof b, "tri:%s", WD_SORT_NAME[sortMode_]); d.text(lay::px(d, 64), lay::px(d, 16), b);
      if (openOnly_) { d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::rx(d, 150), lay::px(d, 16), "[open]"); }
      int top = lay::px(d, 26), lh = lay::px(d, 11), rows = (H - top - lay::px(d, 12)) / lh; if (apScroll_ > shown - rows) apScroll_ = shown - rows > 0 ? shown - rows : 0; if (apScroll_ < 0) apScroll_ = 0;
      for (int r = 0; r < rows && apScroll_ + r < shown; r++) {
        WdAp& a = aps_[ord_[apScroll_ + r]]; int ry = top + r * lh; uint16_t rowBg = color::Black;
        if (r & 1) { d.fillRect(0, ry - lay::px(d, 1), W, lh, 0x10A2); rowBg = 0x10A2; }
        sigBars(d, lay::px(d, 3), ry, a.rssi);
        if (d.width() < 240) {
          // 128px compressed row: bars + SSID (colour encodes auth) + right-anchored rssi. The full
          // 5-column layout (rssi/ch/auth/SSID) does not fit 128px; ch + the auth glyph are dropped.
          int sx = lay::px(d, 22), rssiX = (int)W - lay::px(d, 24);
          snprintf(b, sizeof b, "%s", a.ssid[0] ? a.ssid : "(hidden)");
          int maxc = (rssiX - sx) / 6; if (maxc < 1) maxc = 1; if ((int)strlen(b) > maxc) b[maxc] = 0;
          d.setText(wd::wdAuthCol(a.auth), rowBg, lay::body(d)); d.text(sx, ry, b);
          snprintf(b, sizeof b, "%4d", a.rssi); d.setText(rssiCol(a.rssi), rowBg, lay::body(d)); d.text(rssiX, ry, b);
        } else {
          snprintf(b, sizeof b, "%4d", a.rssi); d.setText(rssiCol(a.rssi), rowBg, lay::body(d)); d.text(lay::px(d, 24), ry, b);
          snprintf(b, sizeof b, "c%-2d", a.ch); d.setText(color::Cyan, rowBg, lay::body(d)); d.text(lay::px(d, 52), ry, b);
          d.setText(wd::wdAuthCol(a.auth), rowBg, lay::body(d)); d.text(lay::px(d, 76), ry, WD_AUTH_SHORT[a.auth < 7 ? a.auth : 0]);
          snprintf(b, sizeof b, "%.22s", a.ssid[0] ? a.ssid : "(hidden)"); b[lay::fit((int)strlen(b), W / 6)] = 0; d.setText(color::White, rowBg, lay::body(d)); d.text(lay::px(d, 104), ry, b);
        }
      }
      if (shown == 0) { d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 44), openOnly_ ? "no open AP yet..." : "no AP yet..."); }
    } else if (page_ == 2) {                          // ==== P3 : CHANNELS (horizontal bars 1-13) ====
      uint16_t mx = 1; for (int i = 1; i <= 13; i++) if (chanCount_[i] > mx) mx = chanCount_[i];
      int y = lay::px(d, 17); for (int c2 = 1; c2 <= 13; c2++) {
        uint16_t cnt = chanCount_[c2]; uint16_t col = (c2 == ch_) ? color::Yellow : color::Green;
#if defined(BOARD_PAPERMONO)   // yellow and white look the same on e-paper: show the current channel in reverse
        d.setText(color::White, c2 == ch_ ? color::White : color::Black, lay::body(d));
#else
        d.setText(c2 == ch_ ? color::Yellow : color::White, color::Black, lay::body(d));
#endif
        snprintf(b, sizeof b, "%2d", c2); d.text(lay::px(d, 2), y, b);
        if (cnt) { int w = (int)((long)cnt * (W - lay::px(d, 58)) / mx); if (w < lay::px(d, 4)) w = lay::px(d, 4); d.fillRoundRect(lay::px(d, 24), y, w, lay::px(d, 7), lay::px(d, 2), col); }
        else d.fillRect(lay::px(d, 24), y + lay::px(d, 3), lay::px(d, 2), lay::px(d, 1), 0x4208);
        d.setText(color::DarkGray, color::Black, lay::body(d)); snprintf(b, sizeof b, "%d", cnt); d.text(W - lay::px(d, 26), y, b);
        y += lay::px(d, 8);
      }
    } else if (page_ == 3) {                          // ==== P4 : GPS DETAIL ====
      d.fillCircle(lay::px(d, 9), lay::px(d, 22), lay::px(d, 4), fix ? color::Green : color::Red);
      d.setText(fix ? color::Green : color::Red, color::Black, lay::body(d)); snprintf(b, sizeof b, "%s   %d sats", fix ? "GPS FIX" : "NO FIX", gps_.sats()); d.text(lay::px(d, 18), lay::px(d, 18), b);
      d.setText(color::White, color::Black, lay::body(d));
      snprintf(b, sizeof b, "lat  %.6f", fix ? lat : 0.0); d.text(lay::px(d, 4), lay::px(d, 36), b);
      snprintf(b, sizeof b, "lon  %.6f", fix ? lon : 0.0); d.text(lay::px(d, 4), lay::px(d, 48), b);
      snprintf(b, sizeof b, "alt %.0fm    HDOP %.1f", fix ? gps_.alt() : 0.0, gps_.hdop()); d.text(lay::px(d, 4), lay::px(d, 62), b);
      TinyGPSPlus& tg = gps_.raw();
      snprintf(b, sizeof b, "spd %.1fkm/h  crs %.0f", gps_.kmph(), tg.course.isValid() ? tg.course.deg() : 0.0); d.text(lay::px(d, 4), lay::px(d, 74), b);
      d.setText(color::Cyan, color::Black, lay::body(d)); snprintf(b, sizeof b, "distance %.2f km", trkDist_ / 1000.0); d.text(lay::px(d, 4), lay::px(d, 90), b);
      if (geo_.count > 0) { d.setText(color::Yellow, color::Black, lay::body(d)); snprintf(b, sizeof b, "geofences %d", geo_.count); d.text(lay::px(d, 4), lay::px(d, 102), b); }
    } else if (page_ == 4) {                          // ==== P5 : SESSION SUMMARY ====
      uint32_t dur = (now - t0_) / 1000; int bestR = -127, bestI = -1;
      for (int i = 0; i < wdN_; i++) if (aps_[i].rssi > bestR) { bestR = aps_[i].rssi; bestI = i; }
      d.setText(color::White, color::Black, lay::body(d));
      snprintf(b, sizeof b, "time   %lu:%02lu", (unsigned long)(dur / 60), (unsigned long)(dur % 60)); d.text(lay::px(d, 4), lay::px(d, 18), b);
      snprintf(b, sizeof b, "uniq %lu   frames %lu", (unsigned long)uniq_, (unsigned long)total_); d.text(lay::px(d, 4), lay::px(d, 30), b);
      d.setText(color::Green, color::Black, lay::body(d)); snprintf(b, sizeof b, "open     %lu", (unsigned long)(authCount_[0] + authCount_[6])); d.text(lay::px(d, 4), lay::px(d, 44), b);
      d.setText(color::White, color::Black, lay::body(d)); snprintf(b, sizeof b, "OPN%lu WEP%lu WPA%lu W2%lu W3%lu", (unsigned long)authCount_[0], (unsigned long)authCount_[1], (unsigned long)authCount_[2], (unsigned long)authCount_[3], (unsigned long)authCount_[5]); b[lay::fit((int)strlen(b), W / 6)] = 0; d.text(lay::px(d, 4), lay::px(d, 56), b);
      if (bestI >= 0) { d.setText(rssiCol(bestR), color::Black, lay::body(d)); snprintf(b, sizeof b, "best %ddBm %.18s", bestR, aps_[bestI].ssid[0] ? aps_[bestI].ssid : "(hidden)"); b[lay::fit((int)strlen(b), W / 6)] = 0; d.text(lay::px(d, 4), lay::px(d, 70), b); }
      d.setText(color::Cyan, color::Black, lay::body(d)); snprintf(b, sizeof b, "~%.2f AP/min", dur ? (uniq_ * 60.0 / dur) : 0.0); d.text(lay::px(d, 4), lay::px(d, 84), b);
      d.setText(color::DarkGray, color::Black, lay::body(d)); const char* fn = path_.c_str(); if (path_.length() > 16) fn += 16; snprintf(b, sizeof b, "%.28s", fn); b[lay::fit((int)strlen(b), W / 6)] = 0; d.text(lay::px(d, 4), lay::px(d, 98), b);
    } else {                                          // ==== P6 : INLINE MAP (track + AP dots + cursor) ====
      // Map viewport: strictly BETWEEN the P6 label strip (ends y25) and the footer
      // (starts H-11). Nothing map-related may paint outside [MAP_TOP, MAP_BOT), so the
      // satellite tiles / track / AP dots / cursor never collide with the WARDRIVE header,
      // the zoom label strip or the footer (user: "la map deborde/collisionne de partout").
      const int MAP_TOP = lay::px(d, 25);
      const int MAP_BOT = H - lay::px(d, 11);
      const int MAPH    = MAP_BOT - MAP_TOP;
      // No blanket black fill here: the opaque tiles (or a per-missing-tile black) repaint the whole
      // map area, so nothing is cleared-then-redrawn = no flicker. Only the no-GPS text path blacks out.
      double mLat, mLon; bool haveCtr; bool mapOnly = false;
      if (fix)        { mLat = lat;     mLon = lon;     haveCtr = true; }
      else if (ltSet_){ mLat = ltLat_;  mLon = ltLon_;  haveCtr = true; }
      else {   // no GPS fix and no track yet: centre on the loaded offline map so it is visible
        if (mapCtrTry_ != mapZ_) { mapCtrSet_ = wd::wdMapCenter(mapZ_, mapCtrLat_, mapCtrLon_); mapCtrTry_ = mapZ_; }
        if (mapCtrSet_) { mLat = mapCtrLat_; mLon = mapCtrLon_; haveCtr = true; mapOnly = true; }
        else            { mLat = mLon = 0;  haveCtr = false; }
      }
      // #20: hardware clip window = all tiles/track/dots/cursor are fenced to the map
      // viewport and physically cannot paint over the HUD bars, so the bars below only
      // repaint when their text changes (a per-frame bar repaint was the OSD flicker).
      d.setClip(0, MAP_TOP, W, MAPH);
      if (haveCtr) {
        double xf, yf; wd::wdDeg2TileF(mLat, mLon, mapZ_, xf, yf); int ccy = MAP_TOP + MAPH / 2;
        // V1 P6 basemap: blit the 3x3 cached satellite tiles (/evil/maps/{z}/{x}/{y}.jpg, ESRI
        // World Imagery) under the track. drawJpgFile draws into the active beginBuffer canvas;
        // missing tiles return false and leave the black background (no crash). Same as map_view.
        int tx0 = (int)floor(xf), ty0 = (int)floor(yf);
        // Tiles each side of centre, scaled to the viewport (W x MAPH): a fixed 3x3 (768px) left
        // black bands on the big Tab5 (1280 wide). W/(2*256)+1 keeps the Cardputer/Core2 at the
        // original +-1 and expands only for larger panels; off-screen tiles are culled below.
        const int ntx = W / (2 * 256) + 1, nty = MAPH / (2 * 256) + 1;
        for (int tx = tx0 - ntx; tx <= tx0 + ntx; tx++)
          for (int ty = ty0 - nty; ty <= ty0 + nty; ty++) {
            int sx = (int)lround(W / 2.0 + (tx - xf) * 256), sy = (int)lround(ccy + (ty - yf) * 256);
            if (sx <= -256 || sx >= W || sy <= MAP_TOP - 256 || sy >= MAP_BOT) continue;
            char tp[56]; snprintf(tp, sizeof tp, "/evil/maps/%d/%d/%d.jpg", mapZ_, tx, ty);
            if (!d.drawJpgFile(tp, sx, sy)) {   // missing tile: black ONLY its visible rect (no full clear -> no flash)
              int rx = sx < 0 ? 0 : sx, ry = sy < MAP_TOP ? MAP_TOP : sy;
              int rx2 = sx + 256 > W ? W : sx + 256, ry2 = sy + 256 > MAP_BOT ? MAP_BOT : sy + 256;
              if (rx2 > rx && ry2 > ry) d.fillRect(rx, ry, rx2 - rx, ry2 - ry, color::Black);
            }
          }
        int px = -9999, py = 0;
        for (int i = 0; i < trkN_; i++) { double x2, y2; wd::wdDeg2TileF(trkLat_[i], trkLon_[i], mapZ_, x2, y2); int x = (int)lround(W / 2.0 + (x2 - xf) * 256), y = (int)lround(ccy + (y2 - yf) * 256); if (px > -9999) d.drawLine(px, py, x, y, color::Green); px = x; py = y; }
        for (int i = 0; i < wdN_; i++) if (aps_[i].lat != 0 || aps_[i].lon != 0) { double x2, y2; wd::wdDeg2TileF(aps_[i].lat, aps_[i].lon, mapZ_, x2, y2); int x = (int)lround(W / 2.0 + (x2 - xf) * 256), y = (int)lround(ccy + (y2 - yf) * 256); if (x >= 0 && x < W && y >= MAP_TOP && y < MAP_BOT) d.fillCircle(x, y, lay::px(d, 2), rssiCol(aps_[i].rssi)); }
        if (fix) { double x2, y2; wd::wdDeg2TileF(lat, lon, mapZ_, x2, y2); int x = (int)lround(W / 2.0 + (x2 - xf) * 256), y = (int)lround(ccy + (y2 - yf) * 256); if (x >= 0 && x < W && y >= MAP_TOP && y < MAP_BOT) { d.fillCircle(x, y, lay::px(d, 3), color::Cyan); d.drawCircle(x, y, lay::px(d, 5), color::White); } }
      } else { d.fillRect(0, MAP_TOP, W, MAPH, color::Black); d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 4), MAP_TOP + lay::px(d, 30), "waiting GPS fix..."); }
      d.clearClip();   // #20: HUD bars draw full-screen again, outside the fenced viewport
      // #20: repaint the HUD bars (top bar + label strip + footer) ONLY when their content
      // changed. With the tiles fenced above, nothing overdraws the bars, so a stationary or
      // coarsely-moving map leaves them untouched = no OSD flicker. Distance uses 10m buckets
      // to match the "%.2fkm" text (no per-frame churn while driving).
      uint32_t barSig = ((uint32_t)(mapZ_ & 0x1F)) | ((uint32_t)(wdN_ & 0x3FF) << 5)
                      | ((uint32_t)(ch_ & 0xF) << 15) | ((uint32_t)(active_ ? 1u : 0u) << 19)
                      | ((uint32_t)(mapOnly ? 1u : 0u) << 20) | (((uint32_t)(trkDist_ / 10.0f) & 0x7FF) << 21);
      if (barSig != lastBarSig_) {
        lastBarSig_ = barSig;
        drawTopBar();
        d.fillRect(0, lay::px(d, 14), W, lay::px(d, 11), color::Navy);   // label strip 14..25
        d.setText(color::Orange, color::Navy, lay::body(d));
        if (mapOnly) snprintf(b, sizeof b, "MAP z%d (no GPS)", mapZ_);
        else         snprintf(b, sizeof b, "TRK z%d t0  %dAP %.2fkm", mapZ_, wdN_, trkDist_ / 1000.0);
        d.text(lay::px(d, 4), lay::px(d, 16), b);
        d.setText((uint16_t)0x4208, color::Navy, lay::body(d)); d.text(W - lay::px(d, 50), lay::px(d, 16), "=/- zoom");
        d.fillRect(0, H - lay::px(d, 11), W, lay::px(d, 11), color::Navy);
        d.setText(color::DarkGray, color::Navy, lay::body(d));
        d.text(lay::px(d, 3), H - lay::px(d, 9), W < 240 ? ",/pg ;.scr m DEL" : ",/ page   ;. scroll   m mode   DEL stop");
      }
      d.flush();
      return;   // #20: P6 painted its own gated bars + footer above
    }
    d.fillRect(0, H - lay::px(d, 11), W, lay::px(d, 11), color::Navy);
    d.setText(color::DarkGray, color::Navy, lay::body(d));
    d.text(lay::px(d, 3), H - lay::px(d, 9), page_ == 1 ? (W < 240 ? ",/pg s tri o filt ;." : ",/ page  s tri  o filtre  ;. scroll") : (W < 240 ? ",/pg ;.scr m DEL" : ",/ page   ;. scroll   m mode   DEL stop"));
    d.flush();
  }

  gpsx::GpsCore gps_;
  HardwareSerial c5ser_{2};         // dual-radio opt-in: wired C5 5GHz stream on UART2 (GPS owns UART1)
  bool     c5on_ = false;
  char     c5line_[200];
  uint16_t c5pos_ = 0;
  gpsx::GeoCtx  geo_{nullptr, 0};
  wd::WdAp*     aps_ = nullptr;
  uint64_t*     dkey_ = nullptr; uint16_t* dval_ = nullptr; uint8_t* bloom_ = nullptr;
  int dn_ = 0, wdN_ = 0;
  uint32_t uniq_ = 0, total_ = 0, apDrop_ = 0;
  uint16_t chanCount_[15]; uint32_t authCount_[7];
  int ch_ = 1, chi_ = 0; uint32_t chT_ = 0, flushT_ = 0, lastDraw_ = 0; int newApThisDwell_ = 0;
  int page_ = 0, apScroll_ = 0; bool active_ = false, dirty_ = true;
  fs::File out_; String path_; int maxIndex_ = 0;
  // V1 live rate / session
  uint32_t t0_ = 0, lastRate_ = 0, ratePrev_ = 0, perMin_ = 0;
  // V1 AP-list sort/filter
  uint16_t* ord_ = nullptr; int ordN_ = 0; int sortMode_ = 0; bool openOnly_ = false, sortDirty_ = true; uint32_t lastSort_ = 0;
  // V1 GPS track + cumulative distance
  float* trkLat_ = nullptr; float* trkLon_ = nullptr; int trkN_ = 0; float trkDist_ = 0;
  double ltLat_ = 0, ltLon_ = 0, lastLat_ = 0, lastLon_ = 0; bool ltSet_ = false, haveLast_ = false;
  int mapCtrTry_ = -1; bool mapCtrSet_ = false; double mapCtrLat_ = 0, mapCtrLon_ = 0;   // no-GPS map-centre fallback (per zoom)
  bool mapMode_ = false;   // true while on P6: canvas dropped so tiles can malloc the big block
  int  lastPg_ = -1, lastZ_ = -1;   // force an immediate redraw when the page or map zoom changes
  double lastMapXf_ = 1e9, lastMapYf_ = 1e9;   // P6 last-rendered centre (tile units): redraw only when it moves >= ~8px
  int    lastMapN_ = -1;                        // P6 AP count at last render (redraw when a new dot appears)
  uint32_t lastBarSig_ = 0xFFFFFFFFu;           // #20 P6 HUD-bar content signature (repaint bars only on change)
  // V1 last-AP line (P1) + P6 zoom + exit confirm
  char lastSsid_[34] = "?"; int lastRssi_ = 0; uint8_t lastAuth_ = 0, lastCh_ = 0; int mapZ_ = 16;
  bool quitAsk_ = false, askDrawn_ = false;
  char pendingAction_[28] = {0};   // V1 geofence zone action module name to launch on entry
};

// V1 'wdstat' serial line, byte-exact (ino:3780). Reads the global mirrors so it
// works from the kernel whether or not Wardriving is currently running.
void wardrivingStatPrint() {   // non-inline: one defn in the registry TU, called from kernel.cpp
  Serial.printf("[WDSTAT] running=%d uniq=%lu total=%lu apDrop=%lu wdN=%d dedup=%d heap=%u min=%u\n",
                wd::g_wdRunning ? 1 : 0, (unsigned long)wd::g_wdUniq, (unsigned long)wd::g_wdTotal,
                (unsigned long)wd::g_wdApDrop, wd::g_wdN, wd::g_wdDn,
                (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap());
}

}  // namespace evil
