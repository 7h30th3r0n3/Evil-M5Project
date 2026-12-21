#pragma once
// WPS Auditor - FAITHFUL port of V1 wpsAuditorMenu()/wpsa_draw()/wpsa_detail()/
// wpsa_sniffer_cb(). Passive promiscuous sniff of beacon(8)/probe-resp(5) WSC
// (WPS) information elements, with V1's HIGH-CONFIDENCE filter: an AP is listed
// only if a PIN config method was actually observed (Config Methods attr) AND it
// is not AP-Setup-Locked - near-zero false positives. Channel hop 1..13 every
// 320 ms with two active wildcard probe requests per hop to force probe
// responses (where Config Methods is reliably present).
//
// Pixel layout (identical to V1): dark taskbar 0x0841 (0..15) + orange hairline
// at y=16, "WPS Auditor  chN  cnt" in orange (565:255,140,0) size 1.5; up to 8
// rows x 12px from y=20, each "BBBBBB SSID c<ch><rssi> LIKELY|OPEN" at size 1,
// orange = WPS1.0-only (LIKELY), red = OPEN (WPS-PIN); navy selection bar, white
// text when selected; "Scanning WPS APs (ch hop)..." in yellow at (10,60) when
// empty; footer bar 0x0841 at H-12 with the legend in 0x5AEB. Detail screen per
// AP reproduced field-for-field.
//
// Ecart: V1 double-buffers into an M5Canvas sprite; the V2 Display facade exposes
// no sprite, so this redraws directly. To keep flicker low the static chrome
// (footer) is drawn once and only the taskbar + list region are repainted each
// 400 ms tick (same cadence as V1), instead of a full-screen clear.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <esp_wifi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/wifi_raw.h"   // raw 802.11 TX enabler (shared, pragma-once)
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/wifi_bands.h" // dual-band hop plan (adds 5GHz on EVIL_DUALBAND / C5)
#include "../../core/marquee.h"    // shared focused-row SSID marquee (unified AP-list scroll)

namespace evil {

namespace wpsa {  // file-scope state shared with the C promiscuous callback

constexpr int MAX = 48;  // V1 WPSA_MAX = 48 (track up to 48 WPS APs)
struct Ap {
  uint8_t  bssid[6];
  char     ssid[33];
  int8_t   rssi;
  uint8_t  channel;
  bool     wps1only;   // no Version2 subelement -> WPS 1.0
  bool     pinMethod;  // PIN config method confirmed
  uint32_t lastSeen;
};
inline Ap           list_[MAX];
inline volatile int count_ = 0;
inline portMUX_TYPE mux_ = portMUX_INITIALIZER_UNLOCKED;

inline int find(const uint8_t* b) {
  for (int i = 0; i < count_; i++)
    if (memcmp(list_[i].bssid, b, 6) == 0) return i;
  return -1;
}

// EXACT V1 wpsa_sniffer_cb: parse WSC IE, confirm PIN method, reject locked.
inline void snifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
  const uint8_t* f = pkt->payload;
  int len = pkt->rx_ctrl.sig_len;
  if (len < 38) return;
  uint16_t fc = f[0] | ((uint16_t)f[1] << 8);
  uint8_t subtype = (fc & 0xF0) >> 4;
  if (subtype != 8 && subtype != 5) return;          // beacon(8) / probe-resp(5)
  const uint8_t* bssid = f + 16;                      // addr3

  char ssid[33] = "";
  bool wps = false, locked = false, pinM = false, pbc = false, cfgKnown = false;
  bool ver2 = false;
  int i = 36;                                         // IEs after hdr(24)+fixed(12)
  while (i + 2 <= len) {
    uint8_t id = f[i], l = f[i + 1];
    if (i + 2 + l > len) break;
    const uint8_t* d = f + i + 2;
    if (id == 0) {                                    // SSID
      uint8_t sl = l > 32 ? 32 : l;
      memcpy(ssid, d, sl); ssid[sl] = 0;
    } else if (id == 221 && l >= 4 &&
               d[0] == 0x00 && d[1] == 0x50 && d[2] == 0xF2 && d[3] == 0x04) {
      wps = true;
      int j = 4;
      while (j + 4 <= l) {                            // WSC attrs: 2B id, 2B len BE
        uint16_t aid  = ((uint16_t)d[j] << 8) | d[j + 1];
        uint16_t alen = ((uint16_t)d[j + 2] << 8) | d[j + 3];
        if (j + 4 + alen > l) break;
        const uint8_t* av = d + j + 4;
        if (aid == 0x1057 && alen >= 1) locked = (av[0] == 1);         // Setup Locked
        else if ((aid == 0x1008 || aid == 0x1053) && alen >= 2) {      // Config Methods
          uint16_t cm = ((uint16_t)av[0] << 8) | av[1];
          cfgKnown = true;
          pbc  = (cm & (0x0080 | 0x0280 | 0x0480)) != 0;
          pinM = (cm & (0x0004 | 0x0008 | 0x0100)) != 0;
        } else if (aid == 0x1049 && alen >= 4 &&                        // Vendor Ext
                   av[0] == 0x00 && av[1] == 0x37 && av[2] == 0x2A) {   // WFA
          uint16_t k = 3;
          while (k + 2 <= alen) {
            uint8_t sid = av[k], slen = av[k + 1];
            if (k + 2 + slen > alen) break;
            if (sid == 0x00) ver2 = true;                              // Version2
            k += 2 + slen;
          }
        }
        j += 4 + alen;
      }
    }
    i += 2 + l;
  }
  if (!wps) return;
  (void)pbc;
  if (!cfgKnown || !pinM) return;   // PIN method not confirmed -> ignore
  if (locked) return;               // locked -> ignore

  portENTER_CRITICAL(&mux_);
  int idx = find(bssid);
  if (idx < 0 && count_ < MAX) { idx = count_++; memcpy(list_[idx].bssid, bssid, 6); }
  if (idx >= 0) {
    if (ssid[0]) memcpy(list_[idx].ssid, ssid, 33);
    list_[idx].rssi      = pkt->rx_ctrl.rssi;
    list_[idx].channel   = pkt->rx_ctrl.channel;
    list_[idx].wps1only  = !ver2;
    list_[idx].pinMethod = true;
    list_[idx].lastSeen  = millis();
  }
  portEXIT_CRITICAL(&mux_);
}

}  // namespace wpsa

class WpsAuditModule : public Module {
 public:
  const char* name() const override { return "WPS Auditor"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    // V1 wpsAuditorMenu() forces pure STA and never calls WiFi.begin: drop any
    // softAP/APSTA the arbiter left up and any saved-cred association wifiStaUp()
    // started, so the promiscuous channel-hop sniff is not pinned to a home channel.
    esp_wifi_set_mode(WIFI_MODE_STA);
    esp_wifi_start();
    delay(50);   // V1 wpsAuditorMenu(): 50 ms settle after esp_wifi_start() before promiscuous
    esp_wifi_disconnect();
    portENTER_CRITICAL(&wpsa::mux_); wpsa::count_ = 0; portEXIT_CRITICAL(&wpsa::mux_);
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(wpsa::snifferCb);
    esp_wifi_set_promiscuous(true);
    bands::ensureDualBand();   // allow 5GHz channels on the C5 (no-op elsewhere)
    ch_ = 1;
    esp_wifi_set_channel(ch_, WIFI_SECOND_CHAN_NONE);
    sel_ = 0; top_ = 0; detail_ = false; firstDraw_ = true;
    lastHop_ = lastDraw_ = millis();
    return true;
  }

  Tick loop(Context& ctx) override {
    uint32_t now = millis();
    int cnt;
    portENTER_CRITICAL(&wpsa::mux_); cnt = wpsa::count_; portEXIT_CRITICAL(&wpsa::mux_);

    if (detail_) {
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) { detail_ = false; firstDraw_ = true; lastDraw_ = 0; }
      return Tick::CONTINUE;
    }

    switch (ctx.nav) {
      case Nav::BACK:   return Tick::DONE;
      case Nav::DOWN:   if (cnt > 0) { sel_ = (sel_ + 1) % cnt; lastDraw_ = 0; } break;
      case Nav::UP:     if (cnt > 0) { sel_ = (sel_ - 1 + cnt) % cnt; lastDraw_ = 0; } break;
      case Nav::SELECT: if (cnt > 0) { drawDetail(ctx); detail_ = true; return Tick::CONTINUE; } break;
      default: break;
    }
    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + 8) top_ = sel_ - 7;

    // Channel hop 1..13 + two active wildcard probe requests (V1 cadence 320 ms).
    if (now - lastHop_ > 320) {
      lastHop_ = now;
      ch_ = bands::next(ch_);   // 2.4GHz + 5GHz (36-165) on the dual-band C5
      esp_wifi_set_channel(ch_, WIFI_SECOND_CHAN_NONE);
      delay(4); sendProbe(); delay(4); sendProbe();
    }
    if (firstDraw_ || now - lastDraw_ > 400) { lastDraw_ = now; draw(ctx, cnt); }
    else if (mq_.advance(ctx.display, focW_, focSz_)) lastDraw_ = 0;   // scroll the focused WPS SSID via the normal redraw
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    radio().release();
    waitMsg(ctx, "WPS Auditor stopped");   // V1: waitAndReturnToMenu("WPS Auditor stopped")
  }

 private:
  static constexpr Color kOrange = 0xFC60;  // V1 color565(255,140,0)
  static constexpr Color kBar    = 0x0841;  // taskbar / footer bg
  static constexpr Color kLegend = 0x5AEB;  // footer legend

  // V1 waitAndReturnToMenu(): clear, size 1.5, menuTextUnfoc, single line centered
  // horizontally (charWidth 10) and vertically, held a fixed 1500ms (NO key wait).
  void waitMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (d.width() < 240) ? (W - d.textWidth(msg)) / 2 : (W - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10; Mini: textWidth-centered + clamp
    if (startX < 0) startX = 0;
    int startY = (H - lay::px(d, 12)) / 2;            // V1: single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                      // V1: 1.5s hold then drawMenu()
  }

  // Wildcard broadcast probe request to force probe responses (V1 sendProbeRequest).
  void sendProbe() {
    uint8_t mac[6];                                       // V1: fresh random MAC per probe
    for (int i = 0; i < 6; ++i) mac[i] = random(0x00, 0xFF);
    uint8_t frame[] = {
        0x40, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,              // DA broadcast
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],  // SA (random, V1)
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],  // BSSID = SA (V1)
        0x00, 0x00,                                       // seq
        0x00, 0x00,                                       // SSID IE, wildcard (len 0)
        0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c  // supported rates
    };
    esp_wifi_80211_tx(WIFI_IF_STA, frame, sizeof(frame), false);
  }

  void draw(Context& ctx, int /*cnt*/) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();

    static wpsa::Ap snap[wpsa::MAX];
    int n;
    portENTER_CRITICAL(&wpsa::mux_);
    n = wpsa::count_;
    for (int i = 0; i < n; i++) snap[i] = wpsa::list_[i];
    portEXIT_CRITICAL(&wpsa::mux_);

    if (firstDraw_) {
      d.clear(theme().menuBg);
      d.fillRect(0, H - lay::px(d, 12), W, lay::px(d, 12), kBar);       // static footer
      d.setText(kLegend, kBar, lay::body(d));
      d.text(lay::px(d, 2), H - lay::px(d, 10), d.width() < 240 ? "ENT=dtl RED/ORG BK=x" : "ENT=dtl RED=opn ORG=wps1 BK=x");
      firstDraw_ = false;
    }

    // Taskbar (ch / count change each frame).
    d.fillRect(0, 0, W, lay::px(d, 16), kBar);
    d.drawFastHLine(0, lay::px(d, 16), W, kOrange);
    d.setText(kOrange, kBar, lay::title(d));
    char hdr[40];
    snprintf(hdr, sizeof(hdr), "WPS Auditor  ch%-2d  %d", ch_, n);
    d.text(lay::px(d, 4), lay::px(d, 2), hdr);

    // List region (y 17 .. H-12).
    d.fillRect(0, lay::px(d, 17), W, (H - lay::px(d, 12)) - lay::px(d, 17), theme().menuBg);
    d.setText(color::White, theme().menuBg, lay::body(d));
    const int rh = d.fontHeight() + lay::px(d, 4);   // body 8 + 4 = 12 pitch on Cardputer
    int y = lay::px(d, 20); const int maxVis = 8;
    for (int oi = top_; oi < n && oi < top_ + maxVis; oi++) {
      wpsa::Ap& a = snap[oi];
      bool seld = (oi == sel_);
      if (seld) d.fillRect(0, y, W, rh, theme().menuSelBg);
      Color fg  = a.wps1only ? kOrange : color::Red;
      Color txt = seld ? color::White : fg;   // V1: TFT_WHITE on the selected row
      Color bg  = seld ? theme().menuSelBg : theme().menuBg;
      const char* nm = a.ssid[0] ? a.ssid : "(hidden)";
      // scroll the focused WPS SSID within its fixed 9-char field when it overflows
      // (unified AP-list marquee); the bssid prefix + trailing meta stay put (fixed-width field).
      char nmwin[20]; const char* nmShown = nm;
      if (seld) {
        int cw = (int)(6 * lay::body(d)); int availW = 9 * cw;
        mq_.setFocus((uint32_t)oi, nm);
        mq_.visible(d, nmwin, sizeof nmwin, availW, lay::body(d));
        nmShown = nmwin; focW_ = availW; focSz_ = lay::body(d);
      }
      d.setText(txt, bg, lay::body(d));   // (re)set after any marquee measurement
      char row[72];
      snprintf(row, sizeof(row), "%02X%02X%02X %-9.9s c%-2d%4d %s",
               a.bssid[3], a.bssid[4], a.bssid[5], nmShown,
               a.channel, a.rssi, a.wps1only ? "LIKELY" : "OPEN");
      d.text(lay::px(d, 2), y + lay::px(d, 2), row);
      y += rh;
    }
    if (n == 0) {
      d.setText(color::Yellow, theme().menuBg, lay::body(d));   // long string: 1.0 to fit 240px width
      d.text(lay::px(d, 10), lay::px(d, 60), "Scanning WPS APs (ch hop)...");
    }
    d.flush();
  }

  void drawDetail(Context& ctx) {
    Display& d = ctx.display;
    wpsa::Ap a; bool ok = false;
    portENTER_CRITICAL(&wpsa::mux_);
    if (sel_ >= 0 && sel_ < wpsa::count_) { a = wpsa::list_[sel_]; ok = true; }
    portEXIT_CRITICAL(&wpsa::mux_);
    if (!ok) return;

    d.clear(theme().menuBg);
    d.setText(a.wps1only ? kOrange : color::Red, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 4), lay::px(d, 2), a.wps1only ? "LIKELY (WPS1.0)" : "OPEN (WPS-PIN)");

    char l[56];
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));   // V1 body lines at size 1
    const int rh = d.fontHeight() + lay::px(d, 6);   // body 8 + 6 = 14 pitch on Cardputer
    int y = lay::px(d, 24);
    snprintf(l, sizeof(l), "SSID : %s", a.ssid[0] ? a.ssid : "(hidden)"); d.text(lay::px(d, 4), y, l); y += rh;
    snprintf(l, sizeof(l), "BSSID: %02X:%02X:%02X:%02X:%02X:%02X",
             a.bssid[0], a.bssid[1], a.bssid[2], a.bssid[3], a.bssid[4], a.bssid[5]);
    d.text(lay::px(d, 4), y, l); y += rh;
    snprintf(l, sizeof(l), "Channel : %d", a.channel); d.text(lay::px(d, 4), y, l); y += rh;
    snprintf(l, sizeof(l), "RSSI : %d dBm", a.rssi); d.text(lay::px(d, 4), y, l); y += rh;
    snprintf(l, sizeof(l), "WPS : %s, PIN confirme", a.wps1only ? "1.0" : "2.0"); d.text(lay::px(d, 4), y, l); y += rh;
    d.setText(kLegend, theme().menuBg, lay::body(d));   // long footer legend: keep 1.0
    d.text(lay::px(d, 4), d.height() - lay::px(d, 13), d.width() < 240 ? "reaver=BSSID BK" : "reaver target=BSSID BKSP=back");
    d.flush();
  }

  uint8_t  ch_ = 1;
  int      sel_ = 0, top_ = 0;
  bool     detail_ = false, firstDraw_ = true;
  uint32_t lastHop_ = 0, lastDraw_ = 0;
  Marquee  mq_;                 // focused WPS-SSID scroll (shared AP-list marquee)
  int      focW_ = 0; float focSz_ = 1.0f;
};

}  // namespace evil
