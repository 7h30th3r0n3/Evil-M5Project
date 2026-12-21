#pragma once
// Sniff Raw Clients - FAITHFUL port of V1 sniffNetwork() (menu idx 28). V1 sniffs
// the traffic of the stations connected to the device's OWN access point and writes
// it to a pcap (/evil/sniffer/ClientSniff_XX.pcap, LINKTYPE 105), gating on
// getConnectedPeopleCount() ("No client connected"). The earlier V2 draft replaced
// this with an unrelated promiscuous MAC lister; this restores the real tool.
//
// V1 relied on an AP already deployed by the portal. The V2 radio model brings WiFi
// down between modules, so there is no persistent AP to reuse: this module RAISES
// its own open softAP (the "(ou lever un AP)" path), then promiscuously captures the
// DATA frames on the AP channel - exactly V1 recordPacketToPCAPFile_MITM: data
// frames only (type 2), skipping null-data and IPv4/IPv6 multicast destinations.
//
// Capture runs in the WiFi RX callback (classify + enqueue to a byte ring, no SD
// there); the app task drains the ring to SD with a wdt reset (raw_sniff.h pattern).
// V1's entry bail ("No client connected..") and auto-exit when clients hit 0 are
// tied to reusing a resident portal AP that already has stations: because this
// module brings its OWN AP up (it starts with 0 clients), those two paths cannot
// apply (they would bail/exit instantly), so the loop screen is V1's sniffNetwork
// screen verbatim - header + "[Total]" + blinking cursor, no extra status lines.
// On exit it shows V1's "Stopping Sniffing..." popup before the menu returns.
#include <Arduino.h>
#include <WiFi.h>
#include <cstring>
#include <esp_wifi.h>
#include <esp_task_wdt.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

class SniffClientsModule : public Module {
 public:
  const char* name() const override { return "Sniff Raw Clients"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 40; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    saved_ = 0; head_ = tail_ = dropped_ = 0;
    cursorOn_ = true; lastBlink_ = 0;

    sdOk_ = false;
    if (storage().sdOk()) {
      for (int id = 0; id < 256; ++id) {
        char p[48];
        snprintf(p, sizeof(p), "/evil/sniffer/ClientSniff_%02X.pcap", id);
        if (!storage().exists(p)) { strncpy(path_, p, sizeof(path_)); path_[sizeof(path_) - 1] = 0; break; }
      }
      file_ = storage().open(path_, "w", true);   // makeParent -> /evil/sniffer
      if (file_) { writePcapHeader(); sdOk_ = true; }
    }
    if (!sdOk_) strncpy(path_, "(no SD - counters only)", sizeof(path_));

    // Raise our own open softAP so clients can connect and be sniffed (V1 reused
    // the portal AP; the V2 radio model has none resident, so we bring one up).
    WiFi.mode(WIFI_AP);
    IPAddress apIP(192, 168, 4, 1);
    WiFi.softAPConfig(apIP, apIP, IPAddress(255, 255, 255, 0));
    WiFi.softAP(kApSsid, nullptr, kApChannel, false, 10);

    s_self = this;
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&rxTrampoline);
    esp_wifi_set_channel(kApChannel, WIFI_SECOND_CHAN_NONE);

    drawHeader(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) return Tick::DONE;  // V1 ENTER/BACKSPACE

    evilWdtFeed();
    drainToSd();
    drawCounters(ctx);
    delay(5);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    esp_wifi_set_promiscuous(false);
    s_self = nullptr;
    drainToSd();
    if (file_) { file_.flush(); file_.close(); }
    WiFi.softAPdisconnect(true);
    Serial.printf("[clientsniff] stop, %lu frames saved\n", (unsigned long)saved_);
    radio().release();
    waitMsg(ctx, "Stopping Sniffing...");   // V1 waitAndReturnToMenu("Stopping Sniffing...")
  }

 private:
  static constexpr const char* kApSsid   = "Evil-M5-AP";
  static constexpr uint8_t     kApChannel = 1;
  static constexpr size_t      RING   = 12288;   // byte FIFO: SPSC (cb -> app task)
  // V1 wrote incl_len = orig_len = sig_len with no cap. 2346 = max 802.11 MPDU
  // (2304 MSDU + 42 header/crypto), so no real data frame is truncated: parity
  // with V1's uncapped sniffFile.write while bounding the static drain buffer.
  static constexpr uint16_t    MAXFRM = 2346;

  struct __attribute__((packed)) PcapHdr {
    uint32_t magic; uint16_t vmaj, vmin; int32_t zone; uint32_t sig, snap, net;
  };
  struct __attribute__((packed)) RecHdr {
    uint32_t ts_sec, ts_usec, incl_len, orig_len;
  };

  void writePcapHeader() {
    PcapHdr h;
    h.magic = 0xa1b2c3d4; h.vmaj = 2; h.vmin = 4; h.zone = 0;
    h.sig = 0; h.snap = 65535; h.net = 105;      // LINKTYPE_IEEE802_11
    file_.write((const uint8_t*)&h, sizeof(h));
    file_.flush();
  }

  // --- RX callback (WiFi task): V1 recordPacketToPCAPFile_MITM filter + enqueue ---
  void onRx(const wifi_promiscuous_pkt_t* pkt) {
    uint16_t sig_len = pkt->rx_ctrl.sig_len;
    const uint8_t* frame = pkt->payload;
    if (sig_len < 24) return;

    uint16_t fc = (frame[1] << 8) | frame[0];
    uint8_t ftype = (fc & 0x0C) >> 2;
    uint8_t fsub  = (fc & 0xF0) >> 4;
    bool toDS   = fc & (1 << 8);
    bool fromDS = fc & (1 << 9);

    if (ftype != 0x02) return;                   // data frames only

    // V1: null-data / QoS-null carry no payload -> skip if nothing past the header.
    if (fsub == 0x4 || fsub == 0xC) {
      size_t hlen = 24;
      if (fsub & 0x08) hlen += 2;                // QoS control
      if (fc & 0x8000) hlen += 4;                // HT control (Order bit)
      if (sig_len <= hlen + 4) return;
    }

    uint8_t da[6];
    if (toDS && fromDS)       { if (sig_len < 30) return; memcpy(da, frame + 24, 6); }  // 4-addr (WDS): addr4 at [24..29]
    else if (toDS && !fromDS) memcpy(da, frame + 16, 6);
    else                      memcpy(da, frame + 4, 6);

    bool v4mc = (da[0] == 0x01) && (da[1] == 0x00) && (da[2] == 0x5e) && ((da[3] & 0x80) == 0x00);
    bool v6mc = (da[0] == 0x33) && (da[1] == 0x33);
    if (v4mc || v6mc) return;

    uint16_t wlen = sig_len; if (wlen > MAXFRM) wlen = MAXFRM;
    RecHdr rh;
    rh.ts_sec   = pkt->rx_ctrl.timestamp / 1000000;
    rh.ts_usec  = pkt->rx_ctrl.timestamp % 1000000;
    rh.incl_len = wlen;
    rh.orig_len = sig_len;
    size_t need = sizeof(rh) + wlen;
    size_t h = head_, t = tail_;
    size_t freeb = (t + RING - h - 1) % RING;
    if (need <= freeb) {
      ringPut((const uint8_t*)&rh, sizeof(rh), h);
      ringPut(frame, wlen, h);
      head_ = h;                                 // publish AFTER data (SPSC)
      ++saved_;
    } else ++dropped_;
  }

  void ringPut(const uint8_t* src, size_t n, size_t& h) {
    for (size_t i = 0; i < n; ++i) { ring_[h] = src[i]; h = (h + 1) % RING; }
  }
  bool ringGet(uint8_t* dst, size_t n, size_t& t, size_t h) {
    size_t avail = (h + RING - t) % RING;
    if (avail < n) return false;
    for (size_t i = 0; i < n; ++i) { dst[i] = ring_[t]; t = (t + 1) % RING; }
    return true;
  }

  void drainToSd() {
    if (!sdOk_ || !file_) { tail_ = head_; return; }
    size_t h = head_, t = tail_;
    static uint8_t buf[MAXFRM];
    int guard = 0;
    while (((h + RING - t) % RING) >= sizeof(RecHdr) && guard++ < 64) {
      RecHdr rh; size_t tt = t;
      if (!ringGet((uint8_t*)&rh, sizeof(rh), tt, h)) break;
      uint16_t wlen = rh.incl_len; if (wlen > MAXFRM) wlen = MAXFRM;
      if (!ringGet(buf, wlen, tt, h)) break;     // record not fully present yet
      t = tt;
      file_.write((const uint8_t*)&rh, sizeof(rh));
      file_.write(buf, wlen);
    }
    tail_ = t;
    file_.flush();
  }

  // --- faithful V1 screen (sniffNetwork): size 1.5 inherited from the menu,
  // header in menuTextFocusedColor, counter in menuTextUnFocusedColor, blinking
  // cursor in menuTextFocusedColor. V1 draws the header once then only rewrites
  // the "[Total]" line and the cursor each loop (no clear). ---
  void drawHeader(Context& ctx) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 3), 0, "Sniffing Raw on :");          // V1 setCursor(3,0)+println
    d.text(lay::px(d, 3), d.fontHeight(), path_);           // V1 next println line
    d.flush();
  }

  void drawCounters(Context& ctx) {
    Display& d = ctx.display;
    char l[48];
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    snprintf(l, sizeof(l), "[Total]       : %lu", (unsigned long)saved_);
    d.text(0, lay::px(d, 25), l);               // V1 setCursor(0,25)

    uint32_t now = millis();
    if (now - lastBlink_ >= 1000) { cursorOn_ = !cursorOn_; lastBlink_ = now; }
    d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));
    d.text(0, d.height() - lay::px(d, 16), cursorOn_ ? ">_" : "> ");  // V1 setCursor(0,height-16)
    d.flush();
  }

  // V1 waitAndReturnToMenu(): clear, size 1.5, menuTextUnFocusedColor, single
  // line centered (charWidth 10), held 1500ms before the kernel redraws the menu.
  void waitMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (W - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10
    if (startX < 0) startX = 0;
    int startY = (H - lay::px(d, 12)) / 2;            // V1: single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                      // V1: 1.5s hold then drawMenu()
  }

  static void rxTrampoline(void* buf, wifi_promiscuous_pkt_type_t type) {
    (void)type;
    if (s_self) s_self->onRx((wifi_promiscuous_pkt_t*)buf);
  }

  static SniffClientsModule* s_self;

  volatile uint32_t saved_ = 0, dropped_ = 0;
  uint8_t  ring_[RING];
  volatile size_t head_ = 0, tail_ = 0;
  fs::File file_;
  bool     sdOk_ = false;
  char     path_[48] = {0};
  bool     cursorOn_ = true;
  uint32_t lastBlink_ = 0;
};

inline SniffClientsModule* SniffClientsModule::s_self = nullptr;

}  // namespace evil
