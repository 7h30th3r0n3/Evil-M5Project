#pragma once
// WiFi Raw Sniffing - FAITHFUL port of V1 allTrafficSniffer() + its full pcap
// capture path (recordPacketToPCAPFile_snifferAll + writePCAPHeader_snifferAll).
// The draft DROPPED the SD pcap capture; this RESTORES it, byte-compatible:
// LINKTYPE 105 (802.11), per-frame pcaprec header, V1 FCS trim per subtype,
// EAPOL LLC/SNAP detection, exact on-screen counter layout. All promiscuous
// packets are classified in the RX callback and queued into a byte ring; the
// app task (loop) drains the ring to SD with a wdt reset, so no SD write runs
// in WiFi callback context. Device-agnostic: Display/Nav/key/Storage/radio.
#include <Arduino.h>
#include <cstring>
#include <esp_wifi.h>
#include <esp_task_wdt.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/wifi_bands.h"   // dual-band hop plan (adds 5GHz on EVIL_DUALBAND / C5)

namespace evil {

class RawSniffModule : public Module {
 public:
  const char* name() const override { return "WiFi Raw Sniffing"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    beacon_ = eapol_ = preq_ = presp_ = deauth_ = total_ = 0;
    head_ = tail_ = dropped_ = 0;
    chan_ = 1; paused_ = false; cursorOn_ = true; lastBlink_ = 0;

    // V1 allTrafficSniffer: aborts to menu if SD/dir/file is unavailable (no
    // counters-only mode) and names the file RawSniff_%02X.pcap with id =
    // (highest existing hex id) + 1 (findNextAvailableFileID). enter() returns
    // false aborts cleanly; exit() is NOT called, so release the radio here.
    sdOk_ = false;
    if (!storage().sdOk()) { radio().release(); return false; }
    int nextId = 0;
    fs::File dir = storage().open("/evil/sniffer", "r", false);
    if (dir) {
      for (fs::File e = dir.openNextFile(); e; e = dir.openNextFile()) {
        if (!e.isDirectory()) {
          String fn = e.name(); int sl = fn.lastIndexOf('/'); if (sl >= 0) fn = fn.substring(sl + 1);
          if (fn.startsWith("RawSniff_")) {
            int fileID = (int)strtol(fn.substring(9, 11).c_str(), nullptr, 16);
            if (fileID >= nextId) nextId = fileID + 1;
          }
        }
        e.close();
      }
      dir.close();
    }
    if (nextId > 255) nextId = 255;
    snprintf(path_, sizeof(path_), "/evil/sniffer/RawSniff_%02X.pcap", nextId);
    file_ = storage().open(path_, "w", true);  // makeParent -> /evil/sniffer
    if (!file_) { radio().release(); return false; }
    writePcapHeader();
    sdOk_ = true;

    s_self = this;
    esp_wifi_set_promiscuous(true);                 // Tab5: macro-routed to the C6 (c6_wifi_shim.h)
    bands::ensureDualBand();                        // allow 5GHz channels on the C5 (no-op elsewhere)
    esp_wifi_set_promiscuous_rx_cb(&rxTrampoline);
    esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE);

    drawHeader(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    // Exit on ENTER or BACK (V1 KEY_ENTER / KEY_BACKSPACE).
    if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) return Tick::DONE;
    // Channel -/+ : LEFT/RIGHT where present, plus UP/DOWN (free here) so the 2-button StickS3
    // (no LEFT/RIGHT) can change channel; the wrap 1<->14 lets its DOWN reach every channel.
    if (ctx.nav == Nav::LEFT  || ctx.nav == Nav::DOWN) { chan_ = bands::prev(chan_); esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE); }
    if (ctx.nav == Nav::RIGHT || ctx.nav == Nav::UP)   { chan_ = bands::next(chan_); esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE); }
    // Pause toggle on 'p' (V1 'p').
    if (ctx.key == 'p') paused_ = !paused_;

    evilWdtFeed();
    drainToSd();
    drawCounters(ctx);
    delay(10);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    esp_wifi_set_promiscuous_rx_cb(nullptr);        // Tab5: macro-routed to the C6
    esp_wifi_set_promiscuous(false);
    s_self = nullptr;
    drainToSd();
    if (file_) { file_.flush(); file_.close(); }
    radio().release();
    // V1 allTrafficSniffer ended with waitAndReturnToMenu("Stopping Sniffing...").
    Display& d = ctx.display; d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d)); d.text(lay::px(d, 10), d.height() / 2 - lay::px(d, 8), "Stopping Sniffing...");
    d.flush(); delay(900);
  }

 private:
  // ---- V1 pcap structs (packed on-wire layout) ----
  struct __attribute__((packed)) PcapHdr {
    uint32_t magic; uint16_t vmaj, vmin; int32_t zone; uint32_t sig, snap, net;
  };
  struct __attribute__((packed)) RecHdr {
    uint32_t ts_sec, ts_usec, incl_len, orig_len;
  };

  static constexpr size_t RING = 12288;   // byte FIFO: SPSC (cb -> app task)
  static constexpr uint16_t MAXFRM = 2346;   // full 802.11 MPDU (match sniff_clients): no A-MSDU/large-frame clip

  void writePcapHeader() {
    PcapHdr h;
    h.magic = 0xa1b2c3d4; h.vmaj = 2; h.vmin = 4; h.zone = 0;
    h.sig = 0; h.snap = 65535; h.net = 105;   // LINKTYPE_IEEE802_11
    file_.write((const uint8_t*)&h, sizeof(h));
    file_.flush();
  }

  // --- RX callback (WiFi task): classify + enqueue. No SD here. ---
  static bool isEapol(const uint8_t* p, int len) {
    if (len < (24 + 8 + 4)) return false;
    if (p[24]==0xAA&&p[25]==0xAA&&p[26]==0x03&&p[27]==0x00&&p[28]==0x00&&p[29]==0x00&&p[30]==0x88&&p[31]==0x8E) return true;
    if ((p[0] & 0x0F) == 0x08) {
      if (p[26]==0xAA&&p[27]==0xAA&&p[28]==0x03&&p[29]==0x00&&p[30]==0x00&&p[31]==0x00&&p[32]==0x88&&p[33]==0x8E) return true;
    }
    return false;
  }

  void onRx(const wifi_promiscuous_pkt_t* pkt) {
    if (paused_) return;
    uint16_t sig_len = pkt->rx_ctrl.sig_len;
    const uint8_t* frame = pkt->payload;
    uint16_t fc = (frame[1] << 8) | frame[0];
    uint8_t ftype = (fc >> 2) & 0x03;
    uint8_t fsub  = (fc & 0xF0) >> 4;

    // V1: strip 4-byte FCS for these subtypes before writing.
    uint16_t wlen = sig_len;
    if (fsub==0x08||fsub==0x04||fsub==0x05||fsub==0x0D||fsub==0x0B||fsub==0x0C) {
      if (wlen >= 4) wlen -= 4;
    }
    uint16_t olen = wlen;               // V1: orig_len = incl_len = FCS-trimmed sig_len
    if (wlen > MAXFRM) wlen = MAXFRM;   // snaplen-bound a single record

    // enqueue [RecHdr][wlen bytes] into the byte ring if it fits.
    RecHdr rh;
    rh.ts_sec  = pkt->rx_ctrl.timestamp / 1000000;
    rh.ts_usec = pkt->rx_ctrl.timestamp % 1000000;
    rh.incl_len = wlen;
    rh.orig_len = olen;
    size_t need = sizeof(rh) + wlen;
    size_t h = head_, t = tail_;
    size_t freeb = (t + RING - h - 1) % RING;
    if (need <= freeb) {
      ringPut((const uint8_t*)&rh, sizeof(rh), h);
      ringPut(frame, wlen, h);
      head_ = h;              // publish AFTER data (SPSC)
    } else {
      ++dropped_;
    }

    // classify counters (V1 order: EAPOL first, else management subtypes).
    if (isEapol(frame, sig_len)) ++eapol_;
    else if (ftype == 0) {
      switch (fsub) {
        case 0x08: ++beacon_; break;
        case 0x04: ++preq_;   break;
        case 0x05: ++presp_;  break;
        case 0x0C: ++deauth_; break;
        default: break;
      }
    }
    ++total_;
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

  // --- drain ring to SD (app task) ---
  void drainToSd() {
    if (!sdOk_ || !file_) { tail_ = head_; return; }
    size_t h = head_, t = tail_;
    static uint8_t buf[MAXFRM];   // static: keep it off the task stack
    int guard = 0;
    while (((h + RING - t) % RING) >= sizeof(RecHdr) && guard++ < 64) {
      RecHdr rh;
      size_t tt = t;
      if (!ringGet((uint8_t*)&rh, sizeof(rh), tt, h)) break;
      uint16_t wlen = rh.incl_len; if (wlen > MAXFRM) wlen = MAXFRM;
      if (!ringGet(buf, wlen, tt, h)) break;   // record not fully present yet
      t = tt;
      file_.write((const uint8_t*)&rh, sizeof(rh));
      file_.write(buf, wlen);
    }
    tail_ = t;
    file_.flush();
  }

  // --- faithful V1 screen: V1 allTrafficSniffer never calls setTextSize, so it
  // renders at the inherited menuTextSize (default 1.5). ---
  void drawHeader(Context& ctx) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));   // V1 menuTextFocusedColor
    d.text(lay::px(d, 3), 0, "Sniffing Raw on :");
    const char* shown = path_;
    if (d.width() < 240) { const char* sl = strrchr(path_, '/'); if (sl) shown = sl + 1; }   // AWOK Mini: show the basename so the full path doesn't run off the right edge
    d.text(lay::px(d, 3), d.fontHeight(), shown);
    d.flush();
  }

  void drawCounters(Context& ctx) {
    Display& d = ctx.display;
    int lh = d.fontHeight();
    char l[40];
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));   // V1 menuTextUnFocusedColor
    snprintf(l, sizeof(l), "     < [Channel]: %d > ", chan_); d.text(0, lay::px(d, 25), l);
    int y = lay::px(d, 42);
    snprintf(l, sizeof(l), "[Beacon]      : %d ", (int)beacon_); d.text(0, y, l); y += lh;
    snprintf(l, sizeof(l), "[EAPOL]       : %d ", (int)eapol_);  d.text(0, y, l); y += lh;
    snprintf(l, sizeof(l), "[Deauth]      : %d ", (int)deauth_); d.text(0, y, l); y += lh;
    snprintf(l, sizeof(l), "[ProbeReq]    : %d ", (int)preq_);   d.text(0, y, l); y += lh;
    snprintf(l, sizeof(l), "[ProbeResp]   : %d ", (int)presp_);  d.text(0, y, l); y += lh;
    snprintf(l, sizeof(l), "[Total]       : %d ", (int)total_);  d.text(0, y, l);

    uint32_t now = millis();
    if (now - lastBlink_ >= 1000) { cursorOn_ = !cursorOn_; lastBlink_ = now; }
    d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));   // V1 menuTextFocusedColor
    d.text(0, d.height() - lay::px(d, 16), cursorOn_ ? ">_" : "> ");

    if (paused_) {
      d.setText(color::White, color::Red, lay::title(d));
      d.text(d.width() - lay::px(d, 70), d.height() - lay::px(d, 12), " PAUSE ");
    } else {
      d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));   // V1 menuTextFocusedColor
      d.text(d.width() - lay::px(d, 80), d.height() - lay::px(d, 12), "        ");
    }
    d.flush();
  }

  static void rxTrampoline(void* buf, wifi_promiscuous_pkt_type_t type) {
    (void)type;
    if (s_self) s_self->onRx((wifi_promiscuous_pkt_t*)buf);
  }

  static RawSniffModule* s_self;

  // counters (written in cb, read in loop)
  volatile uint32_t beacon_, eapol_, preq_, presp_, deauth_, total_, dropped_;
  // byte ring (SPSC)
  uint8_t  ring_[RING];
  volatile size_t head_ = 0, tail_ = 0;
  // sd
  fs::File file_;
  bool     sdOk_ = false;
  char     path_[40] = {0};
  // ui / state
  uint8_t  chan_ = 1;
  volatile bool paused_ = false;
  bool     cursorOn_ = true;
  uint32_t lastBlink_ = 0;
};

inline RawSniffModule* RawSniffModule::s_self = nullptr;

}  // namespace evil
