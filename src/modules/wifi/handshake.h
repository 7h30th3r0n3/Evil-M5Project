#pragma once
// Handshake Master - FAITHFUL port of V1 sniffMaster() (menu index 26,
// "Handshake Master"). This is the ESP-NOW MASTER COLLECTOR: slave nodes
// capture 802.11 frames (EAPOL/handshakes) and forward them, fragmented, over
// ESP-NOW; the master reassembles each frame and ARCHIVES it to a single pcap
// (/evil/handshakes/masterSniffer_N.pcap, LINKTYPE 105). The screen is the V1
// per-channel grid: "Total Frames: N" header, a 4-column CH:count grid, and a
// bottom "Last SSID : .." banner.
//
// NOTE: the draft shipped here previously mis-described this as a target-pick +
// deauth + EAPOL-count flow (that is the Deauther / Client Deauth modules). The
// true V1 feature behind the "Handshake Master" menu entry is sniffMaster();
// this port replaces the draft with it, pixel-faithful and SD-complete.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_idf_version.h>
#include <FS.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {
namespace hsmaster {

// --- V1 constants (byte-for-byte) ---
#define HSM_ESPNOW_MAX_DATA_LEN 250
static const uint16_t HSM_MAX_FRAGMENT_SIZE = HSM_ESPNOW_MAX_DATA_LEN - 5;  // 5 = header

typedef struct {
  uint16_t frame_len;
  uint8_t  fragment_number;
  bool     last_fragment;
  uint8_t  boardID;
  uint8_t  frame[HSM_MAX_FRAGMENT_SIZE];
} __attribute__((packed)) wifi_frame_fragment_t;

// V1 channelsList (2.4GHz 1-13 + 5GHz), 37 entries.
static const uint8_t kChannels[] = {
  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
  36, 40, 44, 48, 52, 56, 60, 64,
  100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140,
  149, 153, 157, 161, 165
};
static const size_t kNumCh = sizeof(kChannels) / sizeof(kChannels[0]);

// --- per-channel state ---
static uint16_t s_recvLen[kNumCh];
static uint8_t  s_nextFrag[kNumCh];
static int      s_recvFrames[kNumCh];
static char     s_lastSSID[33];

// --- circular fragment queue (ISR producer / loop consumer) ---
#define HSM_QUEUE_LEN 32
typedef struct { uint8_t data[HSM_ESPNOW_MAX_DATA_LEN]; uint8_t len; } frag_item_t;
static frag_item_t*    s_q = nullptr;
static volatile uint8_t s_qHead = 0, s_qTail = 0;

inline bool qFull()  { return uint8_t(s_qHead + 1) % HSM_QUEUE_LEN == s_qTail; }
inline bool qEmpty() { return s_qHead == s_qTail; }
inline void qPush(const uint8_t* d, uint8_t l) {
  if (qFull() || !s_q) return;
  memcpy(s_q[s_qHead].data, d, l);
  s_q[s_qHead].len = l;
  s_qHead = (s_qHead + 1) % HSM_QUEUE_LEN;
}
inline bool qPop(uint8_t* dst, uint8_t* l) {
  if (qEmpty() || !s_q) return false;
  *l = s_q[s_qTail].len;
  memcpy(dst, s_q[s_qTail].data, *l);
  s_qTail = (s_qTail + 1) % HSM_QUEUE_LEN;
  return true;
}

// ESP-NOW RX callback: push raw bytes to the queue, do SD/compute off-ISR (V1 onRecv).
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
inline void IRAM_ATTR onRecv(const esp_now_recv_info_t* info, const uint8_t* d, int l) {
  (void)info;
#else
inline void IRAM_ATTR onRecv(const uint8_t*, const uint8_t* d, int l) {
#endif
  if (l > HSM_ESPNOW_MAX_DATA_LEN) return;
  qPush(d, (uint8_t)l);
}

}  // namespace hsmaster

class HandshakeModule : public Module {
 public:
  const char* name() const override { return "Handshake Master"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 18; }

  bool enter(Context& ctx) override {
    using namespace hsmaster;
    if (!storage().sdOk()) { noSd_ = true; drawMsg(ctx, "SD required"); return true; }
    noSd_ = false;
    Serial.println(F(">> SniffMaster v3 (queue RAM)"));  // V1 ino L17551

    radio().acquire(Radio::WIFI);
    WiFi.disconnect();

    storage().mkdirs("/evil/tmp");
    storage().mkdirs("/evil/handshakes");
    openPcap();

    memset(s_recvLen, 0, sizeof(s_recvLen));
    memset(s_nextFrag, 0, sizeof(s_nextFrag));
    memset(s_recvFrames, 0, sizeof(s_recvFrames));
    s_lastSSID[0] = '\0';
    s_qHead = s_qTail = 0;
    s_q = (frag_item_t*)malloc(HSM_QUEUE_LEN * sizeof(frag_item_t));
    if (!s_q) { drawMsg(ctx, "Frag alloc failed"); allocFail_ = true; return true; }
    memset(s_q, 0, HSM_QUEUE_LEN * sizeof(frag_item_t));

    if (esp_now_init() != ESP_OK) { drawMsg(ctx, "ESP-NOW fail"); espFail_ = true; return true; }
    esp_now_register_recv_cb(onRecv);

    // V1 lastReceivedFrames[]={0} (ino:17344): seeded to 0 so the incremental
    // redraw (skip when recvFrames==lastFrames) NEVER draws a still-zero channel.
    // Only cells that actually receive a frame (count>0) appear, as in V1. Seeding
    // to -1 forced a full initial grid with every "CH x: 0" cell drawn.
    for (size_t i = 0; i < kNumCh; ++i) { lastFrames_[i] = 0; }
    lastTotal_ = -1;
    lastBanner_[0] = '\0';
    firstDraw_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace hsmaster;
    if (noSd_ || allocFail_ || espFail_) {
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE;
      return Tick::CONTINUE;
    }
    // Drain the fragment queue (V1: while(qPop) handleFragment).
    uint8_t buf[HSM_ESPNOW_MAX_DATA_LEN], l;
    while (qPop(buf, &l)) handleFragment(buf, l);

    drawStatus(ctx);

    if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) return Tick::DONE;  // ENTER/BACKSPACE in V1
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    using namespace hsmaster;
    drawMsg(ctx, "Returning to menu...");   // V1 waitAndReturnToMenu
    delay(900);
    if (!noSd_) {
      if (!espFail_) { esp_now_unregister_recv_cb(); esp_now_deinit(); }
      if (pcap_) { pcap_.flush(); pcap_.close(); }
      if (s_q) { free(s_q); s_q = nullptr; }
      radio().release();
    }
  }

 private:
  // --- PCAP (V1 openPCAP / addFrameToPCAP) ---
  void openPcap() {
    int n = 0; String fn;
    do { fn = "/evil/handshakes/masterSniffer_" + String(n++, HEX) + ".pcap"; } while (storage().exists(fn.c_str()));
    pcap_ = storage().open(fn.c_str(), "w");
    if (!pcap_) return;
    const uint8_t hdr[24] = {0xd4,0xc3,0xb2,0xa1, 0x02,0x00,0x04,0x00,
                             0,0,0,0, 0,0,0,0, 0xff,0xff,0,0, 0x69,0,0,0};
    pcap_.write(hdr, 24); pcap_.flush();
    Serial.printf("PCAP: %s\n", fn.c_str());  // V1 ino L17398
  }

  // Append a reassembled frame (held in a tmp file) to the pcap. V1
  // addFrameToPCAP() ends with evilFS().remove(p) (ino L17411) to delete the tmp file;
  // V2 mirrors that with storage().remove(tmpPath) at the end of this routine.
  void addFrameToPcap(const char* tmpPath, uint32_t len) {
    using namespace hsmaster;
    if (!pcap_) return;
    fs::File f = storage().open(tmpPath, "r", false);
    if (!f) return;
    uint32_t ts = millis(), sec = ts / 1000, usec = (ts % 1000) * 1000;
    pcap_.write((uint8_t*)&sec, 4);
    pcap_.write((uint8_t*)&usec, 4);
    pcap_.write((uint8_t*)&len, 4);
    pcap_.write((uint8_t*)&len, 4);
    uint8_t buf[256];
    int rd;
    while ((rd = f.read(buf, 256)) > 0) pcap_.write(buf, rd);
    pcap_.flush();
    f.close();
    storage().remove(tmpPath);   // V1 evilFS().remove(tmpPath) (ino L17411): drop tmp after archiving
  }

  const char* tmpFile(uint8_t idx) {
    static char p[32];
    snprintf(p, sizeof(p), "/evil/tmp/f%02u.bin", (unsigned)idx);
    return p;
  }

  // V1 extractSSIDFromFrame: 24-byte MAC hdr + 12 fixed params, then IE0 (SSID).
  void extractSSID(const char* tmpPath) {
    using namespace hsmaster;
    fs::File f = storage().open(tmpPath, "r", false);
    if (!f) return;
    uint8_t hdr[36];
    if (f.read(hdr, 36) != 36) { f.close(); return; }
    uint8_t ie[2];
    if (f.read(ie, 2) != 2 || ie[0] != 0 || ie[1] == 0 || ie[1] > 32) { f.close(); return; }
    int got = f.read((uint8_t*)s_lastSSID, ie[1]);
    if (got < 0) got = 0;
    s_lastSSID[got] = '\0';
    f.close();
  }

  // V1 handleFragment: ordered fragment reassembly into a per-channel tmp file.
  void handleFragment(const uint8_t* d, uint8_t len) {
    using namespace hsmaster;
    auto* rx = (const wifi_frame_fragment_t*)d;
    if (len < 5 || len < rx->frame_len + 5) return;
    uint8_t id = rx->boardID;
    if (id == 0 || id > kNumCh) return;
    size_t idx = id - 1;

    if (rx->fragment_number != s_nextFrag[idx]) {   // out of order -> reset
      s_recvLen[idx] = 0; s_nextFrag[idx] = 0;
      storage().remove(tmpFile(idx));   // V1 evilFS().remove(tmpFile(idx)) (ino L17465): drop partial
      return;
    }
    // first fragment opens "w" (truncate), rest append.
    fs::File f = storage().open(tmpFile(idx), s_nextFrag[idx] == 0 ? "w" : "a", false);
    if (!f) return;
    f.write(rx->frame, rx->frame_len);
    f.close();

    s_recvLen[idx] += rx->frame_len;
    s_nextFrag[idx]++;

    if (rx->last_fragment) {
      extractSSID(tmpFile(idx));
      addFrameToPcap(tmpFile(idx), s_recvLen[idx]);
      s_recvFrames[idx]++;
      s_recvLen[idx] = 0;
      s_nextFrag[idx] = 0;
    }
  }

  // V1 displayStatus: incremental redraw (only changed cells), pixel layout.
  void drawStatus(Context& ctx) {
    using namespace hsmaster;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();

    if (firstDraw_) { d.clear(theme().menuBg); firstDraw_ = false; }

    int total = 0;
    for (size_t i = 0; i < kNumCh; ++i) total += s_recvFrames[i];
    if (total != lastTotal_) {
      d.fillRect(0, 0, W, lay::px(d, 10), theme().menuBg);
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      char t[32]; snprintf(t, sizeof(t), "Total Frames: %d", total);
      d.text(lay::px(d, 5), lay::px(d, 5), t);
      lastTotal_ = total;
    }

    const int C = 4;
    int rows = (kNumCh + C - 1) / C;
    int w = W / C;
    int h = (H - lay::px(d, 20)) / rows;
    for (size_t i = 0; i < kNumCh; ++i) {
      if (s_recvFrames[i] == lastFrames_[i]) continue;
      int col = i % C, row = i / C;
      int x = col * w, y = lay::px(d, 15) + row * h;
      d.fillRect(x, y, w, h, theme().menuBg);
      // V1 border = menuTextFocusedColor (ino L17521), cell text inherits
      // menuTextUnFocusedColor (set at ino L17501, never overridden in the grid
      // loop) -> WHITE at defaults, not Green.
      d.drawRect(x, y, w, h, theme().menuTextFocus);
      char t[20]; snprintf(t, sizeof(t), "CH %d: %d", kChannels[i], s_recvFrames[i]);
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      int tw = d.textWidth(t);
      int ox = (w - tw) / 2; if (d.width() < 240 && ox < 0) ox = 0;   // AWOK Mini: a wide label can't fit a 32px column -> left-align rather than center-clip both sides
      d.text(x + ox, y + (h - lay::px(d, 6)) / 2, t);
      lastFrames_[i] = s_recvFrames[i];
    }

    if (s_lastSSID[0] && strcmp(lastBanner_, s_lastSSID) != 0) {
      int y = H - lay::px(d, 15);
      d.fillRect(0, y, W, lay::px(d, 10), theme().menuBg);
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      char t[48]; snprintf(t, sizeof(t), "Last SSID : %s", s_lastSSID);
      int mc = (W - lay::px(d, 5)) / 6; if (mc > 0 && (int)strlen(t) > mc) t[mc] = 0;   // cut the banner to the drawable width (no-op on >=240)
      d.text(lay::px(d, 5), y, t);
      strncpy(lastBanner_, s_lastSSID, sizeof(lastBanner_) - 1);
      lastBanner_[sizeof(lastBanner_) - 1] = '\0';
    }
    d.flush();
  }

  void drawMsg(Context& ctx, const char* m) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 10), d.height() / 2 - lay::px(d, 8), m);
    d.setText(color::DarkGray, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 10), d.height() / 2 + lay::px(d, 14), "` back");
    d.flush();
  }

  bool pcapReady_ = false;
  bool noSd_ = false, allocFail_ = false, espFail_ = false;
  fs::File pcap_;
  int  lastFrames_[hsmaster::kNumCh];
  int  lastTotal_ = -1;
  char lastBanner_[33] = "";
  bool firstDraw_ = true;
};

}  // namespace evil
