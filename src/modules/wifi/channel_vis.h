#pragma once
// WiFi Channel Visualizer - promiscuous 2.4GHz AP histogram (restored V2 behavior).
// Rather than a plain WiFi.scanNetworks() AP count, this runs the radio in PROMISCUOUS
// mode and fast-hops channels 1..13, counting each AP ONCE (dedup by BSSID) on its REAL
// channel - read from the beacon/probe-response DS Parameter Set element (tag id 3),
// not the dwell channel (the ESP32 RX front-end is wide and hears adjacent channels,
// which would over-count). This catches more APs than a scan (incl. hidden SSIDs) and
// places each on the channel it actually transmits on, with channel verification +
// uniqueness. The histogram is the V1 look: 13 colored bars with a 3D shadow triangle
// and border, a 6-step Y axis rounding up to the next multiple of 5, full-width grid
// lines, and colored channel numbers under each bar. Exits on ENTER (V1) or BACK.
// Device-agnostic: Display/Nav + RadioArbiter + runtime theme() colors.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <WiFi.h>
#include <esp_wifi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"   // responsive lay::px / lay::body
#include "../../core/wifi_bands.h"   // dual-band hop plan (adds 5GHz on EVIL_DUALBAND / C5)

namespace evil {

// Promiscuous AP table (the RX callback has no user context, so this is file-scope).
// REAL-TIME: each AP carries a last-seen timestamp and the histogram counts only APs
// heard within a sliding window (kApTtlMs). An AP that stops beaconing ages out and its
// bar drops - previously the dedup was permanent (g_cnt only ever incremented), so a
// once-seen AP stayed counted forever even after power-off (user: "ne perd jamais les
// wifi qu'il a vu, c'est cense etre en temps reel"). We credit each AP's REAL channel
// (DS Param Set), deduped by BSSID.
namespace chanvis_detail {
static constexpr int kMaxAps = 160;
static constexpr uint32_t kApTtlMs = 5000;       // live window: drop an AP not heard for 5s
                                                 // (~3 hop sweeps -> stable, no flicker)
struct Ap { uint8_t bssid[6]; uint8_t ch; volatile uint32_t seen; };
// AP table. calloc in enter(), free in exit() (no permanent .bss); the RX callback bails
// while it is null.
static Ap*           g_aps = nullptr;            // [kMaxAps]
static volatile int  g_naps = 0;
static void reset() { g_naps = 0; }
static void rxcb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT || !buf) return;
  const wifi_promiscuous_pkt_t* p = (const wifi_promiscuous_pkt_t*)buf;
  const uint8_t* fr = p->payload;
  int len = p->rx_ctrl.sig_len;
  if (len < 38) return;
  uint8_t subtype = fr[0] & 0xF0;                // 0x80 beacon, 0x50 probe response
  if (subtype != 0x80 && subtype != 0x50) return;
  // Real channel from the DS Parameter Set element (dwell channel is unreliable: the
  // ESP32 RX band is wide, so a frame heard while dwelling on X may be from X+/-n).
  int ch = 0, i = 36;                            // 24B MAC header + 12B fixed params
  while (i + 2 <= len) {
    uint8_t id = fr[i], l = fr[i + 1];
    if (i + 2 + l > len) break;
    if (id == 3 && l >= 1) { ch = fr[i + 2]; break; }
    i += 2 + l;
  }
  if (ch < 1 || ch > 165) return;   // accept 5GHz AP channels so they count in the dedup table
  if (!g_aps) return;
  const uint8_t* bssid = fr + 16;                // dedup by BSSID = addr3, offset 16
  uint32_t now = millis();
  int naps = g_naps;
  for (int k = 0; k < naps; ++k) if (memcmp(g_aps[k].bssid, bssid, 6) == 0) {
    g_aps[k].ch = (uint8_t)ch; g_aps[k].seen = now; return;   // refresh -> stays in the live window
  }
  // New AP: take a free slot, else reclaim one that has aged out of the window (so the
  // table never permanently fills and locks out new APs).
  int slot = -1;
  if (naps < kMaxAps) slot = naps;
  else { for (int k = 0; k < kMaxAps; ++k) if (now - g_aps[k].seen >= kApTtlMs) { slot = k; break; } }
  if (slot < 0) return;
  memcpy(g_aps[slot].bssid, bssid, 6); g_aps[slot].ch = (uint8_t)ch; g_aps[slot].seen = now;
  if (slot == naps) g_naps = naps + 1;
}
}  // namespace chanvis_detail

class ChannelVisModule : public Module {
 public:
  const char* name() const override { return "Wifi Channel Visualizer"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 20; }

  bool enter(Context& ctx) override {
    ctx.display.beginBuffer(8);   // flicker-free scope; off-screen canvas before WiFi
    chanvis_detail::g_aps = (chanvis_detail::Ap*)calloc(chanvis_detail::kMaxAps, sizeof(chanvis_detail::Ap));
    if (!chanvis_detail::g_aps) { ctx.display.endBuffer(); return false; }
    radio().acquire(Radio::WIFI);
    WiFi.mode(WIFI_STA); WiFi.disconnect();
    bands::ensureDualBand();        // allow 5GHz channels on the C5 (no-op elsewhere)
    chanvis_detail::reset();
    hopChan_ = 1;
    // Wardriving-style passive capture: promiscuous RX + fast channel hopping.
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&chanvis_detail::rxcb);
    esp_wifi_set_channel(hopChan_, WIFI_SECOND_CHAN_NONE);
    drawScanning(ctx);
    lastHop_ = lastDraw_ = millis();
    return true;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) return Tick::DONE;  // V1: ENTER (+ BACK)
    uint32_t now = millis();
    if (now - lastHop_ >= kHopMs) {         // fast hop 1..13 to hear every channel's beacons
      lastHop_ = now;
      hopChan_ = bands::next(hopChan_);   // 2.4GHz + 5GHz (36-165) on the dual-band C5
      esp_wifi_set_channel(hopChan_, WIFI_SECOND_CHAN_NONE);
    }
    if (now - lastDraw_ >= kDrawMs) {
      lastDraw_ = now;
      // Count only APs still inside the live window -> real-time bars that fall when an
      // AP goes silent, instead of a permanent cumulative tally.
      int channels[kMax + 1] = {0};
      int naps = chanvis_detail::g_naps;
      for (int k = 0; k < naps; ++k) {
        if (now - chanvis_detail::g_aps[k].seen < chanvis_detail::kApTtlMs) {
          int c = chanvis_detail::g_aps[k].ch;
          if (c >= 1 && c <= kMax && channels[c] < 32000) channels[c]++;
        }
      }
      drawChart(ctx, channels);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    esp_wifi_set_promiscuous(false);
    delay(10);   // let an in-flight rx callback finish before freeing
    free(chanvis_detail::g_aps); chanvis_detail::g_aps = nullptr;
    chanvis_detail::g_naps = 0;
    radio().release();
    ctx.display.endBuffer();
  }

 private:
  static constexpr int kMax = 13;
  static constexpr uint32_t kHopMs  = 120;    // fast hop (wardriving-style)
  static constexpr uint32_t kDrawMs = 400;    // redraw cadence
  int hopChan_ = 1; uint32_t lastHop_ = 0, lastDraw_ = 0;

  // V1 TFT palette, one entry per channel (index 1..13). [0] and [14] exist so the
  // initial-label pass (which reads colors[i+1], a V1 quirk) stays in bounds; V1 read
  // colors[14] out of bounds for ch13 - here it is defined (= ch13's).
  static constexpr Color kColors[15] = {
      0xFFFF /*WHITE*/,  0xF800 /*RED*/,    0xFE19 /*PINK*/,   0xFDA0 /*ORANGE*/,
      0xFFE0 /*YELLOW*/, 0xB7E0 /*GREENYEL*/,0x07E0 /*GREEN*/, 0x03E0 /*DARKGREEN*/,
      0x07FF /*CYAN*/,   0x001F /*BLUE*/,   0x000F /*NAVY*/,   0x780F /*PURPLE*/,
      0x7800 /*MAROON*/, 0xF81F /*MAGENTA*/,0xF81F /*=ch13*/};

  // V1 layout math, driven by the live screen size (240x135 on Cardputer).
  struct Geom {
    int sw, sh, chartW, barW, chartH;
    // V1 margins/spacing (tuned for the Cardputer): now scaled from the live screen so the
    // chart keeps the same proportions on a taller panel. At scale 1.0 these are 20/5/3.
    int leftMargin, rightMargin, spacing;
    explicit Geom(Display& d) {
      sw = d.width(); sh = d.height();
      leftMargin = lay::px(d, 20); rightMargin = lay::px(d, 5); spacing = lay::px(d, 3);
      chartW = sw - leftMargin - rightMargin;
      barW   = (chartW - spacing * (kMax - 1)) / kMax;
      chartH = sh - lay::px(d, 25);
    }
    int xOf(int ch) const { return leftMargin + (ch - 1) * (barW + spacing); }
  };

  void drawScanning(Context& ctx) {
    Display& d = ctx.display;
    Geom g(d);
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
    d.text(g.sw / 2 - lay::px(d, 30), g.sh / 2 - lay::px(d, 10), "Scanning...");
    char buf[8];
    for (int i = 0; i <= 5; ++i) {
      int y = g.chartH - (i * g.chartH / 5) + lay::px(d, 10);
      d.drawLine(g.leftMargin - lay::px(d, 5), y, g.leftMargin, y, theme().menuSelBg);
      snprintf(buf, sizeof(buf), "%d", 5 * i);
      d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
      d.text(lay::px(d, 5), y - lay::px(d, 5), buf);
    }
    for (int i = 1; i <= kMax; ++i) {
      int x = g.xOf(i);
      snprintf(buf, sizeof(buf), "%d", i);
      d.setText(kColors[i + 1], theme().menuBg, lay::body(d));
      d.text(x + (g.barW / 2) - lay::px(d, 4), g.sh - lay::px(d, 8), buf);
    }
    d.flush();
  }

  void drawChart(Context& ctx, const int* channels) {
    Display& d = ctx.display;
    Geom g(d);

    int maxCount = 1;
    for (int i = 1; i <= kMax; ++i) if (channels[i] > maxCount) maxCount = channels[i];
    int scaleMax = ((maxCount + 4) / 5) * 5;
    if (scaleMax < 5) scaleMax = 5;

    d.clear(theme().menuBg);
    char buf[8];

    for (int i = 0; i <= 5; ++i) {
      int y = g.chartH - (i * g.chartH / 5) + lay::px(d, 10);
      d.drawLine(g.leftMargin - lay::px(d, 5), y, g.sw - lay::px(d, 5), y, theme().menuSelBg);
      snprintf(buf, sizeof(buf), "%d", (scaleMax * i) / 5);
      d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d));
      d.text(lay::px(d, 5), y - lay::px(d, 5), buf);
    }

    for (int i = 1; i <= kMax; ++i) {
      int barHeight = (int)map(channels[i], 0, scaleMax, 0, g.chartH);
      int x = g.xOf(i);
      int topY = g.sh - barHeight - lay::px(d, 10);
      Color bar = kColors[i];
      Color shadow = darken(bar, 100);

      d.fillRect(x, topY, g.barW, barHeight, bar);
      d.fillTriangle(x + g.barW,              topY,
                     x + g.barW + lay::px(d, 4), topY - lay::px(d, 4),
                     x + g.barW + lay::px(d, 4), g.sh - lay::px(d, 10), shadow);
      d.drawRect(x, topY, g.barW, barHeight, bar);

      snprintf(buf, sizeof(buf), "%d", i);
      d.setText(bar, theme().menuBg, lay::body(d));
      d.text(x + (g.barW / 2) - lay::px(d, 4), g.sh - lay::px(d, 8), buf);
    }
    d.flush();
  }

  // V1 per-channel shadow: decompose RGB565, drop each component by `amount` (8-bit
  // scale), recompose. Reproduced bit-for-bit.
  static Color darken(Color c, uint8_t amount) {
    uint8_t r = (c >> 11) & 0x1F, g = (c >> 5) & 0x3F, b = c & 0x1F;
    uint8_t R = (r * 255) / 31, G = (g * 255) / 63, B = (b * 255) / 31;
    R = (R > amount) ? (R - amount) : 0;
    G = (G > amount) ? (G - amount) : 0;
    B = (B > amount) ? (B - amount) : 0;
    r = (R * 31) / 255; g = (G * 63) / 255; b = (B * 31) / 255;
    return (Color)((r << 11) | (g << 5) | b);
  }
};

}  // namespace evil
