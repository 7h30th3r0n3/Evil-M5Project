#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// Shared Wi-Fi channel plan for channel-hopping / channel-set modules so they
// cover BOTH bands on a native dual-band SoC (ESP32-C5, built with EVIL_DUALBAND)
// while staying byte-identical (2.4 GHz only, ch 1..13) on every other board.
//
// The ESP32-C5 radio reliably tunes 5 GHz channels 36..112 only (higher UNII bands
// are unstable on its AGC -- see the C5 5GHz note). So the 5 GHz set stops at 112.
// ─────────────────────────────────────────────────────────────────────────────
#include <Arduino.h>
#if defined(EVIL_DUALBAND)
#include <esp_wifi.h>
#endif

namespace evil {
namespace bands {

// Put the radio in dual-band (2.4 + 5 GHz) mode so esp_wifi_set_channel() will
// accept a 5 GHz channel. No-op on non-dual-band boards. Call in a module's enter()
// after WiFi is started (WiFi.mode / esp_wifi_start), before the first set_channel.
inline void ensureDualBand() {
#if defined(EVIL_DUALBAND)
  esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
#endif
}

#if defined(EVIL_DUALBAND)
// 2.4 GHz 1..13 then the full 5 GHz plan. esp_wifi_set_channel accepts all of these
// on the ESP32-C5 (validated: rc=0 for 36..149); UNII-2 DFS (52-144) RX is weaker on
// the C5 AGC but settable, so they stay in for completeness.
static const uint8_t kHop[] = {
  1,2,3,4,5,6,7,8,9,10,11,12,13,
  36,40,44,48,52,56,60,64,
  100,104,108,112,116,120,124,128,132,136,140,144,
  149,153,157,161,165
};
#else
static const uint8_t kHop[] = { 1,2,3,4,5,6,7,8,9,10,11,12,13 };
#endif
static const int kHopCount = (int)(sizeof(kHop) / sizeof(kHop[0]));

inline bool is5G(int ch) { return ch >= 36; }

// True if this build/SoC can tune 5 GHz at all.
inline bool dualBand() {
#if defined(EVIL_DUALBAND)
  return true;
#else
  return false;
#endif
}

// Next channel after `cur` in the hop plan (wraps). Works whether cur is in the
// plan or not (falls back to the first entry). Lets a module replace a bare
// `ch = (ch % 13) + 1` with `ch = bands::next(ch)` to gain 5 GHz for free.
inline uint8_t next(uint8_t cur) {
  for (int i = 0; i < kHopCount; i++)
    if (kHop[i] == cur) return kHop[(i + 1) % kHopCount];
  return kHop[0];
}

inline uint8_t prev(uint8_t cur) {
  for (int i = 0; i < kHopCount; i++)
    if (kHop[i] == cur) return kHop[(i - 1 + kHopCount) % kHopCount];
  return kHop[kHopCount - 1];
}

// Index helpers for modules that keep a hop index instead of a channel value.
inline uint8_t at(int idx) { return kHop[((idx % kHopCount) + kHopCount) % kHopCount]; }

}  // namespace bands
}  // namespace evil
