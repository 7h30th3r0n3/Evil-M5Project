#pragma once
// Raw 802.11 TX enabler. The IDF/Arduino WiFi stack rejects hand-crafted frames
// unless this weak sanity-check hook is overridden to accept the 31337 magic.
// Defined once here and shared by every raw-TX module (deauth, beacon spam, ...);
// all modules are header-only and included into the single registry translation
// unit, so one definition is linked.
#include <cstdint>

extern "C" int ieee80211_raw_frame_sanity_check(int32_t arg, int32_t arg2, int32_t arg3) {
  return (arg == 31337) ? 1 : 0;
}
