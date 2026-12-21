#pragma once
// 5 custom bit-level sub-GHz decoders (KeeLoq, Hormann, BETT, Holtek HT12X,
// Chamberlain), ported byte-for-byte from V1 EvilCardputer-v-1-5-9.ino
// (cc_feed_keeloq/hormann/bett/holtek_ht12x/chamberlain, lines 46182-46434).
// Self-contained: the V1 file-global states become per-call State objects, and
// the V1 SubGhzDecoded brace-init maps to Result (same 9-field order). Pure
// decode: takes a signed-duration pulse train (>0 = HIGH, <0 = LOW), feeds the
// five decoders in V1's dispatch order, returns the first frame. cap_subghz
// owns the CC1101 RX and the UI.
#include <Arduino.h>
#include <cstdint>
#include <cstring>

namespace evil {
namespace sgbit {

#ifndef DURATION_DIFF
#define DURATION_DIFF(a, b) (abs((int32_t)(a) - (int32_t)(b)))
#endif

// Mirrors the V1 SubGhzDecoded fields used by the brace-inits below.
struct Result {
  const char* protocol = "";
  uint64_t    data = 0;
  int         bit_count = 0;
  uint32_t    serial = 0;
  uint8_t     btn = 0;
  uint16_t    cnt = 0;
  int         te = 0;
  bool        valid = false;
  bool        is_rolling = false;
};

// V1 CustomDecState.
struct State {
  int      step = 0;
  int      header_count = 0;
  uint64_t data = 0;
  uint16_t bits = 0;
  int32_t  te_last = 0;
  uint64_t last_data = 0;
};

// ---- KeeLoq (te_short=400, te_long=800, 64-bit rolling) ----
static bool feed_keeloq(State& s, bool level, int32_t dur, Result& out) {
  const int TS = 400, TL = 800, TD = 180;
  switch (s.step) {
    case 0:
      if (level && DURATION_DIFF(dur, TS) < TD) { s.step = 1; s.header_count++; }
      return false;
    case 1:
      if (!level && DURATION_DIFF(dur, TS) < TD) { s.step = 0; return false; }
      if (s.header_count > 2 && DURATION_DIFF(dur, TS * 10) < TD * 10) {
        s.step = 2; s.data = 0; s.bits = 0;
      } else { s.step = 0; s.header_count = 0; }
      return false;
    case 2:
      if (level) { s.te_last = dur; s.step = 3; }
      return false;
    case 3:
      if (!level) {
        if (dur >= (TS * 2 + TD)) {
          s.step = 0; s.header_count = 0;
          if (s.bits >= 64 && s.bits <= 66) {
            if (s.last_data != s.data) {
              out = {"KeeLoq", s.data, 64, (uint32_t)((s.data >> 32) & 0x0FFFFFFF),
                     (uint8_t)((s.data >> 28) & 0xF), (uint16_t)(s.data & 0xFFFF),
                     TS, true, true};
              s.last_data = s.data;
              return true;
            }
          }
          s.data = 0; s.bits = 0;
          return false;
        }
        if (DURATION_DIFF(s.te_last, TS) < TD && DURATION_DIFF(dur, TL) < TD * 2) {
          s.data = (s.data << 1) | 1; s.bits++; s.step = 2;
        } else if (DURATION_DIFF(s.te_last, TL) < TD * 2 && DURATION_DIFF(dur, TS) < TD) {
          s.data = (s.data << 1); s.bits++; s.step = 2;
        } else { s.step = 0; s.header_count = 0; }
      } else { s.step = 0; s.header_count = 0; }
      return false;
  }
  return false;
}

// ---- Hormann (te_short=500, te_long=1000, 44-bit) ----
static bool feed_hormann(State& s, bool level, int32_t dur, Result& out) {
  const int TS = 500, TL = 1000, TD = 200;
  switch (s.step) {
    case 0:
      if (level && DURATION_DIFF(dur, TS * 24) < TD * 24) s.step = 1;
      return false;
    case 1:
      if (!level && DURATION_DIFF(dur, TS) < TD) { s.step = 2; s.data = 0; s.bits = 0; }
      else s.step = 0;
      return false;
    case 2:
      if (level) {
        if (dur >= TS * 5 && s.bits >= 44) {
          out = {"Hormann", s.data, (int)s.bits, (uint32_t)((s.data >> 4) & 0xFFFFFFF),
                 (uint8_t)(s.data & 0xF), 0, TS, true, false};
          s.step = 1; return true;
        }
        s.te_last = dur; s.step = 3;
      } else s.step = 0;
      return false;
    case 3:
      if (!level) {
        if (DURATION_DIFF(s.te_last, TS) < TD && DURATION_DIFF(dur, TL) < TD) {
          s.data = (s.data << 1); s.bits++; s.step = 2;
        } else if (DURATION_DIFF(s.te_last, TL) < TD && DURATION_DIFF(dur, TS) < TD) {
          s.data = (s.data << 1) | 1; s.bits++; s.step = 2;
        } else s.step = 0;
      } else s.step = 0;
      return false;
  }
  return false;
}

// ---- BETT (te_short=340, te_long=2000, 18-bit) ----
static bool feed_bett(State& s, bool level, int32_t dur, Result& out) {
  const int TS = 340, TL = 2000, TD = 150;
  switch (s.step) {
    case 0:
      if (!level && DURATION_DIFF(dur, TS * 44) < TD * 15) { s.data = 0; s.bits = 0; s.step = 2; }
      return false;
    case 1:
      if (!level) {
        if (DURATION_DIFF(dur, TS * 44) < TD * 15) {
          if (s.bits == 18) {
            out = {"BETT", s.data, 18, 0, 0, 0, TS, true, false};
            s.data = 0; s.bits = 0; return true;
          }
          s.data = 0; s.bits = 0; s.step = 0;
          return false;
        }
        if (DURATION_DIFF(dur, TS) < TD || DURATION_DIFF(dur, TL) < TD * 3) {
          s.step = 2;
        } else s.step = 0;
      }
      return false;
    case 2:
      if (level) {
        if (DURATION_DIFF(dur, TL) < TD * 3) {
          s.data = (s.data << 1) | 1; s.bits++; s.step = 1;
        } else if (DURATION_DIFF(dur, TS) < TD) {
          s.data = (s.data << 1); s.bits++; s.step = 1;
        } else s.step = 0;
      } else s.step = 0;
      return false;
  }
  return false;
}

// ---- Holtek HT12X (12-bit, 320/640us, double-frame) ----
static bool feed_holtek_ht12x(State& s, bool level, int32_t dur, Result& out) {
  const int TS = 320, TL = 640, TD = 200;
  switch (s.step) {
    case 0:
      if (!level && DURATION_DIFF(dur, TS * 28) < TD * 20) { s.step = 1; s.data = 0; s.bits = 0; }
      return false;
    case 1:
      if (level && DURATION_DIFF(dur, TS) < TD) { s.step = 2; s.data = 0; s.bits = 0; }
      else s.step = 0;
      return false;
    case 2:
      if (!level) {
        if (dur >= TS * 10 + TD) {
          if (s.bits == 12) {
            if (s.last_data == s.data && s.last_data != 0) {
              out = {"Holtek_HT12X", s.data, 12, 0, 0, 0, TS, true, false};
              // V1 calls cc_extract_fields(out) here (cap_subghz-side); fields
              // for Holtek_HT12X are already 0, so it is a no-op for this proto.
              s.last_data = 0; s.data = 0; s.bits = 0; s.step = 0;
              return true;
            }
            s.last_data = s.data;
          }
          s.data = 0; s.bits = 0; s.step = 1;
          return false;
        }
        s.te_last = dur; s.step = 3;
      } else s.step = 0;
      return false;
    case 3:
      if (level) {
        if (DURATION_DIFF(s.te_last, TL) < TD * 2 && DURATION_DIFF(dur, TS) < TD) {
          s.data = (s.data << 1) | 1; s.bits++; s.step = 2;
        } else if (DURATION_DIFF(s.te_last, TS) < TD && DURATION_DIFF(dur, TL) < TD * 2) {
          s.data = (s.data << 1); s.bits++; s.step = 2;
        } else s.step = 0;
      } else s.step = 0;
      return false;
  }
  return false;
}

// ---- Chamberlain (4-bit symbol encoding) ----
static bool chamb_to_bit(uint64_t* data, uint8_t size) {
  uint64_t t = *data, res = 0;
  for (uint8_t i = 0; i < size; i++) {
    uint64_t sym = t & 0xF;
    if (sym == 0b0111) { /* bit 0 */ }
    else if (sym == 0b0011) { res |= (1ULL << i); }
    else return false;
    t >>= 4;
  }
  *data = res;
  return true;
}

static bool feed_chamberlain(State& s, bool level, int32_t dur, Result& out) {
  const int TS = 1000, TD = 200;
  switch (s.step) {
    case 0:
      if (!level && DURATION_DIFF(dur, TS * 39) < TD * 20) s.step = 1;
      return false;
    case 1:
      if (level && DURATION_DIFF(dur, TS) < TD) {
        s.data = 0; s.bits = 0;
        s.data = (s.data << 4) | 0b0001;
        s.bits++;
        s.step = 2;
      } else s.step = 0;
      return false;
    case 2:
      if (!level) {
        if (dur > TS * 5) {
          if (s.bits >= 10 && s.bits <= 11) {
            uint64_t cd = s.data; uint8_t cc = s.bits; bool ok = false;
            if ((cd & 0xF000000FF0FULL) == 0x10000001101ULL) {
              cc = 7; cd &= ~0xF000000FF0FULL; cd = (cd >> 12) | ((cd >> 4) & 0xF); ok = true;
            } else if ((cd & 0xF00000F00FULL) == 0x1000001001ULL) {
              cc = 8; cd &= ~0xF00000F00FULL; cd = (cd >> 4) | ((uint64_t)0b0111 << 8); ok = true;
            } else if ((cd & 0xF000000000FULL) == 0x10000000001ULL) {
              cc = 9; cd &= ~0xF000000000FULL; cd >>= 4; ok = true;
            }
            if (ok && chamb_to_bit(&cd, cc)) {
              out = {"Chamberlain", cd, (int)cc, 0, 0, 0, TS, true, false};
              s.step = 0; return true;
            }
          }
          s.step = 0;
        } else {
          s.te_last = dur; s.step = 3;
        }
      } else s.step = 0;
      return false;
    case 3:
      if (level) {
        if (DURATION_DIFF(s.te_last, TS * 3) < TD && DURATION_DIFF(dur, TS) < TD) {
          s.data = (s.data << 4) | 0b0001; s.bits++; s.step = 2;
        } else if (DURATION_DIFF(s.te_last, TS * 2) < TD && DURATION_DIFF(dur, TS * 2) < TD) {
          s.data = (s.data << 4) | 0b0011; s.bits++; s.step = 2;
        } else if (DURATION_DIFF(s.te_last, TS) < TD && DURATION_DIFF(dur, TS * 3) < TD) {
          s.data = (s.data << 4) | 0b0111; s.bits++; s.step = 2;
        } else s.step = 0;
      } else s.step = 0;
      return false;
  }
  return false;
}

// Feed a signed-duration pulse train through all 5 decoders in V1's dispatch
// order (Holtek -> KeeLoq -> Chamberlain -> Hormann -> BETT). Returns on the
// first decoded frame.
inline bool decode(const int32_t* pulses, int n, Result& out) {
  State kl, hm, bt, ht, ch;
  for (int i = 0; i < n; ++i) {
    bool level = pulses[i] > 0;
    int32_t dur = pulses[i] >= 0 ? pulses[i] : -pulses[i];
    if (feed_holtek_ht12x(ht, level, dur, out)) return true;
    if (feed_keeloq(kl, level, dur, out)) return true;
    if (feed_chamberlain(ch, level, dur, out)) return true;
    if (feed_hormann(hm, level, dur, out)) return true;
    if (feed_bett(bt, level, dur, out)) return true;
  }
  return false;
}

inline const char* name(int idx) {
  static const char* const N[] = {"Holtek_HT12X", "KeeLoq", "Chamberlain", "Hormann", "BETT"};
  return (idx >= 0 && idx < 5) ? N[idx] : "?";
}
inline int decoderCount() { return 5; }

}  // namespace sgbit
}  // namespace evil
