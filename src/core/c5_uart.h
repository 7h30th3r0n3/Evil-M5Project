#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// c5_uart.h — Shared, side-effect-free ESP32-C5 companion UART discovery,
// NMEA-safe response validation, and glitch-free quiet teardown helpers
// for Evil-M5Project V2.
//
// License: MIT (same as Evil-M5Project)
// Host-testable: pure C++17 core with zero Arduino dependency when !ARDUINO.
// ─────────────────────────────────────────────────────────────────────────────

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace evil {
namespace c5uart {

struct PinPair {
  int rx = -1;
  int tx = -1;
};

struct BoardUartDesc {
  bool isCardputerAdv = false;
  int  boardC5Rx      = -1;
  int  boardC5Tx      = -1;
  int  hatA           = -1;
  int  hatB           = -1;
  int  gpsRx          = -1;
  int  gpsTx          = -1;
};

inline bool startsWith(const char* s, const char* prefix) {
  if (!s || !prefix) return false;
  const size_t n = std::strlen(prefix);
  return std::strncmp(s, prefix, n) == 0;
}

inline const char* skipLeadingSpace(const char* s) {
  if (!s) return "";
  while (*s == ' ' || *s == '\t') ++s;
  return s;
}

// Reject GNSS NMEA / AIS sentences so a co-located GPS on shared HAT pins
// (e.g. Cardputer-ADV GPIO15/13) is never mistaken for an ESP32-C5 companion.
inline bool isNmeaSentence(const char* line) {
  const char* p = skipLeadingSpace(line);
  return (*p == '$' || *p == '!');
}

// Strict validation of a single line received from a wired ESP32-C5 companion
// or stock slave_unified_C5 firmware. Rejects empty lines, embedded CR/LF or
// non-ASCII control garbage, and GNSS NMEA traffic.
inline bool isC5ResponseLine(const char* line) {
  if (!line) return false;
  const char* p = skipLeadingSpace(line);
  if (*p == '\0' || isNmeaSentence(p)) return false;

  for (const char* q = p; *q; ++q) {
    const unsigned char c = static_cast<unsigned char>(*q);
    if (c == '\t') continue;
    if (c < 0x20 || c >= 0x7F) return false;
  }

  return startsWith(p, "PONG ") ||
         std::strcmp(p, "PONG") == 0 ||
         startsWith(p, "IDENT|") ||
         startsWith(p, "ACK|") ||
         startsWith(p, "WARD|") ||
         startsWith(p, "=== Info ===") ||
         startsWith(p, "Commands:") ||
         startsWith(p, "wardEnabled:") ||
         startsWith(p, "deauthEnabled:") ||
         startsWith(p, "sniffEnabled:") ||
         startsWith(p, "ledEnabled:") ||
         startsWith(p, "bandMode:") ||
         startsWith(p, "scanRunning:") ||
         startsWith(p, "deviceId:") ||
         startsWith(p, "scSchema:");
}

inline bool isValidPinPair(int rx, int tx) {
  if (rx < 0) return false;
  if (tx >= 0 && rx == tx) return false;
  return true;
}

inline bool conflictsWithGps(const BoardUartDesc& desc, int rx, int tx) {
  if (desc.gpsRx >= 0 && (rx == desc.gpsRx || (tx >= 0 && tx == desc.gpsRx))) return true;
  if (desc.gpsTx >= 0 && (rx == desc.gpsTx || (tx >= 0 && tx == desc.gpsTx))) return true;
  return false;
}

// Build ordered, deduplicated UART candidate pairs:
//   L1: explicit user config (cfgRx >= 0) -> single entry, never overridden by auto-probe
//       (in dualRadio mode, rejected if overlapping active GPS pins).
//   L2: board-declared dedicated C5 pins (boardC5Rx >= 0).
//   L3: auto-discovery:
//       - dualRadio=true  (Wardriving / Wardriving Master / mergeC5Scan):
//         only probe dedicated non-GPS RX6/TX5 on Cardputer-ADV, skipping any pair
//         overlapping active GPS pins.
//       - dualRadio=false (interactive ESP32C5 Serial tool, GPS not active):
//         on Cardputer-ADV probe dedicated RX6/TX5 first (avoiding GNSS on 15/13),
//         then legacy shared Grove {13,15} and {15,13}; on other boards use hat_a/hat_b
//         (or {1,2} fallback when none declared).
inline size_t buildCandidateList(const BoardUartDesc& desc,
                                 int cfgRx,
                                 int cfgTx,
                                 bool dualRadio,
                                 PinPair* out,
                                 size_t maxOut) {
  if (!out || maxOut == 0) return 0;
  size_t count = 0;

  auto pushUnique = [&](int rx, int tx) {
    if (!isValidPinPair(rx, tx) || count >= maxOut) return;
    for (size_t i = 0; i < count; ++i) {
      if (out[i].rx == rx && out[i].tx == tx) return;
    }
    out[count++] = {rx, tx};
  };

  if (cfgRx >= 0) {
    if (!dualRadio || !conflictsWithGps(desc, cfgRx, cfgTx)) {
      pushUnique(cfgRx, cfgTx);
    }
    return count;
  }

  if (desc.boardC5Rx >= 0) {
    if (!dualRadio || !conflictsWithGps(desc, desc.boardC5Rx, desc.boardC5Tx)) {
      pushUnique(desc.boardC5Rx, desc.boardC5Tx);
    }
  }

  if (dualRadio) {
    if (desc.isCardputerAdv && !conflictsWithGps(desc, 6, 5)) {
      pushUnique(6, 5);
    }
    return count;
  }

  if (desc.isCardputerAdv) {
    pushUnique(6, 5);
    pushUnique(13, 15);
    pushUnique(15, 13);
  } else {
    if (desc.hatA >= 0 && desc.hatB >= 0) {
      pushUnique(desc.hatA, desc.hatB);
    }
    if (count == 0) {
      pushUnique(1, 2);
    }
  }
  return count;
}

// Side-effect-free UART probe using read-only PING + INFO (never sends STOP,
// so companion/slave NVS scan state is never altered during detection).
// Default 700ms x 2 attempts (1400ms total) clears stock slave_unified_C5's
// >=500ms synchronous WiFi.scanNetworks() window while returning in ~20ms on
// async companion firmware. Never drains input between retry attempts so late
// responses from attempt 0 are preserved. Rejects embedded NUL and overlong
// (>=160B) lines by discarding until the next newline.
// On failure, releases RX to INPUT and preserves Cardputer-ADV GPIO5 HIGH when
// restoreAdvG5HighOnFail is true so the HAT POWER_EN rail stays powered.
// Never touches GPIO4 (c5_rst=-1 software recovery contract).
template <typename Hal>
inline bool probePair(Hal& hal,
                      PinPair pair,
                      uint32_t timeoutMs = 700,
                      uint8_t attempts = 2,
                      bool restoreAdvG5HighOnFail = false) {
  if (!isValidPinPair(pair.rx, pair.tx)) return false;
  hal.begin(pair.rx, pair.tx, 115200);
  hal.drainInput(25);

  char line[160];
  size_t pos = 0;
  bool lineDirty = false;

  for (uint8_t attempt = 0; attempt < attempts; ++attempt) {
    hal.write("PING\n");
    hal.delayMs(20);
    hal.write("INFO\n");

    const uint32_t t0 = hal.millisNow();
    while ((hal.millisNow() - t0) < timeoutMs) {
      hal.feedWdt();
      int ch = hal.readByte();
      if (ch < 0) {
        hal.delayMs(4);
        continue;
      }
      if (ch == '\r') continue;
      if (ch == '\n') {
        line[pos] = '\0';
        const bool ok = (!lineDirty && pos > 0 && isC5ResponseLine(line));
        pos = 0;
        lineDirty = false;
        if (ok) {
          hal.drainInput(20);
          return true;
        }
      } else if (ch == 0) {
        lineDirty = true;
      } else if (!lineDirty) {
        if (pos + 1 < sizeof(line)) {
          line[pos++] = static_cast<char>(ch);
        } else {
          lineDirty = true;
        }
      }
    }
    if (!lineDirty && pos > 0) {
      line[pos] = '\0';
      if (isC5ResponseLine(line)) {
        hal.drainInput(20);
        return true;
      }
    }
  }

  hal.end();
  hal.releaseFailedPins(pair, restoreAdvG5HighOnFail);
  return false;
}

template <typename Hal>
inline bool discover(Hal& hal,
                     const BoardUartDesc& desc,
                     int cfgRx,
                     int cfgTx,
                     bool dualRadio,
                     PinPair& resolved,
                     uint32_t timeoutMs = 700,
                     uint8_t attempts = 2,
                     PinPair skipPair = {-1, -1}) {
  PinPair cands[4];
  const size_t n = buildCandidateList(desc, cfgRx, cfgTx, dualRadio, cands, 4);
  for (size_t i = 0; i < n; ++i) {
    if (skipPair.rx >= 0 && cands[i].rx == skipPair.rx && cands[i].tx == skipPair.tx) {
      continue;
    }
    const bool keepG5High = desc.isCardputerAdv && (cands[i].tx == 5);
    if (probePair(hal, cands[i], timeoutMs, attempts, keepG5High)) {
      resolved = cands[i];
      return true;
    }
  }
  resolved = {-1, -1};
  return false;
}

#ifdef ARDUINO
#include <Arduino.h>
#include "board.h"
#include "storage.h"
#include "module.h"

// Glitch-free pin release after HardwareSerial::end():
// On Cardputer-ADV, pre-load HIGH latch BEFORE setting OUTPUT on GPIO5 so the
// HAT POWER_EN rail never sees a momentary LOW glitch. Never touches GPIO4.
inline void restorePinsAfterEnd(PinPair pair, bool restoreAdvG5High) {
  if (pair.rx >= 0) {
    pinMode(pair.rx, INPUT);
  }
  if (pair.tx >= 0) {
    if (restoreAdvG5High && pair.tx == 5) {
      digitalWrite(5, HIGH);
      pinMode(5, OUTPUT);
    } else {
      pinMode(pair.tx, INPUT);
    }
  }
}

inline BoardUartDesc currentBoardDesc() {
  BoardUartDesc d{};
  const Board& b = board();
  d.isCardputerAdv = (b.id && std::strcmp(b.id, "cardputer") == 0 &&
                      b.pins.gps_rx == 15 && b.pins.gps_tx == 13);
  d.boardC5Rx = b.pins.c5_rx;
  d.boardC5Tx = b.pins.c5_tx;
  d.hatA      = b.pins.hat_a;
  d.hatB      = b.pins.hat_b;

  // Mirror GpsCore::begin() pin resolution so GPS conflict detection covers
  // explicit gps_rx/gps_tx, board-declared pins, and gps_pins_mode fallback.
  const int cfgGpsRx = storage().cfgInt("gps_rx", -1);
  const int cfgGpsTx = storage().cfgInt("gps_tx", -1);
  if (cfgGpsRx >= 0) {
    d.gpsRx = cfgGpsRx;
    d.gpsTx = cfgGpsTx;
  } else if (b.pins.gps_rx >= 0) {
    d.gpsRx = b.pins.gps_rx;
    d.gpsTx = (cfgGpsTx >= 0) ? cfgGpsTx : b.pins.gps_tx;
  } else {
    const int mode = storage().cfgInt("gps_pins_mode", boardGpsDefaultMode());
    if (mode == 0) {
      d.gpsRx = 1;
      d.gpsTx = cfgGpsTx;
    } else {
      d.gpsRx = 15;
      d.gpsTx = (cfgGpsTx >= 0) ? cfgGpsTx : 13;
    }
  }
  return d;
}

class ArduinoSerialHal {
 public:
  explicit ArduinoSerialHal(HardwareSerial& ser) : ser_(ser) {}

  void begin(int rx, int tx, uint32_t baud) {
    ser_.setRxBufferSize(4096);
    ser_.begin(baud, SERIAL_8N1, rx, (tx >= 0 ? tx : -1));
  }
  void end() { ser_.end(); }
  void write(const char* s) { ser_.print(s); }
  int  readByte() { return ser_.available() ? ser_.read() : -1; }
  uint32_t millisNow() const { return millis(); }
  void delayMs(uint32_t ms) { delay(ms); }
  void feedWdt() { evilWdtFeed(); }

  void drainInput(uint32_t ms) {
    const uint32_t t0 = millis();
    while ((millis() - t0) < ms) {
      while (ser_.available()) ser_.read();
      delay(1);
    }
  }

  void releaseFailedPins(PinPair pair, bool restoreAdvG5HighOnFail) {
    restorePinsAfterEnd(pair, restoreAdvG5HighOnFail);
  }

 private:
  HardwareSerial& ser_;
};

// Open a dual-radio UART2 link for Wardriving / Wardriving Master / mergeC5Scan.
// Enforces GPS pin conflict & rx!=tx guards on ALL paths (explicit, board, auto).
// Unconfigured Cardputer-ADV boards probe dedicated RX6/TX5 safely without
// touching GNSS pins or GPIO4.
inline bool openDualRadio(HardwareSerial& ser, PinPair* outPins = nullptr, bool useCache = false) {
  static PinPair s_cachedDual{-1, -1};

  const int cfgRx = storage().cfgInt("c5_rx", -1);
  int cfgTx = storage().cfgInt("c5_tx", -1);
  const BoardUartDesc desc = currentBoardDesc();

  if (cfgRx >= 0) {
    if (cfgTx < 0 && desc.boardC5Tx >= 0) cfgTx = desc.boardC5Tx;
    if (!isValidPinPair(cfgRx, cfgTx) || conflictsWithGps(desc, cfgRx, cfgTx)) {
      return false;
    }
    ser.setRxBufferSize(4096);
    ser.begin(115200, SERIAL_8N1, cfgRx, (cfgTx >= 0 ? cfgTx : -1));
    if (outPins) *outPins = {cfgRx, cfgTx};
    return true;
  }
  if (desc.boardC5Rx >= 0) {
    if (!isValidPinPair(desc.boardC5Rx, desc.boardC5Tx) ||
        conflictsWithGps(desc, desc.boardC5Rx, desc.boardC5Tx)) {
      return false;
    }
    ser.setRxBufferSize(4096);
    ser.begin(115200, SERIAL_8N1, desc.boardC5Rx, (desc.boardC5Tx >= 0 ? desc.boardC5Tx : -1));
    if (outPins) *outPins = {desc.boardC5Rx, desc.boardC5Tx};
    return true;
  }

  ArduinoSerialHal hal(ser);
  PinPair skipPair{-1, -1};
  if (useCache && s_cachedDual.rx >= 0 && !conflictsWithGps(desc, s_cachedDual.rx, s_cachedDual.tx)) {
    const bool keepG5High = desc.isCardputerAdv && (s_cachedDual.tx == 5);
    if (probePair(hal, s_cachedDual, 700, 1, keepG5High)) {
      if (outPins) *outPins = s_cachedDual;
      return true;
    }
    skipPair = s_cachedDual;
    s_cachedDual = {-1, -1};
  }

  PinPair resolved{-1, -1};
  if (discover(hal, desc, cfgRx, cfgTx, /*dualRadio=*/true, resolved, 700, 2, skipPair)) {
    s_cachedDual = resolved;
    if (outPins) *outPins = resolved;
    return true;
  }
  s_cachedDual = {-1, -1};
  return false;
}

inline void startWardStream(HardwareSerial& ser) {
  delay(40);
  ser.print("WARD ON\n");
  delay(20);
  ser.print("BAND ALL\n");
  delay(20);
  ser.print("START\n");
}

inline void closeQuiet(HardwareSerial& ser, PinPair pins, bool isCardputerAdv, bool sendStop = false) {
  if (sendStop) {
    ser.print("STOP\n");
    delay(20);
  }
  ser.print("QUIET\n");
  delay(30);
  ser.end();
  restorePinsAfterEnd(pins, isCardputerAdv && (pins.tx == 5));
}
#endif  // ARDUINO

}  // namespace c5uart
}  // namespace evil
