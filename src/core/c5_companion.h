#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// c5_companion.h — Layer 2 RAII companion link & session manager for
// Evil-M5Project V2, stacked cleanly on read-only Layer 0 (c5_uart.h).
//
// Invariants:
//   - UartLink binds exclusively to HardwareSerial(2) (UART2), isolating GPS on
//     UART1 (Serial1) and preventing ESP32-S3 GPIO matrix cross-talk.
//   - C-01 safety: never drives GPIO4 as reset (keeps GPIO4 INPUT when active
//     on Cardputer-ADV dedicated HAT pins; preserves GPIO5 HIGH on teardown).
//   - Full 4-quadrant compatibility: ProtoEvil v2 (IDENT caps=, BAUD 230400 2PC
//     with 300ms fallback, WARD STREAM UART, COUNTRY, TIME, BAND 5G offload),
//     legacy v1 companion fallback (115200 SCAN/LIST), and stock slave_unified_C5.
//   - Built-in ICompanionLink strategy slot for Wave 1 UartLink & Wave 4 EspNowLink.
//
// License: MIT (same as Evil-M5Project)
// Host-testable: pure C++17 session FSM with zero Arduino dependency when !ARDUINO.
// ─────────────────────────────────────────────────────────────────────────────

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "c5_proto_codec.h"
#include "c5_uart.h"

namespace evil {
namespace c5comp {

enum class LinkKind : uint8_t {
  Uart2  = 0U,
  EspNow = 1U,  // Reserved strategy slot for Wave 4 wireless Rig & Scout Lite
};

// Zero-heap transport abstraction (enables host single-process co-simulation
// with esp32-c5-companion and future EspNowLink swap without module rework).
class ICompanionLink {
 public:
  virtual ~ICompanionLink() = default;
  virtual LinkKind kind() const = 0;
  virtual bool begin(c5uart::PinPair pins, uint32_t baud) = 0;
  virtual bool updateBaud(uint32_t baud) = 0;
  virtual void end() = 0;
  virtual void write(const char* s) = 0;
  virtual void flushTx() = 0;
  virtual int  readByte() = 0;
  virtual uint32_t millisNow() const = 0;
  virtual void delayMs(uint32_t ms) = 0;
  virtual void feedWdt() = 0;
  virtual void drainInput(uint32_t ms) = 0;
  virtual void releasePins(c5uart::PinPair pins, bool restoreAdvG5High) = 0;
  virtual void guardAdvDedicatedGpio4Input(c5uart::PinPair pins, bool isCardputerAdv) = 0;
};

// Adapter allowing Layer 0 c5uart::probePair / c5uart::discover to run directly
// over any ICompanionLink without modifying read-only c5_uart.h.
class LinkProbeHalAdapter {
 public:
  explicit LinkProbeHalAdapter(ICompanionLink& link) : link_(link) {}

  void begin(int rx, int tx, uint32_t baud) { link_.begin({rx, tx}, baud); }
  void end() { link_.end(); }
  void write(const char* s) { link_.write(s); }
  int  readByte() { return link_.readByte(); }
  uint32_t millisNow() const { return link_.millisNow(); }
  void delayMs(uint32_t ms) { link_.delayMs(ms); }
  void feedWdt() { link_.feedWdt(); }
  void drainInput(uint32_t ms) { link_.drainInput(ms); }
  void releaseFailedPins(c5uart::PinPair pair, bool restoreAdvG5HighOnFail) {
    link_.releasePins(pair, restoreAdvG5HighOnFail);
  }

 private:
  ICompanionLink& link_;
};

using ProbeProgressFn = void (*)(c5uart::PinPair pair, size_t index, void* userCtx);

struct SessionOptions {
  bool            dualRadio       = true;   // true = Wardriving/mergeC5Scan (GPS active); false = interactive C5Serial
  bool            usePinCache     = false;
  bool            preferHighBaud  = true;   // negotiate BAUD 230400 2PC when caps include baud230400
  uint32_t        targetHighBaud  = 230400U;
  bool            sendStopOnExit  = false;  // true for one-shot mergeC5Scan; false for Wardriving to preserve slave NVS
  char            countryCode[3]  = {0};    // optional 2-char uppercase ISO / "01"
  int             cfgRx           = -1;
  int             cfgTx           = -1;
  c5uart::BoardUartDesc boardDesc{};
  ProbeProgressFn onProbeProgress = nullptr;
  void*           probeUserCtx    = nullptr;
};

// Host-testable RAII session state machine over any ICompanionLink.
class CompanionSessionCore {
 public:
  explicit CompanionSessionCore(ICompanionLink& link) : link_(link) {}
  ~CompanionSessionCore() { exit(); }

  CompanionSessionCore(const CompanionSessionCore&) = delete;
  CompanionSessionCore& operator=(const CompanionSessionCore&) = delete;

  bool enter(const SessionOptions& opts) {
    if (active_) exit();

    opts_             = opts;
    pins_             = {-1, -1};
    baud_             = 115200U;
    identity_         = c5proto::CompanionIdentity{};
    active_           = false;
    wardStreamUart_   = false;
    timeSynced_       = false;
    countrySynced_    = false;
    rxPos_            = 0U;
    rxOverflow_       = false;
    lastLegacyScanMs_ = 0U;
    legacyScanIssued_ = false;

    if (!openAndDiscoverPins(opts)) {
      return false;
    }

    // C-01 invariant: on Cardputer-ADV dedicated HAT pins (RX6/TX5), keep GPIO4 INPUT (never driven).
    link_.guardAdvDedicatedGpio4Input(pins_, opts.boardDesc.isCardputerAdv);
    active_ = true;

    // RX-only passive wiring (tx < 0): cannot transmit IDENT/BAUD/COUNTRY; listen at 115200 directly.
    if (pins_.tx < 0) {
      rxPos_ = 0U;
      rxOverflow_ = false;
      return true;
    }

    // Step 1: Query IDENT using >=448B line buffer to negotiate ProtoEvil v2 capabilities.
    link_.drainInput(25U);
    queryIdent(180U);

    // Step 2: Optional Two-Phase Commit (2PC) baud upgrade (115200 -> 230400/460800).
    if (opts.preferHighBaud && c5proto::isSupportedBaud(opts.targetHighBaud) &&
        opts.targetHighBaud != 115200U) {
      const bool capOk = (opts.targetHighBaud == 230400U && identity_.hasCap(c5proto::kCapBaud230400)) ||
                         (opts.targetHighBaud == 460800U && identity_.hasCap(c5proto::kCapBaud460800));
      if (capOk) {
        (void)negotiateBaud2pc(opts.targetHighBaud);
      }
    }

    // Step 3: Optional regulatory country alignment when configured and supported.
    if (opts.countryCode[0] != '\0' && identity_.hasCap(c5proto::kCapCountry)) {
      (void)syncCountry(opts.countryCode);
    }

    rxPos_ = 0U;
    rxOverflow_ = false;
    return true;
  }

  // Deterministic RAII teardown: stop stream if requested, restore WARD STREAM AUTO,
  // issue QUIET, revert host UART2 to 115200, close UART2, and hold Adv G5=HIGH / G4=INPUT.
  void exit() {
    if (!active_) return;

    if (pins_.tx >= 0) {
      if (opts_.sendStopOnExit && !isLegacyCompanionNoWardUart()) {
        link_.write("STOP\n");
        link_.flushTx();
        link_.delayMs(15U);
      }
      if (wardStreamUart_) {
        link_.write("WARD STREAM AUTO\n");
        link_.flushTx();
        link_.delayMs(10U);
      }
      link_.write("QUIET\n");
      link_.flushTx();
      link_.delayMs(20U);
    }
    wardStreamUart_ = false;

    if (baud_ != 115200U) {
      (void)link_.updateBaud(115200U);
      baud_ = 115200U;
    }

    link_.end();
    const bool keepG5High = opts_.boardDesc.isCardputerAdv && (pins_.tx == 5);
    link_.releasePins(pins_, keepG5High);
    link_.guardAdvDedicatedGpio4Input(pins_, opts_.boardDesc.isCardputerAdv);

    active_        = false;
    timeSynced_    = false;
    countrySynced_ = false;
    rxPos_         = 0U;
    rxOverflow_    = false;
  }

  // Configure companion for wired dual-band division of labor:
  //   - ProtoEvil v2 (ward_uart): WARD STREAM UART (suppresses redundant ESP-NOW) + WARD ON + BAND 5G/ALL + START
  //   - Legacy v1 companion (IDENT valid, no ward_uart): BAND 5G/ALL + periodic non-blocking SCAN at 115200
  //   - Stock slave_unified_C5 (no IDENT): WARD ON + BAND 5G/ALL + START at 115200
  bool startWardStream(bool offload5gOnly = true) {
    if (!active_) return false;
    if (pins_.tx < 0) return true;  // Single-wire RX-only mode: passive listen only
    const char* targetBand = offload5gOnly ? "5G" : "ALL";
    char cmd[32];

    if (isLegacyCompanionNoWardUart()) {
      link_.drainInput(15U);
      // Pull cached AP table immediately (<30ms) before starting a ~2.8s 5GHz full sweep
      link_.write("LIST\n");
      link_.flushTx();
      link_.delayMs(20U);
      if (c5proto::formatBandCmd(targetBand, cmd, sizeof(cmd))) {
        link_.write(cmd);
        link_.flushTx();
        link_.delayMs(15U);
      }
      link_.write("SCAN\n");
      link_.flushTx();
      lastLegacyScanMs_ = link_.millisNow();
      legacyScanIssued_ = true;
      return true;
    }

    // Lock target band BEFORE enabling UART WARD streaming so no stale 2.4 GHz APs leak across
    if (c5proto::formatBandCmd(targetBand, cmd, sizeof(cmd))) {
      link_.write(cmd);
      link_.flushTx();
      link_.delayMs(15U);
    }

    if (identity_.hasCap(c5proto::kCapWardUart)) {
      link_.write("WARD STREAM UART\n");
      link_.flushTx();
      (void)waitForTopicAck("WARD_STREAM", 120U);
      wardStreamUart_ = true;
    }

    link_.write("WARD ON\n");
    link_.flushTx();
    link_.delayMs(15U);

    link_.write("START\n");
    link_.flushTx();
    return true;
  }

  bool syncCountry(const char* cc) {
    if (!active_ || !identity_.hasCap(c5proto::kCapCountry)) return false;
    char cmd[24];
    if (!c5proto::formatCountryCmd(cc, cmd, sizeof(cmd))) return false;
    link_.drainInput(5U);
    link_.write(cmd);
    link_.flushTx();
    countrySynced_ = waitForTopicAck("COUNTRY", 120U);
    return countrySynced_;
  }

  bool syncUtcTime(uint64_t epochSec, uint16_t ms, bool waitForAck = false) {
    if (!active_ || !identity_.supportsProtoV2()) return false;
    char cmd[40];
    if (!c5proto::formatTimeCmd(epochSec, ms, cmd, sizeof(cmd))) return false;
    link_.write(cmd);
    link_.flushTx();
    if (waitForAck) {
      timeSynced_ = waitForTopicAck("TIME", 120U);
      return timeSynced_;
    }
    timeSynced_ = true;
    return true;
  }

  bool trySyncGpsUtc(int year,
                     int month,
                     int day,
                     int hour,
                     int minute,
                     int second,
                     int centisecond,
                     bool waitForAck = false) {
    if (timeSynced_ || !active_ || !identity_.supportsProtoV2()) return false;
    uint64_t epochSec = 0ULL;
    if (!c5proto::utcToEpochSeconds(year, month, day, hour, minute, second, &epochSec)) {
      return false;
    }
    const uint16_t ms = (centisecond >= 0 && centisecond < 100)
                            ? static_cast<uint16_t>(centisecond * 10)
                            : 0U;
    return syncUtcTime(epochSec, ms, waitForAck);
  }

  // If an interactive user action (e.g., FACTORY reset) forces the companion back
  // to 115200 + QUIET_HIZ mid-session, realign the host UART2 divider cleanly.
  void notifyCompanionResetToDefaultBaud() {
    if (!active_) return;
    wardStreamUart_ = false;
    timeSynced_     = false;
    if (baud_ != 115200U) {
      link_.delayMs(10U);
      (void)link_.updateBaud(115200U);
      baud_ = 115200U;
    }
  }

  // Non-blocking byte-budgeted line reader using >=448B internal buffer.
  // Writes NUL-terminated clean line (without CR/LF) to outLine when a full
  // line completes within byteBudget; returns true when outLine is ready.
  bool pollLine(char* outLine, size_t outCap, size_t& budgetRemaining) {
    if (!active_ || !outLine || outCap == 0U) return false;
    while (budgetRemaining > 0U) {
      const int ch = link_.readByte();
      if (ch < 0) break;
      --budgetRemaining;
      if (ch == '\r') continue;
      if (ch == '\n') {
        if (!rxOverflow_ && rxPos_ > 0U) {
          rxBuf_[rxPos_] = '\0';
          c5proto::copySliceToBuf(rxBuf_, rxPos_, outLine, outCap);
          rxPos_ = 0U;
          rxOverflow_ = false;
          return true;
        }
        rxPos_ = 0U;
        rxOverflow_ = false;
      } else if (ch == 0) {
        rxOverflow_ = true;
      } else if (!rxOverflow_) {
        if (rxPos_ + 1U < sizeof(rxBuf_)) {
          rxBuf_[rxPos_++] = static_cast<char>(ch);
        } else {
          rxOverflow_ = true;
        }
      }
    }
    return false;
  }

  // Drain up to byteBudget UART bytes and invoke onAp(const WardApRecord&) for
  // each valid WARD| AP line (or legacy v1 SCAN table row). Also paces periodic
  // non-blocking SCAN polls when attached to a legacy v1 companion.
  template <typename Fn>
  size_t drainWardAps(size_t byteBudget, Fn&& onAp, uint32_t legacyRescanIntervalMs = 4000U) {
    if (!active_) return 0U;

    if (isLegacyCompanionNoWardUart() && legacyRescanIntervalMs > 0U) {
      const uint32_t now = link_.millisNow();
      if (!legacyScanIssued_ || (now - lastLegacyScanMs_) >= legacyRescanIntervalMs) {
        link_.write("SCAN\n");
        link_.flushTx();
        lastLegacyScanMs_ = now;
        legacyScanIssued_ = true;
      }
    }

    size_t ingested = 0U;
    size_t rem = byteBudget;
    char line[c5proto::kMaxRegularLineBytes + 8U];
    while (rem > 0U && pollLine(line, sizeof(line), rem)) {
      c5proto::WardApRecord rec{};
      if (c5proto::parseWardLine(line, rec)) {
        onAp(rec);
        ++ingested;
      } else if (isLegacyCompanionNoWardUart() && c5proto::parseScanTableLine(line, rec)) {
        onAp(rec);
        ++ingested;
      }
    }
    return ingested;
  }

  bool isActive() const { return active_; }
  c5uart::PinPair pins() const { return pins_; }
  uint32_t baud() const { return baud_; }
  const c5proto::CompanionIdentity& identity() const { return identity_; }
  bool isScoutCap() const { return identity_.isScoutCap; }
  bool supportsWardUart() const { return identity_.hasCap(c5proto::kCapWardUart); }
  bool isLegacyCompanionNoWardUart() const {
    return identity_.valid && !identity_.hasCap(c5proto::kCapWardUart);
  }
  bool isWardStreamUartActive() const { return wardStreamUart_; }
  bool isTimeSynced() const { return timeSynced_; }
  bool isCountrySynced() const { return countrySynced_; }
  ICompanionLink& link() { return link_; }

  static void resetDualPinCache() { cachedDualPins() = {-1, -1}; }

 private:
  static c5uart::PinPair& cachedDualPins() {
    static c5uart::PinPair s_cache{-1, -1};
    return s_cache;
  }

  static uint32_t remainingMs(uint32_t startMs, uint32_t nowMs, uint32_t budgetMs) {
    const uint32_t elapsed = nowMs - startMs;
    return (elapsed < budgetMs) ? (budgetMs - elapsed) : 0U;
  }

  static bool isDedicatedOrPinnedPair(const SessionOptions& opts, c5uart::PinPair pair) {
    if (pair.tx < 0 || !c5uart::isValidPinPair(pair.rx, pair.tx)) return false;
    if (opts.cfgRx >= 0 && pair.rx == opts.cfgRx) return true;
    if (opts.boardDesc.boardC5Rx >= 0 && pair.rx == opts.boardDesc.boardC5Rx) return true;
    if (opts.boardDesc.isCardputerAdv && pair.rx == 6 && pair.tx == 5) return true;
    return false;
  }

  // Side-effect-free warm-reboot recovery on dedicated/explicit C5 pins ONLY:
  // probes read-only "\nPING\n" at 230400 (then 460800) and ONLY sends
  // "BAUD 115200\nQUIET\n" after confirming a real "PONG" response. Immediately
  // stops scanning higher rates on hit and flushes a clean '\n' at 115200 so the
  // companion LineAccumulator never stays in a framing-error discard state.
  bool tryRecoverHighBaudPeer(c5uart::PinPair pair, bool restoreAdvG5High, bool allowRecovery) {
    if (!allowRecovery || !c5uart::isValidPinPair(pair.rx, pair.tx) || pair.tx < 0) {
      return false;
    }
    static constexpr uint32_t kHighRates[2] = {230400U, 460800U};
    char line[c5proto::kMaxRegularLineBytes + 8U];
    bool recovered = false;

    for (size_t i = 0U; i < 2U; ++i) {
      if (!link_.begin(pair, kHighRates[i])) continue;
      link_.drainInput(4U);
      link_.write("\nPING\n");
      link_.flushTx();
      const uint32_t t0 = link_.millisNow();
      bool sawPong = false;
      while (true) {
        const uint32_t rem = remainingMs(t0, link_.millisNow(), 45U);
        if (rem == 0U) break;
        if (!readSingleLineBlocking(line, sizeof(line), rem)) break;
        if (c5proto::isPongLine(line)) {
          sawPong = true;
          break;
        }
      }
      if (sawPong) {
        link_.write("BAUD 115200\nQUIET\n");
        link_.flushTx();
        link_.delayMs(15U);
        link_.end();
        // Flush any residual line-accumulator state cleanly at 115200 before Layer 0 probe
        if (link_.begin(pair, 115200U)) {
          link_.write("\n");
          link_.flushTx();
          link_.delayMs(4U);
          link_.drainInput(4U);
          link_.end();
        }
        recovered = true;
        break;
      }
      link_.end();
    }
    link_.releasePins(pair, restoreAdvG5High);
    return recovered;
  }

  bool openAndDiscoverPins(const SessionOptions& opts) {
    int cfgRx = opts.cfgRx;
    int cfgTx = opts.cfgTx;
    if (cfgRx >= 0 && cfgTx < 0) {
      if (opts.boardDesc.boardC5Tx >= 0) {
        cfgTx = opts.boardDesc.boardC5Tx;
      } else if (!opts.dualRadio && opts.boardDesc.hatB >= 0) {
        cfgTx = opts.boardDesc.hatB;
      }
    }

    // Explicit user config or board-declared pins in dualRadio mode: preserve
    // Layer 0 direct-open semantics when pins are pinned, PLUS run a fast recovery
    // check if the companion was left at 230400 across a host warm reset.
    if (opts.dualRadio && (cfgRx >= 0 || opts.boardDesc.boardC5Rx >= 0)) {
      const int rx = (cfgRx >= 0) ? cfgRx : opts.boardDesc.boardC5Rx;
      const int tx = (cfgRx >= 0) ? cfgTx : opts.boardDesc.boardC5Tx;
      if (!c5uart::isValidPinPair(rx, tx) || c5uart::conflictsWithGps(opts.boardDesc, rx, tx)) {
        return false;
      }
      // Single-wire RX-only setup (tx < 0): cannot transmit PING/INFO probes, open directly.
      if (tx < 0) {
        if (!link_.begin({rx, -1}, 115200U)) return false;
        pins_ = {rx, -1};
        return true;
      }
      LinkProbeHalAdapter probeHal(link_);
      const bool keepG5High = opts.boardDesc.isCardputerAdv && (tx == 5);
      if (c5uart::probePair(probeHal, {rx, tx}, 700U, 2U, keepG5High)) {
        pins_ = {rx, tx};
        return true;
      }
      if (tryRecoverHighBaudPeer({rx, tx}, keepG5High, true) &&
          c5uart::probePair(probeHal, {rx, tx}, 700U, 2U, keepG5High)) {
        pins_ = {rx, tx};
        return true;
      }
      return false;
    }

    LinkProbeHalAdapter probeHal(link_);
    c5uart::PinPair& cache = cachedDualPins();
    c5uart::PinPair skipPair{-1, -1};

    if (opts.dualRadio && opts.usePinCache && cache.rx >= 0 &&
        !c5uart::conflictsWithGps(opts.boardDesc, cache.rx, cache.tx)) {
      const bool keepG5High = opts.boardDesc.isCardputerAdv && (cache.tx == 5);
      if (c5uart::probePair(probeHal, cache, 700U, 1U, keepG5High)) {
        pins_ = cache;
        return true;
      }
      const bool canRecoverCache = isDedicatedOrPinnedPair(opts, cache);
      if (tryRecoverHighBaudPeer(cache, keepG5High, canRecoverCache) &&
          c5uart::probePair(probeHal, cache, 700U, 2U, keepG5High)) {
        pins_ = cache;
        return true;
      }
      skipPair = cache;
      cache = {-1, -1};
    }

    c5uart::PinPair cands[4];
    const size_t nCand = c5uart::buildCandidateList(
        opts.boardDesc, cfgRx, cfgTx, opts.dualRadio, cands, 4U);

    for (size_t i = 0U; i < nCand; ++i) {
      if (skipPair.rx >= 0 && cands[i].rx == skipPair.rx && cands[i].tx == skipPair.tx) {
        continue;
      }
      if (opts.onProbeProgress) {
        opts.onProbeProgress(cands[i], i, opts.probeUserCtx);
      }
      const bool keepG5High = opts.boardDesc.isCardputerAdv && (cands[i].tx == 5);
      if (c5uart::probePair(probeHal, cands[i], 700U, 2U, keepG5High)) {
        pins_ = cands[i];
        if (opts.dualRadio) cache = pins_;
        return true;
      }
      // Read-only warm-reset recovery ONLY on dedicated/explicit C5 pins (never shared Grove)
      const bool canRecover = isDedicatedOrPinnedPair(opts, cands[i]);
      if (tryRecoverHighBaudPeer(cands[i], keepG5High, canRecover) &&
          c5uart::probePair(probeHal, cands[i], 700U, 2U, keepG5High)) {
        pins_ = cands[i];
        if (opts.dualRadio) cache = pins_;
        return true;
      }
    }

    if (opts.dualRadio) cache = {-1, -1};
    return false;
  }

  bool readSingleLineBlocking(char* out, size_t outCap, uint32_t timeoutMs) {
    if (!out || outCap == 0U) return false;
    out[0] = '\0';
    size_t pos = 0U;
    bool overflow = false;
    const uint32_t t0 = link_.millisNow();
    while ((link_.millisNow() - t0) < timeoutMs) {
      link_.feedWdt();
      const int ch = link_.readByte();
      if (ch < 0) {
        link_.delayMs(2U);
        continue;
      }
      if (ch == '\r') continue;
      if (ch == '\n') {
        if (!overflow && pos > 0U) {
          out[pos] = '\0';
          return true;
        }
        pos = 0U;
        overflow = false;
      } else if (ch == 0) {
        overflow = true;
      } else if (!overflow) {
        if (pos + 1U < outCap) {
          out[pos++] = static_cast<char>(ch);
        } else {
          overflow = true;
        }
      }
    }
    return false;
  }

  bool queryIdent(uint32_t timeoutMs) {
    char identBuf[c5proto::kIdentLineBufCap];
    static_assert(sizeof(identBuf) >= c5proto::kMaxIdentLineBytes,
                  "IDENT line buffer must be >= 448 bytes");
    link_.write("IDENT\n");
    link_.flushTx();

    const uint32_t t0 = link_.millisNow();
    while (true) {
      const uint32_t rem = remainingMs(t0, link_.millisNow(), timeoutMs);
      if (rem == 0U) break;
      if (!readSingleLineBlocking(identBuf, sizeof(identBuf), rem)) {
        break;
      }
      c5proto::CompanionIdentity parsed{};
      if (c5proto::parseIdentLine(identBuf, parsed)) {
        identity_ = parsed;
        return true;
      }
      // Stock slave_unified_C5 replies with "ERR..." / "Unknown command..." immediately
      if (std::strncmp(identBuf, "ERR", 3U) == 0 ||
          std::strncmp(identBuf, "Unknown", 7U) == 0) {
        break;
      }
    }
    return false;
  }

  bool waitForTopicAck(const char* topic, uint32_t timeoutMs) {
    char line[c5proto::kMaxRegularLineBytes + 8U];
    const uint32_t t0 = link_.millisNow();
    while (true) {
      const uint32_t rem = remainingMs(t0, link_.millisNow(), timeoutMs);
      if (rem == 0U) break;
      if (!readSingleLineBlocking(line, sizeof(line), rem)) break;
      if (c5proto::isAckTopicLine(line, topic)) return true;
      if (std::strncmp(line, "ERR|", 4U) == 0) return false;
    }
    return false;
  }

  // ProtoEvil v2 §6.3 Two-Phase Commit (2PC) baud switch:
  //   1. Send "BAUD <rate>\n" at 115200 -> await "ACK|BAUD|<rate>"
  //   2. Guard silence >= 2 ms, switch host UART2 to <rate>
  //   3. Within 300 ms window, send "PING\n" and verify "PONG..."
  //   4. On timeout/failure (including lost ACK|BAUD where peer may already have
  //      switched), wait past companion's 300 ms rollback window, revert host
  //      UART2 to 115200, and re-verify link with PING/PONG.
  bool negotiateBaud2pc(uint32_t targetBaud) {
    char cmd[24];
    if (!c5proto::formatBaudCmd(targetBaud, cmd, sizeof(cmd))) return false;

    link_.drainInput(5U);
    const uint32_t tCmdSent = link_.millisNow();
    link_.write(cmd);
    link_.flushTx();

    char line[c5proto::kMaxRegularLineBytes + 8U];
    bool gotAck = false;
    while (true) {
      const uint32_t rem = remainingMs(tCmdSent, link_.millisNow(), 150U);
      if (rem == 0U) break;
      if (!readSingleLineBlocking(line, sizeof(line), rem)) break;
      if (c5proto::isAckBaudLine(line, targetBaud)) {
        gotAck = true;
        break;
      }
      if (std::strncmp(line, "ERR|", 4U) == 0) {
        return false;  // Peer explicitly rejected switch and stayed at 115200
      }
    }
    if (!gotAck) {
      // ACK|BAUD may have been corrupted on wire after peer already switched to targetBaud:
      // wait out peer's 300 ms rollback window and re-wake QUIET_HIZ at 115200.
      const uint32_t remRollback = remainingMs(tCmdSent, link_.millisNow(), 330U);
      if (remRollback > 0U) link_.delayMs(remRollback);
      link_.drainInput(10U);
      link_.write("\nPING\n");
      link_.flushTx();
      (void)readSingleLineBlocking(line, sizeof(line), 120U);
      return false;
    }

    const uint32_t tSwitch = link_.millisNow();
    link_.delayMs(4U);  // >= 2 ms TX guard silence after ACK|BAUD
    if (!link_.updateBaud(targetBaud)) {
      const uint32_t remRollback = remainingMs(tSwitch, link_.millisNow(), 325U);
      if (remRollback > 0U) link_.delayMs(remRollback);
      (void)link_.updateBaud(115200U);
      baud_ = 115200U;
      link_.drainInput(10U);
      link_.write("\nPING\n");
      link_.flushTx();
      (void)readSingleLineBlocking(line, sizeof(line), 120U);
      return false;
    }
    link_.drainInput(2U);

    // Confirm link lock at new baud rate within companion's 300 ms window
    for (uint8_t attempt = 0U; attempt < 2U; ++attempt) {
      link_.write("PING\n");
      link_.flushTx();
      const uint32_t tProbe = link_.millisNow();
      while (true) {
        const uint32_t rem = remainingMs(tProbe, link_.millisNow(), 110U);
        if (rem == 0U) break;
        if (!readSingleLineBlocking(line, sizeof(line), rem)) break;
        if (c5proto::isPongLine(line)) {
          baud_ = targetBaud;
          return true;
        }
      }
    }

    // Verification failed: let companion's 300 ms rollback timer expire, restore 115200
    const uint32_t remRollback = remainingMs(tSwitch, link_.millisNow(), 325U);
    if (remRollback > 0U) {
      link_.delayMs(remRollback);
    }
    (void)link_.updateBaud(115200U);
    baud_ = 115200U;
    link_.drainInput(10U);
    link_.write("\nPING\n");
    link_.flushTx();
    (void)readSingleLineBlocking(line, sizeof(line), 120U);
    return false;
  }

  ICompanionLink&            link_;
  SessionOptions             opts_{};
  c5uart::PinPair            pins_{-1, -1};
  uint32_t                   baud_             = 115200U;
  c5proto::CompanionIdentity identity_{};
  bool                       active_           = false;
  bool                       wardStreamUart_   = false;
  bool                       timeSynced_       = false;
  bool                       countrySynced_    = false;
  char                       rxBuf_[c5proto::kIdentLineBufCap] = {0};
  size_t                     rxPos_            = 0U;
  bool                       rxOverflow_       = false;
  uint32_t                   lastLegacyScanMs_ = 0U;
  bool                       legacyScanIssued_ = false;
};

#ifdef ARDUINO
// ── Arduino Hardware Adapter (Exclusively Bound to UART2) ────────────────────

// Global singleton UART2 instance for all wired C5 companion operations.
// Isolates C5 traffic from GpsCore's UART1 (Serial1) across all Evil modules.
inline HardwareSerial& sharedUart2() {
  static HardwareSerial s_c5Uart2(2);
  return s_c5Uart2;
}

class UartLink final : public ICompanionLink {
 public:
  UartLink() : ser_(sharedUart2()) {}
  explicit UartLink(HardwareSerial& ser) : ser_(ser) {}

  LinkKind kind() const override { return LinkKind::Uart2; }

  bool begin(c5uart::PinPair pins, uint32_t baud) override {
    if (!c5uart::isValidPinPair(pins.rx, pins.tx)) return false;
    pins_ = pins;
    baud_ = baud;
    ser_.end();
    ser_.setRxBufferSize(4096);
    ser_.begin(baud, SERIAL_8N1, pins.rx, (pins.tx >= 0 ? pins.tx : -1));
    open_ = true;
    return true;
  }

  bool updateBaud(uint32_t baud) override {
    if (!open_ || !c5uart::isValidPinPair(pins_.rx, pins_.tx) || !c5proto::isSupportedBaud(baud)) {
      return false;
    }
    ser_.flush();
    auto baudMatches = [](uint32_t actual, uint32_t target) -> bool {
      if (actual == 0U) return false;
      const uint32_t diff = (actual > target) ? (actual - target) : (target - actual);
      return diff <= (target * 3U / 100U);
    };
    ser_.updateBaudRate(baud);
    if (!baudMatches(ser_.baudRate(), baud)) {
      // Fallback to clean driver re-init if updateBaudRate did not take effect
      ser_.end();
      ser_.setRxBufferSize(4096);
      ser_.begin(baud, SERIAL_8N1, pins_.rx, (pins_.tx >= 0 ? pins_.tx : -1));
      if (!baudMatches(ser_.baudRate(), baud)) {
        return false;
      }
    }
    baud_ = baud;
    return true;
  }

  void end() override {
    if (open_) {
      ser_.end();
      open_ = false;
    }
  }

  void write(const char* s) override {
    if (open_ && s) ser_.print(s);
  }

  void flushTx() override {
    if (open_) ser_.flush();
  }

  int readByte() override {
    return (open_ && ser_.available()) ? ser_.read() : -1;
  }

  uint32_t millisNow() const override { return millis(); }
  void delayMs(uint32_t ms) override { delay(ms); }
  void feedWdt() override { evilWdtFeed(); }

  void drainInput(uint32_t ms) override {
    const uint32_t t0 = millis();
    while ((millis() - t0) < ms) {
      while (ser_.available()) ser_.read();
      delay(1);
    }
  }

  void releasePins(c5uart::PinPair pins, bool restoreAdvG5High) override {
    c5uart::restorePinsAfterEnd(pins, restoreAdvG5High);
  }

  void guardAdvDedicatedGpio4Input(c5uart::PinPair pins, bool isCardputerAdv) override {
    // C-01 hardware rule: when operating on Cardputer-ADV dedicated HAT UART
    // (RX6/TX5), always lock GPIO4 in high-Z INPUT mode (never driven).
    if (isCardputerAdv && pins.rx == 6 && pins.tx == 5) {
      pinMode(4, INPUT);
    }
  }

  HardwareSerial& rawSerial() { return ser_; }

 private:
  HardwareSerial& ser_;
  c5uart::PinPair pins_{-1, -1};
  uint32_t        baud_ = 115200U;
  bool            open_ = false;
};

// Populate SessionOptions from Evil runtime storage()/board() configuration.
inline SessionOptions makeDefaultOptions(bool dualRadio,
                                         bool usePinCache = false,
                                         bool preferHighBaud = true,
                                         bool sendStopOnExit = false) {
  SessionOptions o{};
  o.dualRadio      = dualRadio;
  o.usePinCache    = usePinCache;
  o.preferHighBaud = preferHighBaud;
  o.targetHighBaud = static_cast<uint32_t>(storage().cfgInt("c5_baud", 230400));
  if (!c5proto::isSupportedBaud(o.targetHighBaud)) {
    o.targetHighBaud = 230400U;
  }
  if (o.targetHighBaud == 115200U) {
    o.preferHighBaud = false;
  }
  o.sendStopOnExit = sendStopOnExit;
  o.cfgRx          = storage().cfgInt("c5_rx", -1);
  o.cfgTx          = storage().cfgInt("c5_tx", -1);
  o.boardDesc      = c5uart::currentBoardDesc();

  String cc = storage().cfgStr("wifi_country", "");
  if (cc.length() == 0) cc = storage().cfgStr("country", "");
  cc.trim();
  cc.toUpperCase();
  if (cc.length() == 2 && c5proto::isValidCountryCode(cc.c_str())) {
    o.countryCode[0] = cc[0];
    o.countryCode[1] = cc[1];
    o.countryCode[2] = '\0';
  }
  return o;
}

// Self-contained RAII companion session bound to sharedUart2() (UART2).
class CompanionSession {
 public:
  CompanionSession() : link_(), core_(link_) {}
  ~CompanionSession() { core_.exit(); }

  CompanionSession(const CompanionSession&) = delete;
  CompanionSession& operator=(const CompanionSession&) = delete;

  bool enterDualRadio(bool usePinCache = false, bool sendStopOnExit = false) {
    SessionOptions o = makeDefaultOptions(/*dualRadio=*/true, usePinCache,
                                          /*preferHighBaud=*/true, sendStopOnExit);
    const bool ok = core_.enter(o);
    if (ok && core_.isLegacyCompanionNoWardUart()) {
      char lbl[40];
      c5proto::formatIdentityLabel(core_.identity(), core_.baud(), lbl, sizeof(lbl));
      Serial.printf("[C5] %s detected without ward_uart cap -> 115200 SCAN fallback (update companion fw for 230400 stream)\n",
                    lbl);
    }
    return ok;
  }

  bool enterInteractive(ProbeProgressFn progressCb = nullptr,
                        void* userCtx = nullptr,
                        bool preferHighBaud = false) {
    SessionOptions o = makeDefaultOptions(/*dualRadio=*/false, /*usePinCache=*/false,
                                          preferHighBaud, /*sendStopOnExit=*/false);
    o.onProbeProgress = progressCb;
    o.probeUserCtx    = userCtx;
    return core_.enter(o);
  }

  bool enter(const SessionOptions& opts) { return core_.enter(opts); }
  void exit() { core_.exit(); }

  bool startWardStream(bool offload5gOnly = true) { return core_.startWardStream(offload5gOnly); }
  bool syncCountry(const char* cc) { return core_.syncCountry(cc); }
  bool syncUtcTime(uint64_t epochSec, uint16_t ms, bool waitForAck = false) {
    return core_.syncUtcTime(epochSec, ms, waitForAck);
  }
  bool trySyncGpsUtc(int year, int month, int day, int hour, int minute, int second, int centisecond) {
    return core_.trySyncGpsUtc(year, month, day, hour, minute, second, centisecond, false);
  }
  void notifyCompanionResetToDefaultBaud() { core_.notifyCompanionResetToDefaultBaud(); }

  template <typename Fn>
  size_t drainWardAps(size_t byteBudget, Fn&& onAp, uint32_t legacyRescanIntervalMs = 4000U) {
    return core_.drainWardAps(byteBudget, static_cast<Fn&&>(onAp), legacyRescanIntervalMs);
  }

  bool pollLine(char* outLine, size_t outCap, size_t& budgetRemaining) {
    return core_.pollLine(outLine, outCap, budgetRemaining);
  }

  bool isActive() const { return core_.isActive(); }
  c5uart::PinPair pins() const { return core_.pins(); }
  uint32_t baud() const { return core_.baud(); }
  const c5proto::CompanionIdentity& identity() const { return core_.identity(); }
  bool isScoutCap() const { return core_.isScoutCap(); }
  bool supportsWardUart() const { return core_.supportsWardUart(); }
  bool isLegacyCompanionNoWardUart() const { return core_.isLegacyCompanionNoWardUart(); }
  bool isTimeSynced() const { return core_.isTimeSynced(); }
  HardwareSerial& serial() { return link_.rawSerial(); }
  CompanionSessionCore& core() { return core_; }

 private:
  UartLink             link_;
  CompanionSessionCore core_;
};
#endif  // ARDUINO

}  // namespace c5comp
}  // namespace evil
