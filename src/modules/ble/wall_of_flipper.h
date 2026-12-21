#pragma once
#if !defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)  // full BLE module below: native NimBLE, or
                          // the ESP32-C6 (via C6BLE) on the Tab5 where host NimBLE is off
                          // (EVIL_BLE_DISABLED). Stubbed only on Core2 (classic ESP32: Bluedroid BT
                          // gated out to fit the 128K IRAM budget, see tools/build.sh)
// Wall Of Flipper - FAITHFUL port of V1 wallOfFlipper() (ino:14281-14660),
// pixel-exact. Detects Flipper Zero by its advertised service UUID:
//   00003082-... -> White, 00003081-... -> Black, 00003083-... -> Transp.
// MAC prefixes 80:e1:26 / 80:e1:27 / 0c:fa:22 mark a normal (non-spoofed)
// Flipper. Orange header bar "Wall of Flippers" + "OK:n SP:n", 5-row list with
// a colour dot per Flipper, name (stripped of "Flipper ") + RSSI, and a bottom
// "BLE Frames (last 2)" box that fingerprints the known BLE-spam advertisements
// (forbiddenPackets). New Flippers are logged to /evil/WoF.txt once. Direct
// throttled draw, exactly like V1 (no sprite here). NimBLE on arduino-esp32 3.x.
// Device-agnostic: Display/Nav/Storage + arbiter.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <string>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // Tab5: scan + ADV parse on the C6 (AdvDevice is a BLEAdvertisedDevice work-alike)
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEUUID.h>
#endif
#include "../../core/module.h"
#include "../../core/str_compat.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

namespace wof {

// Per-backend advertised-device type: the onResult body below is identical across backends
// because C6BLE::AdvDevice mirrors BLEAdvertisedDevice's getter surface (getPayload/getName/...).
#if defined(BOARD_TAB5)
using AdvDev = C6BLE::AdvDevice;
#else
using AdvDev = BLEAdvertisedDevice;
#endif

// V1 UI constants (verbatim).
static constexpr int HDR_H   = 18;
static constexpr int SPAM_H  = 3 * 12 + 8;          // 44
static constexpr int LIST_Y  = HDR_H + 2;           // 20
static constexpr int LIST_HT = 135 - HDR_H - SPAM_H - 4;  // 69
static constexpr int LINE_H  = 13;
static constexpr int VISIBLE = LIST_HT / LINE_H;    // 5
static constexpr int WMAX    = 24;

// V1 palette.
static constexpr Color ACCENT = 0xFD20;  // TFT_ORANGE
static constexpr Color BG     = 0x0000;  // black
static constexpr Color TEXT   = 0xFFFF;  // white
static constexpr Color MUTED  = 0x7BEF;  // TFT_DARKGREY
static constexpr Color C_WHITE= 0xFFFF;
static constexpr Color C_BLACK= 0x0000;
static constexpr Color C_TRANS= 0x07FF;  // TFT_CYAN (transparent Flipper)

enum : uint8_t { COL_UNKNOWN = 0, COL_WHITE, COL_BLACK, COL_TRANS };

struct Item {
  char     name[32];
  char     mac[18];
  uint8_t  color;
  int8_t   rssi;
  bool     valid;
  bool     needLog;
  uint32_t lastSeen;
};

// calloc in enter(), free in exit() (was ~1.4K of permanent .bss); the scan
// callback bails under s_mux while it is null.
static Item*         s_list = nullptr;   // [WMAX]
static volatile int  s_count = 0;
static portMUX_TYPE  s_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile bool s_active = false;

// Last-2 BLE spam frame fingerprints (V1 forbiddenPackets).
struct Forbidden { const char* pattern; const char* type; };
static const Forbidden s_forbidden[] = {
  {"4c0007190_______________00_____", "APPLE_DEVICE_POPUP"},
  {"4c000f05c0_____________________", "APPLE_ACTION_MODAL"},
  {"4c00071907_____________________", "APPLE_DEVICE_CONNECT"},
  {"4c0004042a0000000f05c1__604c950", "APPLE_DEVICE_SETUP"},
  {"2cfe___________________________", "ANDROID_DEVICE_CONNECT"},
  {"750000000000000000000000000000_", "SAMSUNG_BUDS_POPUP"},
  {"7500010002000101ff000043_______", "SAMSUNG_WATCH_PAIR"},
  {"0600030080_____________________", "WINDOWS_SWIFT_PAIR"},
  {"ff006db643ce97fe427c___________", "LOVE_TOYS"},
};
static char          s_spam[2][24];
static volatile int  s_spamHead = 0;

// V1 matchPattern: hex pattern with "__" wildcards against raw payload.
inline bool matchPattern(const char* pattern, const uint8_t* payload, size_t length) {
  size_t plen = strlen(pattern);
  for (size_t i = 0, j = 0; i < plen && j < length; i += 2, j++) {
    char bs[3] = {pattern[i], pattern[i + 1], 0};
    if (bs[0] == '_' && bs[1] == '_') continue;
    uint8_t bv = (uint8_t)strtoul(bs, nullptr, 16);
    if (payload[j] != bv) return false;
  }
  return true;
}

inline bool macHasPrefixCI(const char* mac, const char* pfx) {
  for (int i = 0; pfx[i]; i++) if (tolower((unsigned char)mac[i]) != tolower((unsigned char)pfx[i])) return false;
  return true;
}

// arduino-esp32 3.x (ESP-IDF 5.x, the e79ce4c rebase) stopped populating
// BLEAdvertisedDevice::m_serviceUUIDs reliably from the raw adv, so isAdvertisingService()
// returns false for Flipper's advertised 16-bit service UUID (0x3081/82/83) that V1's 2.x
// core matched. Attacks are still detected because those use manufacturer data, which 3.x
// still parses - hence "detects attacks but not Flippers". Walk the raw ADV payload instead.
inline bool advHasFlipperUuid(const uint8_t* p, size_t len, uint16_t want) {
  if (!p) return false;
  // Flipper's UUIDs are 16-bit (Bluetooth SIG base). Match them in the 16-bit UUID lists
  // (AD 0x02/0x03), and also in full 128-bit form (AD 0x06/0x07) in case the stack expands
  // them: the SIG base little-endian is fb 34 9b 5f 80 00 00 80 00 10 00 00 <lo> <hi> 00 00.
  static const uint8_t base[16] = {0xfb,0x34,0x9b,0x5f,0x80,0x00,0x00,0x80,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00};
  size_t i = 0;
  while (i + 1 < len) {
    uint8_t adlen = p[i];
    if (adlen == 0 || i + 1 + adlen > len) break;
    uint8_t adtype = p[i + 1];
    size_t ds = i + 2, de = i + 1 + (size_t)adlen;        // AD data range
    if (adtype == 0x02 || adtype == 0x03) {               // 16-bit UUID list
      for (size_t j = ds; j + 1 < de; j += 2)
        if ((uint16_t)(p[j] | (p[j + 1] << 8)) == want) return true;
    } else if (adtype == 0x06 || adtype == 0x07) {        // 128-bit UUID list
      for (size_t j = ds; j + 16 <= de; j += 16) {
        bool ok = true;
        for (int k = 0; k < 16 && ok; k++) {
          uint8_t exp = (k == 12) ? (uint8_t)(want & 0xFF) : (k == 13) ? (uint8_t)(want >> 8) : base[k];
          if (p[j + k] != exp) ok = false;
        }
        if (ok) return true;
      }
    }
    i += 1 + adlen;
  }
  return false;
}

class ScanCB : public
#if defined(BOARD_TAB5)
    C6BLE::ScanCallbacks
#else
    BLEAdvertisedDeviceCallbacks
#endif
{
 public:
#if defined(BOARD_TAB5)
  void onResult(AdvDev& dev) override {
#else
  void onResult(BLEAdvertisedDevice dev) override {
#endif
    if (!s_active) return;

    uint8_t color = COL_UNKNOWN; bool isFlipper = false;
    String mac = dev.getAddress().toString().c_str();
    // Flipper's colour is encoded in its advertised service UUID (0x3081/82/83). On
    // arduino-esp32 3.x that UUID is NOT reachable: it lives in the SCAN RESPONSE (which is
    // why getName() works) but neither isAdvertisingService() nor getPayload() exposes it -
    // getPayload() returns the (empty) primary ADV. So detect the Flipper by its BLE MAC
    // prefix (Nordic 80:E1:26/27, plus 0C:FA:22) - the same signature V1 used for its "valid"
    // flag - and still read the UUID from the payload on stacks/devices that do expose it.
    const uint8_t* pl = dev.getPayload(); size_t pll = dev.getPayloadLength();
    if      (advHasFlipperUuid(pl, pll, 0x3082)) { color = COL_WHITE;   isFlipper = true; }   // White
    else if (advHasFlipperUuid(pl, pll, 0x3081)) { color = COL_BLACK;   isFlipper = true; }   // Black
    else if (advHasFlipperUuid(pl, pll, 0x3083)) { color = COL_TRANS;   isFlipper = true; }   // Transparent
    else if (macHasPrefixCI(mac.c_str(), "80:e1:26") ||
             macHasPrefixCI(mac.c_str(), "80:e1:27") ||
             macHasPrefixCI(mac.c_str(), "0c:fa:22")) { color = COL_UNKNOWN; isFlipper = true; }  // UUID hidden on 3.x

    if (isFlipper) {
      String name = dev.getName().c_str();  // .c_str(): uniform across String (NimBLE) and std::string (C6BLE)
      bool valid = macHasPrefixCI(mac.c_str(), "80:e1:26") ||
                   macHasPrefixCI(mac.c_str(), "80:e1:27") ||
                   macHasPrefixCI(mac.c_str(), "0c:fa:22");
      portENTER_CRITICAL(&s_mux);
      if (!s_list) { portEXIT_CRITICAL(&s_mux); return; }   // buffer down: bail safely
      int idx = -1;
      for (int i = 0; i < s_count; i++) if (strcmp(s_list[i].mac, mac.c_str()) == 0) { idx = i; break; }
      bool fresh = false;
      if (idx < 0) {
        if (s_count >= WMAX) { memmove(&s_list[0], &s_list[1], (WMAX - 1) * sizeof(Item)); s_count = WMAX - 1; }
        idx = s_count++;
        fresh = true;
      }
      Item& it = s_list[idx];
      snprintf(it.name, sizeof(it.name), "%s", name.c_str());
      snprintf(it.mac, sizeof(it.mac), "%s", mac.c_str());
      it.color = color; it.rssi = (int8_t)dev.getRSSI(); it.valid = valid;
      it.lastSeen = millis();
      if (fresh) it.needLog = true;
      portEXIT_CRITICAL(&s_mux);
    }

    // BLE-spam frame fingerprint (manufacturer data).
    std::string md = toStd(dev.getManufacturerData());
    if (md.length() > 0) {
      const uint8_t* p = reinterpret_cast<const uint8_t*>(md.data());
      for (const auto& f : s_forbidden) {
        if (matchPattern(f.pattern, p, md.length())) {
          portENTER_CRITICAL(&s_mux);
          snprintf(s_spam[s_spamHead], sizeof(s_spam[0]), "%s", f.type);
          s_spamHead = (s_spamHead + 1) % 2;
          portEXIT_CRITICAL(&s_mux);
          break;
        }
      }
    }
  }
};
static ScanCB s_cb;

}  // namespace wof

class WallOfFlipperModule : public Module {
 public:
  const char* name() const override { return "Wall Of Flipper"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    wof::s_list = (wof::Item*)calloc(wof::WMAX, sizeof(wof::Item));   // before BLE: nothing to undo on failure
    if (!wof::s_list) return false;
    radio().acquire(Radio::BLE);
    portENTER_CRITICAL(&wof::s_mux);
    wof::s_count = 0; wof::s_spamHead = 0;
    wof::s_spam[0][0] = 0; wof::s_spam[1][0] = 0;
    portEXIT_CRITICAL(&wof::s_mux);
    wof::s_active = true;
    sel_ = 0; top_ = 0;
    hdrT_ = listT_ = spamT_ = 0;
#if defined(BOARD_TAB5)
    C6BLE::begin();
    C6BLE::setScanCallbacks(&wof::s_cb);
    C6BLE::scanStart(true, 160, 160);   // active continuous scan on the C6 (itvl/win = V1)
#else
    scan_ = BLEDevice::getScan();
    scan_->stop();
    scan_->clearResults();
    scan_->setAdvertisedDeviceCallbacks(&wof::s_cb, true);
    scan_->setActiveScan(true);
    scan_->setInterval(160);
    scan_->setWindow(160);
    scan_->start(0, nullptr, false);   // continuous, callback-driven
#endif
    ctx.display.clear(wof::BG);
    ctx.display.setText(wof::TEXT, wof::BG, lay::title(ctx.display));
    ctx.display.text(lay::px(ctx.display, 8), lay::px(ctx.display, wof::LIST_Y + 4), "Scan BLE en cours...");
    ctx.display.flush();
    draw(ctx, true);
    return true;
  }

  Tick loop(Context& ctx) override {
    // V1 wofHandleKeys (ino:14607-14608): exit on BACKSPACE or ENTER. On the
    // Cardputer the del/backspace key arrives as the raw char '\b' (never a Nav),
    // so mirror V1 by exiting on it too; SELECT=enter and BACK=ESC stay.
    if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT || ctx.key == '\b') return Tick::DONE;

    int cnt; portENTER_CRITICAL(&wof::s_mux); cnt = wof::s_count; portEXIT_CRITICAL(&wof::s_mux);
    if (ctx.nav == Nav::UP)   { if (sel_ > 0) sel_--; if (sel_ < top_) top_ = sel_; listT_ = 0; }
    if (ctx.nav == Nav::DOWN) {
      if (sel_ < (cnt > 0 ? cnt - 1 : 0)) sel_++;
      if (sel_ >= top_ + wof::VISIBLE) top_ = sel_ - (wof::VISIBLE - 1);
      if (top_ < 0) top_ = 0;
      listT_ = 0;
    }
    flushLogs();          // append new Flippers to /evil/WoF.txt (app context)
    draw(ctx, false);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    wof::s_active = false;
#if defined(BOARD_TAB5)
    C6BLE::scanStop();
    C6BLE::setScanCallbacks(nullptr);
#else
    if (scan_) { scan_->stop(); scan_->setAdvertisedDeviceCallbacks(nullptr); scan_->clearResults(); }
#endif
    delay(20);   // let any in-flight callback finish before teardown
    portENTER_CRITICAL(&wof::s_mux); wof::Item* tmp = wof::s_list; wof::s_list = nullptr; wof::s_count = 0; portEXIT_CRITICAL(&wof::s_mux);
    free(tmp);
    radio().release();
    // V1 (ino:14660) ends with waitAndReturnToMenu("Stop detection..."): clear
    // the screen, print the message centered at textSize 1.5 in
    // menuTextUnFocusedColor, hold ~1.5s, then return to the menu.
    Display& d = ctx.display;
    d.clear(wof::BG);
    d.setText(theme().menuTextUnfoc, wof::BG, lay::title(d));
    const char* msg = "Stop detection...";
    int startX = (d.width() - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth=10 centering
    int startY = (d.height() - lay::px(d, 12)) / 2;                      // single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);
  }

 private:
  void draw(Context& ctx, bool force) {
    drawHeader(ctx, force);
    drawList(ctx, force);
    drawSpam(ctx, force);
    ctx.display.flush();
  }

  void drawHeader(Context& ctx, bool force) {
    uint32_t now = millis();
    if (!force && now - hdrT_ < 250) return;
    hdrT_ = now;
    Display& d = ctx.display;
    int ok = 0, sp = 0;
    portENTER_CRITICAL(&wof::s_mux);
    for (int i = 0; i < wof::s_count; i++) { if (wof::s_list[i].valid) ok++; else sp++; }
    portEXIT_CRITICAL(&wof::s_mux);
    d.fillRect(0, 0, d.width(), lay::px(d, wof::HDR_H), wof::ACCENT);
    d.setText(wof::C_BLACK, wof::ACCENT, lay::body(d));   // V1 wofDrawHeader setTextSize(1) (ino:14434)
    d.text(lay::px(d, 6), lay::px(d, 4), "Wall of Flippers");
    char buf[40]; snprintf(buf, sizeof(buf), "OK:%d  SP:%d", ok, sp);
    int w = d.textWidth(buf);
    d.text(d.width() - w - lay::px(d, 6), lay::px(d, 4), buf);
  }

  void drawList(Context& ctx, bool force) {
    uint32_t now = millis();
    if (!force && now - listT_ < 150) return;
    listT_ = now;
    // Hold a Flipper for 8s after it was last seen. V1 purged at 1.5s, but on arduino-esp32
    // 3.x the Flipper is re-seen far less often (its payload is in the scan response, surfaced
    // irregularly), so a 1.5s purge made the row blink in and out. 8s keeps it steady.
    uint32_t ms = millis();
    portENTER_CRITICAL(&wof::s_mux);
    for (int i = 0; i < wof::s_count; ) {
      if (ms - wof::s_list[i].lastSeen > 8000) {
        memmove(&wof::s_list[i], &wof::s_list[i + 1], (wof::s_count - i - 1) * sizeof(wof::Item));
        wof::s_count--;
      } else i++;
    }
    int cnt = wof::s_count;
    // Clamp selection/scroll and snapshot ONLY the VISIBLE window (5 rows) inside
    // the mux. Copying the whole list (wof::Item snap[WMAX]) was ~1.4K of loopTask
    // stack for the 5 rows actually drawn; a VISIBLE-sized snapshot is ~300B and
    // keeps the drawn window atomically consistent with the clamp.
    if (sel_ >= cnt) sel_ = cnt > 0 ? cnt - 1 : 0;
    if (sel_ < top_) top_ = sel_;
    if (top_ > cnt) top_ = 0;
    wof::Item snap[wof::VISIBLE];
    int snapN = 0;
    for (int row = 0; row < wof::VISIBLE; ++row) {
      int idx = top_ + row;
      if (idx >= cnt) break;
      snap[snapN++] = wof::s_list[idx];
    }
    portEXIT_CRITICAL(&wof::s_mux);

    Display& d = ctx.display;
    d.fillRect(0, lay::px(d, wof::LIST_Y), d.width(), lay::px(d, wof::LIST_HT), wof::BG);
    d.setText(wof::TEXT, wof::BG, lay::title(d));
    for (int row = 0; row < wof::VISIBLE; ++row) {
      if (row >= snapN) break;
      int y = lay::px(d, wof::LIST_Y) + row * lay::px(d, wof::LINE_H);
      Color dot = wof::TEXT;
      if (snap[row].color == wof::COL_WHITE) dot = wof::C_WHITE;
      else if (snap[row].color == wof::COL_BLACK) dot = wof::C_BLACK;
      else if (snap[row].color == wof::COL_TRANS) dot = wof::C_TRANS;
      d.fillCircle(lay::px(d, 5), y + lay::px(d, wof::LINE_H) / 2, lay::px(d, 3), dot);

      String disp = snap[row].name;
      if (disp.startsWith("Flipper ")) disp.remove(0, 8);
      String left = fitLeft(disp, 14);
      char right[16]; snprintf(right, sizeof(right), "%d dBm", snap[row].rssi);
      d.setText(wof::TEXT, wof::BG, lay::title(d));
      d.text(lay::px(d, 15), y + lay::px(d, 2), left.c_str());
      int w = d.textWidth(right);
      d.text(d.width() - w - lay::px(d, 4), y + lay::px(d, 2), right);
    }
  }

  void drawSpam(Context& ctx, bool force) {
    uint32_t now = millis();
    if (!force && now - spamT_ < 150) return;
    spamT_ = now;
    Display& d = ctx.display;
    int y = d.height() - lay::px(d, wof::SPAM_H);
    d.drawRoundRect(lay::px(d, 3), y, d.width() - lay::px(d, 6), lay::px(d, wof::SPAM_H - 4), lay::px(d, 5), wof::MUTED);
    d.setText(wof::MUTED, wof::BG, lay::body(d));
    d.text(lay::px(d, 10), y + lay::px(d, 2), "BLE Frames (last 2)");
    d.fillRect(lay::px(d, 5), y + lay::px(d, 14), d.width() - lay::px(d, 10), lay::px(d, wof::SPAM_H - 20), wof::BG);
    d.setText(wof::TEXT, wof::BG, lay::body(d));
    char l0[24], l1[24];
    portENTER_CRITICAL(&wof::s_mux);
    snprintf(l0, sizeof(l0), "%s", wof::s_spam[(wof::s_spamHead - 1 + 2) % 2]);
    snprintf(l1, sizeof(l1), "%s", wof::s_spam[(wof::s_spamHead - 2 + 2) % 2]);
    portEXIT_CRITICAL(&wof::s_mux);
    if (l0[0]) d.text(lay::px(d, 10), y + lay::px(d, 18), l0);
    if (l1[0]) d.text(lay::px(d, 10), y + lay::px(d, 18) + lay::px(d, 12), l1);
  }

  // Append new Flippers to /evil/WoF.txt once (deferred out of the BLE cb).
  void flushLogs() {
    for (int i = 0; i < wof::WMAX; i++) {
      bool need = false; char name[32], mac[18]; uint8_t color = 0; bool valid = false;
      portENTER_CRITICAL(&wof::s_mux);
      if (i < wof::s_count && wof::s_list[i].needLog) {
        need = true; wof::s_list[i].needLog = false;
        memcpy(name, wof::s_list[i].name, sizeof(name));
        memcpy(mac, wof::s_list[i].mac, sizeof(mac));
        color = wof::s_list[i].color; valid = wof::s_list[i].valid;
      }
      portEXIT_CRITICAL(&wof::s_mux);
      if (!need) continue;
      if (macRecorded(mac)) continue;
      const char* cs = color == wof::COL_WHITE ? "White" : color == wof::COL_BLACK ? "Black"
                     : color == wof::COL_TRANS ? "Transp" : "Unknown";
      String line = String(name) + " - " + mac + " - " + cs + (valid ? " - normal" : " - spoofed");
      storage().appendLine("/evil/WoF.txt", line);
    }
  }

  bool macRecorded(const char* mac) {
    bool found = false;
    String m = mac;
    storage().forEachLine("/evil/WoF.txt", [&](const String& line) {
      if (line.indexOf(m) >= 0) { found = true; return false; }
      return true;
    });
    return found;
  }

  static String fitLeft(const String& s, int maxChars) {
    if ((int)s.length() <= maxChars) return s;
    return s.substring(0, maxChars - 2) + "..";
  }

#if !defined(BOARD_TAB5)
  BLEScan* scan_ = nullptr;
#endif
  int sel_ = 0, top_ = 0;
  uint32_t hdrT_ = 0, listT_ = 0, spamT_ = 0;
};

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class WallOfFlipperModule : public Module {
 public:
  const char* name() const override { return "Wall Of Flipper"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_SD; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
