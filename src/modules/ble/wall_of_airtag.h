#pragma once
// Full BLE module when BLE is available: native NimBLE off Tab5, or the ESP32-C6 (via C6BLE) on
// the Tab5 (host NimBLE off = EVIL_BLE_DISABLED, but the C6 runs the BLE stack). Stubbed only on
// boards with neither (classic-ESP32 Core2: Bluedroid gated out for the 128K IRAM budget).
#if !defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)
// Wall Of AirTag - FAITHFUL port of V1 wallOfAirTags() (ino:31647-32143),
// pixel-exact. Apple FindMy detection (manufacturer 4C 00, payload type 12 19,
// non-blank), live list with trend-coloured rows + '>' cursor + "Total: N"
// header + "BLE Frame (last seen)" box, INFO detail screen, SD log to
// /evil/airtags.txt. NimBLE on arduino-esp32 3.x: continuous callback scan
// (start(0,nullptr,false)) with a portMUX guard, exactly like beacon_scan.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <string>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // Tab5: scan + ADV parse on the C6 (AdvDevice is a BLEAdvertisedDevice work-alike)
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#endif
#include "../../core/module.h"
#include "../../core/str_compat.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (scale==1.0 on the 135px Cardputer)

namespace evil {
namespace at {

// Per-backend alias: the onResult body below is identical across backends because
// C6BLE::AdvDevice mirrors BLEAdvertisedDevice's getter surface.
#if defined(BOARD_TAB5)
using AdvDev = C6BLE::AdvDevice;
#else
using AdvDev = BLEAdvertisedDevice;
#endif

// V1 UI constants (ino:31651-31663) verbatim.
constexpr Color AT_BG     = color::Black;
constexpr Color AT_ACCENT = 0xD69A;  // TFT_LIGHTGREY
constexpr Color AT_TEXT   = color::White;
constexpr Color AT_MUTED  = 0x7BEF;  // TFT_DARKGREY
constexpr int AT_HDR_H  = 18;
constexpr int AT_SPAM_H = 3 * 12 + 8;             // 44
constexpr int AT_LIST_Y = AT_HDR_H + 2;           // 20
constexpr int AT_ROW_H  = 9 + 2;                  // line + gap
inline int atVisible(Display& d) {                // rows that fit: 6 on the Cardputer
  return (d.height() - lay::px(d, AT_HDR_H + AT_SPAM_H + 4)) / lay::px(d, AT_ROW_H);
}
constexpr int AT_MAX = 24;

struct AtItem {
  char     mac[18];
  int      rssi;
  float    distance;
  uint8_t  trend;    // 0 Stable, 1 Closer, 2 Farther
  char     name[32];   // V1 AtEvent.name char[32] -> up to 31 chars (detail fits 26)
  char     payload[72];   // up to 32 md bytes -> 64 hex chars + NUL (V1 md[32])
  char     uuid[72];      // V1 Service UUID, or full hex-frame fallback
  uint32_t lastSeen;
};

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static AtItem*  s_items = nullptr;   // lazy: calloc'd in enter(), freed in exit() (saves ~5K BSS)
static int      s_count = 0;
static char     s_lastFrame[72] = {0};
static bool     s_newSave = false;   // signals loop() to persist a fresh MAC
static char     s_saveMac[18] = {0};
static char     s_saveLine[160] = {0};

inline bool isAppleFindMy(const std::string& md) {
  if (md.length() < 15) return false;
  const uint8_t* d = reinterpret_cast<const uint8_t*>(md.data());
  return (d[0] == 0x4C && d[1] == 0x00 &&      // Apple Vendor ID
          d[2] == 0x12 && d[3] == 0x19 &&      // FindMy service / payload type
          !(d[4] == 0x00 && d[5] == 0x00));    // payload not blank
}

inline float calcDistance(int rssi) {
  const int txPower = -59; const float n = 2.0f;
  return powf(10.0f, ((float)txPower - (float)rssi) / (10.0f * n));
}

inline uint8_t trendOf(int nu, int old) {
  int delta = abs(nu - old);
  if (delta < 3) return 0;
  return (nu > old) ? 1 : 2;
}

inline void hexPayload(char* out, size_t cap, const uint8_t* d, size_t len) {
  size_t o = 0;
  for (size_t i = 0; i < len && o + 2 < cap; ++i) o += snprintf(out + o, cap - o, "%02x", d[i]);
  out[o] = 0;
}

class AtCB : public
#if defined(BOARD_TAB5)
    C6BLE::ScanCallbacks
#else
    BLEAdvertisedDeviceCallbacks
#endif
{
#if defined(BOARD_TAB5)
  void onResult(AdvDev& dev) override {
#else
  void onResult(BLEAdvertisedDevice dev) override {
#endif
    std::string md = toStd(dev.getManufacturerData());
    if (!isAppleFindMy(md)) return;
    String smac = dev.getAddress().toString().c_str();  // .c_str(): uniform across String (NimBLE) and std::string (C6BLE)
    int rssi = dev.getRSSI();
    char payload[72];
    hexPayload(payload, sizeof(payload),
               reinterpret_cast<const uint8_t*>(md.data()),
               md.length() > 32 ? 32 : md.length());   // V1 clamps md to 32 bytes -> 64 hex
    char name[32] = {0};
    if (dev.haveName()) snprintf(name, sizeof(name), "%s", dev.getName().c_str());
    char uuid[72] = {0};   // V1: BLE Service UUID if present, else full hex frame
    if (dev.haveServiceUUID()) snprintf(uuid, sizeof(uuid), "%s", dev.getServiceUUID().toString().c_str());
    if (!uuid[0]) snprintf(uuid, sizeof(uuid), "%s", payload);

    portENTER_CRITICAL(&s_mux);
    if (!s_items) { portEXIT_CRITICAL(&s_mux); return; }   // lazy buffer freed: bail safely
    int idx = -1;
    for (int i = 0; i < s_count; ++i)
      if (!strcmp(s_items[i].mac, smac.c_str())) { idx = i; break; }
    bool fresh = false;
    if (idx < 0) {
      if (s_count >= AT_MAX) {                 // evict oldest (front), V1 erase(begin)
        memmove(&s_items[0], &s_items[1], (AT_MAX - 1) * sizeof(AtItem));
        s_count = AT_MAX - 1;
      }
      idx = s_count++;
      s_items[idx].rssi = rssi;
      fresh = true;
    }
    AtItem& it = s_items[idx];
    it.trend = fresh ? 0 : trendOf(rssi, it.rssi);
    snprintf(it.mac, sizeof(it.mac), "%s", smac.c_str());
    it.rssi = rssi;
    it.distance = calcDistance(rssi);
    snprintf(it.name, sizeof(it.name), "%s", name);
    snprintf(it.payload, sizeof(it.payload), "%s", payload);
    snprintf(it.uuid, sizeof(it.uuid), "%s", uuid);
    it.lastSeen = millis();
    snprintf(s_lastFrame, sizeof(s_lastFrame), "%s", payload);
    if (fresh) {                               // hand off SD write to loop()
      snprintf(s_saveMac, sizeof(s_saveMac), "%s", it.mac);
      // V1 recordAirTag line: "MAC - RSSI: n" [ + " - Name: x" ] [ + " - UUID: u" ]
      int o = snprintf(s_saveLine, sizeof(s_saveLine), "%s - RSSI: %d", it.mac, rssi);
      if (name[0] && o < (int)sizeof(s_saveLine))
        o += snprintf(s_saveLine + o, sizeof(s_saveLine) - o, " - Name: %s", name);
      if (uuid[0] && o < (int)sizeof(s_saveLine))
        snprintf(s_saveLine + o, sizeof(s_saveLine) - o, " - UUID: %s", uuid);
      s_newSave = true;
    }
    portEXIT_CRITICAL(&s_mux);
  }
};

static AtCB s_cb;

}  // namespace at

class WallOfAirtagModule : public Module {
 public:
  const char* name() const override { return "Wall Of Airtag"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    using namespace at;
    radio().acquire(Radio::BLE);
    s_items = (AtItem*)calloc(AT_MAX, sizeof(AtItem));   // allocate before the scan callback starts
    if (!s_items) { radio().release(); return false; }
    portENTER_CRITICAL(&s_mux);
    s_count = 0; s_lastFrame[0] = 0; s_newSave = false;
    portEXIT_CRITICAL(&s_mux);
    top_ = sel_ = 0; detail_ = false; lastList_ = lastHdr_ = lastSpam_ = 0;
    listSig_ = hdrSig_ = spamSig_ = 0;
#if defined(BOARD_TAB5)
    C6BLE::begin();
    C6BLE::setScanCallbacks(&s_cb);
    C6BLE::scanStart(true, 100, 80);   // active continuous scan on the C6 (itvl/win = V1)
#else
    scan_ = BLEDevice::getScan();
    scan_->stop();
    scan_->clearResults();
    scan_->setAdvertisedDeviceCallbacks(&s_cb, true);
    scan_->setActiveScan(true);
    scan_->setInterval(100);
    scan_->setWindow(80);
    scan_->start(0, nullptr, false);   // continuous, callback-driven
#endif
    ctx.display.clear(AT_BG);
    drawHeader(ctx, true); drawList(ctx, true); drawSpam(ctx, true);
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace at;
    // SD persist of any fresh MAC, off the BLE callback.
    if (s_newSave) {
      char mac[18], line[sizeof(s_saveLine)];   // line must match s_saveLine[160] or strcpy
      portENTER_CRITICAL(&s_mux);               // overflows the stack (mac+RSSI+Name+UUID > 80)
      strcpy(mac, s_saveMac); strcpy(line, s_saveLine); s_newSave = false;
      portEXIT_CRITICAL(&s_mux);
      persist(mac, line);
    }

    if (detail_) {
      if (ctx.nav == Nav::BACK) { detail_ = false; ctx.display.clear(AT_BG);
        drawHeader(ctx, true); drawList(ctx, true); drawSpam(ctx, true); }
      return Tick::CONTINUE;
    }

    int cnt = count();
    switch (ctx.nav) {
      case Nav::BACK:
      case Nav::SELECT:                        // V1: BACKSPACE or ENTER exits
#if defined(BOARD_TAB5)
        C6BLE::scanStop();                     // V1 releaseBLE() before the message
#else
        if (scan_) scan_->stop();              // V1 releaseBLE() before the message
#endif
        waitMsg(ctx, "Scan stopped...");       // V1 waitAndReturnToMenu (ino:32143)
        return Tick::DONE;
      case Nav::UP:   if (sel_ > 0) { sel_--; if (sel_ < top_) top_ = sel_; drawList(ctx, true); } break;
      case Nav::DOWN: if (sel_ < (cnt ? cnt - 1 : 0)) { sel_++;
          const int vis = atVisible(ctx.display);
          if (sel_ >= top_ + vis) top_ = (sel_ - (vis - 1) > 0 ? sel_ - (vis - 1) : 0);
          drawList(ctx, true); } break;
      default: break;
    }
    if (ctx.key == 'i' || ctx.nav == Nav::RIGHT) { drawDetail(ctx); detail_ = true; return Tick::CONTINUE; }   // RIGHT = Nav alias for 'i' (detail); SELECT is taken by exit, so RIGHT (free) is used instead

    purge();
    drawHeader(ctx, false); drawList(ctx, false); drawSpam(ctx, false);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    using namespace at;
    (void)ctx;
#if defined(BOARD_TAB5)
    C6BLE::scanStop();
    C6BLE::setScanCallbacks(nullptr);
#else
    if (scan_) { scan_->stop(); scan_->setAdvertisedDeviceCallbacks(nullptr); scan_->clearResults(); }
#endif
    // Callback unregistered above -> no BLE task touches s_items now: safe to free.
    portENTER_CRITICAL(&s_mux);
    AtItem* tmp = s_items; s_items = nullptr; s_count = 0;
    portEXIT_CRITICAL(&s_mux);
    free(tmp);
    radio().release();
  }

 private:
  static int count() { using namespace at; portENTER_CRITICAL(&s_mux); int c = s_count; portEXIT_CRITICAL(&s_mux); return c; }

  void purge() {
    using namespace at;
    uint32_t now = millis();
    portENTER_CRITICAL(&s_mux);
    for (int i = 0; i < s_count; ) {
      if (now - s_items[i].lastSeen > 7500) {
        memmove(&s_items[i], &s_items[i + 1], (s_count - i - 1) * sizeof(AtItem));
        s_count--;
      } else i++;
    }
    if (sel_ >= s_count) sel_ = s_count ? s_count - 1 : 0;
    if (top_ > sel_) top_ = sel_;
    portEXIT_CRITICAL(&s_mux);
  }

  static String fitLeft(const char* s, int maxChars) {
    String str(s);
    if ((int)str.length() <= maxChars) return str;
    return str.substring(0, maxChars - 2) + "..";
  }

  // V1 waitAndReturnToMenu (ino:7984): clear, size 1.5, greedy word-wrap,
  // centre, hold ~1.5s, then return to the menu.
  void waitMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    const int charWidth = lay::px(d, 10);          // V1 charWidth
    const int maxCharsPerLine = W / charWidth;     // V1 maxCharsPerLine
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));

    String lines[8]; int nLines = 0;
    String cur = "";
    for (int i = 0; msg[i] && nLines < 7; i++) {
      char c = msg[i];
      if (c == ' ' && (int)cur.length() >= maxCharsPerLine) { lines[nLines++] = cur; cur = ""; }
      cur += c;
      if ((int)cur.length() >= maxCharsPerLine && nLines < 7) {
        int lastSpace = cur.lastIndexOf(' ');
        if (lastSpace != -1) { lines[nLines++] = cur.substring(0, lastSpace); cur = cur.substring(lastSpace + 1); }
        else                 { lines[nLines++] = cur; cur = ""; }
      }
    }
    if (cur.length() > 0 && nLines < 8) lines[nLines++] = cur;

    int totalTextHeight = nLines * lay::px(d, 12);  // V1: 12px per line
    int startY = (H - totalTextHeight) / 2;
    for (int i = 0; i < nLines; i++) {
      int startX = (W - (int)lines[i].length() * charWidth) / 2;
      if (startX < 0) startX = 0;
      d.text(startX, startY + i * lay::px(d, 12), lines[i].c_str());
    }
    d.flush();
    delay(1500);                                   // V1: 1.5s hold then return to menu
  }

  void persist(const char* mac, const char* line) {
    // V1 recordAirTag: skip if MAC already in /evil/airtags.txt, else append.
    bool seen = false;
    storage().forEachLine("/evil/airtags.txt", [&](const String& l) {
      if (l.indexOf(mac) >= 0) { seen = true; return false; }
      return true;
    });
    if (!seen) storage().appendLine("/evil/airtags.txt", line);
  }

  void drawHeader(Context& ctx, bool force) {
    using namespace at;
    uint32_t now = millis();
    if (!force && now - lastHdr_ < 300) return;
    uint32_t sig = (uint32_t)count();
    if (!force && sig == hdrSig_) return;   // total unchanged -> no redraw
    lastHdr_ = now; hdrSig_ = sig;
    Display& d = ctx.display;
    d.fillRect(0, 0, d.width(), lay::px(d, AT_HDR_H), AT_ACCENT);
    d.setText(color::Black, AT_ACCENT, lay::body(d));   // V1 atDrawHeader setTextSize(1)
    d.text(lay::px(d, 6), lay::px(d, 4), d.width() < 240 ? "AirTags" : "Wall of AirTags");
    char buf[24]; snprintf(buf, sizeof(buf), "Total: %d", count());
    int w = d.textWidth(buf);
    d.text(d.width() - w - lay::px(d, 6), lay::px(d, 4), buf);
  }

  void drawList(Context& ctx, bool force) {
    using namespace at;
    uint32_t now = millis();
    if (!force && now - lastList_ < 150) return;
    const int vis = atVisible(ctx.display);
    // change-gate: fold the visible rows (count, selection, window, each row's mac/rssi/trend)
    // into a signature and bail if nothing changed, so a stable scan never strobes.
    uint32_t sig = 2166136261u;
    portENTER_CRITICAL(&s_mux);
    int cnt = s_count;
    sig ^= (uint32_t)cnt;  sig *= 16777619u;
    sig ^= (uint32_t)sel_; sig *= 16777619u;
    sig ^= (uint32_t)top_; sig *= 16777619u;
    for (int row = 0; row < vis; ++row) {
      int idx = top_ + row; if (idx >= cnt) break;
      const AtItem& it = s_items[idx];
      for (const char* p = it.mac; *p; ++p) { sig ^= (uint8_t)*p; sig *= 16777619u; }
      sig ^= (uint32_t)(uint8_t)it.rssi; sig *= 16777619u;
      sig ^= (uint32_t)it.trend;         sig *= 16777619u;
    }
    portEXIT_CRITICAL(&s_mux);
    if (!force && sig == listSig_) return;
    lastList_ = now; listSig_ = sig;
    // Clear+draw PER ROW (no full-region fillRect flash -> no flicker even in direct mode).
    Display& d = ctx.display;
    for (int row = 0; row < vis; ++row) {
      int y = lay::px(d, AT_LIST_Y) + row * lay::px(d, AT_ROW_H);
      AtItem it; bool has = false, issel = false;
      portENTER_CRITICAL(&s_mux);
      int idx = top_ + row;
      if (idx < s_count) { it = s_items[idx]; has = true; }
      issel = (idx == sel_);
      portEXIT_CRITICAL(&s_mux);
      d.fillRect(0, y, d.width(), lay::px(d, AT_ROW_H), AT_BG);   // erase just this row band
      if (!has) continue;
      String left = (it.name[0]) ? fitLeft(it.name, 22) : fitLeft(it.mac, 22);
      char rbuf[12]; snprintf(rbuf, sizeof(rbuf), "%ddBm", it.rssi);
      Color col = it.trend == 1 ? color::Red : it.trend == 2 ? color::Blue : color::Green;
      if (issel) { d.setText(AT_TEXT, AT_BG, lay::body(d)); d.text(lay::px(d, 5), y, ">"); }
      d.setText(col, AT_BG, lay::body(d));
      d.text(lay::px(d, 12), y, left.c_str());
      int w = d.textWidth(rbuf);
      d.text(d.width() - w - lay::px(d, 4), y, rbuf);
    }
  }

  void drawSpam(Context& ctx, bool force) {
    using namespace at;
    uint32_t now = millis();
    if (!force && now - lastSpam_ < 150) return;
    uint32_t sig = 2166136261u;
    portENTER_CRITICAL(&s_mux);
    for (const char* p = s_lastFrame; *p; ++p) { sig ^= (uint8_t)*p; sig *= 16777619u; }
    portEXIT_CRITICAL(&s_mux);
    if (!force && sig == spamSig_) return;   // last-seen frame unchanged -> no redraw
    lastSpam_ = now; spamSig_ = sig;
    Display& d = ctx.display;
    const int spamH = lay::px(d, AT_SPAM_H);
    int y = d.height() - spamH;
    d.drawRoundRect(lay::px(d, 3), y, d.width() - lay::px(d, 6), spamH - lay::px(d, 4), lay::px(d, 5), AT_MUTED);
    d.setText(AT_MUTED, AT_BG, lay::body(d));
    d.text(lay::px(d, 10), y + lay::px(d, 2), "BLE Frame (last seen) ");
    d.fillRect(lay::px(d, 5), y + lay::px(d, 14), d.width() - lay::px(d, 10), spamH - lay::px(d, 20), AT_BG);
    char frame[48];
    portENTER_CRITICAL(&s_mux); snprintf(frame, sizeof(frame), "%s", s_lastFrame); portEXIT_CRITICAL(&s_mux);
    if (frame[0]) { d.setText(AT_TEXT, AT_BG, lay::body(d)); d.text(lay::px(d, 10), y + lay::px(d, 18), frame); }
  }

  void drawDetail(Context& ctx) {
    using namespace at;
    AtItem it; bool ok = false;
    portENTER_CRITICAL(&s_mux);
    if (sel_ >= 0 && sel_ < s_count) { it = s_items[sel_]; ok = true; }
    portEXIT_CRITICAL(&s_mux);
    if (!ok) return;
    Display& d = ctx.display;
    d.clear(AT_BG);
    d.setText(AT_TEXT, AT_BG, lay::body(d));   // V1 showAtDetails setTextSize(1) for whole screen
    int y = lay::px(d, 8); const int lh = lay::px(d, 13);
    d.text(lay::px(d, 10), y, "INFO AirTag"); y += lh + lay::px(d, 2);
    d.setText(AT_TEXT, AT_BG, lay::body(d));
    d.drawLine(lay::px(d, 10), y, d.width() - lay::px(d, 10), y, AT_MUTED); y += lay::px(d, 6);
    char l[48];
    snprintf(l, sizeof(l), "MAC: %s", it.mac);               d.text(lay::px(d, 10), y, l); y += lh;
    snprintf(l, sizeof(l), "RSSI: %d dBm", it.rssi);         d.text(lay::px(d, 10), y, l); y += lh;
    const char* tn = it.trend == 1 ? "Closer" : it.trend == 2 ? "Farther" : "Stable";
    snprintf(l, sizeof(l), "Trend: %s", tn);                 d.text(lay::px(d, 10), y, l); y += lh;
    snprintf(l, sizeof(l), "Dist: %.2f m", it.distance);     d.text(lay::px(d, 10), y, l); y += lh;
    snprintf(l, sizeof(l), "Name: %s", fitLeft(it.name, 26).c_str()); d.text(lay::px(d, 10), y, l); y += lh;
    snprintf(l, sizeof(l), "UUID: %s", fitLeft(it.uuid, 26).c_str()); d.text(lay::px(d, 10), y, l); y += lh + lay::px(d, 6);
    d.setText(AT_MUTED, AT_BG, lay::body(d));
    d.text(lay::px(d, 10), d.height() - lay::px(d, 15), "Backspace to quit");
  }

#if !defined(BOARD_TAB5)
  BLEScan* scan_ = nullptr;
#endif
  int top_ = 0, sel_ = 0;
  bool detail_ = false;
  uint32_t lastList_ = 0, lastHdr_ = 0, lastSpam_ = 0;
  // content-change gates: redraw only when the drawn data actually changed, so a stable
  // scan does not strobe (the unconditional per-tick fillRect-clear flickers in direct mode,
  // which is what happens here because BLE is up and the 32K canvas often cannot allocate).
  uint32_t listSig_ = 0, hdrSig_ = 0, spamSig_ = 0;
};

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class WallOfAirtagModule : public Module {
 public:
  const char* name() const override { return "Wall Of Airtag"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_SD; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
