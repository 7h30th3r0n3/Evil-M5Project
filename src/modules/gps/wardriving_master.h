#pragma once
// Wardriving Master - faithful port of V1 loopwardrivingmaster()/startWardivingMaster()
// + OnDataRecv/displayGeneralInfo/displayReceivedData (ino ~16913-17290).
//
// An ESP-NOW master that aggregates wardriving scans forwarded by slave nodes
// (the C5 slaves transmit on channel 1). Each received struct_message is logged
// to a combined WigleWifi-1.4 CSV on SD, tallied per channel, and shown on two
// screens: General Info (GPS header + scrollable per-channel list + recent
// SSIDs) and Received Data (last frame). GPS comes from the shared GpsCore.
//
// Device-agnostic: Display/Nav/Storage/radio + GpsCore only. caps CAP_WIFI|CAP_SD.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"   // theme().taskbarDivider = V1 taskbarDividerColor
#include "../../core/layout.h"
#include "gps_core.h"
#include "../../core/c5_companion.h"

// --- shared narrow-panel text clamp (defined once per TU) --------------------------
// On >=240px panels returns the string unchanged (byte-identical on Cardputer/Core2/...);
// only on a narrower panel (AWOK Mini 128) is it truncated to fit [x .. width-margin].
#ifndef EVIL_UI_FIT_HELPERS
#define EVIL_UI_FIT_HELPERS
namespace evil { namespace uifit {
inline String clampX(Display& d, String s, int x, int margin = 2) {
  if (d.width() >= 240) return s;
  int avail = d.width() - x - margin;
  while (s.length() && d.textWidth(s.c_str()) > avail) s.remove(s.length() - 1);
  return s;
}
}}  // namespace evil::uifit
#endif

namespace evil {
namespace wdm {

static constexpr int MAX_CHANNEL_ID    = 165;   // V1 #define
static constexpr int MAX_DISPLAY_LINES = 7;     // V1 MAX_DISPLAY_LINES
static constexpr int MAX_LOG_FILES     = 100;   // V1 MAX_LOG_FILES
static constexpr int QLEN              = 24;    // ESP-NOW RX ring

// V1 struct_message (the ESP-NOW frame the slaves send), byte-for-byte.
typedef struct struct_message {
  char    bssid[64];
  char    ssid[32];
  char    encryptionType[16];
  int32_t channel;
  int32_t rssi;
  int     boardID;   // = channel number (1..165)
} struct_message;

// SPSC ring filled by the ESP-NOW RX callback, drained on the app task (the
// callback never touches SD/Display, exactly like the Handshake Master port).
// Heap-allocated in enter() and freed in exit() (was ~3K of permanent .bss);
// the callback bails while it is null.
static struct_message* s_q = nullptr;
static volatile uint16_t s_head = 0, s_tail = 0;

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
inline void onRecv(const esp_now_recv_info_t* info, const uint8_t* d, int l) {
  (void)info;
#else
inline void onRecv(const uint8_t* mac, const uint8_t* d, int l) {
  (void)mac;
#endif
  if (l < (int)sizeof(struct_message)) return;
  if (!s_q) return;
  uint16_t nh = (s_head + 1) % QLEN;
  if (nh == s_tail) return;                 // full: drop (V1 had no backpressure)
  memcpy((void*)&s_q[s_head], d, sizeof(struct_message));
  s_head = nh;
}

static const char* kWigleHeader =
    "WigleWifi-1.4,appRelease=v2.0.0,model=Evil-Cardputer,release=v2.0.0,"
    "device=Evil-Cardputer,display=7h30th3r0n3,board=M5Cardputer,brand=M5Stack";
static const char* kColumns =
    "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,"
    "AltitudeMeters,AccuracyMeters,Type";

}  // namespace wdm

class WardrivingMasterModule : public Module {
 public:
  const char* name() const override { return "Wardriving Master"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }   // 166*20 ssid + 166*2 seen + ring

  bool enter(Context& ctx) override {
    using namespace wdm;
    if (!storage().sdOk()) { noSd_ = true; drawMsg(ctx, "SD required"); return true; }
    noSd_ = false;

    chSsid_ = (char(*)[20])calloc(MAX_CHANNEL_ID + 1, 20);
    chSeen_ = (uint16_t*)calloc(MAX_CHANNEL_ID + 1, sizeof(uint16_t));
    s_q     = (struct_message*)calloc(QLEN, sizeof(struct_message));
    if (!chSsid_ || !chSeen_ || !s_q) { allocFail_ = true; drawMsg(ctx, "Alloc failed"); return true; }

    total_ = 0; screen_ = 1; scroll_ = 0; haveLast_ = false; lastRefresh_ = millis();
    recent0_ = recent1_ = recent2_ = "";
    s_head = s_tail = 0;

    radio().acquire(Radio::WIFI);
    // V1 startWardivingMaster: STA, drop any saved-AP lock so ch1 sticks.
    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(false);
    WiFi.disconnect(false, false);
    delay(50);

    if (esp_now_init() != ESP_OK) { espFail_ = true; drawMsg(ctx, "ESP-NOW fail"); return true; }
    esp_now_register_recv_cb(wdm::onRecv);
    esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);   // slaves TX on ch1

    gps_.begin();                 // GpsCore: serial GPS (board gps_rx / default, UART1)
    // PINGEQUA dual-radio (opt-in, default OFF): a wired C5 (Scout Cap G6/G5) streams its 5G APs over
    // UART as "WARD|...|bssid=..|ssid=.." lines while it scans 5G only, so the S3 need not sit on ch1
    // for ESP-NOW. Read that stream on a SEPARATE UART (UART2 -- GPS owns UART1, the C5 Serial module
    // owns UART1 too) and log those APs to the SAME WiGLE CSV. Gated on cfg "c5_uart_ward" so ESP-NOW
    // setups are unchanged and never get duplicate rows. Pins from c5_rx/c5_tx cfg or board pins.
    c5_.exit();
    c5on_ = false;
    if (storage().cfgInt("c5_uart_ward", 0)) {
      if (c5_.enterDualRadio(/*usePinCache=*/false, /*sendStopOnExit=*/false)) {
        c5on_ = true;
        c5_.startWardStream(/*offload5gOnly=*/true);
        syncC5TimeIfValid();
      }
    }
    storage().mkdirs("/evil/wardriving");
    chooseFile();                 // V1 updateFileName + printHeader
    dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace wdm;
    if (noSd_ || allocFail_ || espFail_) {
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE;
      return Tick::CONTINUE;
    }
    gps_.feed();

    // Drain the ESP-NOW ring (V1 OnDataRecv body, off-ISR).
    while (s_tail != s_head) {
      struct_message m;
      memcpy(&m, (const void*)&s_q[s_tail], sizeof(m));
      s_tail = (s_tail + 1) % QLEN;
      ingest(m);
      dirty_ = true;
    }

    // Dual-radio UART ingest (opt-in): drain the wired C5's "WARD|...|bssid=..|ssid=.." stream and log
    // each AP exactly like an ESP-NOW frame (same CSV, tally, recent list). Non-AP lines (e.g. the
    // "WARD|tick|..." summary) have no bssid=/ssid= and are skipped by parseC5Ward().
    // Per-tick byte budget (sibling wardriving.h caps the same drain at 400): a C5 slave streaming
    // 5GHz WARD lines can keep available() true, and an unbudgeted drain would starve the GPS feed/nav.
    if (c5on_) {
      syncC5TimeIfValid();
      c5_.drainWardAps(640U, [&](const c5proto::WardApRecord& ap) {
        ingestWardAp(ap);
      });
    }

    // V1 navigation: ',' screen1, '/' screen2; on screen1 '.'/';' scroll.
    switch (ctx.nav) {
      case Nav::LEFT:  if (screen_ != 1) { screen_ = 1; dirty_ = true; } break;
      case Nav::RIGHT: if (screen_ != 2) { screen_ = 2; dirty_ = true; } break;
      case Nav::SELECT: screen_ = (screen_ == 1) ? 2 : 1; dirty_ = true; break;   // toggle screen: StickS3 has no LEFT/RIGHT (UP/DOWN still scroll screen 1)
      case Nav::DOWN:  if (screen_ == 1) { scroll_++; dirty_ = true; } break;
      case Nav::UP:    if (screen_ == 1) { scroll_--; dirty_ = true; } break;
      case Nav::BACK:  return Tick::DONE;
      default: break;
    }

    // V1 loopwardrivingmaster ends each iteration with smartDelay(1000): the whole
    // loop body (incl. the unconditional per-screen redraw) runs at ~1 Hz while GPS
    // is fed continuously. GPS is already fed every tick above (gps_.feed()); here we
    // reproduce the 1 Hz forced redraw so the GPS header (Lat/Lon/Sat) and screen 2
    // refresh once per second even without ESP-NOW traffic, matching V1's cadence.
    // (Nav stays per-tick responsive instead of V1's 1 Hz key polling, to keep the
    //  V2 cooperative model and avoid dropping edge-delivered nav events.)
    if (millis() - lastRefresh_ >= 1000) { dirty_ = true; lastRefresh_ = millis(); }

    if (dirty_) { if (screen_ == 1) drawGeneral(ctx); else drawReceived(ctx); dirty_ = false; }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    using namespace wdm;
    (void)ctx;
    if (!noSd_ && !allocFail_) {
      if (!espFail_) { esp_now_unregister_recv_cb(); esp_now_deinit(); }
      if (c5on_) { c5_.exit(); c5on_ = false; }
      gps_.end();
      radio().release();
    }
    if (chSsid_) { free(chSsid_); chSsid_ = nullptr; }
    if (chSeen_) { free(chSeen_); chSeen_ = nullptr; }
    if (s_q) { free(s_q); s_q = nullptr; }   // ESP-NOW cb already unregistered above
  }

 private:
  // V1 OnDataRecv: log + per-channel tally + recent SSIDs + total.
  void ingest(wdm::struct_message& m) {
    using namespace wdm;
    // The ESP-NOW RX path memcpy's sizeof(struct_message) raw radio bytes into m,
    // so a malformed/hostile frame can leave these char[] fields without a NUL in
    // range. Force a terminator into the last byte of each (within the existing
    // buffer, no extra RAM) before any C-string use (String ctor, %s, assignment)
    // so none of them over-reads into adjacent struct/stack memory. Valid frames
    // (SSID<=31, BSSID 17, enc short) already terminate earlier, so this never
    // truncates a well-formed value.
    m.bssid[sizeof(m.bssid) - 1] = 0;
    m.ssid[sizeof(m.ssid) - 1] = 0;
    m.encryptionType[sizeof(m.encryptionType) - 1] = 0;
    last_ = m; haveLast_ = true;

    String ssid = m.ssid; ssid.replace(",", ".");
    // WigleWifi row - FirstSeen mirrors V1 master's OnDataRecv printf verbatim:
    //   printf("%04d-%02d-%02d-%02d-%02d-%02d", year, month, hour, minute, second)
    // FirstSeen = YYYY-MM-DD-HH-MM-SS. V1's OnDataRecv fed only 5 args for 6 specifiers,
    // so the DAY was missing and the 6th field read uninitialized stack garbage; V2 first
    // mirrored that by dropping to 5 fields, which still lost the day. Per field feedback
    // (verified tester, 12k+ AP wardrive) the correct fix is to include gps.date.day() so
    // the WiGLE timestamp is valid. This is an improvement over V1, not a regression.
    TinyGPSPlus& g = gps_.raw();
    char fs[24];
    snprintf(fs, sizeof fs, "%04d-%02d-%02d-%02d-%02d-%02d",
             g.date.year(), g.date.month(), g.date.day(),
             g.time.hour(), g.time.minute(), g.time.second());
    // AccuracyMeters mirrors V1 gps.hdop.value(): raw HDOP in hundredths (int32),
    // not the /100.0 float.
    String line = String(m.bssid) + "," + ssid + "," + String(m.encryptionType) + "," +
                  fs + "," + String(m.channel) + "," + String(m.rssi) + "," +
                  String(gps_.lat(), 8) + "," + String(gps_.lon(), 8) + "," +
                  String(gps_.alt(), 2) + "," + String((long)g.hdop.value()) + ",WIFI";
                  // V1 logFile.print(gps.altitude.meters()): Arduino Print default = 2 decimals.
    storage().appendLine(logPath_, line);

    recent2_ = recent1_; recent1_ = recent0_; recent0_ = m.ssid;

    if (m.boardID >= 1 && m.boardID <= MAX_CHANNEL_ID) {
      snprintf(chSsid_[m.boardID], 20, "%s", m.ssid);
      if (chSeen_[m.boardID] < 0xFFFF) chSeen_[m.boardID]++;
    }
    total_++;
  }

  // Extract "key<value>" up to the next '|' or end of line. keys carry their leading '|' so a short
  // key never matches inside a longer one (e.g. "|ssid=" never hits inside "|bssid=").
  static bool getField(const char* line, const char* key, char* out, size_t outsz) {
    const char* p = strstr(line, key);
    if (!p) return false;
    p += strlen(key);
    size_t i = 0;
    while (*p && *p != '|' && i + 1 < outsz) out[i++] = *p++;
    out[i] = 0;
    return true;
  }

  void syncC5TimeIfValid() {
    if (!c5on_ || c5_.isTimeSynced()) return;
    TinyGPSPlus& g = gps_.raw();
    if (g.date.isValid() && g.time.isValid()) {
      c5_.trySyncGpsUtc(g.date.year(), g.date.month(), g.date.day(),
                        g.time.hour(), g.time.minute(), g.time.second(),
                        g.time.centisecond());
    }
  }

  void ingestWardAp(const c5proto::WardApRecord& ap) {
    using namespace wdm;
    struct_message m{};
    snprintf(m.bssid, sizeof(m.bssid), "%02X:%02X:%02X:%02X:%02X:%02X",
             ap.bssid[0], ap.bssid[1], ap.bssid[2], ap.bssid[3], ap.bssid[4], ap.bssid[5]);
    strncpy(m.ssid, ap.ssid, sizeof(m.ssid) - 1);
    strncpy(m.encryptionType, ap.enc, sizeof(m.encryptionType) - 1);
    m.channel = ap.apCh;
    m.rssi    = ap.rssi;
    m.boardID = (int)ap.apCh;
    ingest(m);
    dirty_ = true;
  }

  // Parse a wired-C5 wardriving line "WARD|scan_ch=..|ap_ch=..|rssi=..|enc=..|bssid=..|ssid=.." into a
  // struct_message and log it via ingest() (same path as an ESP-NOW frame). Skips non-AP lines.
  void parseC5Ward(const char* line) {
    using namespace wdm;
    if (strncmp(line, "WARD|", 5) != 0) return;
    char bssid[64], ssid[32], enc[16], chv[12], rssiv[12];
    if (!getField(line, "|bssid=", bssid, sizeof(bssid))) return;   // tick/summary lines have no bssid
    if (!getField(line, "|ssid=",  ssid,  sizeof(ssid)))  ssid[0] = 0;
    if (!getField(line, "|enc=",   enc,   sizeof(enc)))   strncpy(enc, "UNKNOWN", sizeof(enc));
    if (!getField(line, "|ap_ch=", chv,   sizeof(chv)))   chv[0] = 0;
    if (!getField(line, "|rssi=",  rssiv, sizeof(rssiv))) rssiv[0] = 0;
    if (!bssid[0]) return;
    struct_message m{};
    strncpy(m.bssid, bssid, sizeof(m.bssid) - 1);
    strncpy(m.ssid,  ssid,  sizeof(m.ssid) - 1);
    strncpy(m.encryptionType, enc, sizeof(m.encryptionType) - 1);
    m.channel = atol(chv);
    m.rssi    = atol(rssiv);
    m.boardID = (int)m.channel;   // per-channel tally keys on boardID in ingest()
    ingest(m);
    dirty_ = true;
  }

  // V1 updateFileName (first free wardriving-0N.csv) + printHeader.
  void chooseFile() {
    using namespace wdm;
    for (int i = 0; i < MAX_LOG_FILES; i++) {
      snprintf(logPath_, sizeof(logPath_), "/evil/wardriving/wardriving-0%d.csv", i);
      if (!storage().exists(logPath_)) break;
    }
    storage().writeText(logPath_, String(kWigleHeader) + "\n" + kColumns + "\n");
  }

  void drawMsg(Context& ctx, const char* s) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 10), d.height() / 2 - lay::px(d, 8), s);
    d.flush();
  }

  // V1 displayGeneralInfo: GPS header, scrollable per-channel list, recent SSIDs.
  void drawGeneral(Context& ctx) {
    using namespace wdm;
    Display& d = ctx.display;
    const int margin = lay::px(d, 5), lineH = lay::px(d, 10), col1 = lay::px(d, 24), col2 = lay::px(d, 40), sep = lay::px(d, 8);
    d.clear(color::Black);
    // In-place title bar: the channel table below is variable height, so style the
    // existing GPS header AS the bar (dark bg + orange text) with no vertical shift.
    d.fillRect(0, 0, d.width(), lay::px(d, 15), 0x0841);

    char hdr[64];
    snprintf(hdr, sizeof(hdr), "Lat:%.3f|Lon:%.3f Sat:%d N:%d",
             gps_.lat(), gps_.lon(), gps_.sats(), total_);
    int x = margin, y = margin;
    d.setText(color::Orange, 0x0841, lay::body(d)); d.text(x, y, uifit::clampX(d, hdr, x).c_str());   // clamp header to live width (no-op >=240)
    y += lineH + lay::px(d, 1);
    d.drawLine(0, y, d.width(), y, color::Orange);        // accent rule under the bar
    y += lay::px(d, 2);
    d.setText(color::White, color::Black, lay::body(d));     // body color for the channel table

    int totalLines = 0;
    for (int ch = 1; ch <= MAX_CHANNEL_ID; ch++) if (chSeen_[ch] > 0) totalLines++;
    if (scroll_ < 0) scroll_ = 0;
    if (scroll_ > totalLines - MAX_DISPLAY_LINES)
      scroll_ = (totalLines - MAX_DISPLAY_LINES > 0) ? totalLines - MAX_DISPLAY_LINES : 0;

    int lineIndex = 0, displayed = 0;
    char b[24];
    for (int ch = 1; ch <= MAX_CHANNEL_ID; ch++) {
      if (chSeen_[ch] > 0) {
        if (lineIndex >= scroll_ && displayed < MAX_DISPLAY_LINES) {
          snprintf(b, sizeof(b), "%3d", ch);             d.text(x, y, b);
          snprintf(b, sizeof(b), "%3d", chSeen_[ch]);    d.text(x + col1 + sep, y, b);
          int sc = (d.width() >= 240) ? 12 : (d.width() - (x + col1 + col2 + 2 * sep)) / 6; if (sc < 1) sc = 1; if (sc > 12) sc = 12;
          snprintf(b, sizeof(b), "%-*.*s", sc, sc, chSsid_[ch]); d.text(x + col1 + col2 + 2 * sep, y, b);   // SSID col clamped to remaining width
          y += lineH;
          d.drawLine(margin, y, d.width() - margin, y, theme().taskbarDivider);  // V1 taskbarDividerColor
          y += lay::px(d, 2);
          if (++displayed >= MAX_DISPLAY_LINES) break;
        }
        lineIndex++;
      }
    }

    y += lay::px(d, 5);
    d.text(x, y, "Recent SSIDs:");
    y += lineH;
    String combined = recent0_ + ", " + recent1_ + ", " + recent2_;
    d.text(x, y, uifit::clampX(d, combined, x).c_str());
    d.flush();
  }

  // V1 displayReceivedData: the last frame received.
  void drawReceived(Context& ctx) {
    Display& d = ctx.display;
    const int lineH = lay::px(d, 10), spacing = lay::px(d, 2);
    d.clear(color::Black);
    // Module title bar (V2 UI consistency), body below it (fits: 9 fields end ~y=112).
    d.fillRect(0, 0, d.width(), lay::px(d, 14), 0x0841);
    d.drawFastHLine(0, lay::px(d, 14), d.width(), color::Orange);
    d.setText(color::Orange, 0x0841, lay::body(d)); d.text(lay::px(d, 3), lay::px(d, 3), "WARDRIVE RX");
    d.setText(color::White, color::Black, lay::body(d));
    int y = lay::px(d, 16);
    // V1 displayReceivedData always renders myData (zero-initialized before the
    // first frame), so pre-frame it shows empty/zero fields rather than a notice.
    char b[72];
    const int rx = lay::px(d, 5);
    snprintf(b, sizeof(b), "MAC: %s", last_.bssid);          d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    snprintf(b, sizeof(b), "SSID: %s", last_.ssid);          d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    snprintf(b, sizeof(b), "Encryption: %s", last_.encryptionType); d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    snprintf(b, sizeof(b), "Channel: %ld", (long)last_.channel); d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    snprintf(b, sizeof(b), "RSSI: %ld", (long)last_.rssi);    d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    snprintf(b, sizeof(b), "Lat: %.8f", gps_.lat());          d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    snprintf(b, sizeof(b), "Lon: %.8f", gps_.lon());          d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    snprintf(b, sizeof(b), "Altitude: %.1f", gps_.alt());     d.text(rx, y, uifit::clampX(d, b, rx).c_str()); y += lineH + spacing;
    // V1 displayReceivedData ends with a "HDOP: " line = gps.hdop.value() (raw hundredths).
    snprintf(b, sizeof(b), "HDOP: %ld", (long)gps_.raw().hdop.value()); d.text(rx, y, uifit::clampX(d, b, rx).c_str());
    d.flush();
  }

  gpsx::GpsCore gps_;
  c5comp::CompanionSession c5_;     // dual-radio: RAII wired C5 5GHz session on UART2 (GPS owns UART1)
  bool     c5on_ = false;
  char     logPath_[40] = {0};
  char   (*chSsid_)[20] = nullptr;
  uint16_t* chSeen_     = nullptr;
  wdm::struct_message last_{};
  String   recent0_, recent1_, recent2_;
  uint32_t lastRefresh_ = 0;   // V1 smartDelay(1000) 1 Hz redraw pacing
  int      total_ = 0, screen_ = 1, scroll_ = 0;
  bool     haveLast_ = false, dirty_ = true;
  bool     noSd_ = false, allocFail_ = false, espFail_ = false;
};

}  // namespace evil
