#pragma once
// Settings - faithful port of V1 showSettingsMenu (ino:8352). Scrollable option
// list with the same labels, order and per-item workflow as V1, backed by the
// SD/NVS config via storage().cfg*. Config KEYS match V1 exactly (soundOn, ledOn,
// randomOn, startatboot, casetostartatboot, boot_countdown,
// dim_after/dim_level/sleep_after, volume, gps_pins_mode, baudrate_gps,
// startupImage, startupSound, portal_file, cloned_ssid, portal_password,
// portal_ip_sel, cpu_freq) so the kernel boot / power manager and config.txt read
// the same values the user sets here.
//
// V1 parity on workflow: Brightness and Startup Volume open a dedicated live-adjust
// sub-screen (','/'/' = LEFT/RIGHT in steps of 12, live apply, percentage readout,
// commit on ENTER / discard on BACK). GPS Baudrate and Change Portal IP are pick
// lists (the exact V1 value sets). GPS Pins is a strict 2-state toggle with a 1s
// confirmation. GPS Diagnostics sweeps the V1 pin/baud matrix and persists the
// first combo that yields valid NMEA. Toggles show V1's dynamic "Enable/Disable X"
// labels. Device-agnostic UI (V2 Display facade + theme colors).
#include <Arduino.h>
#include <string.h>
#include <esp32-hal-cpu.h>
#include <HardwareSerial.h>
#include "../../core/theme.h"
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // boardGpsDefaultMode()
#include "../../core/kernel.h"  // kernelRebuildMenu() for the categorized-menu toggle
#include "../../core/layout.h"  // responsive helpers (lay::px / lay::body / lay::title)
#include "../../core/list_view.h"  // shared themed card list

namespace evil {

void boardSetBrightness(int pct) __attribute__((weak));
void boardSetBrightness(int) {}
void boardSetVolume(int vol0to255) __attribute__((weak));
void boardSetVolume(int) {}
void boardSetRotation(int rot) __attribute__((weak));
void boardSetRotation(int) {}

class SettingsModule : public Module {
 public:
  const char* name() const override { return "Settings"; }
  uint32_t    caps() const override { return CAP_SD; }

  bool enter(Context& ctx) override { sel_ = 0; top_ = 0; st_ = LIST; dirty_ = true; launchReq_ = false; (void)ctx; return true; }
  // Never leave UART1 (the GPS port) held when Settings closes: GPS Diagnostics drives it,
  // and a dangling open would starve the live GPS reader in wardriving/wigle/map.
  void exit(Context& ctx) override { (void)ctx; if (gpsStarted_ || swOpen_) gps_.end(); }
  bool launchReq_ = false;   // set when an ACTION chains to another module (download /evil); loop() then exits

  Tick loop(Context& ctx) override {
    if (launchReq_) return Tick::DONE;   // a chained module was requested (e.g. /evil download): exit so it runs
    if (st_ == FILEPICK) return loopFilePick(ctx);
    if (st_ == GPSDIAG)  return loopGpsDiag(ctx);
    if (st_ == ADJUST)   return loopAdjust(ctx);
    if (st_ == PICK)     return loopPick(ctx);
    if (st_ == MSG) {
      if (ctx.nav != Nav::NONE || (msgUntil_ && millis() >= msgUntil_)) { st_ = LIST; dirty_ = true; }
      if (st_ == LIST && dirty_) { draw(ctx); dirty_ = false; }
      return Tick::CONTINUE;
    }

    const int N = itemCount();
    switch (ctx.nav) {
      case Nav::BACK: return Tick::DONE;
      case Nav::UP:   sel_ = (sel_ - 1 + N) % N; dirty_ = true; break;
      case Nav::DOWN: sel_ = (sel_ + 1) % N;     dirty_ = true; break;
      case Nav::LEFT:  adjust(-1); dirty_ = true; break;
      case Nav::RIGHT: adjust(+1); dirty_ = true; break;
      case Nav::SELECT: activate(ctx); dirty_ = true; break;
      default: break;
    }
    // Only redraw the list when we are still on it; activate() may have opened a
    // sub-screen (ADJUST/PICK/GPSDIAG/FILEPICK/MSG) which has already drawn itself.
    if (st_ == LIST && dirty_) { draw(ctx); dirty_ = false; }
    return Tick::CONTINUE;
  }

 private:
  enum Type { TOGGLE, VALUE, ACTION, FILEPICK_T };
  enum St   { LIST, FILEPICK, GPSDIAG, MSG, ADJUST, PICK };
  enum AdjKind { A_BRIGHT = 0, A_VOL = 1 };
  enum PkKind  { PK_BAUD = 0, PK_IP = 1, PK_GPSPORT = 2, PK_AUTOFN = 3 };

  // Curated cross-device GPS UART pairs: Port A (the red Grove where the M5 GPS unit plugs) for
  // the M5 devices, the Cardputer ADV radio-HAT GNSS pins, and the plain Grove RX1. These are a
  // fallback catalogue; the live picker FIRST lists the current board's own DECLARED ports (so a
  // non-M5 / generic board shows its build-time pins, always correct) then appends these, deduped.
  struct GpsPreset { int rx; int tx; const char* label; };
  static constexpr GpsPreset kGpsPresets[] = {
    {  1, -1, "Cardputer Grove RX1" },
    { 15, 13, "ADV/PINGEQUA 15/13" },      // Cardputer-ADV onboard GNSS = PINGEQUA Scout Cap GPS (UART2)
    { 32, 33, "Core2/StickC A 32/33" },   // Core2 + StickC-Plus / StickC-Plus2 share Port A 32/33
    {  2,  1, "CoreS3 Port A 2/1" },
    { 21, 22, "Core Fire A 21/22" },
    {  9, 10, "StickS3 Grove 9/10" },
    { 54, 53, "Tab5 Port A 54/53" },       // HY2.0 Grove: RX=G54, device-verified NMEA @115200
    { 22, 27, "CYD 22/27" },               // CYD (2432S028R) external UART GPS header @9600
    { 44, 43, "T-Deck 44/43" },            // LilyGo T-Deck Grove UART GPS @38400
    { 12,  4, "T-Pager 12/4" },            // LilyGo T-LoRa Pager onboard GNSS (u-blox M10) @9600
    { 21, 22, "AWOK Mini 21/22" },         // AWOK Dual ESP32 Mini v2 onboard GNSS (UART2 @9600)
    {  4, 13, "AWOK Touch 4/13" },         // AWOK Dual ESP32 Touch v2 onboard GNSS (UART2 @115200)
    { 14, 13, "AWOK C5 14/13" },           // AWOK Dual C5 Mini/Touch onboard GNSS (UART1 @115200)
  };
  static int gpsPresetCount() { return (int)(sizeof(kGpsPresets) / sizeof(kGpsPresets[0])); }

  // Live-built GPS port list = Auto + this board's declared Port A/alt/HAT + the curated catalogue.
  int  gpN_ = 0, gpRx_[20], gpTx_[20]; char gpLbl_[20][26];
  void addGpsPort(int rx, int tx, const char* lbl) {
    if (gpN_ >= (int)(sizeof gpRx_ / sizeof gpRx_[0])) return;
    for (int i = 0; i < gpN_; i++) if (gpRx_[i] == rx && gpTx_[i] == tx) return;   // dedup
    gpRx_[gpN_] = rx; gpTx_[gpN_] = tx; snprintf(gpLbl_[gpN_], sizeof gpLbl_[0], "%s", lbl); gpN_++;
  }
  void buildGpsPorts() {
    gpN_ = 0;
    addGpsPort(-1, -1, "Auto (board default)");
    // Named device catalogue FIRST so the current board's pins show by device name (e.g. the AWOK C5
    // Mini's 14/13 reads "AWOK C5 14/13", not an anonymous "This board 14/13"). The board's declared
    // ports are then appended and dedup drops any already covered by a named preset; a board that is
    // NOT in the catalogue (T-Pager/T-Deck/generic Bruce) still falls back to its "This board" entry.
    for (int i = 0; i < gpsPresetCount(); i++) addGpsPort(kGpsPresets[i].rx, kGpsPresets[i].tx, kGpsPresets[i].label);
    const Pins& p = board().pins; char b[26];
    if (p.gps_rx >= 0)     { snprintf(b, sizeof b, "This board %d/%d",     p.gps_rx,     p.gps_tx);     addGpsPort(p.gps_rx,     p.gps_tx,     b); }
    if (p.gps_alt_rx >= 0) { snprintf(b, sizeof b, "This board alt %d/%d", p.gps_alt_rx, p.gps_alt_tx); addGpsPort(p.gps_alt_rx, p.gps_alt_tx, b); }
    if (p.hat_a >= 0)      { snprintf(b, sizeof b, "This board HAT %d/%d", p.hat_a,      p.hat_b);      addGpsPort(p.hat_a,      p.hat_b,      b); }
  }

  struct Item { const char* label; Type type; const char* key; int def; int lo; int hi; int step; const char* arg; };

  // Order + labels follow V1 showSettingsMenu exactly. TOGGLE labels store the
  // noun; buildLabel() renders the V1 "Enable/Disable <noun>" dynamic text.
  static constexpr Item kItems[] = {
    {"Brightness",                ACTION,     nullptr,             0,   0, 0,   0,  "brightness"},
#if defined(BOARD_TAB5)
    {"Screen Rotation",           VALUE,      "screen_rotation",   3,   0, 3,   1,  nullptr},
    {"Auto Rotate (IMU)",         TOGGLE,     "auto_rotate",       0,   0, 1,   1,  nullptr},
#endif
    {"Sound",                     TOGGLE,     "soundOn",           0,   0, 1,   1,  nullptr},
    {"LED",                       TOGGLE,     "ledOn",             0,   0, 1,   1,  nullptr},
    {"Categorized menu",          TOGGLE,     "menu_categorized",  1,   0, 1,   1,  nullptr},
#if !defined(BOARD_PAPERMONO)   // no port to plug a GPS in
    {"Set GPS Baudrate",          ACTION,     nullptr,             0,   0, 0,   0,  "baud"},
    {"GPS Diagnostics",           ACTION,     nullptr,             0,   0, 0,   0,  "gpsdiag"},
    {"Set GPS Port",              ACTION,     nullptr,             0,   0, 0,   0,  "gpsport"},  // pick a device Port A / ADV pair
#endif
    {"Set Startup Image",         FILEPICK_T, "startupImage",      0,   0, 0,   0,  "/evil/img"},
    {"Set Startup Volume",        ACTION,     nullptr,             0,   0, 0,   0,  "volume"},
    {"Set Startup Sound",         FILEPICK_T, "startupSound",      0,   0, 0,   0,  "/evil/audio"},
    {"Random startup",            TOGGLE,     "randomOn",          0,   0, 1,   1,  nullptr},
    {"Save current Portal & SSID",ACTION,     nullptr,             0,   0, 0,   0,  "saveportal"},
    {"Download /evil (WiFi)",     ACTION,     nullptr,             0,   0, 0,   0,  "dlsdcard"},
    {"Auto at boot",              TOGGLE,     "startatboot",       0,   0, 1,   1,  nullptr},
    {"Set Auto Function",         ACTION,     nullptr,             0,   0, 0,   0,  "autofn"},
    {"Set Auto Countdown",        VALUE,      "boot_countdown",    3,   0, 10,  1,  nullptr},
#if defined(BOARD_TAB5)
    {"Set CPU Frequency",         VALUE,      "cpu_freq",          400, 360, 400, 40, nullptr},   // ESP32-P4: 360/400 MHz
#else
    {"Set CPU Frequency",         VALUE,      "cpu_freq",          240, 80, 240, 80, nullptr},
#endif
    {"Change Portal IP",          ACTION,     nullptr,             0,   0, 0,   0,  "portalip"},
    {"Power: Dim after",          VALUE,      "dim_after",         0,   0, 600, 10, nullptr},
    {"Power: Dim level",          VALUE,      "dim_level",         10,  1, 100, 5,  nullptr},
    {"Power: Sleep after",        VALUE,      "sleep_after",       0,   0, 3600,30, nullptr},
#if !defined(BOARD_PAPERMONO)   // nor an ESP32-C5
    // V2 / PINGEQUA ADV rev: dedicated ESP32-C5 UART pins. Saved to config.txt on SD and
    // re-applied when the ESP32C5 Serial module next opens (and persisted across boots).
    // -1 = default (shared HAT UART, current wiring). New board rev: RX G6 / TX G5 / reset G4.
    {"C5 UART RX pin",            VALUE,      "c5_rx",             -1, -1, 48,  1,  nullptr},
    {"C5 UART TX pin",            VALUE,      "c5_tx",             -1, -1, 48,  1,  nullptr},
    {"C5 reset pin",              VALUE,      "c5_rst",            -1, -1, 48,  1,  nullptr},
    // PINGEQUA Scout Cap: the G4 open-drain MOSFET reset is active-HIGH (drive HIGH to
    // reset). Default 0 = active-LOW (pin wired straight to C5 EN, current/default wiring)
    // so stock boards are unchanged; enabling it makes "released" drive the gate LOW.
    {"C5 reset active-HIGH",      TOGGLE,     "c5_rst_hi",         0,   0, 1,   1,  nullptr},
    // Dual-radio assist: ON = Wardriving (and the WiFi-list C5 scan merge) ingest the wired C5's 5GHz
    // AP stream over UART2 and log it into the SAME CSV/netStore as the host 2.4GHz scan. Needs a C5 on
    // the C5 UART pins above. OFF (default) = host 2.4GHz only; nothing opens the C5 UART. cfg c5_uart_ward.
    {"C5 5GHz Wardriving",        TOGGLE,     "c5_uart_ward",      0,   0, 1,   1,  nullptr},
#endif
  };
  static int itemCount() { return (int)(sizeof(kItems) / sizeof(kItems[0])); }

  // Render the V1 row text for an item (dynamic toggle verbs, embedded power
  // values, "Switch GPS Pins to: X", "< value >" for plain adjustables).
  void buildLabel(const Item& it, char* out, size_t n) {
    switch (it.type) {
      case TOGGLE: {
        int v = storage().cfgInt(it.key, it.def);
        snprintf(out, n, "%s %s", v ? "Disable" : "Enable", it.label);
        break;
      }
      case VALUE: {
        int v = storage().cfgInt(it.key, it.def);
        if      (!strcmp(it.key, "dim_after"))   snprintf(out, n, "Power: Dim after (%ds)", v);
        else if (!strcmp(it.key, "dim_level"))   snprintf(out, n, "Power: Dim level (%d%%)", v);
        else if (!strcmp(it.key, "sleep_after")) snprintf(out, n, "Power: Sleep after (%ds)", v);
        else if (!strncmp(it.key, "c5_", 3)) {   // C5 pins: -1 shows as "def" (use board/HAT default)
          if (v < 0) snprintf(out, n, "%-16s < def >", it.label);
          else       snprintf(out, n, "%-16s < G%d >", it.label, v);
        }
        else                                     snprintf(out, n, "%-16s < %d >", it.label, v);
        break;
      }
      case ACTION: {
        snprintf(out, n, "%-20s >", it.label);
        break;
      }
      default: snprintf(out, n, "%-20s >", it.label); break;   // FILEPICK_T
    }
  }

  void adjust(int dir) {
    const Item& it = kItems[sel_];
    if (it.type != VALUE) return;
    int v = storage().cfgInt(it.key, it.def) + dir * it.step;
    if (v < it.lo) v = it.lo; if (v > it.hi) v = it.hi;
    storage().cfgSetInt(it.key, v);
    applyNow();
  }

  void activate(Context& ctx) {
    const Item& it = kItems[sel_];
    if (it.type == TOGGLE) {
      int v = !storage().cfgInt(it.key, it.def);
      storage().cfgSetInt(it.key, v);
      if (strcmp(it.key, "menu_categorized") == 0) kernelRebuildMenu();   // apply live on return
    } else if (it.type == VALUE) {
      // SELECT cycles the value (+step, wrap hi->lo). LEFT/RIGHT fine-adjust a VALUE, but the
      // 2-button StickS3 has neither, so without this SELECT path its 9 VALUE settings were
      // unchangeable. UP/DOWN stay list navigation; LEFT/RIGHT stay the fine adjust.
      int v = storage().cfgInt(it.key, it.def) + it.step;
      if (v > it.hi) v = it.lo;
      storage().cfgSetInt(it.key, v);
      applyNow();
    } else if (it.type == FILEPICK_T) {
      openFilePick(ctx, it.arg, it.key);
    } else if (it.type == ACTION) {
      if      (!strcmp(it.arg, "brightness")) openAdjust(ctx, A_BRIGHT);
      else if (!strcmp(it.arg, "volume"))     openAdjust(ctx, A_VOL);
      else if (!strcmp(it.arg, "baud"))       openPick(ctx, PK_BAUD);
      else if (!strcmp(it.arg, "gpsport"))    openPick(ctx, PK_GPSPORT);
      else if (!strcmp(it.arg, "autofn"))     openPick(ctx, PK_AUTOFN);
      else if (!strcmp(it.arg, "portalip"))   openPick(ctx, PK_IP);
      else if (!strcmp(it.arg, "gpsdiag")) {
        st_ = GPSDIAG; startSweep();
      } else if (!strcmp(it.arg, "saveportal")) {
        saveCurrentPortalAndSSID(ctx);
      } else if (!strcmp(it.arg, "dlsdcard")) {
        kernelRequestModule("Download /evil Files");   // chain to the WiFi /evil downloader, then exit Settings
        launchReq_ = true;
      }
    }
  }

  // V1 setCPUFrequency applies CPU live; brightness/volume are applied in their
  // own sub-screen. Here we keep CPU live-applied from the config value.
  void applyNow() {
#if defined(BOARD_TAB5)
    int f = storage().cfgInt("cpu_freq", 400);
    if (f >= 360) { if (!setCpuFrequencyMhz(f)) setCpuFrequencyMhz(360); }   // P4: 400 falls back to 360 on rev <3.0
    boardSetRotation(storage().cfgInt("screen_rotation", 3));
#else
    int f = storage().cfgInt("cpu_freq", 240);
    if (f == 80 || f == 160 || f == 240) setCpuFrequencyMhz(f);
#endif
  }

  // V1 saveCurrentPortalAndSSID: persist portal_file, cloned_ssid AND
  // portal_password, then show all three for 2s.
  void saveCurrentPortalAndSSID(Context& ctx) {
    // Read/show the SAME config keys the captive portal, Set SSID/Password, web /setup-portal
    // and EvilTwin all use: portal_ssid / portal_pass / portal_file. This previously read the
    // orphaned keys cloned_ssid / portal_password that NO setter ever writes, so an SSID/
    // password set earlier never appeared here (the reported "ne prend pas le set ssid/pass").
    String pf = storage().cfgStr("portal_file", "/evil/sites/normal.html");
    String ss = storage().cfgStr("portal_ssid", "Evil-Cardputer");
    String pw = storage().cfgStr("portal_pass", "");
    storage().cfgSetStr("portal_file", pf);
    storage().cfgSetStr("portal_ssid", ss);
    storage().cfgSetStr("portal_pass", pw);
    // V1 displays the portal path with the "/evil/sites/" (12 chars) prefix stripped.
    String p = pf;
    if (p.startsWith("/evil/sites/")) p = p.substring(12);
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    char b[64];
    snprintf(b, sizeof b, "Portal : %s",   p.c_str());  if (d.width() < 240) b[lay::fit((int)strlen(b), d.width() / 6)] = 0; d.text(lay::px(d, 10), lay::px(d, 10), b);
    snprintf(b, sizeof b, "SSID : %s",      ss.c_str()); if (d.width() < 240) b[lay::fit((int)strlen(b), d.width() / 6)] = 0; d.text(lay::px(d, 10), lay::px(d, 30), b);
    snprintf(b, sizeof b, "Password : %s",  pw.c_str()); if (d.width() < 240) b[lay::fit((int)strlen(b), d.width() / 6)] = 0; d.text(lay::px(d, 10), lay::px(d, 50), b);
    d.flush();
    st_ = MSG; msgUntil_ = millis() + 2000; dirty_ = false;
  }

  // Centered status screen. durMs==0 waits for a key (V1 waitAndReturnToMenu);
  // durMs>0 auto-returns after the delay (V1 fixed-delay confirmations).
  void showMsg(Context& ctx, const char* m, int x = 5, uint32_t durMs = 0) {
    st_ = MSG; msgUntil_ = durMs ? millis() + durMs : 0;
    Display& d = ctx.display;
    d.clear(color::Black); d.setText(color::Green, color::Black, lay::title(d));
    d.text(lay::px(d, x), d.height() / 2, m); d.flush();
    dirty_ = false;
  }

  // --- live-adjust sub-screen (Brightness / Startup Volume), V1 brightness()/adjustVolume() ---
  void openAdjust(Context& ctx, int which) {
    adjWhich_ = which;
    // V1 defaults: brightness 89 (=35% of 255), volume 180. Both stored 0-255.
    if (which == A_BRIGHT) { adjKey_ = "brightness"; adjMin_ = 1; adjVal_ = storage().cfgInt("brightness", 89); }
    else                   { adjKey_ = "volume";     adjMin_ = 0; adjVal_ = storage().cfgInt("volume", 180); }
    adjMax_ = 255; adjStep_ = 12;
    if (adjVal_ < adjMin_) adjVal_ = adjMin_; if (adjVal_ > adjMax_) adjVal_ = adjMax_;
    st_ = ADJUST; drawAdjust(ctx);
  }

  Tick loopAdjust(Context& ctx) {
    switch (ctx.nav) {
      case Nav::BACK: st_ = LIST; dirty_ = true; return Tick::CONTINUE;  // discard (V1 breaks without saving)
      // LEFT/-=, RIGHT/+= where the device has them; UP=+ and DOWN=- (DOWN wraps max<-min) so the
      // 2-button StickS3 (no LEFT/RIGHT, no UP) can still change brightness/volume at the nav floor.
      case Nav::LEFT:  adjVal_ -= adjStep_; if (adjVal_ < adjMin_) adjVal_ = adjMin_; applyAdjust(); drawAdjust(ctx); break;
      case Nav::DOWN:  adjVal_ -= adjStep_; if (adjVal_ < adjMin_) adjVal_ = adjMax_; applyAdjust(); drawAdjust(ctx); break;
      case Nav::RIGHT: adjVal_ += adjStep_; if (adjVal_ > adjMax_) adjVal_ = adjMax_; applyAdjust(); drawAdjust(ctx); break;
      case Nav::UP:    adjVal_ += adjStep_; if (adjVal_ > adjMax_) adjVal_ = adjMax_; applyAdjust(); drawAdjust(ctx); break;
      case Nav::SELECT: {
        storage().cfgSetInt(adjKey_, adjVal_);
        int pct = 100 * (adjVal_ - adjMin_) / (adjMax_ - adjMin_);
        char m[40]; snprintf(m, sizeof m, "%s set to %d%%", adjWhich_ == A_BRIGHT ? "Brightness" : "Volume", pct);
        showMsg(ctx, m, adjWhich_ == A_BRIGHT ? 5 : 50, 1000);
        break;
      }
      default: break;
    }
    return Tick::CONTINUE;
  }

  void applyAdjust() {
    if (adjWhich_ == A_BRIGHT) { boardSetBrightness(adjVal_ * 100 / 255); }   // adjVal_ is 0-255 (V1 scale)
    else                       boardSetVolume(adjVal_);
  }

  void drawAdjust(Context& ctx) {
    Display& d = ctx.display;
    int pct = 100 * (adjVal_ - adjMin_) / (adjMax_ - adjMin_);
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    char m[40]; snprintf(m, sizeof m, "%s: %d%%", adjWhich_ == A_BRIGHT ? "Brightness" : "Volume", pct);
    d.text(lay::px(d, 50), d.height() / 2, m); d.flush();
  }

  // --- pick list (GPS Baudrate / Change Portal IP), V1 setGPSBaudrate()/setCaptivePortalIP() ---
  void openPick(Context& ctx, int kind) {
    pkKind_ = kind;
    if (kind == PK_BAUD) {
      pkCount_ = 4; pkVals_[0] = 9600; pkVals_[1] = 38400; pkVals_[2] = 57600; pkVals_[3] = 115200;  // 38400 = u-blox M10 (T-Deck Plus)
      int cur = storage().cfgInt("baudrate_gps", 115200); pkSel_ = 3;
      for (int i = 0; i < pkCount_; i++) if (pkVals_[i] == cur) pkSel_ = i;
    } else if (kind == PK_GPSPORT) {
      buildGpsPorts(); pkCount_ = gpN_;
      // Pre-highlight the entry matching the saved pins (fall back to Auto).
      int rx = storage().cfgInt("gps_rx", -1), tx = storage().cfgInt("gps_tx", -1); pkSel_ = 0;
      for (int i = 0; i < pkCount_; i++) if (gpRx_[i] == rx && gpTx_[i] == tx) { pkSel_ = i; break; }
    } else if (kind == PK_AUTOFN) {
      pkCount_ = evil::kernelMenuCount();                 // one entry per visible menu module
      int cur = storage().cfgInt("casetostartatboot", 0); // saved autostart index -> pre-highlight it
      pkSel_ = (cur >= 0 && cur < pkCount_) ? cur : 0;
    } else {
      pkCount_ = 2; pkVals_[0] = 0; pkVals_[1] = 1;
      pkSel_ = storage().cfgInt("portal_ip_sel", 0); if (pkSel_ < 0 || pkSel_ > 1) pkSel_ = 0;
    }
    st_ = PICK; drawPick(ctx);
  }

  const char* pkLabel(int i) {
    if (pkKind_ == PK_BAUD) { static char b[12]; snprintf(b, sizeof b, "%d", pkVals_[i]); return b; }
    if (pkKind_ == PK_GPSPORT) return gpLbl_[i];
    if (pkKind_ == PK_AUTOFN) { const char* n = evil::kernelMenuLabel(i); return n ? n : "?"; }
    return (i == 0) ? "192.168.4.1" : "172.0.0.1";
  }

  Tick loopPick(Context& ctx) {
    switch (ctx.nav) {
      case Nav::BACK: st_ = LIST; dirty_ = true; return Tick::CONTINUE;
      case Nav::UP:   pkSel_ = (pkSel_ - 1 + pkCount_) % pkCount_; drawPick(ctx); break;
      case Nav::DOWN: pkSel_ = (pkSel_ + 1) % pkCount_;           drawPick(ctx); break;
      case Nav::SELECT: {
        if (pkKind_ == PK_BAUD) {
          storage().cfgSetInt("baudrate_gps", pkVals_[pkSel_]);
          char m[40]; snprintf(m, sizeof m, "GPS Baudrate set to %d", pkVals_[pkSel_]);
          showMsg(ctx, m, 5, 1000);
        } else if (pkKind_ == PK_GPSPORT) {
          int rx = gpRx_[pkSel_], tx = gpTx_[pkSel_];
          storage().cfgSetInt("gps_rx", rx);
          storage().cfgSetInt("gps_tx", tx);
          // Keep the Cardputer "Switch GPS Pins" toggle in step for its two known modes.
          if      (rx == 15 && tx == 13) storage().cfgSetInt("gps_pins_mode", 1);
          else if (rx == 1  && tx == -1) storage().cfgSetInt("gps_pins_mode", 0);
          char m[48]; snprintf(m, sizeof m, "GPS Port: %s", gpLbl_[pkSel_]);
          showMsg(ctx, m, 5, 1000);
        } else if (pkKind_ == PK_AUTOFN) {
          storage().cfgSetInt("casetostartatboot", pkSel_);   // save the chosen module's index
          char m[56]; snprintf(m, sizeof m, "Auto Function: %s", pkLabel(pkSel_));
          showMsg(ctx, m, 5, 1000);
        } else {
          storage().cfgSetInt("portal_ip_sel", pkSel_);
          char m[40]; snprintf(m, sizeof m, "Captive IP set to %s", pkLabel(pkSel_));
          showMsg(ctx, m, 5, 1000);
        }
        break;
      }
      default: break;
    }
    return Tick::CONTINUE;
  }

  void drawPick(Context& ctx) {
    Display& d = ctx.display;
    const char* title = pkKind_ == PK_BAUD ? "Select GPS Baudrate"
                      : pkKind_ == PK_GPSPORT ? "Select GPS Port"
                      : pkKind_ == PK_AUTOFN ? "Auto at boot: module" : "Select Captive IP";
    evil::drawCardList(d, title, pkCount_, pkSel_, [this](int i){ return String(pkLabel(i)); });
  }

  // --- file picker (startup image / sound) ---
  // V1 setStartupImage lists only ".jpg", setStartupSound only ".mp3".
  void openFilePick(Context& ctx, const char* dir, const char* key) {
    fpKey_ = key; fpCount_ = 0; fpSel_ = 0; fpTop_ = 0; fpImgMode_ = false;
    const char* ext = (!strcmp(key, "startupImage")) ? ".jpg"
                    : (!strcmp(key, "startupSound")) ? ".mp3" : nullptr;
    fs::File d = storage().open(dir, "r", false);
    if (d && d.isDirectory()) {
      for (fs::File f = d.openNextFile(); f && fpCount_ < kFpMax; f = d.openNextFile()) {
        if (!f.isDirectory()) {
          String nm = f.name();
          int slash = nm.lastIndexOf('/'); if (slash >= 0) nm = nm.substring(slash + 1);
          if (ext && !nm.endsWith(ext)) continue;   // V1 extension filter
          snprintf(fpDir_, sizeof fpDir_, "%s", dir);
          snprintf(fpNames_[fpCount_], sizeof fpNames_[0], "%s", nm.c_str());
          fpCount_++;
        }
      }
    }
    st_ = FILEPICK; dirty_ = true;
    drawFilePick(ctx);
  }

  Tick loopFilePick(Context& ctx) {
    const bool isImg = (fpKey_ && !strcmp(fpKey_, "startupImage"));
    // V1 parity: 'P' previews the highlighted entry. For sound it plays the mp3;
    // for image it toggles a full-screen preview (same renderer as the boot splash),
    // and UP/DOWN then cycle images while the preview stays up.
    if ((ctx.key == 'p' || ctx.key == 'P') && fpCount_) {
      char full[96]; snprintf(full, sizeof full, "%s/%s", fpDir_, fpNames_[fpSel_]);
      if (isImg) { fpImgMode_ = !fpImgMode_; if (fpImgMode_) drawFilePickImg(ctx); else drawFilePick(ctx); }
      else { boardPlayMp3(full); drawFilePick(ctx); }   // play selected sound, then restore the list
      return Tick::CONTINUE;
    }
    switch (ctx.nav) {
      case Nav::BACK:
        if (fpImgMode_) { fpImgMode_ = false; drawFilePick(ctx); }   // leave preview -> back to list
        else { st_ = LIST; dirty_ = true; }
        break;
      case Nav::UP:   if (fpCount_) { fpSel_ = (fpSel_ - 1 + fpCount_) % fpCount_; if (fpImgMode_) drawFilePickImg(ctx); else drawFilePick(ctx); } break;
      case Nav::DOWN: if (fpCount_) { fpSel_ = (fpSel_ + 1) % fpCount_;       if (fpImgMode_) drawFilePickImg(ctx); else drawFilePick(ctx); } break;
      case Nav::SELECT:
        if (fpCount_) {
          char full[96]; snprintf(full, sizeof full, "%s/%s", fpDir_, fpNames_[fpSel_]);
          storage().cfgSetStr(fpKey_, String(full));
          fpImgMode_ = false;
          showMsg(ctx, "Saved", 5, 1000);
        }
        break;
      default: break;
    }
    if (st_ == LIST && dirty_) { draw(ctx); dirty_ = false; }
    return Tick::CONTINUE;
  }

  // Full-screen preview of the highlighted image, rendered exactly like the boot
  // splash (boardBootImage draws straight to the panel). Deliberately no facade
  // overlay here: the kernel's present() only commits a pending *facade* frame, so
  // leaving the facade untouched keeps this direct-drawn JPEG on screen (a FULL
  // buffered canvas would otherwise blit over it). V1 shows the bare image too.
  void drawFilePickImg(Context& ctx) {
    char full[96]; snprintf(full, sizeof full, "%s/%s", fpDir_, fpNames_[fpSel_]);
    if (boardBootImage(full)) return;
    Display& d = ctx.display;                 // decode failed: fall back to a facade message
    d.clear(color::Black);
    d.setText(color::Red, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height() / 2, "Cannot preview");
    d.flush();
  }

  void drawFilePick(Context& ctx) {
    Display& d = ctx.display;
    if (fpCount_ == 0) {
      d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
      d.text(lay::px(d, 5), d.height() / 2, "No files"); d.flush(); return;
    }
    const bool isImg = (fpKey_ && !strcmp(fpKey_, "startupImage"));
    evil::drawCardList(d, isImg ? "Image  (P preview)" : "Sound  (P play)",
                       fpCount_, fpSel_, [this](int i){ return String(fpNames_[i]); });
  }

  // --- GPS diagnostics (V1 gpsDiagnostics): sweep the pin/baud matrix, lock the
  // first combo that yields valid NMEA and persist it, then stream raw NMEA + fix.
  static constexpr int kSwBauds[5] = {9600, 38400, 115200, 57600, 19200};
  static constexpr int NB = 5;   // baud candidates (9600 first: the M5 GPS unit AT6558 default)

  // Append (rx,tx) to the sweep candidate list if rx is a real pin and the pair is not already in
  // it. Keeps the list SAFE (only pins this board actually declares) and free of duplicates.
  void addCand(int rx, int tx) {
    if (rx < 0) return;
    for (int i = 0; i < candN_; i++) if (candRx_[i] == rx && candTx_[i] == tx) return;
    if (candN_ >= (int)(sizeof candRx_ / sizeof candRx_[0])) return;
    candRx_[candN_] = rx; candTx_[candN_] = tx; candN_++;
  }

  void startSweep() {
    // SAFE candidates ONLY, built from what THIS board declares -- we never blindly open a UART on
    // another device's pins (e.g. 43/44 are the native-USB pins on an S3, 18 can be an SPI line), as
    // that crashes/hangs. Probed in order, each at every baud (incl 9600 for the M5 GPS unit and
    // 38400 for u-blox):
    //   1. Port A, this board's declared GNSS pins (pins.gps_rx/gps_tx) -> the red Grove port where
    //      the M5 GPS unit plugs in (Core2 32/33, CoreS3 2/1, Fire 21/22, StickS3 9/10, ...).
    //   2. Port A with RX/TX swapped -> auto-detect works regardless of which Port A signal the GPS
    //      TX actually lands on (RX is the only pin that matters for reading NMEA).
    //   3. Port C (pins.gps_alt_rx/gps_alt_tx) and its swap, where the board has one -- M5 ships the
    //      GPS unit for Port C, so a user may have wired it there (Core2 13/14, CoreS3 18/17).
    //   4. The Grove/HAT UART (hat_a/hat_b) and the Cardputer Grove default (RX1), as last resorts.
    candN_ = 0;
    const Pins& p = board().pins;
    addCand(p.gps_rx, p.gps_tx);                 // Port A (declared)
    addCand(p.gps_tx, p.gps_rx);                 // Port A swapped
    addCand(p.gps_alt_rx, p.gps_alt_tx);         // Port C (declared)
    addCand(p.gps_alt_tx, p.gps_alt_rx);         // Port C swapped
    addCand(p.hat_a, p.hat_b);                   // Grove/HAT UART
    addCand(1, -1);                              // Cardputer Grove default
    if (candN_ == 0) addCand(1, -1);             // never empty
    for (int i = 0; i < candN_; i++) { candScore_[i] = 0; candBaud_[i] = 0; }
    sweeping_ = true; swOpen_ = false; swDrv_ = false; swCi_ = 0; swBi_ = 0; swLocked_ = false;
    swResults_ = false; swSel_ = 0; swBestIdx_ = 0;
    swBestScore_ = 0; swBestRx_ = candRx_[0]; swBestTx_ = candTx_[0];
    swBestBaud_ = storage().cfgInt("baudrate_gps", kSwBauds[0]);
    strRx_ = candRx_[0]; strTx_ = candTx_[0]; strBaud_ = swBestBaud_;
    gpsStarted_ = false;
  }

  // The full scan is done: close the probe UART and hand the ranked ports to the user to pick from
  // (instead of silently auto-locking, which could "proc" on a noisy non-GPS port). The best-scoring
  // port is pre-highlighted so a single SELECT reproduces the old auto-detect.
  void endSweep() {
    gps_.end(); swDrv_ = false;
    sweeping_ = false; swOpen_ = false; gpsStarted_ = false;
    swResults_ = true; swSel_ = swBestIdx_; swDrawn_ = false;
  }

  // Persist the user-chosen port so the live reader (wardriving/wigle/map) uses it too. gps_core
  // reads "gps_rx"/"gps_tx" FIRST (before the board pins + gps_pins_mode fallback), so a pick here
  // sticks for ANY device/port, not just the two Cardputer modes.
  void applyCandidate(int i) {
    if (i < 0 || i >= candN_) return;
    strRx_ = candRx_[i]; strTx_ = candTx_[i];
    strBaud_ = candBaud_[i] ? candBaud_[i] : storage().cfgInt("baudrate_gps", kSwBauds[0]);
    storage().cfgSetInt("baudrate_gps", strBaud_);
    storage().cfgSetInt("gps_rx", strRx_);
    storage().cfgSetInt("gps_tx", strTx_);
    if      (strRx_ == 15 && strTx_ == 13) storage().cfgSetInt("gps_pins_mode", 1);
    else if (strRx_ == 1  && strTx_ == -1) storage().cfgSetInt("gps_pins_mode", 0);
    gps_.end(); swDrv_ = false;
  }

  Tick sweepStep(Context& ctx) {
    Display& d = ctx.display;
    if (!swOpen_) {
      int rx = candRx_[swCi_], tx = candTx_[swCi_], baud = kSwBauds[swBi_];
      // Probe READ-ONLY: never drive a TX pin. A GPS free-runs its NMEA with no host command,
      // so we only need RX. Crucially, the candidate list includes a "Port A swapped" pair
      // (RX=gps_tx, TX=gps_rx): probing it with a real TX would configure the module's OWN TX
      // output pin (e.g. GPIO15 on the Cardputer ADV HAT) as an ESP output too -> two drivers
      // fighting on one line. That electrical contention wedged the GPS so it stopped streaming
      // until a hardware power-cycle: the FIRST sweep worked, then every later sweep (and
      // wardriving) read silence on ALL ports -- and a software reboot did NOT recover it,
      // because the module, not the ESP, was stuck. Driving TX=-1 reads every candidate safely.
      // The driver is also installed once per sweep (then retuned) to minimise UART churn.
      (void)tx;
      if (!swDrv_) { gps_.begin(baud, SERIAL_8N1, rx, -1); swDrv_ = true; swCurRx_ = rx; }
      else {
        if (rx != swCurRx_) { gps_.setPins((int8_t)rx, -1); swCurRx_ = rx; }
        gps_.updateBaudRate((unsigned long)baud);
      }
      while (gps_.available()) gps_.read();   // drop bytes buffered at the previous baud/pins
      swOpen_ = true; swT0_ = millis(); swScore_ = 0;
      swCk_ = 0; swCkHi_ = 0; swCkState_ = 0;
      d.clear(color::Black);
      d.setText(color::Cyan, color::Black, lay::body(d));
      char h[48]; snprintf(h, sizeof h, "GPS diag  RX%d TX%d", candRx_[0], candTx_[0]); d.text(lay::px(d, 2), lay::px(d, 2), h);
      d.setText(color::Yellow, color::Black, lay::body(d));
      snprintf(h, sizeof h, "RX%d TX%d", rx, tx);          d.text(lay::px(d, 2), lay::px(d, 16), h);
      snprintf(h, sizeof h, "@ %d baud ...", baud);         d.text(lay::px(d, 2), lay::px(d, 28), h);
      d.flush();
    }
    // Score by VALID NMEA CHECKSUM, not raw byte frequency. A real sentence is
    // "$....*HH" where HH = XOR of every char between '$' and '*'. Reading a GPS at the
    // WRONG baud (e.g. a 115200 module probed at 9600) yields dense garbage in which a
    // byte-frequency scorer ('$', '$G', '\n' counts) randomly crossed the lock threshold
    // -> the sweep false-locked a wrong baud and SKIPPED the correct one (and, if the user
    // accepted it, poisoned the saved baudrate_gps so wardriving never got a fix). Garbage
    // essentially never produces a self-consistent XOR checksum, so this only locks on real
    // NMEA. Each validated sentence is worth +12; lock needs 2 (>=24), which keeps the
    // existing NMEA/data/silent result-row thresholds unchanged.
    while (gps_.available()) {
      char c = (char)gps_.read();
      switch (swCkState_) {
        case 0:                                   // idle: wait for sentence start
          if (c == '$') { swCk_ = 0; swCkState_ = 1; }
          break;
        case 1:                                   // body: XOR until '*'
          if      (c == '*')  swCkState_ = 2;
          else if (c == '$')  swCk_ = 0;          // nested/restart
          else if (c == '\r' || c == '\n') swCkState_ = 0;   // truncated, drop
          else                swCk_ ^= (uint8_t)c;
          break;
        case 2: {                                 // high checksum nibble
          int hv = hexVal(c);
          if (hv < 0) { swCkState_ = (c == '$') ? (swCk_ = 0, 1) : 0; }
          else        { swCkHi_ = (uint8_t)hv; swCkState_ = 3; }
          break;
        }
        case 3: {                                 // low nibble -> validate
          int lv = hexVal(c);
          if (lv >= 0 && (uint8_t)((swCkHi_ << 4) | lv) == swCk_) swScore_ += 12;
          swCkState_ = (c == '$') ? (swCk_ = 0, 1) : 0;
          break;
        }
      }
    }
    bool locked = (swScore_ >= 24);                          // >=2 checksum-valid sentences
    // Dwell must span a full 1 Hz NMEA burst: a GPS streams its sentence burst only
    // ~once per second, so a 650 ms window missed the burst on a good port/baud a large
    // fraction of the time (random phase) -> the sweep flagged a working GPS as silent.
    // 1500 ms (> the 1 s period) guarantees catching at least one burst; a locking port
    // still exits the instant its burst arrives, so correct combos stay fast.
    if (locked || millis() - swT0_ > 1500) {
      // Record this port's best result (score + the baud that produced it) for the pick list.
      if (swScore_ > candScore_[swCi_]) { candScore_[swCi_] = swScore_; candBaud_[swCi_] = kSwBauds[swBi_]; }
      if (swScore_ > swBestScore_) { swBestScore_ = swScore_; swBestIdx_ = swCi_; swBestRx_ = candRx_[swCi_]; swBestTx_ = candTx_[swCi_]; swBestBaud_ = kSwBauds[swBi_]; }
      swOpen_ = false;
      // Found NMEA on this port -> skip its remaining bauds, move to the next port. Otherwise step
      // the baud, then the port. We scan ALL ports (no early auto-lock) so the user sees every safe
      // port and chooses, rather than the sweep deciding for them.
      if (locked) { swBi_ = 0; swCi_++; }
      else { swBi_++; if (swBi_ >= NB) { swBi_ = 0; swCi_++; } }
      if (swCi_ >= candN_) { endSweep(); return Tick::CONTINUE; }
    }
    return Tick::CONTINUE;
  }

  // The ranked port picker shown after a full scan. UP/DOWN move, SELECT applies the port and drops
  // into the live reader, BACK (handled in loopGpsDiag) cancels back to Settings.
  Tick resultsStep(Context& ctx) {
    bool redraw = !swDrawn_;
    if      (ctx.nav == Nav::UP)     { swSel_ = (swSel_ > 0) ? swSel_ - 1 : candN_ - 1; redraw = true; }
    else if (ctx.nav == Nav::DOWN)   { swSel_ = (swSel_ < candN_ - 1) ? swSel_ + 1 : 0; redraw = true; }
    else if (ctx.nav == Nav::SELECT) { applyCandidate(swSel_); swResults_ = false; gpsStarted_ = false; return Tick::CONTINUE; }
    if (redraw) { drawSweepResults(ctx.display); swDrawn_ = true; }
    return Tick::CONTINUE;
  }

  void drawSweepResults(Display& d) {
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 4), lay::px(d, 2), "GPS ports found");
    const int rowH = d.fontHeight() + lay::px(d, 5);   // title font active -> row height
    d.setText(color::Gray, color::Black, lay::body(d));
    d.text(lay::px(d, 4), lay::px(d, 15), d.width() < 240 ? "SEL=use BACK=cancel" : "SELECT=use  BACK=cancel");
    const int top = lay::px(d, 30);
    for (int i = 0; i < candN_; i++) {
      const bool foc = (i == swSel_);
      const int y = top + i * rowH;
      if (foc) d.fillRect(0, y, d.width(), rowH, theme().menuSelBg);
      const char* tag = candScore_[i] >= 24 ? "NMEA" : (candScore_[i] > 0 ? "data" : "silent");
      const Color col = candScore_[i] >= 24 ? color::Green : (candScore_[i] > 0 ? color::Yellow : color::Gray);
      char line[56];
      snprintf(line, sizeof line, "RX%d TX%d @%d  %s", candRx_[i], candTx_[i],
               candBaud_[i] ? candBaud_[i] : kSwBauds[0], tag);
      if (d.width() < 240) line[lay::fit((int)strlen(line), d.width() / 6)] = 0;   // clamp result row on the Mini (title-size)
      d.setText(foc ? color::White : col, foc ? theme().menuSelBg : color::Black, lay::title(d));
      d.text(lay::px(d, 4), y + lay::px(d, 1), line);
    }
    d.flush();
  }

  Tick loopGpsDiag(Context& ctx) {
    if (ctx.nav == Nav::BACK) { gps_.end(); swDrv_ = false; st_ = LIST; dirty_ = true; return Tick::CONTINUE; }
    if (sweeping_) return sweepStep(ctx);
    if (swResults_) return resultsStep(ctx);
    if (!gpsStarted_) { gps_.begin(strBaud_, SERIAL_8N1, strRx_, strTx_); gpsStarted_ = true; gpsT_ = 0; sats_ = -1; fix_ = false; lat_ = lon_ = 0; }
    while (gps_.available()) {
      char c = (char)gps_.read();
      if (c == '\n') { parseNmea(line_); line_ = ""; }
      else if (c != '\r' && line_.length() < 120) line_ += c;
    }
    if (millis() - gpsT_ > 300) {
      gpsT_ = millis();
      Display& d = ctx.display;
      d.clear(color::Black);
      d.setText(color::White, color::Black, lay::title(d));
      char h[40]; snprintf(h, sizeof h, "GPS diag  RX%d TX%d", strRx_, strTx_);
      d.text(lay::px(d, 5), lay::px(d, 5), h);
      snprintf(h, sizeof h, "@ %d baud", strBaud_); d.text(lay::px(d, 5), lay::px(d, 25), h);
      if (sats_ < 0) d.text(lay::px(d, 5), lay::px(d, 55), "no data");
      else {
        char s[40]; snprintf(s, sizeof s, "sats %d  fix %s", sats_, fix_ ? "YES" : "no"); d.text(lay::px(d, 5), lay::px(d, 55), s);
        if (fix_) { char p[40]; snprintf(p, sizeof p, "%.5f, %.5f", lat_, lon_); d.text(lay::px(d, 5), lay::px(d, 80), p); }
        else d.text(lay::px(d, 5), lay::px(d, 80), "data but no fix yet");
      }
      d.setText(color::Gray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "`=exit");
      d.flush();
    }
    return Tick::CONTINUE;
  }

  void parseNmea(const String& s) {
    if (s.startsWith("$GPGGA") || s.startsWith("$GNGGA")) {
      // $xxGGA,time,lat,N,lon,E,fix,sats,...
      int c6 = nthComma(s, 6), c7 = nthComma(s, 7);
      if (c6 > 0 && c7 > c6) { int f = s.substring(c6 + 1, c7).toInt(); fix_ = (f > 0); }
      int c7b = nthComma(s, 7), c8 = nthComma(s, 8);
      if (c7b > 0 && c8 > c7b) sats_ = s.substring(c7b + 1, c8).toInt(); else if (sats_ < 0) sats_ = 0;
      int c2 = nthComma(s, 2), c4 = nthComma(s, 4);
      if (fix_ && c2 > 0) { lat_ = nmeaToDeg(s.substring(c2 + 1, nthComma(s, 3))); lon_ = nmeaToDeg(s.substring(c4 + 1, nthComma(s, 5))); }
    }
  }
  static int nthComma(const String& s, int n) { int idx = -1; for (int i = 0; i < n; ++i) { idx = s.indexOf(',', idx + 1); if (idx < 0) return -1; } return idx; }
  static double nmeaToDeg(const String& v) { if (v.length() < 3) return 0; double raw = v.toDouble(); int deg = (int)(raw / 100); return deg + (raw - deg * 100) / 60.0; }

  void draw(Context& ctx) {
    Display& d = ctx.display; const int N = itemCount();
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));   // establish the size-1.5 row font for the pitch
    const int ROW = d.fontHeight() + lay::px(d, 3);   // V1 15px at size 1.5 (fontHeight 12 + 3)
    const int TOP = lay::px(d, 14), lines = (d.height() - TOP) / ROW;  // V1 list is size 1.5
    if (sel_ < top_) top_ = sel_;
    if (sel_ >= top_ + lines) top_ = sel_ - lines + 1;
    d.clear(theme().menuBg);
    d.fillRect(0, 0, d.width(), lay::px(d, 12), theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 2), "Settings");
    for (int r = 0; r < lines; ++r) {
      int i = top_ + r; if (i >= N) break;
      int y = TOP + r * ROW; bool foc = (i == sel_);
      if (foc) d.fillRect(0, y, d.width(), ROW, theme().menuSelBg);
      char line[48];
      buildLabel(kItems[i], line, sizeof line);
      d.setText(foc ? theme().menuTextFocus : theme().menuTextUnfoc, foc ? theme().menuSelBg : theme().menuBg, lay::title(d));
      const int yTxt = y + lay::px(d, 1);
      // The submenu marker ">" is baked at the end of the label (left-padded by buildLabel), which
      // pushed it off the right edge on the big-font 320x240 panels. Strip it + its pad spaces and
      // redraw it right-aligned so it stays visible on every screen size (240x135 unchanged: the
      // marker simply lands at the same right edge it reached via padding before).
      int len = (int)strlen(line);
      bool mk = (len >= 1 && line[len - 1] == '>');
      if (mk) { int e = len - 1; while (e > 0 && (line[e] == '>' || line[e] == ' ')) --e; line[e + 1] = 0; }
      // Truncate the label to the width left of the ">" marker so long items ("Disable Categorized
      // menu") don't run off a narrow 128px panel. On >=240px the budget is wide -> no change.
      int availW = d.width() - lay::px(d, 2) - (mk ? d.textWidth(">") + lay::px(d, 6) : lay::px(d, 2));
      while (line[0] && d.textWidth(line) > availW) line[strlen(line) - 1] = 0;
      if (mk) d.text(d.width() - d.textWidth(">") - lay::px(d, 4), yTxt, ">");
      d.text(lay::px(d, 2), yTxt, line);
    }
    d.flush();
  }

  int sel_ = 0, top_ = 0; bool dirty_ = true;
  St  st_ = LIST;
  uint32_t msgUntil_ = 0;
  // live-adjust (brightness / volume)
  int adjWhich_ = A_BRIGHT; const char* adjKey_ = nullptr;
  int adjVal_ = 0, adjMin_ = 0, adjMax_ = 255, adjStep_ = 12;
  // pick list (baudrate / captive IP)
  int pkKind_ = PK_BAUD; int pkVals_[4] = {0}; int pkCount_ = 0, pkSel_ = 0;
  // file pick
  static constexpr int kFpMax = 40;
  const char* fpKey_ = nullptr;
  char fpDir_[40] = {0};
  char fpNames_[kFpMax][40];
  int  fpCount_ = 0, fpSel_ = 0, fpTop_ = 0;
  bool fpImgMode_ = false;   // V1 setStartupImage: 'P' toggles full-screen preview
  // gps diag + sweep
  HardwareSerial gps_{1};
  bool gpsStarted_ = false;
  uint32_t gpsT_ = 0;
  String line_;
  int sats_ = -1; bool fix_ = false; double lat_ = 0, lon_ = 0;
  bool sweeping_ = false, swOpen_ = false, swLocked_ = false;
  int  swCi_ = 0, swBi_ = 0, swScore_ = 0, swBestScore_ = 0;
  int  swBestRx_ = 1, swBestTx_ = -1, swBestBaud_ = 115200;
  int  candRx_[12] = {0}, candTx_[12] = {0}, candN_ = 0;
  int  candScore_[12] = {0}, candBaud_[12] = {0};   // per-port best score + baud from the full scan
  bool swResults_ = false, swDrawn_ = false;        // scan done -> show the pick-a-port list / drawn?
  int  swSel_ = 0, swBestIdx_ = 0;                  // highlighted row / best-scoring port
  int  strRx_ = 1, strTx_ = -1, strBaud_ = 115200;
  uint32_t swT0_ = 0;
  uint8_t swCk_ = 0, swCkHi_ = 0, swCkState_ = 0;   // streaming NMEA checksum validator state
  bool swDrv_ = false; int swCurRx_ = 999;   // UART1 driver installed once per sweep (RX-only probe)
  static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
  }
};

inline constexpr SettingsModule::Item SettingsModule::kItems[];
inline constexpr int SettingsModule::kSwBauds[5];
inline constexpr SettingsModule::GpsPreset SettingsModule::kGpsPresets[];

}  // namespace evil
