#pragma once

// EVIL_NIMBLE_GATED: this module uses NimBLE-host-only APIs (ble_store / ble_gap /
// ble_svc / BLE_OWN_ADDR_RANDOM ...). The m5stack core runs BLE on NimBLE for the
// S3 family (Cardputer) but on Bluedroid for the classic ESP32 (Core2), where those
// symbols do not exist. On a Bluedroid build the whole module is replaced by an inert
// stub so the firmware links; porting it to the Bluedroid GAP/security API is future
// work. Additive, same idea as the USB-OTG gating in src/core/usb_ncm.cpp.
#if (defined(__has_include) && __has_include(<host/ble_store.h>)) || defined(BOARD_TAB5)
// Tab5 (ESP32-P4): host NimBLE absent, BLE runs on the ESP32-C6; the per-cycle re-advertise
// goes through C6BLE::advRaw/advStop (raw 31-byte AD + fresh static-random MAC) instead of the
// NimBLE host path. Same net effect as V1.
// BLE Name Flood: spams BLE advertisements with rapidly changing device names
// and random MAC addresses. FAITHFUL port of V1 bleNameFloodUI(). Device-agnostic:
// abstract Display/Nav only; BLE stack owned by the RadioArbiter.
//   V1 workflow mirrored exactly:
//     1. confirmPopup("Use RANDOM names?")  (Y green / N red, immediate y/n)
//        YES -> names come from generateRandomBLEName_Full() (ASCII+emoji mix,
//               ~35% emoji, filled to 29 bytes, regenerated EVERY cycle).
//        NO  -> SD /evil/ble/names.txt (created with the V1 default list on first
//               run); on create-fail / read-fail / empty, V1 shows a red error and
//               returns to the menu (NO built-in pool fallback: faithful to V1).
//     2. uiHeader "BLE NameFlood" + labeled field grid (MODE/NAME/ADS/TIME/RATE) +
//        speed label + running status dot.
//     3. Three speeds: NORMAL / TURBO / SLOW, toggled by n / t / s keys (SELECT
//        cycles them as a keyboard-less fallback). Per cycle: stop adv, settle,
//        new random static MAC, new name, re-advertise; LED rainbow (TURBO) or
//        RGB cycle (NORMAL/SLOW); live ads counter / mm:ss / ads-per-sec rate.
//     4. BACKSPACE: stop adv, LED off, red status dot, "BLENameFlood stopped".
//
// IDF5 note: this core builds the BLE library on its NimBLE host (the raw
// Bluedroid esp_ble_gap_* API is not present), so the per-cycle re-advertising
// goes through the NimBLE path of the BLE library (same net effect as V1):
//   adv->stop()                       -> ble_gap_adv_stop()
//   BLEDevice::setOwnAddr(mac)         -> ble_hs_id_set_rnd()  (static-random MAC)
//   adv->setAdvertisementData(data)    -> ble_gap_adv_set_data()  (raw payload)
//   adv->start()                       -> ble_gap_adv_start()
// conn_mode UND = connectable+discoverable (matches V1's ADV_TYPE_IND).
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <vector>
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // advertise on the C6 (advRaw/advStop/setMac)
#else
#include <BLEDevice.h>
#include <BLEAdvertising.h>
#endif
#include <esp_random.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/board.h"   // boardLed / boardLedOff (honors the V1 ledOn setting)
#include "../../core/layout.h"

namespace evil {

class BleNameFloodModule : public Module {
 public:
  const char* name() const override { return "BLENameFlood"; }
  uint32_t    caps() const override { return CAP_BLE; }   // SD only needed for the NO/SD-FILE path
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::BLE);               // BLEDevice::init done by arbiter
#if defined(BOARD_TAB5)
    C6BLE::begin();                            // C6 BLE up; adv params are passed per-cycle to advRaw
    C6BLE::advStop();
#else
    adv_ = BLEDevice::getAdvertising();
    if (!adv_) {                               // BLE host not up
      radio().release();                       // enter()==false -> exit() not called, release here
      Serial.println("[blenameflood] BLE unavailable");
      return false;
    }
    adv_->setScanResponse(true);
    adv_->setAdvertisementType(BLE_GAP_CONN_MODE_UND);   // connectable+discoverable
    adv_->setMinInterval(0x20);
    adv_->setMaxInterval(0x40);
    BLEDevice::setOwnAddrType(BLE_OWN_ADDR_RANDOM);      // use the static-random MAC
    adv_->stop();
#endif

    // V1 opens with confirmPopup("Use RANDOM names?") BEFORE any other screen.
    state_ = ASK;
    drawAsk(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (state_ == ASK) {
      // "Use random names?" — both answers START flooding, so BACK = safe escape to the
      // menu (not "no"), which also unblocks StickS3 (no LEFT/RIGHT). SELECT=Yes(random)
      // reaches the nav floor; 'n'/RIGHT = No(SD). Keyboard y/n + LEFT/RIGHT stay as bonus.
      if (ctx.nav == Nav::BACK) return Tick::DONE;
      bool yes = false, decided = false;
      if (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::LEFT  || ctx.nav == Nav::SELECT) { yes = true;  decided = true; }
      else if (ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::RIGHT) { yes = false; decided = true; }
      if (decided) {
        useRandom_ = yes;
        drawStatic(ctx);                       // uiHeader + uiStaticLabels + speed label (idle red dot)
        if (!useRandom_ && !loadNames(ctx)) {   // SD mode: V1 red error + return on failure
          return Tick::DONE;
        }
        beginRun(ctx);
      }
      return Tick::CONTINUE;
    }

    // RUN screen. V1 loops until KEY_BACKSPACE.
    if (ctx.nav == Nav::BACK) {
#if defined(BOARD_TAB5)
      C6BLE::advStop();
#else
      adv_->stop();
#endif
      boardLedOff();                           // V1: pixels off on exit
      ctx.display.fillCircle(ctx.display.width() - lay::px(ctx.display, 20), lay::px(ctx.display, 20), lay::px(ctx.display, 4), color::Red);   // V1: red status dot
      ctx.display.flush();
      delay(120);                              // V1: delay(120)
      drawStopped(ctx);                        // V1: waitAndReturnToMenu("BLENameFlood stopped")
      return Tick::DONE;
    }

    // ==== SPEED TOGGLES (V1 direct keys n/t/s; SELECT cycles as keyboard-less fallback) ====
    if (ctx.key == 't')             setSpeed(TURBO,  ctx);
    else if (ctx.key == 's')        setSpeed(SLOW,   ctx);
    else if (ctx.key == 'n')        setSpeed(NORMAL, ctx);
    else if (ctx.nav == Nav::SELECT) setSpeed((Speed)((speed_ + 1) % 3), ctx);

    uint32_t now = millis();
    if (now - lastSwitch_ >= switchMs_) {
      broadcastNextName();                     // stop / settle / new MAC+name / re-adv
      ++pubCount_;
      printName(ctx, cur_);                    // V1 draws every publish
      ledCycle();                              // V1 LED behavior
      lastSwitch_ = now;
    }

    // V1: recompute the live ads/sec rate every 1000ms and redraw the RATE field.
    if (now - lastRateTs_ >= 1000) {
      rate_ = (float)(pubCount_ - prevCount_) / ((now - lastRateTs_) / 1000.0f);
      prevCount_ = pubCount_;
      lastRateTs_ = now;
      Display& d = ctx.display;
      d.fillRect(lay::rx(d, 170), lay::px(d, 92), lay::px(d, 50), lay::px(d, 16), color::Black);
      char buf[12]; snprintf(buf, sizeof(buf), "%.1f", rate_);
      d.setText(color::Yellow, color::Black, lay::title(d));
      d.text(lay::rx(d, 170), lay::px(d, 94), buf);
      d.flush();
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
#if defined(BOARD_TAB5)
    C6BLE::advStop();                  // stop the C6 advertising cleanly
#else
    if (adv_) adv_->stop();            // stop our loop cleanly
    // Restore own-addr type to PUBLIC (we set it RANDOM for the spoofed names) so we
    // don't leak that global NimBLE state to the next BLE module - a central that then
    // connects from an invalid random identity has ble_gap_connect fail.
    BLEDevice::setOwnAddrType(BLE_OWN_ADDR_PUBLIC);
#endif
    boardLedOff();                     // belt-and-braces: LED off (V1 pixels cleared)
    Serial.printf("[blenameflood] stop, sent %lu\n", (unsigned long)pubCount_);
    radio().release();                 // arbiter stops adv/scan + deinit(false)
  }

 private:
  enum State { ASK, RUN };
  enum Speed { NORMAL = 0, TURBO = 1, SLOW = 2 };

  // V1 intervals: NORMAL 55, TURBO 5, SLOW 500. NORMAL/TURBO floors are kept
  // conservative because the NimBLE library wrappers add async config-complete
  // events on top of V1's raw calls, so a 5ms stop/start overflows the BT task
  // queue and hangs it (deliberate V2 fix, kept). SLOW matches V1.
  static constexpr uint32_t kInterval[3] = { 150, 110, 500 };

  void beginRun(Context& ctx) {
    pubCount_ = 0; prevCount_ = 0; rate_ = 0.0f;
    idx_ = 0;
    ledState_ = 0; rainbowPos_ = 0;
    lastSwitch_ = 0;
    startTs_ = millis();
    lastRateTs_ = millis();
    ctx.display.fillCircle(ctx.display.width() - lay::px(ctx.display, 20), lay::px(ctx.display, 20), lay::px(ctx.display, 4), color::Green);   // V1: running status dot
    ctx.display.flush();
    Serial.printf("[blenameflood] start, random=%d, %u SD names\n",
                  (int)useRandom_, (unsigned)names_.size());
    state_ = RUN;
  }

  void setSpeed(Speed s, Context& ctx) {
    if (s == speed_) return;
    speed_ = s; switchMs_ = kInterval[s];
    uiUpdateSpeedLabel(ctx);
  }

  // ===== V1 generateRandomBLEName_Full: ASCII+emoji mix, ~35% emoji, 29 bytes =====
  String generateRandomBLEName_Full() {
    static const char* ascii =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*-_=+?";
    const int asciiCount = strlen(ascii);
    static const char* emojis[] = {
      "\xF0\x9F\x98\x88", "\xF0\x9F\x92\xA3", "\xE2\x9A\xA1", "\xF0\x9F\x92\x80",
      "\xF0\x9F\x94\xA5", "\xF0\x9F\x91\xBE", "\xF0\x9F\x9A\xA8", "\xF0\x9F\x93\xA1",
      "\xF0\x9F\x94\x9E", "\xF0\x9F\x94\x90", "\xF0\x9F\x92\xA5", "\xF0\x9F\xA7\xA0"
    };
    const int emojiCount = sizeof(emojis) / sizeof(emojis[0]);
    String out; out.reserve(32);
    size_t used = 0;
    while (used < 29) {
      bool pickEmoji = (rand() % 100) < 35;
      if (pickEmoji) {
        const char* e = emojis[rand() % emojiCount];
        size_t eb = strlen(e);
        if (used + eb <= 29) { out += e; used += eb; continue; }
      }
      if (used + 1 <= 29) { out += ascii[rand() % asciiCount]; used += 1; }
    }
    return out;
  }

  // ===== SD names (V1 NO/SD-FILE path). Returns false after showing a red error. =====
  bool loadNames(Context& ctx) {
    names_.clear();
    const char* path = "/evil/ble/names.txt";
    if (!storage().sdOk()) { sdError(ctx, "SD read error."); return false; }
    storage().mkdirs("/evil/ble");
    if (!storage().exists(path)) {
      if (!storage().writeText(path, defaultNamesBlob())) {
        sdError(ctx, "Error creating /evil/ble/names.txt");
        return false;
      }
    }
    storage().forEachLine(path, [&](const String& raw) -> bool {
      String ln = raw; ln.trim();
      if (ln.length() > 0) names_.push_back(ln);
      return true;
    });
    if (names_.empty()) { sdError(ctx, "No names in file!"); return false; }
    return true;
  }

  // V1: red error text at (14,60) over the static screen, held 2s, then return.
  void sdError(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    d.setText(color::Red, color::Black, lay::title(d));
    d.text(lay::px(d, 14), lay::px(d, 60), msg);
    d.flush();
    delay(2000);
  }

  static const char* defaultNamesBlob() {
    // V1 bleNameFloodUI default seed (written line-by-line in V1).
    return
      "Evil\xF0\x9F\x91\xB9""Beacon\n\xF0\x9F\x92\x80""HackMyPhone\n\xF0\x9F\x98\x88""FreeVirusWiFi\n"
      "\xF0\x9F\x93\xA1""BluetoothPolice\n\xF0\x9F\x94\xA5""PairedYouLOL\n\xF0\x9F\x91\xBE""NotASpyDevice\n"
      "\xF0\x9F\x92\xA3""DeleteSystem32\n\xF0\x9F\x98\xB1""MomTurnOffTheBLE\n\xF0\x9F\xA4\x96""SkynetNode42\n"
      "\xF0\x9F\x94\x9E""AdultBLEOnly\n\xF0\x9F\xA7\xA0""MindControlBLE\n\xE2\x9A\xA0\xEF\xB8\x8F""DoNotConnect\n"
      "\xF0\x9F\x90\x8D""PythonInside\n\xF0\x9F\x92\xA5""BLEpocalypse\n\xF0\x9F\xAA\xA6""RIP_Bluetooth\n"
      "\xF0\x9F\x98\x88""ISeeYourPhone\n\xF0\x9F\x91\xBD""Area51_Scanner\n\xF0\x9F\x94\xA5""Sith_Bluetooth\n"
      "\xF0\x9F\x92\xBE""FirmwareUpdate??\n\xF0\x9F\x9A\xA8""NSA_Listener\n";
  }

  void broadcastNextName() {
#if !defined(BOARD_TAB5)
    adv_->stop();
    delay(3);                                 // V1: delay(3) to let the stop settle
#else
    C6BLE::advStop();
    delay(3);
#endif

    String name;
    if (useRandom_) {
      name = generateRandomBLEName_Full();    // regenerated every cycle
    } else {
      name = names_[idx_ % names_.size()];
      while (name.length() > 29) name.remove(name.length() - 1);   // V1 trim to <=29
      idx_ = (idx_ + 1) % names_.size();
    }
    cur_ = name;

    char nm[40];
    strncpy(nm, name.c_str(), sizeof(nm) - 1); nm[sizeof(nm) - 1] = '\0';

    // Static random address (2 MSB = 11b), fresh each cycle.
    uint8_t addr[6];
    esp_fill_random(addr, sizeof(addr));
    addr[0] = (addr[0] & 0x3F) | 0xC0;

#if defined(BOARD_TAB5)
    // Build the raw 31-byte AD the C6 broadcasts: Flags AD (GEN_DISC|BR/EDR-not-supported)
    // then a Complete-Local-Name AD, mirroring BLEAdvertisementData.setFlags()+setName().
    uint8_t ad[31]; uint8_t p = 0;
    ad[p++] = 0x02; ad[p++] = 0x01; ad[p++] = 0x06;          // len,type=Flags,0x06
    uint8_t nl = (uint8_t)strnlen(nm, sizeof(nm) - 1);
    if (nl > (uint8_t)(31 - p - 2)) nl = (uint8_t)(31 - p - 2);  // fit remaining AD space
    ad[p++] = (uint8_t)(nl + 1); ad[p++] = 0x09;             // len, type=Complete Local Name
    memcpy(ad + p, nm, nl); p += nl;
    C6BLE::advRaw(ad, p, addr, /*connectable*/true, 0x20, 0x40);
#else
    BLEDevice::setOwnAddr(addr);              // NimBLE needs the address set while not advertising

    BLEAdvertisementData advData;
    advData.setFlags(ESP_BLE_ADV_FLAG_GEN_DISC | ESP_BLE_ADV_FLAG_BREDR_NOT_SPT);
    advData.setName(nm);
    adv_->setAdvertisementData(advData);

    BLEAdvertisementData scanData;
    scanData.setName(nm);
    adv_->setScanResponseData(scanData);

    adv_->start();
#endif
  }

  // ===== V1 LED behavior: TURBO rainbow wheel, NORMAL/SLOW RGB cycle =====
  // boardLed() honors the V1 ledOn config internally (no-op when ledOn=off or no LED).
  void ledCycle() {
    if (speed_ == TURBO) {                     // TURBO => RAINBOW
      uint8_t r, g, b; wheelRGB(rainbowPos_++, r, g, b);
      if (rainbowPos_ == 255) rainbowPos_ = 0;
      boardLed(r, g, b);
    } else {                                   // NORMAL + SLOW => RGB CYCLE
      switch (ledState_) {
        case 0: boardLed(255, 0, 0); break;
        case 1: boardLed(0, 255, 0); break;
        case 2: boardLed(0, 0, 255); break;
      }
      ledState_ = (ledState_ + 1) % 3;
    }
  }

  // V1 wheel() -> r,g,b (replaces pixels.Color()).
  static void wheelRGB(uint8_t pos, uint8_t& r, uint8_t& g, uint8_t& b) {
    if (pos < 85)       { r = pos * 3;        g = 255 - pos * 3; b = 0; }
    else if (pos < 170) { pos -= 85;  r = 255 - pos * 3; g = 0;  b = pos * 3; }
    else                { pos -= 170; r = 0;  g = pos * 3;       b = 255 - pos * 3; }
  }

  // ===================== Screens (V1 pixel coordinates) =====================

  // V1 confirmPopup("Use RANDOM names?"): clear, size 1.5, message (len*9) centered
  // at H/2 in menuTextUnfoc, "Y" green at (60,110), "N" red at (w-60,110).
  void drawAsk(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    const char* msg = "Use RANDOM names?";
    int startX = (W - (int)strlen(msg) * lay::px(d, 9)) / 2;
    if (startX < 0) startX = 0;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    d.text(startX, H / 2, msg);
    d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 60), lay::px(d, 110), "Y");
    d.setText(color::Red, theme().menuBg, lay::title(d));   d.text(W - lay::px(d, 60), lay::px(d, 110), "N");
    d.flush();
  }

  // V1 uiHeader("BLE NameFlood") + uiStaticLabels(mode) + uiUpdateSpeedLabel(speed).
  void drawStatic(Context& ctx) {
    Display& d = ctx.display;
    // uiHeader
    d.fillRect(0, 0, d.width(), d.height(), color::Black);
    d.setText(color::Cyan, color::Black, lay::big(d));
    const char* title = "BLE NameFlood";
    int tw = d.textWidth(title);
    d.text((d.width() - tw) / 2, lay::px(d, 8), title);
    d.fillRect(0, lay::px(d, 28), d.width(), lay::px(d, 2), color::Purple);
    d.drawRect(lay::px(d, 6), lay::px(d, 34), d.width() - lay::px(d, 12), lay::px(d, 88), color::Purple);
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 8), d.height() - lay::px(d, 9), "BACKSPACE: exit");
    // uiStaticLabels
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 14), lay::px(d, 40), "MODE:");
    d.text(lay::px(d, 14), lay::px(d, 58), "NAME:");
    d.text(lay::px(d, 14), lay::px(d, 76), "ADS :");
    d.text(lay::px(d, 14), lay::px(d, 94), "TIME:");
    d.text(lay::rx(d, 130), lay::px(d, 94), "RATE:");
    d.setText(color::Yellow, color::Black, lay::title(d));
    d.text(lay::px(d, 62), lay::px(d, 40), useRandom_ ? "RANDOM" : "SD FILE");
    d.fillCircle(d.width() - lay::px(d, 20), lay::px(d, 20), lay::px(d, 4), color::Red);      // idle status dot
    // uiUpdateSpeedLabel(current)
    uiUpdateSpeedLabel(ctx);
    d.flush();
  }

  // V1 uiUpdateSpeedLabel: size 1 at (130,76), color-coded, cleared first.
  void uiUpdateSpeedLabel(Context& ctx) {
    Display& d = ctx.display;
    static const char* txt[]  = { "NORMAL", "TURBO", "SLOW" };
    static const Color  clr[] = { color::DarkGray, color::Red, color::Blue };
    d.fillRect(lay::rx(d, 130), lay::px(d, 76), lay::px(d, 100), lay::px(d, 14), color::Black);
    d.setText(clr[speed_], color::Black, lay::body(d));
    d.text(lay::rx(d, 130), lay::px(d, 76), txt[speed_]);
    d.flush();
  }

  // V1 printName: per-field fillRect erases, then name/ads/mm:ss/rate in their slots.
  void printName(Context& ctx, const String& nm) {
    Display& d = ctx.display;
    d.fillRect(lay::px(d, 62), lay::px(d, 56), lay::px(d, 166), lay::px(d, 16), color::Black);
    d.fillRect(lay::px(d, 62), lay::px(d, 74), lay::px(d, 60), lay::px(d, 16), color::Black);
    d.fillRect(lay::px(d, 50), lay::px(d, 92), lay::px(d, 70), lay::px(d, 16), color::Black);
    d.fillRect(lay::rx(d, 170), lay::px(d, 92), lay::px(d, 50), lay::px(d, 16), color::Black);

    String shown = nm; { int mc = lay::fit(18, d.width() / 9 - 7); if ((int)shown.length() > mc) shown = shown.substring(0, mc); }
    d.setText(color::Cyan, color::Black, lay::title(d));
    d.text(lay::px(d, 62), lay::px(d, 58), shown.c_str());

    char buf[16];
    snprintf(buf, sizeof(buf), "%lu", (unsigned long)pubCount_);
    d.setText(color::Green, color::Black, lay::title(d));
    d.text(lay::px(d, 62), lay::px(d, 76), buf);

    unsigned long sec = (millis() - startTs_) / 1000UL;
    unsigned int mm = sec / 60U, ss = sec % 60U;
    snprintf(buf, sizeof(buf), "%02u:%02u", mm, ss);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 60), lay::px(d, 94), buf);

    snprintf(buf, sizeof(buf), "%.1f", rate_);
    d.setText(color::Yellow, color::Black, lay::title(d));
    d.text(lay::rx(d, 170), lay::px(d, 94), buf);
    d.flush();
  }

  // V1 waitAndReturnToMenu("BLENameFlood stopped"): clear, size 1.5, centered
  // (charWidth 10) at (H-12)/2, held 1500ms before the Kernel redraws the menu.
  void drawStopped(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const char* msg = "BLENameFlood stopped";
    int startX = (W - (int)strlen(msg) * lay::px(d, 10)) / 2;
    if (startX < 0) startX = 0;
    d.text(startX, (H - lay::px(d, 12)) / 2, msg);
    d.flush();
    delay(1500);
  }

#if !defined(BOARD_TAB5)
  BLEAdvertising* adv_ = nullptr;
#endif
  std::vector<String> names_;
  String   cur_;
  State    state_ = ASK;
  bool     useRandom_ = false;
  uint32_t pubCount_ = 0;
  uint32_t prevCount_ = 0;
  float    rate_ = 0.0f;
  uint32_t idx_ = 0;
  Speed    speed_ = NORMAL;
  uint32_t switchMs_ = kInterval[NORMAL];
  uint32_t lastSwitch_ = 0;
  uint32_t lastRateTs_ = 0;
  uint32_t startTs_ = 0;
  uint8_t  ledState_ = 0;
  uint8_t  rainbowPos_ = 0;
};

constexpr uint32_t BleNameFloodModule::kInterval[3];

}  // namespace evil

#else  // ---- Bluedroid (classic ESP32, e.g. Core2): inert stub so every board links ----
#include "../../core/module.h"
namespace evil {
class BleNameFloodModule : public Module {
 public:
  const char* name() const override { return "BLENameFlood"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // NimBLE-host only; not ported to Bluedroid
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif
