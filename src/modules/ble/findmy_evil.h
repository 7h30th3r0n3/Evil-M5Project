#pragma once

// EVIL_NIMBLE_GATED: this module uses NimBLE-host-only APIs (ble_store / ble_gap /
// ble_svc / BLE_OWN_ADDR_RANDOM ...). The m5stack core runs BLE on NimBLE for the
// S3 family (Cardputer) but on Bluedroid for the classic ESP32 (Core2), where those
// symbols do not exist. On a Bluedroid build the whole module is replaced by an inert
// stub so the firmware links; porting it to the Bluedroid GAP/security API is future
// work. Additive, same idea as the USB-OTG gating in src/core/usb_ncm.cpp.
#if (defined(__has_include) && __has_include(<host/ble_store.h>)) || defined(BOARD_TAB5)
// Tab5 (ESP32-P4): host NimBLE absent, BLE runs on the ESP32-C6; the per-tag re-advertise
// goes through C6BLE::advRaw/advStop (pre-built raw 31-byte offline-finding AD + per-tag
// static-random MAC) instead of the NimBLE host path. Same net effect as V1.
// FindMyEvil: broadcasts spoofed Apple Find My / AirTag advertisements. Each
// tag has a 28-byte "advertising key" and a static-random MAC derived from it;
// a stable set of tags is kept and broadcast round-robin so scanners see a
// consistent cloud of bogus AirTags (not a new random key every packet).
// Ported from V1 FindMyEvilTx() incl. its interactive control panel. Keys can
// be replayed from SD /evil/FindMyEvil_keys.txt (FindMy mode); otherwise LAB
// random keys are generated. Device-agnostic: abstract Display/Nav, BLE via
// arbiter. V1 workflow: enter is silent (TX off, 0 tags); the FIRST SPACE asks
// confirmPopup("Use keys from SD?") then starts advertising; later SPACE toggles.
// Controls (keyboard boards use the V1 keys; nav boards use SELECT):
//   SPACE / SELECT : TX ON/OFF        n : add LAB tag        r : rotate key
//   + / -          : interval +/-200  b : screen standby
//   keyboard exit  : BACKSPACE or ENTER (or '`' BACK)   nav exit : BACK
//
// IDF5 note: this core builds the BLE library on its NimBLE host (no raw
// Bluedroid esp_ble_gap_* API), so the raw 31-byte offline-finding AD is pushed
// through the NimBLE path of the BLE library:
//   addData(raw,len)+setAdvertisementData() -> ble_gap_adv_set_data(raw,len)
//   BLEDevice::setOwnAddr(mac)               -> ble_hs_id_set_rnd(mac)
// conn_mode NON = non-connectable (matches V1's ADV_TYPE_NONCONN_IND). Scan
// response is off so the 31-byte manufacturer AD is the whole packet.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <vector>
#include <array>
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
#include "../../core/board.h"
#include "../../core/theme.h"   // confirmPopup colors (V1 menuTextUnFocused / green / red)
#include "../../core/layout.h"  // responsive lay:: helpers (scale==1.0 on the 135px Cardputer)

namespace evil {

class FindMyEvilModule : public Module {
 public:
  const char* name() const override { return "FindMyEvil"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::BLE);          // BLEDevice::init done by arbiter
#if defined(BOARD_TAB5)
    C6BLE::begin();                       // C6 BLE up; adv params (MAC/interval/raw AD) are passed per-tag to advRaw
    C6BLE::advStop();
#else
    adv_ = BLEDevice::getAdvertising();
    if (!adv_) {                          // BLE host not up (Tab5: BLE runs on the C6, off in phase 1)
      radio().release();                  // enter()==false -> exit() is NOT called, release here
      Serial.println("[findmyevil] BLE unavailable");
      return false;                       // abort cleanly instead of dereferencing a null advertiser
    }
    adv_->setScanResponse(false);         // 31-byte AD is the whole packet
    adv_->setAdvertisementType(BLE_GAP_CONN_MODE_NON);  // non-connectable
    BLEDevice::setOwnAddrType(BLE_OWN_ADDR_RANDOM);     // use the static-random MAC
    adv_->stop();
#endif

    count_ = 0; tagIdx_ = 0; fmIntMs_ = 200; standby_ = false; dirty_ = true;
    lastSwitch_ = 0; startTs_ = millis();

    // V1 FindMyEvilTx() reset: TX off, no tags, mode not chosen. The SD-vs-LAB
    // choice (confirmPopup "Use keys from SD?"), the tag set and the first
    // advertisement are ALL deferred to the first SPACE press (fmModeChosen
    // gate). On entry the UI shows Tags:0 / "LAB random" and stays silent.
    tags_.clear();
    useSd_      = false;
    modeChosen_ = false;
    txOn_       = false;
    state_      = NORMAL;

    Serial.println("[findmyevil] ready (SPACE/SELECT to start)");
    drawAll(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    // "Use keys from SD?" — both answers START advertising, so BACK = safe escape to the
    // menu (not "no"), which also unblocks StickS3 (no LEFT/RIGHT). SELECT=Yes(SD) reaches
    // the nav floor; 'n'/RIGHT = No(LAB). Keyboard y/n + LEFT/RIGHT stay as bonus.
    if (state_ == ASK) {
      if (ctx.nav == Nav::BACK) return Tick::DONE;
      bool yes = false, decided = false;
      if (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::LEFT  || ctx.nav == Nav::SELECT) { yes = true;  decided = true; }
      else if (ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::RIGHT) { yes = false; decided = true; }
      if (decided) {
        modeChosen_ = true;
        useSd_ = yes;
        tagIdx_ = 0;
        if (useSd_) {
          tags_.clear();                               // V1 fmLoadFindMyKeysFromSD clears first
          if (loadSdKeys() == 0) useSd_ = false;       // V1: fallback to LAB on load failure
        }
        if (tags_.empty() && !useSd_) addLabTag();     // V1: 1 LAB tag only if none exist
        startTxFromTags();                             // V1: start ADV, fmTxOn=true
        state_ = NORMAL; dirty_ = true; drawAll(ctx);
      }
      return Tick::CONTINUE;
    }

    const bool kb = (ctx.boardCaps & CAP_KEYBOARD) != 0;

    // Exit: V1 exits on KEY_BACKSPACE or KEY_ENTER. On a keyboard board backspace
    // arrives as ctx.key '\b' and ENTER as Nav::SELECT; '`' is Nav::BACK. On a
    // nav-only board SELECT toggles TX instead (no SPACE key), so SELECT exits
    // only when a keyboard is present; BACK always exits.
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (kb && (ctx.key == '\b' || ctx.nav == Nav::SELECT)) return Tick::DONE;

    // Standby: screen dimmed; any input wakes it.
    if (standby_) {
      if (ctx.key || ctx.nav != Nav::NONE) { standby_ = false; restoreBrightness(); dirty_ = true; }
      return Tick::CONTINUE;
    }

    // Interval on the nav floor: '+'/'-' are outside the stick PICKSET, so bind UP=+ / DOWN=-
    // (free here; SELECT stays the TX toggle). DOWN wraps 200->10000 so the 2-button StickS3
    // (DOWN only) still reaches the whole range. Keyboard '+'/'-' stay as bonus.
    if (ctx.nav == Nav::UP)        changeInterval(+200);
    else if (ctx.nav == Nav::DOWN) { if (fmIntMs_ <= 200) { fmIntMs_ = 10000; if (txOn_ && !tags_.empty()) startTag(tags_[tagIdx_]); dirty_ = true; } else changeInterval(-200); }

    char k = ctx.key;
    if (k == ' ' || (!kb && ctx.nav == Nav::SELECT)) onSpace(ctx);
    else if (k == 'n' || k == 'N') addTagRuntime();
    else if (k == 'r' || k == 'R') rotateTag();
    else if (k == '+' || k == '=') changeInterval(+200);
    else if (k == '-' || k == '_') changeInterval(-200);
    else if (k == 'b' || k == 'B') { standby_ = true; ctx.display.clear(color::Black); ctx.display.flush(); boardSetBrightness(10); return Tick::CONTINUE; }

    // Round-robin between tags while ON (V1 fmSlotMs).
    uint32_t now = millis();
    if (txOn_ && tags_.size() > 1 && now - lastSwitch_ >= fmSlotMs_) {
      lastSwitch_ = now;
      tagIdx_ = (tagIdx_ + 1) % tags_.size();
      startTag(tags_[tagIdx_]);
      ++count_;
    }

    // V1 does NOT redraw on round-robin (fmRedrawAll only on key events) to avoid
    // flicker; the KEY/MAC preview deliberately stays frozen at the last event's tag.
    if (dirty_) { drawAll(ctx); dirty_ = false; }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
#if defined(BOARD_TAB5)
    C6BLE::advStop();                  // stop the C6 advertising cleanly
#else
    if (adv_) adv_->stop();
    // Restore the host's own-addr type to PUBLIC (we set it RANDOM for the spoofed
    // AirTag MAC). Leaving it RANDOM leaks a global NimBLE state to the next BLE module;
    // a central (e.g. Chameleon) then connects from an invalid random identity and
    // ble_gap_connect fails. Reset while advertising is stopped, before release().
    BLEDevice::setOwnAddrType(BLE_OWN_ADDR_PUBLIC);
#endif
    restoreBrightness();   // V1 left brightness at the configured default (never raised to 100)
    Serial.printf("[findmyevil] stop, cycles %lu\n", (unsigned long)count_);
    radio().release();   // arbiter stops adv/scan + deinit(false)
    // V1 exit banner (ino:32682), consistent with ble_name_flood/whisperpair stop screens.
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 10), d.height() / 2 - lay::px(d, 8), "FindMyEvil desactivated...");
    d.flush(); delay(800);
  }

 private:
  static const int FMTAG_MAX = 20;
  struct FakeTag { uint8_t key[28]; uint8_t mac[6]; };

  static void genAdvKey(uint8_t k[28]) { for (int i = 0; i < 28; ++i) k[i] = (uint8_t)esp_random(); }

  // V1 restored setBrightness(defaultBrightness) (the configured default, ~35%)
  // after standby and left it untouched at exit. The V2 kernel derives its normal
  // brightness from cfg "brightness" the same way; mirror that so wake/exit return
  // to the level the module actually started at, not a hardcoded 100%.
  void restoreBrightness() {
    int b = storage().cfgInt("brightness", 89);   // 0-255 (V1 default 89 = 35%)
    int pct = b * 100 / 255;
    if (pct <= 0) pct = 35;
    boardSetBrightness(pct);
  }

  static bool parseHexAdvKey(const char* s, uint8_t out[28]) {
    int count = 0, hi = -1;
    for (const char* p = s; *p; ++p) {
      int v;
      if (*p >= '0' && *p <= '9') v = *p - '0';
      else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
      else if (*p >= 'A' && *p <= 'F') v = *p - 'A' + 10;
      else continue;
      if (hi < 0) hi = v;
      else { out[count++] = (uint8_t)((hi << 4) | v); hi = -1; if (count >= 28) break; }
    }
    return count == 28;
  }

  static void macFromKey(const uint8_t k[28], uint8_t mac[6]) {
    mac[0] = (k[0] & 0x3F) | 0xC0;
    mac[1] = k[1]; mac[2] = k[2]; mac[3] = k[3]; mac[4] = k[4]; mac[5] = k[5];
  }

  static uint8_t buildRawAdv(const uint8_t k[28], uint8_t* out) {
    uint8_t i = 0;
    out[i++] = 0x1E;                      // manufacturer block length (30 after)
    out[i++] = 0xFF;                      // AD type: manufacturer specific
    out[i++] = 0x4C; out[i++] = 0x00;     // Apple company id (LE 0x004C)
    out[i++] = 0x12;                      // offline finding type
    out[i++] = 0x19;                      // payload length (25)
    out[i++] = 0x00;                      // status
    memcpy(&out[i], &k[6], 22); i += 22;  // key bytes 6..27
    out[i++] = (uint8_t)(k[0] >> 6);      // 2 derived bits
    out[i++] = 0x00;                      // hint
    return i;                             // 31
  }

  // V1 fmAdvUnitsFromMs: clamp 200..10000ms, convert to 0.625ms adv units.
  static uint16_t advUnitsFromMs(uint16_t ms) {
    if (ms < 200) ms = 200; if (ms > 10000) ms = 10000;
    return (uint16_t)(((uint32_t)ms * 1000 + 312) / 625);
  }

  void addLabTag() {
    FakeTag t; genAdvKey(t.key); macFromKey(t.key, t.mac); tags_.push_back(t);
  }

  void startTag(const FakeTag& t) {
    uint16_t iu = advUnitsFromMs(fmIntMs_);
    uint8_t raw[31]; uint8_t len = buildRawAdv(t.key, raw);   // raw AD is pre-built (no assembly needed)
#if defined(BOARD_TAB5)
    // C6 broadcasts the already-complete 31-byte offline-finding AD with the tag's
    // static-random MAC, non-connectable, at the V1 interval (imin==imax==iu).
    C6BLE::advRaw(raw, len, (const uint8_t*)t.mac, /*connectable*/false, iu, iu);
#else
    adv_->stop();
    BLEDevice::setOwnAddr((uint8_t*)t.mac);   // static-random MAC, set while stopped
    adv_->setMinInterval(iu);
    adv_->setMaxInterval(iu);
    BLEAdvertisementData advData;
    advData.addData((char*)raw, len);
    adv_->setAdvertisementData(advData);
    adv_->start();
#endif
  }

  // V1 SPACE handler: ON->stop ADV. First time ON asks the SD/LAB popup (ASK
  // state); once the mode is chosen the tag set persists and SPACE just resumes.
  void onSpace(Context& ctx) {
    if (txOn_) {
#if defined(BOARD_TAB5)
      C6BLE::advStop();
#else
      adv_->stop();
#endif
      txOn_ = false; dirty_ = true; return;
    }
    if (!modeChosen_) { state_ = ASK; drawAsk(ctx); return; }
    startTxFromTags();
    dirty_ = true;
  }

  void startTxFromTags() {
    if (tags_.empty()) return;                   // V1: no tags -> TX not started
    if (tagIdx_ >= (int)tags_.size()) tagIdx_ = 0;
    startTag(tags_[tagIdx_]);
    lastSwitch_ = millis();
    txOn_ = true;
  }

  // V1 fmLoadFindMyKeysFromSD: /evil/FindMyEvil_keys.txt, one 28-byte hex adv key
  // per line, up to FMTAG_MAX; appends to tags_ with the derived static MAC.
  // Returns the number of keys loaded (0 => V1 returns false -> LAB fallback).
  int loadSdKeys() {
    std::vector<std::array<uint8_t, 28>> sd;
    storage().forEachLine("/evil/FindMyEvil_keys.txt", [&](const String& line) -> bool {
      std::array<uint8_t, 28> k;
      if (sd.size() < FMTAG_MAX && parseHexAdvKey(line.c_str(), k.data())) sd.push_back(k);
      return sd.size() < FMTAG_MAX;
    });
    for (auto& k : sd) { FakeTag t; memcpy(t.key, k.data(), 28); macFromKey(t.key, t.mac); tags_.push_back(t); }
    return (int)sd.size();
  }

  // FAITHFUL V1 confirmPopup("Use keys from SD?") (ino 7338): clear, size 1.5,
  // message in menuTextUnfoc centered (len*9) at H/2, green "Y" (60,110), red "N"
  // (W-60,110). V1 reacts to immediate y/n; LEFT/RIGHT is the nav-board fallback.
  void drawAsk(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    const char* msg = "Use keys from SD?";
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (d.width() < 240) ? (W - d.textWidth(msg)) / 2 : (W - (int)strlen(msg) * lay::px(d, 9)) / 2;   // Mini: textWidth-centered + clamp (mod-49 class)
    if (startX < 0) startX = 0;
    d.text(startX, H / 2, msg);
    d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 60), H - lay::px(d, 25), "Y");
    d.setText(color::Red, theme().menuBg, lay::title(d));   d.text(W - lay::px(d, 60), H - lay::px(d, 25), "N");
    d.flush();
  }

  void addTagRuntime() {
    if (useSd_) return;                 // 'n' disabled in SD/FindMy mode (V1)
    if ((int)tags_.size() >= FMTAG_MAX) return;
    addLabTag();
    if (txOn_) { tagIdx_ = tags_.size() - 1; startTag(tags_[tagIdx_]); lastSwitch_ = millis(); }
    dirty_ = true;
  }

  void rotateTag() {
    if (useSd_) return;                 // keys fixed in SD mode (V1)
    if (tags_.empty()) return;
    genAdvKey(tags_[tagIdx_].key); macFromKey(tags_[tagIdx_].key, tags_[tagIdx_].mac);
    if (txOn_) startTag(tags_[tagIdx_]);
    dirty_ = true;
  }

  void changeInterval(int delta) {
    int v = (int)fmIntMs_ + delta;
    if (v < 200) v = 200; if (v > 10000) v = 10000;
    fmIntMs_ = (uint16_t)v;
    if (txOn_ && !tags_.empty()) startTag(tags_[tagIdx_]);
    dirty_ = true;
  }

  // ---- UI (V1 fmDrawHeader / fmDrawBody) ----
  void drawAll(Context& ctx) {
    Display& d = ctx.display; const int W = d.width();
    constexpr Color hdrBg = 0xD69A;   // V1 AT_ACCENT = TFT_LIGHTGREY (not mid-grey)
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 18), hdrBg);
    d.setText(color::Black, hdrBg, lay::body(d));
    d.text(lay::px(d, 6), lay::px(d, 4), "FindMyEvil");
    const char* st = txOn_ ? "ON" : "OFF";
    int stW = d.textWidth(st);
    d.text(W - stW - lay::px(d, 6), lay::px(d, 4), st);
    // V1 fmDrawHeader: battery % right-aligned just left of the ON/OFF label.
    int bat = boardBattery();
    if (bat >= 0) {
      char b[8]; snprintf(b, sizeof(b), "%d%%", bat);
      d.text(W - stW - d.textWidth(b) - lay::px(d, 12), lay::px(d, 4), b);
    }

    int y = lay::px(d, 22);
    char l[40];
    d.setText(color::White, color::Black, lay::body(d));
    snprintf(l, sizeof(l), "Interval: %u ms", fmIntMs_);            d.text(lay::px(d, 8), y, l); y += lay::px(d, 12);
    snprintf(l, sizeof(l), "Slot:     %lu ms", (unsigned long)fmSlotMs_); d.text(lay::px(d, 8), y, l); y += lay::px(d, 12);
    snprintf(l, sizeof(l), "Mode: %s", useSd_ ? "FindMy Keys" : "LAB random"); d.text(lay::px(d, 8), y, l); y += lay::px(d, 12);
    snprintf(l, sizeof(l), "Tags:     %d", (int)tags_.size());      d.text(lay::px(d, 8), y, l); y += lay::px(d, 12);

    if (!tags_.empty()) {
      const FakeTag& t = tags_[tagIdx_];
      int nb = d.width() < 240 ? 4 : 8;   // AWOK Mini: 8 key bytes overflow 128px; show 4
      char key[3 * 8 + 1]; int p = 0;
      for (int i = 0; i < nb; i++) p += snprintf(key + p, sizeof(key) - p, "%02X ", t.key[i]);
      snprintf(l, sizeof(l), "KEY: %s", key); d.text(lay::px(d, 8), y, l); y += lay::px(d, 14);
      char macs[18];
      snprintf(macs, sizeof(macs), "%02X:%02X:%02X:%02X:%02X:%02X", t.mac[0], t.mac[1], t.mac[2], t.mac[3], t.mac[4], t.mac[5]);
      snprintf(l, sizeof(l), d.width() < 240 ? "%s" : "MAC: %s", macs); d.text(lay::px(d, 8), y, l); y += lay::px(d, 16);   // Mini: drop "MAC:" prefix so the address fits 128px
    }

    // V1 fmDrawBody footer: 3 hint lines, size 1, muted. Exact V1 wording.
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 8), y, d.width() < 240 ? "[SPC]ON/OFF [B]save" : "[SPACE] ON/OFF  [B] Save mode");    y += lay::px(d, 12);
    d.text(lay::px(d, 8), y, d.width() < 240 ? "[R]key [+/-]intv" : "[R] rot KEY [+/-] interval"); y += lay::px(d, 12);
    d.text(lay::px(d, 8), y, d.width() < 240 ? "[N]tag [ENT]exit" : "[N] add tag [ENTER] exit");
    d.flush();
  }

  enum UiState { NORMAL, ASK };
#if !defined(BOARD_TAB5)
  BLEAdvertising* adv_ = nullptr;
#endif
  std::vector<FakeTag> tags_;
  UiState  state_ = NORMAL;
  int      tagIdx_ = 0;
  bool     useSd_ = false;
  bool     modeChosen_ = false;  // V1 fmModeChosen: SD/LAB popup only on first SPACE
  bool     txOn_ = false;
  bool     standby_ = false;
  bool     dirty_ = true;
  uint16_t fmIntMs_ = 200;
  uint32_t fmSlotMs_ = 100;      // V1 tag exposure slot before round-robin
  uint32_t count_ = 0;
  uint32_t lastSwitch_ = 0;
  uint32_t lastDraw_ = 0;
  uint32_t startTs_ = 0;
};

}  // namespace evil

#else  // ---- Bluedroid (classic ESP32, e.g. Core2): inert stub so every board links ----
#include "../../core/module.h"
namespace evil {
class FindMyEvilModule : public Module {
 public:
  const char* name() const override { return "FindMyEvil"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // NimBLE-host only; not ported to Bluedroid
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif
