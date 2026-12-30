#pragma once

// EVIL_NIMBLE_GATED: this module uses NimBLE-host-only APIs (ble_store / ble_gap /
// ble_svc / BLE_OWN_ADDR_RANDOM ...). The m5stack core runs BLE on NimBLE for the
// S3 family (Cardputer) but on Bluedroid for the classic ESP32 (Core2), where those
// symbols do not exist. On a Bluedroid build the whole module is replaced by an inert
// stub so the firmware links; porting it to the Bluedroid GAP/security API is future
// work. Additive, same idea as the USB-OTG gating in src/core/usb_ncm.cpp.
#if (defined(__has_include) && __has_include(<host/ble_store.h>)) || defined(BOARD_TAB5)
// Bluetooth Keyboard - faithful port of V1 initBluetoothKeyboard()/
// handleKeyboardInput()/keyboardLoop(). Advertises a BLE HID keyboard (random
// MAC, user-named) and relays the physical Cardputer keyboard to the paired
// host. "Waiting on: <name>" + centred rounded "Waiting"/"Connected" boxes,
// exactly like V1. Ctrl+Space exits (V1).
//
// Board coupling (flagged): relaying the keyboard needs the raw HID keycodes
// from the matrix keyboard, which the device-agnostic Input facade does not
// expose (it only yields Nav + a typed char). So this one module reads
// M5Cardputer.Keyboard directly - the same escape hatch tagtinker uses for
// M5Canvas. A future Input::hidKeys() hook would restore full agnosticism.
// Arbiter note: BLE HID needs BLEDevice::init(name); the module does it after
// radio().acquire(BLE) and flags if the arbiter already named the stack.
#include <Arduino.h>
#if defined(__has_include) && __has_include(<M5Cardputer.h>)
  #include <M5Cardputer.h>
  #define EVIL_M5CARDPUTER_KBD 1
#else
  #include <M5Unified.h>          // P4 / non-Cardputer toolchain: no M5Cardputer matrix keyboard
  #define EVIL_M5CARDPUTER_KBD 0
#endif
#if defined(BOARD_TAB5)
#include "../../core/c6_ble.h"      // Tab5: the BLE HID keyboard peripheral runs on the C6 (C6BLE::HidKeyboard)
#else
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEHIDDevice.h>
#include <BLESecurity.h>
#include <esp_mac.h>
#include <host/ble_hs.h>   // #45: ble_hs_cfg.sm_sc - LE Secure Connections for HID bonding
#endif
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"   // menuTextUnFocusedColor for the "Connection stopped" exit screen (V1)
#include "../../core/board.h"   // board().input: text mode so a device name can contain '.' ','
#include "../../core/layout.h"  // responsive lay:: helpers (byte-for-byte on the Cardputer)

// NimBLE host GAP API (the core BLE lib runs over NimBLE on this build, like radio.cpp's
// ble_hs_is_enabled). Declared here to avoid pulling NimBLE's internal service headers;
// the symbol is linked by the BLE stack. Used to set the live GAP device name after the
// arbiter has already BLEDevice::init("")'d the controller.
#if !defined(BOARD_TAB5)
extern "C" int ble_svc_gap_device_name_set(const char* name);
// #45 "marche sur Android pas sur Debian": Android classifies a HID peripheral from the
// ADVERTISED appearance (adv->setAppearance below), but BlueZ's input/HoG plugin reads the
// GATT GAP Appearance characteristic (0x2A01) to decide a device is a keyboard and attach
// the uhid node. adv->setAppearance only fills the adv data, never the GATT characteristic,
// so on Linux the device paired but no keyboard appeared. Set the GATT appearance too.
extern "C" int ble_svc_gap_device_appearance_set(uint16_t appearance);
// NimBLE host bond store: wipe persisted pairings so a fresh host pairing always
// succeeds. V2's random-MAC privacy (esp_base_mac_addr_set below) is ineffective
// here because the arbiter already brought the controller up, so the device keeps
// a stable address; without clearing, a stale bond from a prior session blocks
// re-pairing (user: "pas possible de se connecter"). V1 sidestepped this by
// generating a fresh random MAC each run (effective there, set pre-init).
extern "C" int ble_store_clear(void);
#endif  // !BOARD_TAB5

namespace evil {

namespace btk {
#if !defined(BOARD_TAB5)
static const uint8_t HID_REPORT_MAP[] = {
  0x05,0x01, 0x09,0x06, 0xA1,0x01, 0x85,0x01, 0x05,0x07, 0x19,0xE0, 0x29,0xE7,
  0x15,0x00, 0x25,0x01, 0x75,0x01, 0x95,0x08, 0x81,0x02, 0x95,0x01, 0x75,0x08,
  0x81,0x01, 0x95,0x05, 0x75,0x01, 0x05,0x08, 0x19,0x01, 0x29,0x05, 0x91,0x02,
  0x95,0x01, 0x75,0x03, 0x91,0x01, 0x95,0x06, 0x75,0x08, 0x15,0x00, 0x25,0xF1,
  0x05,0x07, 0x19,0x00, 0x29,0xf1, 0x81,0x00, 0xC0 };
static volatile bool s_connected = false;
struct SrvCB : public BLEServerCallbacks {
  void onConnect(BLEServer*) override { s_connected = true; Serial.println(F("[BTK] onConnect")); }           // #45 trace
  void onDisconnect(BLEServer*) override { s_connected = false; Serial.println(F("[BTK] onDisconnect")); }   // #45 trace: connect->disconnect = pairing/bond rejected by host
};
// #45: the host connected then dropped at bonding ("detected as keyboard then disconnected").
// A BLE HID peripheral must ACCEPT the host-initiated pairing (Just Works); without a
// security callback the stack had no app-side accept for the security request, so the
// host's bond attempt was refused and it disconnected. Accept it and log the outcome so
// we can see whether encryption/bond actually completes.
struct SecCB : public BLESecurityCallbacks {
  uint32_t onPassKeyRequest() override { return 0; }                 // Just Works: no passkey
  void     onPassKeyNotify(uint32_t) override {}
  bool     onSecurityRequest() override { return true; }             // accept the host's pairing
  bool     onConfirmPIN(uint32_t) override { return true; }
  void     onAuthenticationComplete(ble_gap_conn_desc* d) override {
    Serial.printf("[BTK] auth complete encrypted=%d authenticated=%d bonded=%d\n",
                  d ? d->sec_state.encrypted : -1, d ? d->sec_state.authenticated : -1, d ? d->sec_state.bonded : -1);
  }
};
#endif  // !BOARD_TAB5
}  // namespace btk

class BtKeyboardModule : public Module {
 public:
  const char* name() const override { return "Bluetooth Keyboard"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_KEYBOARD; }
  uint16_t    heapBudgetK() const override { return 40; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::BLE);
#if !defined(BOARD_TAB5)
    btk::s_connected = false;   // Tab5 tracks connection via C6BLE::HidKeyboard::connected()
#endif
    nameEntered_ = false; devName_ = ""; input_ = true;
    wasConn_ = false; started_ = false;
    drawPrompt(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    // Text mode only during device-name entry; the relay phase reads the matrix
    // keyboard directly, so the mode does not affect it.
    board().input->setTextMode(input_);
    if (input_) {                       // inline device-name entry (V1 getUserInput)
      // Abort-to-menu: V1 getUserInput had no exit from the name field (dead-end). BACK now leaves.
      // (The running relay below keeps V1's Ctrl+Space/disconnect-only exit so every key, incl. the
      //  back/grave key, is forwarded to the host.)
      if (ctx.nav == Nav::BACK) return Tick::DONE;
      if (ctx.key == '\r' || ctx.nav == Nav::SELECT) {
        if (devName_.length() > 0) { startHid(); input_ = false; drawWaiting(ctx); }
      }
      else if (ctx.key == '\b')        { if (devName_.length()) devName_.remove(devName_.length()-1); drawPrompt(ctx); }
      else if (ctx.key >= ' ' && ctx.key < 127) { devName_ += ctx.key; drawPrompt(ctx); }  // V1 getUserInput: no length cap
      return Tick::CONTINUE;
    }
    // Running: relay the matrix keyboard to the BLE host. V1's running loop has
    // exactly two exits: Ctrl+Space, or client disconnect (BACK does NOT exit).
    bool conn = isConn();
    if (conn != wasConn_) {
      wasConn_ = conn;
      if (wasConn_) drawConnected(ctx);
      else return Tick::DONE;           // V1: onDisconnect -> updateBluetoothStatus(false) ends the session
    }
#if defined(BOARD_TAB5)
    // No M5Cardputer matrix on the Tab5: relay the typed character from the Input facade as a
    // HID key via the C6, and let BACK end the session (there is no ctrl+space combo here).
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (conn && ctx.key) { uint8_t mod, kc; if (asciiToHid(ctx.key, mod, kc)) hidKbd_.sendKey(mod, kc); }
    return Tick::CONTINUE;
#else
    if (relay()) return Tick::DONE;     // Ctrl+Space -> exit
    return Tick::CONTINUE;
#endif
  }

  void exit(Context& ctx) override {
    board().input->setTextMode(false);
#if defined(BOARD_TAB5)
    if (started_) hidKbd_.stop();      // tell the C6 to stop the HID peripheral
    radio().release();
#else
    if (BLEDevice::getInitialized()) { BLEDevice::getAdvertising()->stop(); }
    radio().release();
    // Free the callback objects startHid() new'd. Done AFTER release() deinits the host, so NimBLE
    // no longer dereferences them (crash-safe); plain objects NimBLE never owned. nullptr-safe when
    // the user backed out before startHid(). (hid_/server_ are NimBLE-owned -> left to its deinit.)
    delete srvCb_; srvCb_ = nullptr;
    delete secCb_; secCb_ = nullptr;
#endif
    // V1: once the session ran, initBluetoothKeyboard() always ends with
    // waitAndReturnToMenu("Connection stopped") before the menu is redrawn.
    if (started_) waitAndReturn(ctx, "Connection stopped");
  }

 private:
#if defined(BOARD_TAB5)
  // Tab5: the C6 runs the BLE HID keyboard peripheral (GATT HID server + Just-Works bonding).
  void startHid() {
    started_ = true;
    hidKbd_.begin(devName_.c_str());
    Serial.printf("[BTK] C6 HID keyboard advertising as \"%s\"\n", devName_.c_str());
  }
  bool isConn() { return hidKbd_.connected(); }
  // Minimal US-layout ASCII -> HID boot-keyboard (modifier, usage). Enough to relay the
  // Tab5 keyboard's typed characters; returns false for a char with no mapping.
  static bool asciiToHid(char ch, uint8_t& mod, uint8_t& kc) {
    mod = 0; kc = 0;
    if (ch >= 'a' && ch <= 'z') { kc = 0x04 + (ch - 'a'); return true; }
    if (ch >= 'A' && ch <= 'Z') { mod = 0x02; kc = 0x04 + (ch - 'A'); return true; }
    if (ch >= '1' && ch <= '9') { kc = 0x1E + (ch - '1'); return true; }
    switch (ch) {
      case '0': kc = 0x27; return true;   case '\n': case '\r': kc = 0x28; return true;
      case '\b': kc = 0x2A; return true;  case '\t': kc = 0x2B; return true;
      case ' ':  kc = 0x2C; return true;  case '-':  kc = 0x2D; return true;
      case '=':  kc = 0x2E; return true;  case '[':  kc = 0x2F; return true;
      case ']':  kc = 0x30; return true;  case '\\': kc = 0x31; return true;
      case ';':  kc = 0x33; return true;  case '\'': kc = 0x34; return true;
      case '`':  kc = 0x35; return true;  case ',':  kc = 0x36; return true;
      case '.':  kc = 0x37; return true;  case '/':  kc = 0x38; return true;
      default: return false;
    }
  }
#else
  bool isConn() { return btk::s_connected; }
  void startHid() {
    uint8_t mac[6]; for (int i=0;i<6;i++) mac[i]=random(0,256); mac[0]=(mac[0]&0xFC)|0x02;
    esp_base_mac_addr_set(mac);
    Serial.print(F("New MAC address set: "));         // V1 initBluetoothKeyboard serial diagnostic
    for (int i=0;i<6;i++) { Serial.printf("%02X", mac[i]); if (i<5) Serial.print(F(":")); }
    Serial.println();
    started_ = true;                     // V1: isBluetoothKeyboardActive = true (session has begun)
    // The radio arbiter already did BLEDevice::init("") in acquire(Radio::BLE), so this
    // init() is a no-op (the core returns early when already initialized) and the GAP name
    // stayed "" -> the host showed the NimBLE default "nimble" (user saw "numble"). Set the
    // GAP device name explicitly on the live host so the GATT Device Name char AND the
    // advertised name (set on the advertising object below) become the chosen name.
    if (!BLEDevice::getInitialized()) BLEDevice::init(devName_.c_str());
    ble_svc_gap_device_name_set(devName_.c_str());
    // Drop any stale bond before advertising so the host can pair cleanly (see note
    // on ble_store_clear above). Each session re-pairs, matching V1's fresh-MAC run.
    ble_store_clear();
    server_ = BLEDevice::createServer();
    srvCb_ = new btk::SrvCB(); server_->setCallbacks(srvCb_);
    hid_ = new BLEHIDDevice(server_);
    kbIn_ = hid_->inputReport(1);
    hid_->manufacturer()->setValue("Espressif");
    hid_->pnp(0x02, 0x045e, 0x028e, 0x0110);
    hid_->hidInfo(0x00, 0x01);
    hid_->reportMap((uint8_t*)btk::HID_REPORT_MAP, sizeof(btk::HID_REPORT_MAP));
    hid_->startServices();
    // Configure pairing (Just Works bonding) BEFORE advertising starts. V1 set this up
    // front; doing it AFTER adv->start() left the first inbound connection with no SM
    // config, so the host failed to pair/connect (user: "pas possible de se connecter").
    secCb_ = new btk::SecCB(); BLEDevice::setSecurityCallbacks(secCb_);   // #45: accept + report the host's pairing
    BLESecurity* sec = new BLESecurity();
    sec->setAuthenticationMode(ESP_LE_AUTH_BOND);
    sec->setCapability(ESP_IO_CAP_NONE);
    // Distribute BOTH key directions. V2 set only the initiator mask; the host
    // (central) then never received the peripheral's LTK/IRK, so bonding never
    // completed and the keyboard "could not connect" (user: "pas possible de se
    // connecter"). #91 (Chameleon, central) already restores both masks; a BLE
    // HID peripheral needs the same so the LTK is distributed in both directions.
    sec->setInitEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
    sec->setRespEncryptionKey(ESP_BLE_ENC_KEY_MASK | ESP_BLE_ID_KEY_MASK);
    delete sec;
    // #45 "connects then disconnects right away": V1 ran on Bluedroid; V2's HID host is NimBLE.
    // The BLESecurity wrapper maps ESP_LE_AUTH_BOND to sm_bonding=1 but leaves
    // sm_sc=0 (legacy pairing only). Modern hosts (Android/iOS/Windows) require LE
    // Secure Connections to bond a HID keyboard and drop the link right after connect
    // when only legacy is offered. Enable SC (still Just Works, IO_CAP_NONE); leave
    // sm_sc_only=0 so a legacy-only host can still fall back. Re-assert bonding + both
    // key directions directly on the host config so nothing the wrapper missed blocks
    // the bond.
    ble_hs_cfg.sm_sc           = 1;
    ble_hs_cfg.sm_bonding      = 1;
    ble_hs_cfg.sm_our_key_dist   = 3;   // BLE_SM_PAIR_KEY_DIST_ENC | _ID
    ble_hs_cfg.sm_their_key_dist = 3;
    Serial.printf("[BTK] SM cfg: sc=%d bonding=%d io_cap=%d our_kd=%d their_kd=%d\n",
                  ble_hs_cfg.sm_sc, ble_hs_cfg.sm_bonding, ble_hs_cfg.sm_io_cap,
                  ble_hs_cfg.sm_our_key_dist, ble_hs_cfg.sm_their_key_dist);
    BLEAdvertising* adv = server_->getAdvertising();
    adv->setAppearance(HID_KEYBOARD);
    adv->addServiceUUID(hid_->hidService()->getUUID());
    // Put the chosen name on the advertising object itself. On this core's NimBLE
    // backend the GAP name set above is wiped by createServer()'s ble_svc_gap_init()
    // and NOT restored (BLEDevice::init("") left getDeviceName() empty, so
    // BLEServer::start()'s re-set is skipped), which is exactly why the host showed
    // "nimble". BLEAdvertising::setName() stores m_name directly, and start() uses it
    // verbatim (BLEAdvertising.cpp: "If setName() was called on advertising, m_name
    // will already be set and we use that"). If name+flags+appearance+HID-UUID
    // overflow the 31-byte packet, the core moves the name to the scan response on
    // its own (m_nameInScanResp), so setScanResponse(true) stays correct.
    adv->setName(devName_.c_str());
    adv->setScanResponse(true);
    adv->start();
    // GATT Device Name characteristic: now that createServer()/gatts_start have run
    // (and will no longer reset it), re-assert the chosen name so a connected host
    // reads it correctly too, not the "nimble" default.
    ble_svc_gap_device_name_set(devName_.c_str());
    // #45: assert the GATT GAP Appearance (0x2A01) = Keyboard here too (same late point as
    // the name, so ble_svc_gap_init can't reset it). BlueZ reads THIS to attach the uhid
    // keyboard; Android used the adv appearance (set above) and already worked.
    ble_svc_gap_device_appearance_set(HID_KEYBOARD);
  }
#endif  // !BOARD_TAB5 (startHid)

  bool relay() {
#if EVIL_M5CARDPUTER_KBD
    M5Cardputer.update();
    if (!btk::s_connected || !kbIn_) return false;
    if (M5Cardputer.Keyboard.isPressed()) {
      auto st = M5Cardputer.Keyboard.keysState();
      uint8_t mod = 0, kc[6] = {0}; int c = 0;
      for (auto k : st.hid_keys) { if (c < 6) kc[c++] = k; }
      if (st.ctrl) mod |= 0x01;
      if (st.shift) mod |= 0x02;
      if (st.alt) mod |= 0x04;
      uint8_t rep[8] = {mod,0,kc[0],kc[1],kc[2],kc[3],kc[4],kc[5]};
      kbIn_->setValue(rep, sizeof(rep)); kbIn_->notify();
      delay(50);
      if (st.ctrl && st.space) return true;    // V1 exit combo
    } else {
      uint8_t empty[8] = {0}; kbIn_->setValue(empty, sizeof(empty)); kbIn_->notify();
    }
    return false;
#else
    return false;   // no M5Cardputer matrix keyboard on this board/toolchain (e.g. Tab5/P4); key source wired later
#endif
  }

  void drawPrompt(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));   // V1: menuTextUnFocusedColor label
    // Full V1 label on >=240; a short one on the 128px Mini (23 chars would run off the edge).
    d.text(0, lay::px(d, 10), d.width() < 240 ? "BT device name:" : "Bluetooth device name :");
    d.setText(color::White, color::Black, lay::title(d));            // V1 getUserInput: WHITE typed text
    d.text(lay::px(d, 5), lay::px(d, 30), devName_.c_str());         // V1 cursor (5,30), no '_' glyph
    d.flush();
  }
  void centredBox(Context& ctx, const char* text, Color col, Color bg = color::Black) {
    Display& d = ctx.display;
    d.clear(bg);
    // V1 drew the "Waiting"/"Connected" box at 3x; keep that on >=240, drop to lay::big (1x on the
    // Mini) so the rounded box + label fit the 128px width. tw/rw below are measured from this size.
    d.setText(col, bg, d.width() < 240 ? lay::big(d) : 3.0f * lay::scale(d));
    int tw = d.textWidth(text), th = d.fontHeight();
    int rw = tw + lay::px(d, 20), rh = th + lay::px(d, 20), rx = (d.width() - rw) / 2, ry = (d.height() - rh) / 2;
    d.drawRoundRect(rx, ry, rw, rh, lay::px(d, 10), col);
    d.text(rx + (rw - tw) / 2, ry + (rh - th) / 2, text);
    d.flush();
  }
  void drawWaiting(Context& ctx) {
    Display& d = ctx.display;
    centredBox(ctx, "Waiting", color::Blue);
    d.setText(color::Blue, color::Black, lay::title(d));
    String w = "Waiting on: " + devName_;
    int cols = d.width() / 6;   // title is 1x (6px/char) on the Mini; clip so the name fits 128px
    if (d.width() < 240 && (int)w.length() > cols) w = w.substring(0, cols);
    d.text(0, lay::px(d, 10), w.c_str());
    d.flush();
  }
  void drawConnected(Context& ctx) { centredBox(ctx, "Connected", color::Green, theme().menuBg); }  // V1 updateBluetoothStatus: fillScreen(menuBackgroundColor)

  // V1 waitAndReturnToMenu(): clear, size 1.5, menuTextUnFocusedColor, message
  // centred (charWidth 10, single line here) then held a fixed 1500ms (no key
  // wait) before the menu is redrawn.
  void waitAndReturn(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (d.width() - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10
    if (d.width() < 240) startX = (d.width() - d.textWidth(msg)) / 2;   // accurate measure on the narrow Mini
    if (startX < 0) startX = 0;
    int startY = (d.height() - lay::px(d, 12)) / 2;                      // V1: single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                        // V1: 1.5s hold then drawMenu()
  }

#if defined(BOARD_TAB5)
  C6BLE::HidKeyboard        hidKbd_;            // the HID peripheral lives on the C6
#else
  BLEServer*                server_ = nullptr;
  BLEHIDDevice*             hid_ = nullptr;
  BLECharacteristic*        kbIn_ = nullptr;
  btk::SrvCB*               srvCb_ = nullptr;   // owned by us: NimBLE only stores the pointer, so exit()
  btk::SecCB*               secCb_ = nullptr;   // frees these to stop the per-session re-entry leak
#endif
  String devName_;
  bool   nameEntered_ = false, input_ = true;
  bool   wasConn_ = false;    // tracks the BLE connect/disconnect edge (V1 isConnected)
  bool   started_ = false;    // V1 isBluetoothKeyboardActive: session has begun -> show exit screen
};

}  // namespace evil

#else  // ---- Bluedroid (classic ESP32, e.g. Core2): inert stub so every board links ----
#include "../../core/module.h"
namespace evil {
class BtKeyboardModule : public Module {
 public:
  const char* name() const override { return "Bluetooth Keyboard"; }
  uint32_t    caps() const override { return CAP_BLE | CAP_KEYBOARD; }
  bool enter(Context&) override { return false; }  // NimBLE-host only; not ported to Bluedroid
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif
