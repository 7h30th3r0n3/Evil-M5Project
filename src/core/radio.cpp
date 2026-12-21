#include "radio.h"
#include "storage.h"
#include "board.h"
#include "kernel.h"
#include <WiFi.h>
#include <esp_wifi.h>
// Tab5 (ESP32-P4): the P4 has NO native BLE radio - BLE runs on the C6 over ESP-Hosted and modules
// drive it through c6_ble.h (C6BLE). The P4 core still SHIPS the NimBLE host headers, so the probe
// below would wrongly define EVIL_NIMBLE_HOST and acquire(BLE) would call BLEDevice::init() +
// ble_hs_is_enabled() against a host that never runs -> Load access fault (crash entering any BLE
// module, e.g. Wall Of Flipper). Treat Tab5 like EVIL_BLE_DISABLED for the NATIVE arbiter path: the
// shims are no-ops and BLE is left entirely to the C6.
#if !defined(EVIL_BLE_DISABLED) && !defined(BOARD_TAB5)
#include <BLEDevice.h>

// NimBLE host readiness (sync done). Declared here to avoid pulling NimBLE
// internal headers; the symbol is linked by the BLE stack. The m5stack core
// builds BLE on NimBLE for the S3 family but on Bluedroid for the classic
// ESP32 (Core2), where this symbol does not exist; gate on the NimBLE host
// header and fall back to a short settle on Bluedroid (its init is synchronous).
#if defined(__has_include) && __has_include(<host/ble_store.h>)
#define EVIL_NIMBLE_HOST 1
extern "C" int ble_hs_is_enabled(void);
#endif
#endif  // native BLE (not EVIL_BLE_DISABLED, not Tab5)

namespace evil {

static RadioArbiter s_radio;
RadioArbiter& radio() { return s_radio; }

// BLE controller init needs one large contiguous internal block. A module that took the full
// 32K screen canvas first (Beacon Scan, Apple Sniff, Skimmer, LED-B-Gone, Drone Detector) left
// too little: "hci inits failed" -> NimBLE host init fails -> LoadProhibited panic. So drop any
// module canvas before init and take it back after (it then lands banded, still flicker-free).
#if defined(EVIL_BLE_DISABLED) || defined(BOARD_TAB5)
// Core2 (classic ESP32): BLE/BT is gated out to fit IRAM (see tools/build.sh).
// Tab5 (ESP32-P4): no native BLE radio at all (BLE lives on the C6, driven via c6_ble.h).
// These inert shims let the arbiter's shared WIFI/BLE bookkeeping compile without
// referencing any Bluedroid symbol (which would re-link libbtdm_app.a and overflow
// iram0_0_seg). No module ever requests Radio::BLE on this board.
static bool bleInited() { return false; }
static void bleInit(const char*) {}
static void bleDown() {}
#else
static bool bleInited() { return BLEDevice::getInitialized(); }
static void bleInit(const char* name) {
  Display* d = board().display;
  bool had = d && d->isBuffered();
  if (had) d->endBuffer();
  BLEDevice::init(name ? name : "");
  // NimBLE host sync is asynchronous. Modules call scan->stop()/start() right
  // in enter(); doing so before the host is enabled crashes in ble_hs
  // (ble_gap_disc_cancel). Poll for real readiness instead of a fixed wait,
  // so it holds even under heap pressure where init takes longer.
#ifdef EVIL_NIMBLE_HOST
  for (int i = 0; i < 100 && !ble_hs_is_enabled(); ++i) delay(10);  // up to 1s (NimBLE async host sync)
#else
  delay(50);   // Bluedroid host init is synchronous; a short settle is enough
#endif
  delay(20);
  if (had) d->beginBuffer(8);
}

static void bleDown() {
  // Safe BLE teardown (the V1 releaseBLE sequence): STOP scan and advertising
  // BEFORE deinit, otherwise deinit aborts. deinit(false) frees the controller
  // WITHOUT the one-shot mem_release that aborts the next module (deinit(true)).
  if (!bleInited()) return;
  BLEScan* s = BLEDevice::getScan();
  if (s) s->stop();
  BLEDevice::getAdvertising()->stop();
  BLEDevice::deinit(false);
}
#endif  // EVIL_BLE_DISABLED

// Fully reclaim the WiFi stack (~35K). WiFi.mode(OFF) alone keeps the driver
// allocated; esp_wifi_deinit() returns the heap. A later acquire(WIFI) re-inits
// and reconnects via wifiStaUp(), so this is transparent to the next module.
static void wifiDownFull() {
#if defined(BOARD_TAB5)
  // Tab5 (C6 over ESP-Hosted SDIO): esp_wifi_deinit() tears down the SDIO transport and
  // destroys its DMA mempool; a later re-init fails to recreate it on fragmented internal
  // RAM -> sdio_mempool_create crash. Keep the stack RESIDENT (just drop the association);
  // the ~35K is trivial against 32 MB PSRAM and BLE runs on the C6, not this heap.
  WiFi.disconnect(false, false);
  esp_wifi_stop();
#else
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  esp_wifi_stop();
  esp_wifi_deinit();
#endif
}

// Bring the STA link up without disturbing an existing connection, and, like V1,
// transparently re-establish it from the saved creds when it is not up. This is
// what makes "Connect to network" persist across module switches: a later WIFI
// module finds the link already live (kept by release()), or reconnects here.
static void wifiStaUp() {
  wifi_mode_t m = WiFi.getMode();
  if (m != WIFI_MODE_STA && m != WIFI_MODE_APSTA) WiFi.mode(WIFI_STA);
  esp_wifi_set_ps(WIFI_PS_NONE);          // no modem-sleep: keep the STA link from dropping at idle (V1 feel)
  esp_wifi_set_max_tx_power(84);          // V1 setup: ~20 dBm max TX (deauth/beacon/portal range)
  if (WiFi.status() != WL_CONNECTED) {
    String ss = storage().cfgStr("wifi_ssid", "");
    if (ss.length()) {
      String pw = storage().cfgStr("wifi_pass", "");
      WiFi.begin(ss.c_str(), pw.c_str());
    }
  }
}

void wifiJoin(const char* ssid, const char* pass) {
  String ss = ssid ? String(ssid) : String(""), pw = pass ? String(pass) : String("");
  if (!ss.length()) { ss = storage().cfgStr("wifi_ssid", ""); pw = storage().cfgStr("wifi_pass", ""); }
  if (!ss.length()) return;
  wifi_mode_t m = WiFi.getMode();
  if (m != WIFI_MODE_STA && m != WIFI_MODE_APSTA) WiFi.mode(WIFI_STA);
  if (WiFi.status() == WL_CONNECTED && WiFi.SSID() == ss) return;   // already there: keep it
  WiFi.disconnect(false, false);   // stop the current link / pending attempt, radio stays on
  for (int i = 0; i < 20 && WiFi.status() == WL_CONNECTED; ++i) delay(10);
  delay(50);
  if (pw.length()) WiFi.begin(ss.c_str(), pw.c_str()); else WiFi.begin(ss.c_str());
}

bool RadioArbiter::acquire(Radio r) {
  if (cur_ == r) {
    if (r == Radio::WIFI) wifiStaUp();   // reassert/reconnect if the link dropped
    return true;
  }
  // Preserve WIFI-XOR-BLE. release() leaves the WiFi STA link up (V1 behavior),
  // so acquiring BLE must power WiFi down unconditionally, not only when cur_ says so.
  if (r == Radio::BLE) {
    // Bringing BLE up while the WiFi stack still holds its heap OOMs NimBLE (a
    // std::bad_alloc in the BLE allocators -> std::terminate -> reboot). mode(OFF)
    // stops WiFi but keeps its ~50K allocated; esp_wifi_deinit() returns that heap,
    // so NimBLE has room. Order: disconnect, stop, deinit, settle, then BLE init.
    wifiDownFull();
    delay(60);
  } else if (r == Radio::WIFI) {
    if (bleInited()) bleDown();
  }
  cur_ = r;

  if (r == Radio::WIFI) {
    wifiStaUp();
  } else if (r == Radio::BLE) {
    if (!bleInited()) bleInit("");
  }
  return true;
}

bool RadioArbiter::bleCoexistUp(const char* name) {
  // Only valid alongside the resident WiFi stack. Refusing when WiFi is not up
  // means a misuse cannot silently bring BLE up without the ESP-NOW it is meant
  // to coexist with, and keeps this path from ever interfering with the XOR view.
  if (cur_ != Radio::WIFI) return false;
  if (!bleInited()) {
    // Same init+settle as acquire(BLE), but WiFi is left RESIDENT. The core's SW
    // coexistence arbitrates the shared radio; NimBLE pulls its heap from what the
    // WiFi stack leaves free, which is why the caller gates on freeHeap first. The
    // advertised name is set here at init (backend-agnostic: the Bluedroid-only
    // esp_ble_gap_set_device_name is not available on this NimBLE build).
    bleInit(name);
  }
  return true;
}

void RadioArbiter::bleCoexistDown() {
  // Inverse of bleCoexistUp(): drop BLE, keep WiFi. cur_ is untouched (stays WIFI),
  // so the module returns to a clean single-WiFi state and release() behaves as usual.
  if (bleInited()) bleDown();
}

void RadioArbiter::release() {
  // On module exit, reclaim the ~47K WiFi stack to leave the menu at ~90K free (ESP-IDF
  // 3.3.10's WiFi stack is far heavier than V1's) - BUT keep a LIVE STA link resident, as the
  // acquire() note above promises and as V1 did: a network joined via Select Network must stay
  // connected after you leave the "Connected" screen, so later modules and the portal's APSTA
  // uplink can use it. So only fully tear WiFi down when there is NO connection. While a link
  // is kept, heavy WiFi modules (Lockpicker, WEP...) are refused cleanly by the kernel heap
  // pre-check instead of OOM-crashing - the cost of holding a connection the user asked for.
  bool linkUp = (cur_ == Radio::WIFI && WiFi.localIP() != IPAddress(0, 0, 0, 0));
  if (linkUp) linkWanted_ = true;
  if (cur_ == Radio::BLE) bleDown();
  else if (cur_ == Radio::WIFI && !linkUp && !linkWanted_) wifiDownFull();
  cur_ = Radio::NONE;
  // The module dropped the user's link (promiscuous sniffer, BLE, AP mode...): rejoin it now,
  // non-blocking, like V1 where the joined network survives module switches.
  if (!linkUp && linkWanted_ && storage().cfgStr("wifi_ssid", "").length()) {
    if (!kernelBackgroundActive()) WiFi.softAPdisconnect(true);   // never kill a running global portal
    esp_wifi_set_promiscuous(false);
    wifiStaUp();
  }
}

}  // namespace evil
