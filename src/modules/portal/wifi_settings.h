#pragma once
// WiFi portal settings - faithful ports of V1 setWifiSSID() / setWifiPassword() /
// setMacAddress(). Each is a text-entry screen that persists to NVS (Storage
// config), read back by the captive portal. Device-agnostic: Display/Nav/key +
// Storage only.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (byte-for-byte on the Cardputer)
#include "text_input.h"

namespace evil {

// Shared config keys (the captive portal reads these).
namespace portal_cfg {
// STA connection credentials (written by Connect, read by the boot auto-connect
// and every uplink module). NOT the portal AP identity.
constexpr const char* KEY_SSID = "wifi_ssid";
constexpr const char* KEY_PASS = "wifi_pass";
// Captive-portal AP identity (the SSID the portal broadcasts and its optional
// WPA2 password). Separate from the STA creds so connecting the device to a real
// network never leaks that SSID through the portal. Defaults: "Evil-Cardputer" / open.
constexpr const char* KEY_PORTAL_SSID = "portal_ssid";
constexpr const char* KEY_PORTAL_PASS = "portal_pass";
constexpr const char* KEY_MAC  = "wifi_mac";
constexpr const char* KEY_SITE = "portal_file";
}

// Faithful V1 waitAndReturnToMenu() DRAW: message word-wrapped (charWidth 10,
// maxCharsPerLine = width/10), centered both horizontally and vertically, in the
// theme's unfocused text color (V1 menuTextUnFocusedColor, default white) at size
// 1.5. The owning module holds this screen for 1500 ms then auto-returns (V1's DNS
// pump during that hold is the captive portal's own job in V2, not this screen's).
inline void wifiSettingsResult(Display& d, const String& message) {
  const int charWidth = lay::px(d, 10);       // V1 approx char width at size 1.5 (scales per screen)
  const int W = d.width(), H = d.height();    // live geometry (Cardputer 240 x 135)
  const int maxCharsPerLine = W / charWidth;  // Cardputer: 24
  const int lineH = lay::px(d, 12);           // V1 line pitch at size 1.5
  d.clear(color::Black);
  d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
  std::vector<String> lines; String cur = "";
  for (int i = 0; i < (int)message.length(); i++) {
    char ch = message.charAt(i);
    if (ch == ' ' && (int)cur.length() >= maxCharsPerLine) { lines.push_back(cur); cur = ""; }
    cur += ch;
    if ((int)cur.length() >= maxCharsPerLine) {
      int ls = cur.lastIndexOf(' ');
      if (ls != -1) { lines.push_back(cur.substring(0, ls)); cur = cur.substring(ls + 1); }
      else { lines.push_back(cur); cur = ""; }
    }
  }
  if (cur.length() > 0) lines.push_back(cur);
  int totalH = (int)lines.size() * lineH;
  int startY = (H - totalH) / 2;
  for (int i = 0; i < (int)lines.size(); i++) {
    int lineW = (int)lines[i].length() * charWidth;
    int startX = (W - lineW) / 2;
    d.text(startX, startY + i * lineH, lines[i].c_str());
  }
  d.flush();
}

// --- Set Wifi SSID (V1 setWifiSSID: "Enter SSID:" -> store -> confirm) ---
class SetWifiSsidModule : public Module {
 public:
  const char* name() const override { return "Set Wifi SSID"; }
  uint32_t    caps() const override { return CAP_NONE; }
  bool enter(Context& ctx) override {
    in_.reset(); in_.feed(0); done_ = false;
    in_.draw(ctx.display, "Enter SSID:");
    // Seed with the current value so it is editable, like V1 showed it.
    return true;
  }
  Tick loop(Context& ctx) override {
    using namespace portal_detail;
    if (done_) { if (millis() - doneAt_ >= 1500) return Tick::DONE; return Tick::CONTINUE; }  // V1: fixed 1500ms auto-return
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::SELECT) {
      // V1 getUserInput() (allowEmpty=false): an empty SSID is rejected, Enter ignored.
      if (in_.value().length() == 0) return Tick::CONTINUE;
      // V1 setWifiSSID sets the captive-portal AP identity (clonedSSID), broadcast by
      // the portal/Karma/EvilTwin - NOT the STA uplink SSID. In V2 that identity is the
      // portal_ssid config key the captive portal reads, so write KEY_PORTAL_SSID.
      storage().cfgSetStr(portal_cfg::KEY_PORTAL_SSID, in_.value());
      wifiSettingsResult(ctx.display, "Set Wifi SSID :" + in_.value());
      in_.endEdit();   // field done: restore nav for the menu we return to
      done_ = true; doneAt_ = millis(); return Tick::CONTINUE;
    }
    if (ctx.key) { in_.feed(ctx.key); in_.draw(ctx.display, "Enter SSID:"); }
    return Tick::CONTINUE;
  }
 private:
  portal_detail::TextInput in_;
  bool done_ = false; uint32_t doneAt_ = 0;
};

// --- Set Wifi Password (V1 setWifiPassword: >=8 chars or 0 for open) ---
class SetWifiPasswordModule : public Module {
 public:
  const char* name() const override { return "Set Wifi Password"; }
  uint32_t    caps() const override { return CAP_NONE; }
  bool enter(Context& ctx) override {
    in_.reset(); done_ = false; err_ = false;
    in_.draw(ctx.display, "Enter Password:", "Should be greater than 8 or egal 0");
    return true;
  }
  Tick loop(Context& ctx) override {
    using namespace portal_detail;
    if (done_) { if (millis() - doneAt_ >= 1500) return Tick::DONE; return Tick::CONTINUE; }  // V1: fixed 1500ms auto-return
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::SELECT) {
      size_t n = in_.value().length();
      if (n >= 8 || n == 0) {
        // V1 setWifiPassword sets the captive-portal AP password (captivePortalPassword,
        // fed to every softAP() call), NOT the STA uplink pass. In V2 that is the
        // portal_pass config key the portal reads, so write KEY_PORTAL_PASS.
        storage().cfgSetStr(portal_cfg::KEY_PORTAL_PASS, in_.value());
        wifiSettingsResult(ctx.display, "Set Wifi Password :" + in_.value());
        in_.endEdit();   // field done: restore nav for the menu we return to
        done_ = true; doneAt_ = millis();
      } else {
        // V1 setWifiPassword error screen: all default white (no setTextColor),
        // wording "characters" (not "chars"), 3 leading spaces on the open-network line.
        Display& d = ctx.display; d.clear(color::Black);
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 10), "Password Error:");
        d.setText(color::White, color::Black, lay::body(d));
        d.text(lay::px(d, 5), lay::px(d, 30), d.width() < 240 ? "Min 8 characters" : "Must be at least 8 characters"); d.text(lay::px(d, 5), lay::px(d, 50), d.width() < 240 ? "Or 0 = Open Net" : "   Or 0 for Open Network");
        d.flush(); err_ = true; errAt_ = millis();
      }
      return Tick::CONTINUE;
    }
    if (err_ && millis() - errAt_ > 2000) { err_ = false; in_.draw(ctx.display, "Enter Password:", "Should be greater than 8 or egal 0"); }  // V1: delay(2000)
    if (!err_ && ctx.key) { in_.feed(ctx.key); in_.draw(ctx.display, "Enter Password:", "Should be greater than 8 or egal 0"); }
    return Tick::CONTINUE;
  }
 private:
  portal_detail::TextInput in_;
  bool done_ = false, err_ = false; uint32_t errAt_ = 0, doneAt_ = 0;
};

// --- Set Mac Address (V1 setMacAddress: XX:XX:XX:XX:XX:XX, applied to AP iface) ---
class SetMacAddressModule : public Module {
 public:
  const char* name() const override { return "Set Mac Address"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    in_.reset(); done_ = false; err_ = false;
    in_.draw(ctx.display, "Enter MAC Address:", "Format: XX:XX:XX:XX:XX:XX");
    return true;
  }
  Tick loop(Context& ctx) override {
    using namespace portal_detail;
    if (done_) { if (millis() - doneAt_ >= 1500) return Tick::DONE; return Tick::CONTINUE; }  // V1: fixed 1500ms auto-return
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::SELECT) {
      if (valid(in_.value()) && apply(in_.value())) {
        storage().cfgSetStr(portal_cfg::KEY_MAC, in_.value());
        wifiSettingsResult(ctx.display, "Set MAC Address :" + in_.value());
        in_.endEdit();   // field done: restore nav for the menu we return to
        done_ = true; doneAt_ = millis();
      } else {
        // V1 setMacAddress error screen: header in default white (no setTextColor).
        // S4: drop text-entry mode so the on-screen keyboard overlay (keyboard-less boards) does not
        // repaint over the error lines and hide the "XX:XX..." format example (user: format missing,
        // eaten by the keyboard). Text mode is restored below when the error auto-dismisses, keeping
        // the already-typed value.
        in_.endEdit();
        Display& d = ctx.display; d.clear(color::Black);
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 10), "MAC Address Error:");
        d.text(lay::px(d, 5), lay::px(d, 30), d.width() < 240 ? "Invalid. Use:" : "Invalid format. Use:"); d.text(lay::px(d, 5), lay::px(d, 50), "XX:XX:XX:XX:XX:XX");
        d.flush(); err_ = true; errAt_ = millis();
      }
      return Tick::CONTINUE;
    }
    if (err_ && millis() - errAt_ > 2000) { err_ = false; if (board().input) board().input->setTextMode(true); in_.draw(ctx.display, "Enter MAC Address:", "Format: XX:XX:XX:XX:XX:XX"); }  // V1: delay(2000); S4: re-arm keyboard (buffer kept)
    if (!err_ && ctx.key) { in_.feed(ctx.key); in_.draw(ctx.display, "Enter MAC Address:", "Format: XX:XX:XX:XX:XX:XX"); }
    return Tick::CONTINUE;
  }
  void exit(Context& ctx) override { (void)ctx; radio().release(); }
 private:
  // V1 isValidMacAddress: length 17, ':' every 3rd char, hex elsewhere.
  static bool valid(const String& m) {
    if (m.length() != 17) return false;
    for (int i = 0; i < 17; i++) {
      if (i % 3 == 2) { if (m[i] != ':') return false; }
      else if (!isxdigit((int)m[i])) return false;
    }
    return true;
  }
  // Parse each octet, force the unicast low bit (a typed multicast MAC is silently
  // accepted and still succeeds), then spoof the MAC on BOTH interfaces: V1 only set
  // the AP MAC, but the station-mode tools (scan / deauth / handshake / wardriving) use
  // the STA MAC, so a user who changed the MAC saw no effect there (user: "le faire sur
  // les deux"). APSTA mode is entered first so both netifs exist before set_mac targets
  // them; the spoofed MAC then applies whether a later module runs STA or softAP.
  static bool apply(const String& m) {
    uint8_t mac[6];
    for (int i = 0; i < 6; i++)
      mac[i] = (uint8_t) strtol(m.substring(3 * i, 3 * i + 2).c_str(), nullptr, 16);
    mac[0] &= 0xFE;                      // clear the multicast low bit (ESP32 requires a unicast MAC)
    WiFi.mode(WIFI_MODE_APSTA);          // both interfaces present so each can be addressed
    esp_wifi_disconnect();
    delay(100);
    esp_err_t rs = esp_wifi_set_mac(WIFI_IF_STA, mac);   // station iface: scan / deauth / handshake / wardriving
    esp_err_t ra = esp_wifi_set_mac(WIFI_IF_AP,  mac);   // softAP iface: Evil Twin / captive portals
    Serial.printf("[MAC] STA=%s AP=%s\n", esp_err_to_name(rs), esp_err_to_name(ra));
    esp_wifi_start();                   // restart the stack after setting
    return rs == ESP_OK && ra == ESP_OK;
  }
  portal_detail::TextInput in_;
  bool done_ = false, err_ = false; uint32_t errAt_ = 0, doneAt_ = 0;
};

}  // namespace evil
