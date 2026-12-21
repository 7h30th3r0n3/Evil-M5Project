#pragma once
// Switch DNS - faithful port of V1 switchDNS(): toggles the captive DNS server
// between answering with the AP IP and the STA IP (wildcard "*" -> our IP), so a
// running captive-DNS redirect can be flipped between interfaces. One-shot toggle
// + confirmation line, exactly like V1.
//
// V1 toggled the GLOBAL dnsServer that createCaptivePortal() also used, so the
// flip took effect on the live portal. V2 shares that one object as
// portal_run_detail::g_dns (started by the Captive Portal and by Network
// Hijacking). This module now flips that SAME object instead of a private,
// inoperative DNSServer.
//
// Resident-model caveat: only one module runs in the foreground, so a portal and
// this module cannot be pumped at once. The flip is therefore live-effective when
// the DNS is pumped in the same module (see Network Hijacking Step 4). Launched on
// its own from the menu, it still re-targets the shared g_dns and persists the
// AP/STA toggle state (g_useAP), which the next portal module to run honors.
// Device-agnostic.
#include <Arduino.h>
#include <WiFi.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../portal/captive_portal.h"   // portal_run_detail::g_dns + switchDns()

namespace evil {

class SwitchDnsModule : public Module {
 public:
  const char* name() const override { return "Switch DNS"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 8; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    IPAddress newIP = portal_run_detail::switchDns();   // V1 switchDNS: flip shared live DNS
    Serial.print(F("DNS restarted with IP: "));         // V1 switchDNS serial trace
    Serial.println(newIP);
    // V1 waitAndReturnToMenu("DNS reset, new IP: <ip>", ino:7988-8038): one message
    // string, word-wrapped, centered horizontally per line AND vertically on a cleared
    // screen, size 1.5, menuTextUnFocusedColor. No title, no AP/STA interface word.
    String message = String("DNS reset, new IP: ") + newIP.toString();
    Display& d = ctx.display;
    const int screenWidth  = d.width();      // V1 used fixed 240
    const int screenHeight = d.height();     // V1 used fixed 135
    const int charWidth    = lay::px(d, 10); // V1 approx glyph width at size 1.5
    const int lineHeight   = lay::px(d, 12); // V1 per-line advance
    const int maxCharsPerLine = screenWidth / charWidth;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    // V1 word-wrap (ino:7998-8024): break at the last space once a line hits width.
    std::vector<String> lines;
    String currentLine = "";
    for (unsigned i = 0; i < message.length(); i++) {
      char currentChar = message.charAt(i);
      if (currentChar == ' ' && (int)currentLine.length() >= maxCharsPerLine) {
        lines.push_back(currentLine); currentLine = "";
      }
      currentLine += currentChar;
      if ((int)currentLine.length() >= maxCharsPerLine) {
        int lastSpace = currentLine.lastIndexOf(' ');
        if (lastSpace != -1) {
          lines.push_back(currentLine.substring(0, lastSpace));
          currentLine = currentLine.substring(lastSpace + 1);
        } else {
          lines.push_back(currentLine); currentLine = "";
        }
      }
    }
    if (currentLine.length() > 0) lines.push_back(currentLine);
    // V1 centering: startY from total text height, startX per line from its width.
    int totalTextHeight = (int)lines.size() * lineHeight;
    int startY = (screenHeight - totalTextHeight) / 2;
    for (unsigned i = 0; i < lines.size(); i++) {
      int lineWidth = (int)lines[i].length() * charWidth;
      int startX = (screenWidth - lineWidth) / 2;
      d.text(startX, startY + (int)i * lineHeight, lines[i].c_str());
    }
    d.flush();
    startT_ = millis();
    return true;
  }
  // V1 waitAndReturnToMenu (ino:8040-8044): hold a fixed 1500ms while pumping the
  // DNS/web every ~50ms (handleDnsRequestSerial), NO key handling, then auto-return
  // to the menu. No per-key exit, no blocking-until-press.
  Tick loop(Context& ctx) override {
    (void)ctx;
    portal_run_detail::pumpPortal();          // V1 handleDnsRequestSerial(): DNS + web
    return (millis() - startT_ >= 1500) ? Tick::DONE : Tick::CONTINUE;
  }
  void exit(Context& ctx) override {
    (void)ctx;
    // Intentional multi-device divergence from V1 (which left dnsServer running): in
    // the resident model nothing pumps g_dns after exit, and leaving it bound on UDP 53
    // makes a later Evil Twin / Karma g_dns.start(53,..) be refused by lwIP. The AP/STA
    // toggle (g_useAP) persists regardless, so the next portal honors the flip.
    portal_run_detail::g_dns.stop();
    radio().release();
  }

 private:
  uint32_t startT_ = 0;
};

}  // namespace evil
