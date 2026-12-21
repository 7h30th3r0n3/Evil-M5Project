#pragma once
// UPnP - faithful port of V1 listUPnPMappings()/upnpTargetNATWorkflow()/
// upnpDiscoverControlURL()/upnpAddPortMapping(). Discovers the IGD via SSDP
// M-SEARCH, reads its device XML for the WANIPConnection control URL, then
// either enumerates existing port mappings (GetGenericPortMappingEntry loop) or
// adds a NAT mapping (AddPortMapping SOAP). Needs a connected STA (joins from
// wifi_ssid/wifi_pass if not already up). Device-agnostic.
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <vector>
#include "../net/arpsweep.h"
#include "../../core/board.h"
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive layout helpers (lay::)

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
namespace upnp {

// Discover the IGD WANIPConnection control URL + service type (V1 verbatim shape).
inline bool discover(String& path, IPAddress& routerIP, uint16_t& routerPort, String& serviceType) {
  WiFiUDP udp; udp.begin(1900);
  const char req[] =
    "M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\n"
    "MX:1\r\nST:urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
  udp.beginPacket(IPAddress(239, 255, 255, 250), 1900);
  udp.write((const uint8_t*)req, strlen(req));
  udp.endPacket();
  String locationURL = "";
  uint32_t t0 = millis();
  while (millis() - t0 < 3000) {
    int len = udp.parsePacket();
    if (len > 0) {
      String resp = udp.readString();
      int locPos = resp.indexOf("LOCATION:"); if (locPos < 0) locPos = resp.indexOf("Location:");
      if (locPos < 0) continue;
      int start = resp.indexOf("http://", locPos);
      int end = resp.indexOf("\r\n", start);
      locationURL = resp.substring(start, end); locationURL.trim();
      int ipStart = 7, ipEnd = locationURL.indexOf(':', ipStart);
      int portStart = ipEnd + 1, portEnd = locationURL.indexOf('/', portStart);
      routerIP.fromString(locationURL.substring(ipStart, ipEnd));
      routerPort = locationURL.substring(portStart, portEnd).toInt();
      break;
    }
  }
  udp.stop();
  if (locationURL == "") return false;
  String xmlPath = locationURL.substring(locationURL.indexOf('/', 7));
  WiFiClient client;
  if (!client.connect(routerIP, routerPort)) return false;
  client.print("GET " + xmlPath + " HTTP/1.1\r\nHost: " + routerIP.toString() + "\r\nConnection: close\r\n\r\n");
  String xml = ""; uint32_t s = millis();
  // Cap the IGD description body (a hostile/huge response must not grow the String to OOM; the
  // service/control-URL tags we need are near the top). wanIP()/stream() already cap at 2048.
  while (millis() - s < 3000 && xml.length() < 8192) { while (client.available() && xml.length() < 8192) xml += (char)client.read(); }
  client.stop();
  int wanPos = xml.indexOf("<serviceType>urn:schemas-upnp-org:service:WANIPConnection");
  if (wanPos < 0) wanPos = xml.indexOf("<serviceType>urn:schemas-upnp-org:service:WANPPPConnection");
  if (wanPos < 0) return false;
  int stStart = xml.indexOf('>', wanPos) + 1, stEnd = xml.indexOf("</serviceType>", stStart);
  serviceType = xml.substring(stStart, stEnd); serviceType.trim();
  int cuPos = xml.indexOf("<controlURL>", wanPos);
  if (cuPos < 0) return false;
  int cuStart = cuPos + 12, cuEnd = xml.indexOf("</controlURL>", cuStart);
  path = xml.substring(cuStart, cuEnd); path.trim();
  if (!path.startsWith("/")) path = "/" + path;
  return true;
}

inline bool ensureSta() {
  if (WiFi.localIP().toString() != "0.0.0.0") return true;
  String s = storage().cfgStr("wifi_ssid"), p = storage().cfgStr("wifi_pass");
  if (!s.length()) return false;
  wifiJoin(s.c_str(), p.c_str());
  int t = 12; while (WiFi.status() != WL_CONNECTED && t-- > 0) delay(1000);
  return WiFi.status() == WL_CONNECTED;
}

// V1 isPortOpen(): quick TCP connect probe.
inline bool portOpen(IPAddress ip, uint16_t port, uint32_t tout = 400) {
  WiFiClient c; bool ok = c.connect(ip, port, tout); if (ok) c.stop(); return ok;
}

// V1 scanNetbiosName(): NBSTAT node-status query on UDP 137, returns the name or
// "unknown" on timeout.
inline String netbios(IPAddress ip) {
  WiFiUDP udp;
  uint8_t packet[50] = {
    0xA3,0x05,0x00,0x00,0x00,0x01,0x00,0x00, 0x00,0x00,0x00,0x00,0x20,
    'C','K','A','A','A','A','A','A','A','A','A','A','A','A','A','A',
    'A','A','A','A','A','A','A','A','A','A','A','A','A','A','A','A',
    0x00,0x00,0x21,0x00,0x01 };
  udp.begin(137);
  udp.beginPacket(ip, 137); udp.write(packet, sizeof(packet)); udp.endPacket();
  uint32_t t0 = millis();
  while (millis() - t0 < 300) {
    int len = udp.parsePacket();
    if (len > 0) {
      uint8_t buf[180] = {0}; int got = udp.read(buf, sizeof(buf));   // zero-init + honor length
      String nb = ""; for (int i = 57; i < 72 && i < got; i++) if (buf[i] >= 32 && buf[i] <= 126) nb += (char)buf[i];
      nb.trim(); udp.stop(); return nb.length() ? nb : String("unknown");
    }
    delay(10);
  }
  udp.stop(); return "unknown";
}

// V1 upnpAddPortMapping() SOAP, using an already-discovered IGD (control path,
// router IP/port, WANIPConnection service type). TCP mapping, permanent lease.
inline bool addPortMapping(IPAddress rip, uint16_t rport, const String& path, const String& stype,
                           IPAddress target, uint16_t intPort, uint16_t extPort) {
  WiFiClient c;
  if (!c.connect(rip, rport)) return false;
  String xml =
    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
    "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
    "<u:AddPortMapping xmlns:u=\"" + stype + "\"><NewRemoteHost></NewRemoteHost>"
    "<NewExternalPort>" + String(extPort) + "</NewExternalPort><NewProtocol>TCP</NewProtocol>"
    "<NewInternalPort>" + String(intPort) + "</NewInternalPort><NewInternalClient>" + target.toString() +
    "</NewInternalClient><NewEnabled>1</NewEnabled>"
    "<NewPortMappingDescription>Evil-Cardputer</NewPortMappingDescription>"
    "<NewLeaseDuration>0</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>";
  c.print("POST " + path + " HTTP/1.1\r\nHost: " + rip.toString() +
          "\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"" + stype +
          "#AddPortMapping\"\r\nContent-Length: " + String(xml.length()) +
          "\r\nConnection: close\r\n\r\n" + xml);
  uint32_t t0 = millis(); bool ok = false, got = false;
  while (millis() - t0 < 3000 && !got) {
    if (c.available()) { String st = c.readStringUntil('\n'); got = true; ok = st.indexOf("200") >= 0; }
  }
  c.stop();
  return ok;
}

// V1 getExternalWANIP(): GetExternalIPAddress SOAP against the discovered IGD.
inline String wanIP(IPAddress rip, uint16_t rport, const String& path, const String& stype) {
  WiFiClient c;
  if (!c.connect(rip, rport)) return "N/A";
  String soap =
    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
    "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
    "<u:GetExternalIPAddress xmlns:u=\"" + stype + "\" /></s:Body></s:Envelope>";
  c.print("POST " + path + " HTTP/1.1\r\nHost: " + rip.toString() +
          "\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"" + stype +
          "#GetExternalIPAddress\"\r\nContent-Length: " + String(soap.length()) +
          "\r\nConnection: close\r\n\r\n" + soap);
  String resp = ""; uint32_t t0 = millis();
  while (millis() - t0 < 2000 && resp.length() < 2048) { while (c.available()) resp += (char)c.read(); }
  c.stop();
  int a = resp.indexOf("<NewExternalIPAddress>"); if (a < 0) return "N/A";
  a += 22; int b = resp.indexOf("</NewExternalIPAddress>", a); if (b < 0) return "N/A";
  String ip = resp.substring(a, b); ip.trim(); return ip.length() ? ip : "N/A";
}

}  // namespace upnp

// ---- List UPnP port mappings (V1 listUPnPMappings): live streaming console ----
// Faithful to V1: one GetGenericPortMappingEntry request per index, each row is
// printed the instant it arrives (no pre-enumeration), the loop is unbounded and
// ends on SOAP errorCode 713 (NoSuchEntryInArray); any other non-zero errorCode
// aborts with "UPnP error: N". BACK stops the live fetch early ("Stopped"); after
// "- End -" any key returns to the menu. Running white-on-black console at size
// 1.5, rows at (5,cursorY) stepping 13px, screen clears & restarts at cursorY>120.
class UpnpListModule : public Module {
 public:
  const char* name() const override { return "List UPnP Mapping"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    if (!upnp::ensureSta()) { done(ctx, "Not connected..."); return true; }
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), 0, "Listing UPnP");
    d.text(lay::px(d, 5), lay::px(d, 13), uifit::clampX(d, "---------------------", lay::px(d, 5)).c_str()); d.flush();
    IPAddress rip; uint16_t rport = 80; String path, stype;
    if (!upnp::discover(path, rip, rport, stype)) { done(ctx, "UPnP IGD not found"); return true; }
    stream(ctx, path, rip, rport, stype);
    return true;
  }

  // Every path ends on a terminal screen; any key then returns to the menu.
  Tick loop(Context& ctx) override {
    if (ctx.nav != Nav::NONE) return Tick::DONE;
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; radio().release(); }

 private:
  // V1 live loop: print each row as it arrives, 713 ends the table, any other
  // SOAP error aborts, BACK stops early. Unbounded (no vector, no index cap).
  void stream(Context& ctx, const String& path, IPAddress rip, uint16_t rport, const String& stype) {
    Display& d = ctx.display;
    int cursorY = lay::px(d, 26);  // below the two header lines
    int rowCount = 0;  // V1 'index' count, drives the final banner text
    for (int index = 0; ; index++) {
      WiFiClient c;
      if (!c.connect(rip, rport)) break;
      String soap =
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
        "<u:GetGenericPortMappingEntry xmlns:u=\"" + stype + "\"><NewPortMappingIndex>" +
        String(index) + "</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>";
      c.print("POST " + path + " HTTP/1.1\r\nHost: " + rip.toString() +
              "\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"" + stype +
              "#GetGenericPortMappingEntry\"\r\nContent-Length: " + String(soap.length()) +
              "\r\nConnection: close\r\n\r\n" + soap);
      String xml = ""; uint32_t t0 = millis();
      while (millis() - t0 < 1500 && xml.length() < 2048) { while (c.available()) xml += (char)c.read(); }
      c.stop();
      int errorCode = soapErr(xml);
      if (errorCode == 713) break;  // NoSuchEntryInArray: end of table
      if (errorCode != 0) { done(ctx, (String("UPnP error: ") + errorCode).c_str()); return; }
      String ext = tag(xml, "NewExternalPort"), intp = tag(xml, "NewInternalPort"), intc = tag(xml, "NewInternalClient");
      String line = (ext.length() && intp.length() && intc.length())
                      ? (ext + " > " + intc + ":" + intp) : String("[Invalid]");
      d.setText(color::White, color::Black, lay::title(d));
      d.text(lay::px(d, 5), cursorY, uifit::clampX(d, line, lay::px(d, 5)).c_str()); d.flush();
      cursorY += lay::px(d, 13); rowCount++;
      if (cursorY > d.height() - lay::px(d, 15)) { d.clear(color::Black); cursorY = 0; }
      if (board().input) { board().input->update(); if (board().input->next() == Nav::BACK) { done(ctx, "Stopped"); return; } }
    }
    cursorY += lay::px(d, 13);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), cursorY, "- End -");
    // V1: index==0 -> "No mappings found", else "End of list".
    cursorY += lay::px(d, 13);
    d.text(lay::px(d, 5), cursorY, rowCount == 0 ? "No mappings found" : "End of list");
    d.flush();
  }

  // V1 extractSoapErrorCode().
  static int soapErr(const String& r) {
    int a = r.indexOf("<errorCode>"), b = r.indexOf("</errorCode>");
    if (a < 0 || b < 0) return 0;
    return r.substring(a + 11, b).toInt();
  }
  // V1 extractXmlTag() (trims).
  static String tag(const String& xml, const char* t) {
    String o = String("<") + t + ">", c = String("</") + t + ">";
    int a = xml.indexOf(o); if (a < 0) return "";
    int b = xml.indexOf(c, a); if (b < 0) return "";
    String s = xml.substring(a + o.length(), b); s.trim(); return s;
  }
  void done(Context& ctx, const char* m) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 5), d.height() / 2, m);
    d.flush();
  }
};

// ---- UPnP NAT (add a port mapping) ----
// ---- UPnP NAT (ARP discovery -> target/port select -> AddPortMapping) ----
// Faithful port of V1 upnpTargetNATWorkflow() + upnpAllHostsAllPorts(): ARP-sweep
// the /24 for live hosts, resolve each one's NetBIOS name, then let the user pick
// a target (hosts, self "Evil", or "ALL HOSTS + ALL PORTS"). For a normal target,
// port-scan the V1 candidate set and map the chosen open port; for ALL, auto-map
// every open port on every host. The external WAN IP (GetExternalIPAddress) is
// shown on success. Self-proxy mode (startProxy/pumpProxy, the V1 startProxyTo80)
// IS ported: selecting "UPnP self-proxy" maps internal port 80 and runs the relay.
class UpnpNatModule : public Module {
 public:
  const char* name() const override { return "UPnP NAT"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 20; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    hosts_.clear(); labels_.clear(); openPorts_.clear();
    sel_ = 0; selP_ = 0; extStr_ = ""; intPort_ = 0;
    igdOk_ = false;
    if (!upnp::ensureSta()) { done(ctx, "Not connected..."); return true; }
    discoverHosts(ctx);
    if (hosts_.empty()) { done(ctx, "No hosts found"); return true; }
    // discover the IGD once (also lets us show the WAN IP later).
    igdOk_ = upnp::discover(path_, rip_, rport_, stype_);
    st_ = TARGET; draw(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    // Port entry (EXT_IN) is a text field: del must erase (comes as '\b' in text mode),
    // not act as Nav::BACK (the del/backspace key is now the global back-to-menu key).
    if (board().input) board().input->setTextMode(st_ == EXT_IN || st_ == PROXY_IN);
    switch (st_) {
      case DONE_MSG: if (ctx.nav != Nav::NONE) return Tick::DONE; return Tick::CONTINUE;
      case SELF_CHOICE: {
        if (ctx.nav == Nav::BACK) { st_ = TARGET; draw(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::UP || ctx.nav == Nav::DOWN) { selfSel_ ^= 1; drawSelfChoice(ctx); }
        if (ctx.nav == Nav::SELECT) {
          if (selfSel_ == 0) { intPort_ = 80; st_ = EXT_IN; extStr_ = ""; drawExt(ctx); }   // direct
          else { proxyStr_ = ""; st_ = PROXY_IN; drawProxyIn(ctx); }                          // proxy
        }
        return Tick::CONTINUE;
      }
      case PROXY_IN: {
        if (ctx.nav == Nav::BACK) { st_ = SELF_CHOICE; drawSelfChoice(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::SELECT) {
          proxyPort_ = (uint16_t)proxyStr_.toInt();
          if (proxyPort_ == 0 || proxyPort_ == 80) { banner(ctx, "Pick a local port != 80", color::Red); return Tick::CONTINUE; }
          if (!startProxy()) { msgReturn(ctx, "Proxy listen failed"); return Tick::DONE; }
          // relay localPort -> self:80; the NAT mapping (next) points the WAN at localPort.
          intPort_ = proxyPort_; proxyMode_ = true; st_ = EXT_IN; extStr_ = ""; drawExt(ctx);
        }
        if (ctx.key == '\b') { if (proxyStr_.length()) proxyStr_.remove(proxyStr_.length() - 1); drawProxyIn(ctx); }
        else if (ctx.key >= '0' && ctx.key <= '9' && proxyStr_.length() < 5) { proxyStr_ += ctx.key; drawProxyIn(ctx); }
        return Tick::CONTINUE;
      }
      case PROXY_RUN: {
        if (ctx.nav == Nav::BACK) return Tick::DONE;   // exit() stops the server
        pumpProxy();
        return Tick::CONTINUE;
      }
      case TARGET: {
        int n = (int)labels_.size();
        if (ctx.nav == Nav::BACK) return Tick::DONE;
        if (ctx.nav == Nav::UP && n)   { sel_ = (sel_ - 1 + n) % n; draw(ctx); }
        if (ctx.nav == Nav::DOWN && n) { sel_ = (sel_ + 1) % n; draw(ctx); }
        if (ctx.nav == Nav::SELECT && n) { if (onTarget(ctx)) return Tick::DONE; }
        return Tick::CONTINUE;
      }
      case PORT: {
        int n = (int)openPorts_.size();
        if (ctx.nav == Nav::BACK) { st_ = TARGET; draw(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::UP && n)   { selP_ = (selP_ - 1 + n) % n; drawPorts(ctx); }
        if (ctx.nav == Nav::DOWN && n) { selP_ = (selP_ + 1) % n; drawPorts(ctx); }
        if (ctx.nav == Nav::SELECT && n) { intPort_ = openPorts_[selP_]; st_ = EXT_IN; extStr_ = ""; drawExt(ctx); }
        return Tick::CONTINUE;
      }
      case EXT_IN: {
        if (ctx.nav == Nav::BACK) { st_ = TARGET; draw(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::SELECT) { runAdd(ctx);
          if (proxyMode_ && proxyServer_) { st_ = PROXY_RUN; drawProxyRun(ctx); return Tick::CONTINUE; }  // keep relaying
          return Tick::DONE; }  // V1 direct: auto-returns to menu
        if (ctx.key == '\b') { if (extStr_.length()) extStr_.remove(extStr_.length() - 1); drawExt(ctx); }
        else if (ctx.key >= '0' && ctx.key <= '9' && extStr_.length() < 5) { extStr_ += ctx.key; drawExt(ctx); }
        return Tick::CONTINUE;
      }
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    if (proxyServer_) { proxyServer_->stop(); delete proxyServer_; proxyServer_ = nullptr; }   // stop self-proxy
    radio().release();
  }

 private:
  enum St { TARGET, PORT, EXT_IN, DONE_MSG, SELF_CHOICE, PROXY_IN, PROXY_RUN };

  // ARP sweep of the local /24 (V1 send_arp + read_arp_table + arpRequest),
  // then NetBIOS names; self appended as "- Evil", plus the ALL option.
  void discoverHosts(Context& ctx) {
    Display& d = ctx.display;
    IPAddress net = WiFi.localIP(); net[3] = 0;
    // V1 screen A: "Starting ARP scan..." (menuTextUnFocusedColor, size 1.5) + 600ms.
    d.clear(color::Black); d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 5), "Starting ARP scan..."); d.flush();
    delay(600);
    esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
    if (nif) {
      for (int i = 1; i <= 254; ++i) { arpsweep::request(nif, net[0], net[1], net[2], i); vTaskDelay(pdMS_TO_TICKS(8)); }
    }
    // V1 screen B: "Scanning ARP..." (size 1.0), each found IP listed live.
    d.clear(color::Black); d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
    d.text(lay::px(d, 5), lay::px(d, 5), "Scanning ARP..."); d.flush();
    int line = 1;
    if (nif) {
      for (int i = 1; i <= 254; ++i) {
        if (!arpsweep::resolved(nif, net[0], net[1], net[2], i)) continue;
        IPAddress ip(net[0], net[1], net[2], i); hosts_.push_back(ip);
        d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
        d.text(lay::px(d, 5), line * lay::px(d, 10), ip.toString().c_str()); d.flush();
        line++; if (line * lay::px(d, 10) >= d.height() - lay::px(d, 15)) { d.clear(color::Black); line = 1; }
      }
    }
    // V1 checks hosts.empty() BEFORE pushing self, so "No hosts found" stays
    // reachable: leave hosts_ empty here and let enter() report it.
    if (hosts_.empty()) return;
    IPAddress self = WiFi.localIP();
    // resolve NetBIOS names silently (V1 scanNetbiosName per host; self -> "Evil").
    for (size_t k = 0; k < hosts_.size(); ++k) {
      String nb = (hosts_[k] == self) ? "Evil" : upnp::netbios(hosts_[k]);
      labels_.push_back(hosts_[k].toString() + " - " + nb);
    }
    // V1 pushes self explicitly after the empty check.
    bool haveSelf = false; for (auto& h : hosts_) if (h == self) haveSelf = true;
    if (!haveSelf && self.toString() != "0.0.0.0") { hosts_.push_back(self); labels_.push_back(self.toString() + " - Evil"); }
    labels_.push_back("ALL HOSTS + ALL PORTS");
  }

  // Returns true when it reaches a terminal that exits the module to the menu.
  bool onTarget(Context& ctx) {
    // labels_ = one per host, then the trailing "ALL HOSTS + ALL PORTS" entry.
    if (sel_ >= (int)hosts_.size()) { runAllAuto(ctx); return false; }
    target_ = hosts_[sel_];
    bool isSelf = (target_ == WiFi.localIP());
    if (isSelf) {
      // V1 "Evil-cardputer mode": choose direct port 80 or a proxied local port.
      selfSel_ = 0; st_ = SELF_CHOICE; drawSelfChoice(ctx); return false;
    }
    // port scan the V1 candidate set on the target.
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 5), "Port scan..."); d.flush();
    static const uint16_t ports[] = {
      80,81,82,88,443,4443,8000,8008,8080,8081,8443,8888,
      9000,10000,22,2222,23,3389,3390,5900,
      1723,500,4500,3478,3479,3659,5060,5061,
      32400,5000,5001,5005,5006,554,8200,
      25565,27015,27016,27036,3074,
      51413,6881,6882,6883,6889,
      49152,49153,49154,49155,49156,49157,49158,49159 };
    openPorts_.clear();
    const int np = sizeof(ports)/sizeof(ports[0]);
    for (int i = 0; i < np; ++i) {
      d.fillRect(0, lay::px(d, 28), d.width(), lay::px(d, 20), color::Black);
      d.setText(color::Cyan, color::Black, lay::title(d));
      d.text(lay::px(d, 5), lay::px(d, 28), ("scan " + String(i+1) + "/" + String(np) + "  open:" + String((int)openPorts_.size())).c_str()); d.flush();
      if (upnp::portOpen(target_, ports[i], 500)) openPorts_.push_back(ports[i]);
    }
    // V1 waitAndReturnToMenu("No open ports"): exit the workflow back to the menu.
    if (openPorts_.empty()) { msgReturn(ctx, "No open ports"); return true; }
    st_ = PORT; selP_ = 0; drawPorts(ctx); return false;
  }

  // V1 upnpAllHostsAllPorts(): map every open port on every host automatically.
  void runAllAuto(Context& ctx) {
    Display& d = ctx.display;
    if (!igdOk_) { done(ctx, "IGD not found"); return; }
    static const uint16_t ports[] = {
      80,81,82,88,443,4443,8000,8008,8080,8081,8443,8888,
      22,23,2222,3389,5900,1723,5000,5001,554,
      25565,27015,3074,
      51413,6881,6889,
      49152,49153,49154,49155 };
    const int np = sizeof(ports)/sizeof(ports[0]);
    uint16_t extBase = 50001; uint32_t mapCount = 0; int y = lay::px(d, 30);
    d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), 0, "FULL AUTO NAT MODE"); d.text(lay::px(d, 5), lay::px(d, 14), "------------------"); d.flush();
    for (auto& target : hosts_) {
      for (int i = 0; i < np; ++i) {
        if (!upnp::portOpen(target, ports[i], 300)) continue;
        uint16_t ext = extBase + mapCount;
        bool ok = upnp::addPortMapping(rip_, rport_, path_, stype_, target, ports[i], ext);
        String line = (ok ? "[OK] " : "[FAIL] ") + target.toString() + ":" + String(ports[i]);
        if (ok) { line += " -> " + String(ext); mapCount++; }
        d.setText(ok ? color::Green : color::Red, color::Black, lay::body(d));
        d.text(lay::px(d, 5), y, uifit::clampX(d, line, lay::px(d, 5)).c_str()); d.flush(); y += lay::px(d, 11);
        if (y > d.height() - lay::px(d, 12)) { d.clear(color::Black); y = 0; }
        if (board().input) { board().input->update(); if (board().input->next() == Nav::BACK) { done(ctx, "Stopped by user"); return; } }
      }
    }
    String wan = upnp::wanIP(rip_, rport_, path_, stype_);
    d.clear(color::Black); d.setText(color::Green, color::Black, lay::title(d));
    d.text(lay::px(d, 5), 0, "DONE."); d.text(lay::px(d, 5), lay::px(d, 22), "WAN IP:"); d.text(lay::px(d, 5), lay::px(d, 44), wan.c_str());
    d.text(lay::px(d, 5), lay::px(d, 70), ("Mapped: " + String(mapCount)).c_str());
    d.setText(color::Gray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "press any key");
    d.flush(); st_ = DONE_MSG;
  }

  void runAdd(Context& ctx) {
    Display& d = ctx.display;
    uint16_t ext = extStr_.toInt();              // V1: uint16_t externalPort = p.toInt();
    if (ext == 0 || ext > 65535) { msgReturn(ctx, "Invalid port"); return; }
    // V1 pre-send screen: "NAT via UPnP..." + Target/Internal/External lines.
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 5), "NAT via UPnP...");
    d.text(lay::px(d, 5), lay::px(d, 22), uifit::clampX(d, "Target: " + target_.toString(), lay::px(d, 5)).c_str());
    d.text(lay::px(d, 5), lay::px(d, 40), ("Internal: " + String(intPort_)).c_str());
    d.text(lay::px(d, 5), lay::px(d, 58), ("External: " + String(ext)).c_str());
    d.flush();
    if (!igdOk_ && !upnp::discover(path_, rip_, rport_, stype_)) { msgReturn(ctx, "NAT failed"); return; }
    igdOk_ = true;
    bool ok = upnp::addPortMapping(rip_, rport_, path_, stype_, target_, intPort_, ext);
    if (!ok) { msgReturn(ctx, "NAT failed"); return; }
    String wan = upnp::wanIP(rip_, rport_, path_, stype_);
    // V1: "Exposed on:" screen held 5s, then waitAndReturnToMenu(wan:port) -> menu.
    d.clear(color::Black); d.setText(color::Green, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 10), "Exposed on:");
    d.text(lay::px(d, 5), lay::px(d, 36), (wan + ":" + String(ext)).c_str());
    d.flush(); delay(5000);
    msgReturn(ctx, wan + ":" + String(ext));
  }

  void done(Context& ctx, const char* m) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 5), d.height() / 2, m);
    d.flush(); st_ = DONE_MSG;
  }
  // V1 waitAndReturnToMenu(): centered message (menuTextUnFocusedColor, 1.5),
  // held ~1.5s, then auto-return to the menu (caller returns Tick::DONE).
  void msgReturn(Context& ctx, const String& m) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height() / 2, m.c_str());
    d.flush(); delay(1500);
  }
  void banner(Context& ctx, const char* m, Color c) {
    Display& d = ctx.display; d.fillRect(0, lay::px(d, 48), d.width(), lay::px(d, 20), color::Black);
    d.setText(c, color::Black, lay::title(d)); d.text(lay::px(d, 8), lay::px(d, 50), m); d.flush();
  }

  void listView(Context& ctx, const char* title, const std::vector<String>& rows, int sel) {
    Display& d = ctx.display; d.clear(theme().menuBg);
    d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 2), 0, title);
    const int rowH = lay::px(d, 16), top = lay::px(d, 16); int lines = (d.height() - top) / rowH;
    int start = sel - lines / 2; if (start < 0) start = 0;
    int maxS = (int)rows.size() - lines; if (maxS < 0) maxS = 0; if (start > maxS) start = maxS;
    for (int r = 0; r < lines; r++) {
      int i = start + r; if (i >= (int)rows.size()) break;
      int y = top + r * rowH; bool f = (i == sel);
      if (f) d.fillRect(0, y, d.width(), rowH, theme().menuSelBg);
      d.setText(f ? theme().menuTextFocus : theme().menuTextUnfoc, f ? theme().menuSelBg : theme().menuBg, lay::title(d));
      // 128px: "<ip> - <netbios>" rows overflow the AWOK Mini; clamp to the row
      // width there. >=240px is untouched (text clips at the screen edge as before).
      d.text(lay::px(d, 2), y, uifit::clampX(d, rows[i], lay::px(d, 2)).c_str());
    }
    d.flush();
  }
  void draw(Context& ctx)      { st_ = TARGET; listView(ctx, "Select Target", labels_, sel_); }
  void drawPorts(Context& ctx) {
    std::vector<String> rows; for (auto p : openPorts_) rows.push_back("Port " + String(p));
    listView(ctx, "Select Port", rows, selP_);
  }
  void drawExt(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    // 128px fit: 1.3x field text -> body on the AWOK Mini; unchanged on >=240px.
    const float sz = (d.width() < 240) ? lay::body(d) : 1.3f * lay::scale(d);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 2), 0, "UPnP Add Mapping");
    d.setText(color::White, color::Black, sz);
    d.text(lay::px(d, 5), lay::px(d, 26), uifit::clampX(d, "Target: " + target_.toString(), lay::px(d, 5)).c_str());
    d.text(lay::px(d, 5), lay::px(d, 48), ("Internal: " + String(intPort_)).c_str());
    d.setText(color::Green, color::Black, sz);
    d.text(lay::px(d, 5), lay::px(d, 74), ("External: " + extStr_ + "_").c_str());
    d.setText(color::Gray, color::Black, lay::body(d));
    d.text(lay::px(d, 5), d.height() - lay::px(d, 12), d.width() < 240 ? "ENTER=add  `=back" : "digits  ENTER=add  `=back");
    d.flush();
  }

  // ---- self-proxy (V1 "Use other (proxy)" / startProxyTo80 / upnpProxyTask) ----------
  void drawSelfChoice(Context& ctx) {
    Display& d = ctx.display;
    std::vector<String> rows = {"Use Port 80 (direct)", "Use other (proxy)"};
    listView(ctx, "Evil-cardputer mode", rows, selfSel_);
  }
  void drawProxyIn(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    const float sz = (d.width() < 240) ? lay::body(d) : 1.3f * lay::scale(d);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 2), 0, "UPnP self-proxy");
    d.setText(color::White, color::Black, sz); d.text(lay::px(d, 5), lay::px(d, 30), d.width() < 240 ? "Local port (!=80):" : "Local proxy port (ex 8080):");
    d.setText(color::Green, color::Black, sz); d.text(lay::px(d, 5), lay::px(d, 56), (proxyStr_ + "_").c_str());
    d.setText(color::Gray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "digits  ENTER  `=back");
    d.flush();
  }
  void drawProxyRun(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    const float sz = (d.width() < 240) ? lay::body(d) : 1.3f * lay::scale(d);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 6), "Proxy active");
    d.setText(color::White, color::Black, sz);
    char l[40]; snprintf(l, sizeof l, ":%u -> :80", (unsigned)proxyPort_); d.text(lay::px(d, 5), lay::px(d, 32), l);
    snprintf(l, sizeof l, "relayed: %lu", (unsigned long)proxyHits_); d.text(lay::px(d, 5), lay::px(d, 54), l);
    d.setText(color::Gray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "`=stop & back");
    d.flush();
  }
  bool startProxy() {
    if (proxyServer_) { proxyServer_->stop(); delete proxyServer_; proxyServer_ = nullptr; }
    proxyServer_ = new WiFiServer(proxyPort_);
    if (!proxyServer_) return false;
    proxyServer_->begin(); proxyServer_->setNoDelay(true);
    return true;
  }
  // Cooperative relay localPort -> self:80 (one connection per tick; local hop, so a short
  // blocking pump is fine). V2-idiomatic equivalent of V1's upnpProxyTask (no FreeRTOS task).
  void pumpProxy() {
    if (!proxyServer_) return;
    WiFiClient c = proxyServer_->available();
    if (!c) return;
    WiFiClient up;
    if (!up.connect(WiFi.localIP(), 80, 1500)) { c.stop(); return; }
    up.setNoDelay(true); c.setNoDelay(true); proxyHits_++;
    uint8_t buf[512]; uint32_t last = millis();
    while ((c.connected() || up.connected()) && millis() - last < 3000) {
      int a;
      while ((a = c.available()) > 0) { int n = c.read(buf, a > 512 ? 512 : a); if (n > 0) { up.write(buf, n); last = millis(); } else break; }
      while ((a = up.available()) > 0) { int n = up.read(buf, a > 512 ? 512 : a); if (n > 0) { c.write(buf, n); last = millis(); } else break; }
      if (!c.connected() && !c.available() && !up.available()) break;
      delay(2);
    }
    up.stop(); c.stop();
  }

  St st_ = TARGET;
  int sel_ = 0, selP_ = 0, selfSel_ = 0;
  WiFiServer* proxyServer_ = nullptr; uint16_t proxyPort_ = 0; String proxyStr_; bool proxyMode_ = false; uint32_t proxyHits_ = 0;
  std::vector<IPAddress> hosts_;
  std::vector<String> labels_;
  std::vector<uint16_t> openPorts_;
  IPAddress target_, rip_;
  uint16_t rport_ = 0, intPort_ = 0;
  String path_, stype_, extStr_;
  bool igdOk_ = false;
};

}  // namespace evil
