#pragma once
// Scan Network Full - faithful port of V1 FullNetworkAnalysis() +
// displayHostsAndScanPorts() + fetchWebsites() (ino 18232/18360/18545).
// ARP-sweeps the /24, then on every live host TCP-scans the FULL V1 port set
// (~100 ports, with service names) and writes a timestamped report to
// /evil/NetworkScan/<n>.txt (the V1 scanFolder, same folder Scan Network List
// reads). After the scan it offers the V1 "Scrape websites?" workflow, which
// HTTP-GETs every web port found and saves the HTML under
// /evil/Captured_Website/Scan_<n>/<host>_<port>.html. Needs a live STA link.
// Device-agnostic: Display/Nav/key/Storage/radio only.
#include "../net/arpsweep.h"
#include "../portal/web_scan_flag.h"   // webScanRunning() for the V1 /scan-status web flag
#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/layout.h"

namespace evil {

class NetScanFullModule : public Module {
 public:
  const char* name() const override { return "Scan Network Full"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
#if defined(EVIL_DUALBAND)
    // ESP32-C5 (AWOK Dual C5): the raw-ARP /24 sweep + per-host WiFiClient storm HARD-CRASHES the
    // C5 WiFi stack (the panic prints on the C5 native USB-JTAG, not this UART, so it is not
    // diagnosable over the CP2102 link). Gate it off until it can be debugged on the native USB;
    // show a notice instead of bricking the session. "Scan Network Hosts" (lighter) still works.
    { Display& d = ctx.display; d.clear(color::Black);
      d.setText(color::Yellow, color::Black, lay::body(d));
      d.text(lay::px(d, 4), lay::px(d, 20), "Scan Full: N/A on C5");
      d.setText(color::DarkGray, color::Black, lay::body(d));
      d.text(lay::px(d, 4), lay::px(d, 38), "crashes C5 WiFi");
      d.text(lay::px(d, 4), lay::px(d, 50), "use Scan Hosts");
      d.flush(); }
    st_ = NOCONN; return true;   // NOCONN loop exits on any nav
#endif
    webScanRunning() = true;   // V1 scanInProgress=true (web /scan-status reads "running")
    radio().acquire(Radio::WIFI);
    lines_.clear(); hosts_.clear(); openWeb_.clear(); top_ = 0;
    liveFollow_ = true; liveTop_ = 0; liveAbort_ = false;
    if (WiFi.localIP().toString() == "0.0.0.0") { st_ = NOCONN; draw(ctx); webScanRunning() = false; return true; }
    run(ctx);
    webScanRunning() = false;  // V1: scanInProgress=false at end of FullNetworkAnalysis -> web redirects
    return true;
  }

  Tick loop(Context& ctx) override {
    if (st_ == NOCONN) { if (ctx.nav != Nav::NONE) return Tick::DONE; return Tick::CONTINUE; }
    if (st_ == CONFIRM) {
      if (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::SELECT) { doScrape(ctx); st_ = DONE; top_ = 0; draw(ctx); return Tick::CONTINUE; }  // SELECT=yes (nav floor)
      if (ctx.nav != Nav::NONE || ctx.key == 'n' || ctx.key == 'N') { st_ = DONE; draw(ctx); }   // BACK / any other nav / n = dismiss
      return Tick::CONTINUE;
    }
    // DONE: scroll the report; Enter opens the scrape prompt (V1), Back exits.
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::SELECT && !openWeb_.empty()) { st_ = CONFIRM; draw(ctx); return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP && top_ > 0) { top_--; draw(ctx); }
    if (ctx.nav == Nav::DOWN) {
      int vis = ctx.display.height() / lay::px(ctx.display, 12);
      if (top_ + vis < (int)lines_.size()) { top_++; draw(ctx); }
      else { top_ = 0; draw(ctx); }   // StickS3 (no UP): DOWN past the bottom wraps to top
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; if (rep_) rep_.close(); radio().release(); webScanRunning() = false; }

 private:
  enum St { NOCONN, DONE, CONFIRM };

  struct HostWeb { IPAddress ip; std::vector<int> ports; };

  // Full V1 displayHostsAndScanPorts() service table.
  static const char* svc(int p) {
    switch (p) {
      case 20: return "FTP Data"; case 21: return "FTP"; case 22: return "SSH"; case 23: return "Telnet";
      case 25: return "SMTP"; case 53: return "DNS"; case 67: return "DHCP"; case 68: return "DHCP";
      case 69: return "TFTP"; case 80: return "HTTP"; case 110: return "POP3"; case 123: return "NTP";
      case 135: return "MS-RPC"; case 137: return "NetBIOS"; case 139: return "NetBIOS"; case 143: return "IMAP";
      case 161: return "SNMP"; case 162: return "SNMP Trap"; case 389: return "LDAP"; case 443: return "HTTPS";
      case 445: return "SMB"; case 465: return "SMTPS"; case 514: return "Syslog"; case 554: return "RTSP";
      case 587: return "SMTP-SUB"; case 631: return "IPP"; case 636: return "LDAPS"; case 873: return "rsync";
      case 993: return "IMAPS"; case 995: return "POP3S"; case 1024: return "Reserved"; case 1025: return "NFS/IIS";
      case 1352: return "LotusNotes"; case 1433: return "MSSQL"; case 1521: return "Oracle"; case 1720: return "H.323";
      case 1723: return "PPTP"; case 2049: return "NFS"; case 2181: return "Zookeeper"; case 2222: return "SSH Alt";
      case 2375: return "Docker"; case 2376: return "DockerTLS"; case 3306: return "MySQL"; case 3389: return "RDP";
      case 3690: return "SVN"; case 5000: return "UPnP/WS"; case 5060: return "SIP"; case 5061: return "SIPS (TLS)";
      case 5062: return "SIP Alt"; case 5080: return "SIP Alt"; case 5081: return "SIPS Alt"; case 5160: return "SIP (PJSIP)";
      // V1 portServices has a mistyped duplicate {5060,"PostgreSQL"} where 5432
      // was meant, so std::map keeps 5060="SIP" and 5432 has NO entry -> V1
      // prints port 5432 as "Unknown". Mirror that: no 5432 case (-> default).
      case 6060: return "SIP Alt"; case 6061: return "SIPS Alt"; case 5555: return "ADB";
      case 5900: return "VNC"; case 5985: return "WinRM HTTP"; case 5986: return "WinRM HTTPS"; case 6379: return "Redis";
      case 8080: return "HTTP Proxy"; case 8443: return "HTTPS Alt"; case 9000: return "SonarQube"; case 9100: return "PJL/JetDirect";
      case 9200: return "Elastic"; case 9999: return "Urchin"; case 10000: return "Webmin"; case 11211: return "Memcached";
      case 1194: return "OpenVPN"; case 27017: return "MongoDB"; case 32768: return "RPC"; case 49152: return "WinRPC";
      case 49153: return "WinRPC"; case 49154: return "WinRPC"; case 49155: return "WinRPC"; case 49156: return "WinRPC";
      case 49157: return "WinRPC"; default: return "Unknown";
    }
  }

  // V1 isLikelyWebPort(): ports we also try to scrape over HTTP.
  static bool isWebPort(int p) {
    switch (p) { case 80: case 443: case 8080: case 8443: case 8000: case 8888:
                 case 3000: case 5000: case 7001: return true; default: return false; }
  }

  void run(Context& ctx) {
    Display& d = ctx.display;
    IPAddress net = WiFi.localIP(); net[3] = 0;
    IPAddress mask = WiFi.subnetMask();
    int numHosts = 254 - mask[3]; if (numHosts < 1) numHosts = 254;
    // V1 probing banner: two println lines from (5, height/2), size 1.5.
    d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height()/2, ("Probing " + String(numHosts) + " hosts with ARP").c_str());
    d.text(lay::px(d, 5), d.height()/2 + lay::px(d, 12), "       please wait...");
    d.flush();

    esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
    if (nif) {
      for (int i = 1; i <= 253; ++i) { arpsweep::request(nif, net[0], net[1], net[2], i); vTaskDelay(pdMS_TO_TICKS(10)); }  // V1 send_arp 1..253 (matches net_scan.h)
      for (int i = 1; i <= 253; ++i) {
        if (arpsweep::resolved(nif, net[0], net[1], net[2], i)) hosts_.push_back({IPAddress(net[0], net[1], net[2], i), {}}); }
    }
    if (hosts_.empty()) { st_ = NOCONN; d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
      d.text(lay::px(d, 5), d.height()/2, "No hosts found."); d.flush(); return; }

    // Open the report file in the V1 scanFolder at the next free numeric index.
    // V1 logScanResult() writes a "Host : <ip>" line per discovered host, then a
    // 23-dash separator, BEFORE any port scanning.
    storage().mkdirs("/evil/NetworkScan");
    for (scanIdx_ = 0; scanIdx_ < 1000; ++scanIdx_) { char p[48];
      snprintf(p, sizeof(p), "/evil/NetworkScan/%d.txt", scanIdx_);
      if (!storage().exists(p)) break; }
    char path[48]; snprintf(path, sizeof(path), "/evil/NetworkScan/%d.txt", scanIdx_);
    rep_ = storage().open(path, "w", true);
    for (auto& hw : hosts_) logFile("Host : " + hw.ip.toString());
    logFile("-----------------------");

    // V1 "<n> hosts found" screen: 2 s pause before port scanning.
    d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
    d.text(d.width()/2 - lay::px(d, 60), d.height()/2, (String((int)hosts_.size()) + " hosts found").c_str());
    d.flush();
    delay(2000);

    // Full V1 port set (copied verbatim, V1 duplicates kept harmless).
    static const int ports[] = {
      20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 123, 135, 137, 139, 143,
      161, 162, 389, 443, 445, 465, 514, 554, 587, 631, 636, 873, 993, 995,
      1024, 1025, 1352, 1433, 1521, 1720, 1723, 2049, 2181, 2222,
      2375, 2376, 3306, 3389, 3690, 5000,
      5060, 5061, 5062, 5080, 5081, 5160, 6060, 6061,
      5060, 5432, 5555, 5900, 5985, 5986, 6379,
      8080, 8443, 9000, 9100, 9200, 9999, 10000,
      11211, 1194, 27017, 32768, 49152, 49153,
      49154, 49155, 49156, 49157 };
    const int np = sizeof(ports)/sizeof(ports[0]);
    const int lineH = lay::px(d, 12);           // V1 lineHeight for size 1.5
    const int maxLines = d.height() / lineH;    // V1 maxLines = height/12

    // V1 displayHostsAndScanPorts(): build the on-screen scan list and redraw it
    // live at size 1.5 as each host header and open port is appended. File lines
    // (V1 logScanResult wording) are written separately.
    for (size_t h = 0; h < hosts_.size(); ++h) {
      IPAddress ip = hosts_[h].ip;
      lines_.push_back("--------------------------");
      lines_.push_back("Host: " + ip.toString());
      lines_.push_back("--------------------------");
      drawLive(d, maxLines, lineH);
      for (int i = 0; i < np; ++i) {
        WiFiClient c;
        if (c.connect(ip, ports[i], 75)) {
          c.stop();
          String service = svc(ports[i]);
          lines_.push_back("Port " + String(ports[i]) + " open - " + service);
          logFile(ip.toString() + " - " + String(ports[i]) + " - " + service);
          if (isWebPort(ports[i])) hosts_[h].ports.push_back(ports[i]);
          drawLive(d, maxLines, lineH);
        }
        pollLive(d, maxLines, lineH);     // #38: scroll during scan / BACK abort
        if (liveAbort_) break;
        delay(10);
      }
      if (liveAbort_) break;
      lines_.push_back("--------------------------");
      logFile("--------------------------");
      lines_.push_back(ip.toString() + " Finished.");
      drawLive(d, maxLines, lineH);
      if (!hosts_[h].ports.empty()) openWeb_.push_back(hosts_[h]);
    }
    lines_.push_back("--------------------------");
    lines_.push_back(liveAbort_ ? "Scan Aborted." : "Scan Terminated.");
    if (rep_) { rep_.close(); }
    st_ = DONE; top_ = 0; liveFollow_ = true; draw(ctx);
  }

  // Live scan view (#38): follow the tail by default, but honor a user scroll
  // offset so they can scroll UP to review earlier hosts WHILE the scan is still
  // printing (V1 behavior), then scroll back down to re-arm auto-follow. The scan
  // loop pumps keys via pollLive() between port probes, so this stays responsive.
  // size 1.5, lineHeight 12.
  void drawLive(Display& d, int maxLines, int lineH) {
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    int total = (int)lines_.size();
    int maxTop = total > maxLines ? total - maxLines : 0;
    int start = liveFollow_ ? maxTop : liveTop_;
    if (start < 0) start = 0; if (start > maxTop) start = maxTop;
    for (int i = 0; (start + i) < total && i < maxLines; ++i)
      d.text(lay::px(d, 5), lay::px(d, 5) + i * lineH, lines_[start + i].c_str());
    // tiny scroll indicator when the user has paused the tail
    if (!liveFollow_ && total > maxLines) {
      d.setText(color::DarkGray, color::Black, lay::body(d));
      d.text(d.width() - lay::px(d, 30), d.height() - lay::px(d, 10), "^v");
    }
    d.flush();
  }

  // Non-blocking key pump used DURING the blocking scan loop. UP/DOWN scroll the
  // live view (UP pauses auto-tail; DOWN past the bottom re-arms it); BACK aborts.
  // Returns true if the view needs a redraw (caller passes maxLines to redraw).
  void pollLive(Display& d, int maxLines, int lineH) {
    Input* in = board().input; if (!in) return;
    in->update();
    int total = (int)lines_.size();
    int maxTop = total > maxLines ? total - maxLines : 0;
    bool changed = false;
    for (Nav n = in->next(); n != Nav::NONE; n = in->next()) {
      if (n == Nav::BACK) { liveAbort_ = true; return; }
      if (n == Nav::UP) {
        if (liveFollow_) { liveFollow_ = false; liveTop_ = maxTop; }  // detach at current tail
        if (liveTop_ > 0) { liveTop_--; changed = true; }
      } else if (n == Nav::DOWN) {
        if (!liveFollow_) {
          if (liveTop_ < maxTop) { liveTop_++; changed = true; }
          if (liveTop_ >= maxTop) { liveFollow_ = true; changed = true; }  // back at bottom -> follow
        }
      }
    }
    if (changed) drawLive(d, maxLines, lineH);
  }

  // V1 fetchWebsites(): GET each open web port and save the HTML to SD.
  void doScrape(Context& ctx) {
    Display& d = ctx.display;
    // V1 re-calls getNextFileIndex() for the folder AFTER the report .txt (index
    // scanIdx_) already exists, so it lands one higher: Scan_(scanIdx_ + 1).
    String folder = String("/evil/Captured_Website/Scan_") + (scanIdx_ + 1);
    storage().mkdirs("/evil/Captured_Website");
    storage().mkdirs(folder.c_str());
    // V1 clears the screen once after confirmPopup, before fetchWebsites (ino 18509).
    d.clear(color::Black); d.flush();
    int total = 0; for (auto& hw : openWeb_) total += (int)hw.ports.size();
    int done = 0;
    for (auto& hw : openWeb_) {
      for (int port : hw.ports) {
        if (ctx.nav == Nav::BACK) return;
        String proto = (port == 443 || port == 8443) ? "https://" : "http://";
        done++;
        // V1 fetchWebsites prints the count "<n>/<total>" at (110,20) WITHOUT
        // clearing, so it stays on screen during the HTTP GET (ino 18581-18584).
        d.setText(color::White, color::Black, lay::title(d));
        d.text(lay::px(d, 110), lay::px(d, 20), (String(done) + "/" + String(total)).c_str());
        d.flush();
        String url = proto + hw.ip.toString() + ":" + String(port);
        HTTPClient http;
        http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
        http.setTimeout(5000);
        if (http.begin(url)) {
          int code = http.GET();
          if (code == HTTP_CODE_OK) {
            String body = http.getString();
            // V1 only saves (and shows a status screen) when content is non-empty.
            if (body.length()) {
              String id = hw.ip.toString() + "_" + String(port);
              String fp = folder + "/" + id + ".html";
              fs::File wf = storage().open(fp.c_str(), "w", true);
              bool ok = false;
              if (wf) { wf.print(body); wf.close(); ok = true; }
              // V1 saveWebsiteContent: clear, then "Scraping :" (write OK) or
              // "Failed :" and the "<ip>_<port>" identifier, both centered,
              // vertically around height/2 (ino 18624-18659).
              String status = ok ? "Scraping :" : "Failed :";
              d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
              int startY = (d.height() - lay::px(d, 24)) / 2;
              d.text((d.width() - d.textWidth(status.c_str())) / 2, startY, status.c_str());
              d.text((d.width() - d.textWidth(id.c_str())) / 2, startY + lay::px(d, 12), id.c_str());
              d.flush();
            }
          }
          http.end();
        }
      }
    }
  }

  // Write one line to the report file only (V1 logScanResult wording).
  void logFile(const String& l) { if (rep_) { rep_.print(l); rep_.print("\n"); } }

  void draw(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    if (st_ == NOCONN) { d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), d.height()/2, "Not connected..."); d.flush(); return; }
    if (st_ == CONFIRM) {
      // V1 confirmPopup("Scrape websites? (Y/N)"): message centered at
      // (startX, height/2) size 1.5; green Y at (60,110), red N at (width-60,110).
      d.setText(color::White, color::Black, lay::title(d));
      String msg = "Scrape websites? (Y/N)";
      int startX = (d.width() - d.textWidth(msg.c_str())) / 2;
      d.text(startX, d.height()/2, msg.c_str());
      d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 60), d.height() - lay::px(d, 25), "Y");
      d.setText(color::Red,   color::Black, lay::title(d)); d.text(d.width() - lay::px(d, 60), d.height() - lay::px(d, 25), "N");
      d.flush(); return;
    }
    // DONE: scrollable scan results, V1 displayResults size 1.5 / lineHeight 12.
    d.setText(color::White, color::Black, lay::title(d));
    const int lineH = lay::px(d, 12);
    const int maxLines = d.height() / lineH;
    int total = (int)lines_.size();
    for (int i = 0; i < maxLines && (top_ + i) < total; ++i)
      d.text(lay::px(d, 5), lay::px(d, 5) + i * lineH, lines_[top_ + i].c_str());
    d.flush();
  }

  St st_ = DONE;
  int top_ = 0, scanIdx_ = 0;
  // Live-scan scroll (#38): V1 let you scroll the results UP while the scan was
  // still printing, not only auto-tail. liveFollow_ = stick to the newest line;
  // the user scrolling up turns it off (liveTop_ is then the window top); scrolling
  // back to the bottom re-arms follow. liveAbort_ = BACK pressed mid-scan.
  bool liveFollow_ = true; int liveTop_ = 0; bool liveAbort_ = false;
  std::vector<String> lines_;
  std::vector<HostWeb> hosts_, openWeb_;
  fs::File rep_;
};

}  // namespace evil
