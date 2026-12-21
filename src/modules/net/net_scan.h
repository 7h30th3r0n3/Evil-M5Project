#pragma once
// Scan Network Hosts - faithful port of V1 scanHosts()/local_scan_setup() + the
// ARP helpers (send_arp/read_arp_table/arpRequest) + displayHostOptions +
// afterScanOptions + scanPorts. Sweeps the /24 with lwIP ARP requests, reads the
// ARP table for responders, lists the live hosts; SELECT on a host opens the V1
// 3-item submenu ("1. Scan Ports" / "2. SSH Connect" / "3. Web Crawling"). Scan
// Ports runs the V1 port scan in-file; SSH Connect / Web Crawling are full
// separate V2 modules (SshShellModule / WebCrawlerModule). V2 launches them via
// the Kernel chaining facility: kernelRequestModule("SSH Shell"/"Web Crawler",
// <selected host IP>) queues the target module to run (with the IP as its launch
// arg) once this module returns Tick::DONE - the V1-equivalent of afterScanOptions
// calling sshConnect(ip)/webCrawling(ip). Requires a live STA connection. "Scan Network Full" / "Scan Network List" (V1
// FullNetworkAnalysis/ListNetworkAnalysis, ino 18214/18780) are larger reporting
// variants on top of this sweep - separate modules.
#include "../net/arpsweep.h"
#include <Arduino.h>
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>   // esp_netif_get_netif_impl
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/kernel.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {

class NetScanModule : public Module {
 public:
  const char* name() const override { return "Scan Network Hosts"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 20; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    if (WiFi.localIP().toString() == "0.0.0.0") { st_ = NOCONN; draw(ctx); return true; }
    sweep(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (st_ == NOCONN) { if (ctx.nav != Nav::NONE) return Tick::DONE; return Tick::CONTINUE; }
    if (st_ == MSG) {   // timed message: auto-return (V1 never waits for a key here)
      if (millis() >= msgUntil_) { if (msgExit_) return Tick::DONE; st_ = LIST; draw(ctx); }
      return Tick::CONTINUE;
    }
    // Port-scan screen: V1 leaves only on ENTER (while(!kp(KEY_ENTER))).
    if (st_ == PORTS) { if (ctx.nav == Nav::SELECT) { st_ = LIST; draw(ctx); } return Tick::CONTINUE; }
    // afterScanOptions submenu: ;/. move, ENTER selects, BACKSPACE -> host list.
    if (st_ == OPTS) {
      if (ctx.nav == Nav::BACK) { st_ = LIST; draw(ctx); return Tick::CONTINUE; }
      if (ctx.nav == Nav::UP)   { osel_ = (osel_ + 2) % 3; draw(ctx); }
      if (ctx.nav == Nav::DOWN) { osel_ = (osel_ + 1) % 3; draw(ctx); }
      if (ctx.nav == Nav::SELECT) {
        if (osel_ == 0) { portScan(ctx, curHost_); }                         // 1. Scan Ports
        else if (osel_ == 1) {                                               // 2. SSH Connect -> SSH Shell module
          kernelRequestModule("SSH Shell", curHost_.toString().c_str());     // V1: sshConnect(ip.toString())
          return Tick::DONE;                                                 // chain runs after this module returns
        } else {                                                             // 3. Web Crawling -> Web Crawler module
          kernelRequestModule("Web Crawler", curHost_.toString().c_str());   // V1: webCrawling(ip)
          return Tick::DONE;
        }
      }
      return Tick::CONTINUE;
    }
    // LIST (displayHostOptions)
    int n = (int)hosts_.size();
    if (ctx.nav == Nav::BACK) { returnToMenu(ctx); return Tick::DONE; }  // V1 scanHosts(): waitAndReturnToMenu("Return to menu")
    int rows = listRows(ctx);
    if (ctx.nav == Nav::UP   && n) { sel_ = (sel_ - 1 + n) % n; syncTop(rows, n); draw(ctx); }
    if (ctx.nav == Nav::DOWN && n) { sel_ = (sel_ + 1) % n;     syncTop(rows, n); draw(ctx); }
    if (ctx.nav == Nav::SELECT && n) { curHost_ = hosts_[sel_]; osel_ = 0; st_ = OPTS; draw(ctx); }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; radio().release(); }

 private:
  enum St { NOCONN, LIST, OPTS, PORTS, MSG };

  // Scrollable host list (12px rows from y=0, same window math as net_scan_list.h).
  int listRows(Context& ctx) const { int r = ctx.display.height() / lay::px(ctx.display, 12); return r > 0 ? r : 1; }
  void syncTop(int rows, int n) {
    if (sel_ < top_) top_ = sel_;
    else if (sel_ >= top_ + rows) top_ = sel_ - rows + 1;
    int mx = n - rows; if (mx < 0) mx = 0;
    if (top_ > mx) top_ = mx; if (top_ < 0) top_ = 0;
  }

  void sweep(Context& ctx) {
    Display& d = ctx.display;
    IPAddress subnet = WiFi.subnetMask();
    IPAddress net = WiFi.localIP(); net[3] = 0;
    int numHosts = 254 - subnet[3];
    if (numHosts < 1) numHosts = 254;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int y0 = d.height() / 2;    // V1: setCursor(5, h/2) then two println
    d.text(lay::px(d, 5), y0, ("Probing " + String(numHosts) + " hosts with ARP").c_str());
    d.text(lay::px(d, 5), y0 + d.fontHeight(), "       please wait...");
    d.flush();

    esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
    if (nif) {
      for (int i = 1; i < 254; ++i) {   // V1 send_arp loop: i = 1 .. 253
        arpsweep::request(nif, net[0], net[1], net[2], i);
        vTaskDelay(pdMS_TO_TICKS(10));
      }
    }
    hosts_.clear();
    // V1 read the ARP table three times (two read_arp_table sweeps + the arpRequest
    // cache loop), so a live IP showed up duplicated. User reported the dupes as a
    // bug: scan the full /24 once and list each responder a single time.
    for (int i = 1; i <= 254; ++i)
      if (arpsweep::resolved(nif, net[0], net[1], net[2], i))
        hosts_.push_back(IPAddress(net[0], net[1], net[2], i));
    sel_ = 0; top_ = 0;
    if (hosts_.empty()) { showMsg(ctx, "No hosts found.", 2000, true); return; }  // V1: delay(2000) + auto-return
    st_ = LIST; draw(ctx);
  }

  void portScan(Context& ctx, IPAddress host) {
    Display& d = ctx.display;
    static const int ports[] = {20,21,22,23,25,80,137,139,443,445,3306,3389,8080,8443,9090};
    const int n = sizeof(ports) / sizeof(ports[0]);
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));   // V1: all cells in the current (unfocused) color
    d.text(lay::px(d, 5), lay::px(d, 20), ("Host: " + host.toString()).c_str());
    d.text(lay::px(d, 5), lay::px(d, 34), "Ports Open: ");
    int x = lay::px(d, 5), y = lay::px(d, 52), lh = d.fontHeight() + lay::px(d, 2);
    WiFiClient c;
    for (int i = 0; i < n; ++i) {
      char cell[10];
      if (c.connect(host, ports[i])) { snprintf(cell, sizeof(cell), "%d, ", ports[i]); c.stop(); }  // V1: default connect timeout
      else                           { snprintf(cell, sizeof(cell), "*, "); }
      int w = d.textWidth(cell); if (x + w > d.width() - lay::px(d, 4)) { x = lay::px(d, 5); y += lh; }
      d.text(x, y, cell); x += w; d.flush();
    }
    d.text(lay::px(d, 5), y + lh + lay::px(d, 6), "Finished!");   // V1: "Finished!" only
    d.flush();
    st_ = PORTS;
  }

  void draw(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    if (st_ == NOCONN) { d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
      d.text(lay::px(d, 5), d.height()/2, "Not connected..."); d.flush(); return; }
    if (st_ == OPTS) {   // afterScanOptions: rows from y=0, lineHeight 12, size 1.5
      static const char* items[3] = { "1. Scan Ports", "2. SSH Connect", "3. Web Crawling" };
      const int lh = lay::px(d, 12);
      for (int i = 0; i < 3; ++i) {
        int y = i * lh; bool f = (i == osel_);
        if (f) { d.fillRect(0, y, d.width(), lh, theme().menuSelBg);
                 d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
        else     d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
        d.text(lay::px(d, 5), y, items[i]);
      }
      d.flush(); return;
    }
    // LIST (displayHostOptions): NO header, rows from y=0, lineHeight 12, size 1.5,
    // one raw IP per row, windowed around top_ so long lists scroll.
    int n = (int)hosts_.size();
    const int lh = lay::px(d, 12);
    int rows = listRows(ctx);
    for (int i = 0; i < rows && (top_ + i) < n; ++i) {
      int idx = top_ + i, y = i * lh; bool f = (idx == sel_);
      if (f) { d.fillRect(0, y, d.width(), lh, theme().menuSelBg);
               d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
      else     d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
      d.text(lay::px(d, 5), y, hosts_[idx].toString().c_str());
    }
    d.flush();
  }

  // V1 scanHosts() ends with waitAndReturnToMenu("Return to menu") (ino 7988/15691):
  // centered, size 1.5, menuTextUnFocusedColor, held 1500 ms. Mirrors port_scan.h.
  void returnToMenu(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    const char* msg = "Return to menu";
    int tw = d.textWidth(msg);
    int x = (d.width() - tw) / 2;              if (x < 0) x = 0;
    int y = (d.height() - d.fontHeight()) / 2; if (y < 0) y = 0;
    d.text(x, y, msg);
    d.flush();
    delay(1500);
  }

  void showMsg(Context& ctx, const char* m, uint32_t ms, bool exitAfter) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height() / 2, m); d.flush();
    msgUntil_ = millis() + ms; msgExit_ = exitAfter; st_ = MSG;
  }

  St st_ = LIST;
  int sel_ = 0;              // host-list index
  int top_ = 0;             // host-list scroll window top
  int osel_ = 0;            // submenu index (0..2)
  uint32_t msgUntil_ = 0;
  bool msgExit_ = false;    // MSG: true -> return to menu, false -> back to host list
  IPAddress curHost_;
  std::vector<IPAddress> hosts_;
};

}  // namespace evil
