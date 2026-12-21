#pragma once
// Scan Network Hosts: ARP-sweeps the local subnet (requires an active STA
// connection) and lists the hosts that answered. Ported from V1 scanHosts() /
// local_scan_setup(). Device-agnostic: abstract Display/Nav only.
#include "../net/arpsweep.h"
#include <Arduino.h>
#include <WiFi.h>
#include <cstdio>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/kernel.h"   // kernelRequestModule(): V1 afterScanOptions per-host pivots

namespace evil {

class ScanHostsModule : public Module {
 public:
  const char* name() const override { return "Scan Network Hosts"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);   // note: does not connect; needs a live STA
    connected_ = (WiFi.localIP() != IPAddress(0, 0, 0, 0));
    state_ = connected_ ? SCANNING : NOCONN;
    sel_ = 0;
    if (state_ == NOCONN) drawNoConn(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    switch (state_) {
      case NOCONN:
        return Tick::CONTINUE;
      case SCANNING:
        sweep();
        Serial.printf("[scanhosts] %d hosts\n", count_);
        state_ = LIST;
        draw(ctx);
        break;
      case LIST:
        if (ctx.nav == Nav::UP   && sel_ > 0)          { sel_--; draw(ctx); }
        else if (ctx.nav == Nav::DOWN && sel_ < count_ - 1) { sel_++; draw(ctx); }
        else if (ctx.nav == Nav::RIGHT || ctx.key == 'r' || ctx.key == 'R') { state_ = SCANNING; sel_ = 0; drawScanning(ctx); }  // 'r' (PICKSET) so StickS3 (no RIGHT) can re-scan
        else if (ctx.nav == Nav::SELECT && count_ > 0) { state_ = ACTION; act_ = 0; drawAction(ctx); }
        break;
      case ACTION:
        // V1 afterScanOptions: pick an action on the selected host. The chain
        // (kernelRequestModule + DONE) runs the target with the IP as launch arg.
        if (ctx.nav == Nav::BACK) { state_ = LIST; draw(ctx); }
        else if (ctx.nav == Nav::UP   && act_ > 0) { act_--; drawAction(ctx); }
        else if (ctx.nav == Nav::DOWN && act_ < 2) { act_++; drawAction(ctx); }
        else if (ctx.nav == Nav::SELECT) {
          const char* tgt = act_ == 0 ? "Scan IP Ports" : act_ == 1 ? "SSH Shell" : "Web Crawler";
          kernelRequestModule(tgt, hosts_[sel_]);
          return Tick::DONE;   // this module exits; the kernel runs the picked target next
        }
        break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; radio().release(); }

 private:
  enum State { NOCONN, SCANNING, LIST, ACTION };
  static constexpr int kMax = 254;   // V1 was unbounded; a /24 has <=254 hosts (static ~5KB)

  void sweep() {
    count_ = 0;
    esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
    if (!nif) return;

    IPAddress local = WiFi.localIP();
    IPAddress mask  = WiFi.subnetMask();
    int numHosts = 254 - mask[3];
    if (numHosts < 1) numHosts = 254;
    if (numHosts > 254) numHosts = 254;

    char base[16];
    snprintf(base, sizeof(base), "%d.%d.%d.", local[0], local[1], local[2]);

    // Fire ARP requests at the whole range.
    for (int i = 1; i <= numHosts; ++i) {
      char ips[20]; snprintf(ips, sizeof(ips), "%s%d", base, i);
      ip4_addr_t tip; ipaddr_aton(ips, (ip_addr_t*)&tip);
      LOCK_TCPIP_CORE(); etharp_request(nif, &tip); UNLOCK_TCPIP_CORE();
      vTaskDelay(10 / portTICK_PERIOD_MS);
    }
    // Harvest the ARP table.
    for (int i = 1; i <= numHosts && count_ < kMax; ++i) {
      char ips[20]; snprintf(ips, sizeof(ips), "%s%d", base, i);
      ip4_addr_t tip; ipaddr_aton(ips, (ip_addr_t*)&tip);
      struct eth_addr* eth = nullptr;
      const ip4_addr_t* ipret = nullptr;
      int _r; { LOCK_TCPIP_CORE(); _r = etharp_find_addr(nif, &tip, &eth, &ipret); UNLOCK_TCPIP_CORE(); }
      if (_r >= 0) {
        snprintf(hosts_[count_], sizeof(hosts_[0]), "%s", ips);
        ++count_;
      }
    }
  }

  void header(Context& ctx, const char* title, Color c) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.fillRect(0, 0, d.width(), d.fontHeight() + lay::px(d, 8), c);
    d.setText(theme().taskbarText, c, lay::title(d));
    d.text(lay::px(d, 4), lay::px(d, 4), title);
  }
  void drawNoConn(Context& ctx) {
    header(ctx, "Scan Hosts", color::Red);
    Display& d = ctx.display;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 6), d.height() / 2, "Connect to a network first");
    d.flush();
  }
  void drawScanning(Context& ctx) {
    header(ctx, "ARP sweep...", color::Purple);
    Display& d = ctx.display;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    d.text(lay::px(d, 6), d.height() / 2, "probing, please wait");
    d.flush();
  }
  void draw(Context& ctx) {
    Display& d = ctx.display;
    char hdr[24]; snprintf(hdr, sizeof(hdr), "Hosts: %d", count_);
    header(ctx, hdr, theme().taskbarBg);
    if (count_ == 0) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
      d.text(lay::px(d, 6), d.height() / 2, "No hosts found");
      d.flush();
      return;
    }
    int rh = d.fontHeight() + lay::px(d, 4), y = d.fontHeight() + lay::px(d, 10);
    int rows = (d.height() - y) / rh;
    int top = sel_ - rows + 1; if (top < 0) top = 0;
    for (int i = 0; i < rows && top + i < count_; ++i) {
      int idx = top + i;
      bool cur = (idx == sel_);
      if (cur) d.fillRect(0, y, d.width(), rh, theme().menuSelBg);
      d.setText(cur ? theme().menuTextFocus : theme().menuTextUnfoc, cur ? theme().menuSelBg : theme().menuBg, lay::title(d));
      d.text(lay::px(d, 4), y + lay::px(d, 1), hosts_[idx]);
      y += rh;
    }
    d.flush();
  }

  void drawAction(Context& ctx) {
    Display& d = ctx.display;
    header(ctx, hosts_[sel_], theme().taskbarBg);
    static const char* kActs[3] = { "Scan Ports", "SSH Connect", "Web Crawling" };
    int rh = d.fontHeight() + lay::px(d, 6), y = d.fontHeight() + lay::px(d, 14);
    for (int i = 0; i < 3; ++i) {
      bool cur = (i == act_);
      if (cur) d.fillRect(0, y, d.width(), rh, theme().menuSelBg);
      d.setText(cur ? theme().menuTextFocus : theme().menuTextUnfoc, cur ? theme().menuSelBg : theme().menuBg, lay::title(d));
      d.text(lay::px(d, 8), y + lay::px(d, 2), kActs[i]);
      y += rh;
    }
    d.flush();
  }

  State state_ = NOCONN;
  bool  connected_ = false;
  char  hosts_[kMax][20];
  int   count_ = 0;
  int   sel_ = 0;
  int   act_ = 0;   // selected action in the ACTION sub-menu
};

}  // namespace evil
