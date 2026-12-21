#pragma once
#if defined(BOARD_TAB5)
// ===================================================================================
// Tab5 (ESP32-P4): the FULL GATT Explorer, but with its BLE data layer running on
// the ESP32-C6 via C6BLE (ESP-Hosted custom RPC) - the P4 cannot host the BT stack.
// Same "nRF Connect for pentest" flow: scan -> connect -> services -> (lazy) chars
// with R/W/N/I props -> read / write hex / subscribe-notify. The drawing (top bar
// 0x0841 + cyan title, navy selection, 0x5AEB footer hints, exact lineH/listY/format
// strings, lay:: coords, DEVICES/SERVICES/CHARS/CDETAIL/WINPUT state machine) is
// copied byte-for-byte from the native backend; ONLY the BLE calls are swapped for
// C6BLE::ScanCallbacks + C6BLE::Client (synchronous RPC with timeouts). NO NimBLE
// type/symbol appears here. Two data-model differences from NimBLE are handled:
//  (1) C6 UUIDs come back as bare lowercase hex for 16/32-bit UUIDs ("1800", not the
//      128-bit base form) - normalised at store time so short_uuid()/sig_name() match
//      exactly as on the native backend.
//  (2) The C6 exposes no per-characteristic CCCD discovery, so subscribe() uses the
//      standard layout cccd = valHandle + 1.
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include "../../core/c6_ble.h"
#include "../../core/module.h"
#include "../../core/str_compat.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (landscape scale on the 1280x720 Tab5)

namespace evil {
namespace gatt_detail {

static const uint16_t BAR  = 0x0841;
static const uint16_t HINT = 0x5AEB;

// One scanned device: MSB-first MAC (exactly what C6BLE::AdvDevice::getAddress()
// .getNative() returns and what C6BLE::Client::connect() expects), advertised
// address type, name, and last RSSI. No BLEAddress - plain bytes.
struct Dev { uint8_t mac[6]; uint8_t type; std::string name; int rssi; };
static std::vector<Dev> g_devs;
static volatile bool    g_scanning = false;   // gates onResult: single writer during the 4s window

class ScanCB : public C6BLE::ScanCallbacks {
  void onResult(C6BLE::AdvDevice& d) override {   // runs on the C6BLE worker task
    if (!g_scanning) return;
    C6BLE::Addr a = d.getAddress();               // keep the Addr alive: getNative() points into it
    const uint8_t* mac = a.getNative();
    for (auto& e : g_devs) if (memcmp(e.mac, mac, 6) == 0) return;
    if (g_devs.size() >= 40) return;
    Dev gd;
    memcpy(gd.mac, mac, 6);
    gd.type = d.getAddressType();
    gd.name = d.haveName() ? d.getName() : std::string();
    gd.rssi = d.getRSSI();
    g_devs.push_back(gd);
  }
};

struct GChar { std::string svc; std::string uuid; uint16_t valHandle; uint16_t cccd; char props[5]; };
struct GSvc  { std::string uuid; uint16_t start, end; };
static std::vector<GChar> g_chars;
static std::vector<GSvc>  g_svcs;

static volatile bool g_notif = false;
static char g_notif_s[80] = {0};
// C6BLE::NotifyCb signature is (handle, data, len) - no BLERemoteCharacteristic* /
// isNotify flag as the NimBLE callback had.
static void notify_cb(uint16_t handle, const uint8_t* data, size_t len) {
  (void)handle;
  int p = 0;
  for (size_t i = 0; i < len && p < (int)sizeof(g_notif_s) - 3; i++)
    p += snprintf(g_notif_s + p, sizeof(g_notif_s) - p, "%02X ", data[i]);
  g_notif = true;
}

// Expand the C6's bare lowercase hex ("1800" / 8-hex) for 16/32-bit UUIDs to the
// full SIG base form, so short_uuid()/sig_name() behave exactly as on NimBLE (which
// always hands over the 128-bit string). 128-bit UUIDs already arrive dashed.
static std::string normUuid(const std::string& u) {
  if (u.length() == 4) return std::string("0000") + u + "-0000-1000-8000-00805f9b34fb";
  if (u.length() == 8) return u + "-0000-1000-8000-00805f9b34fb";
  return u;
}

static std::string macStr(const uint8_t* m) {
  char b[18];
  snprintf(b, sizeof(b), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
  return std::string(b);
}

// 16-bit SIG short form of a standard base UUID, else the tail of a 128-bit one.
// std::string variant (C6 UUIDs are std::string) - logic identical to the native backend.
static std::string short_uuid(const std::string& full) {
  static const std::string base = "-0000-1000-8000-00805f9b34fb";
  if (full.length() == 36 && full.compare(full.length() - base.length(), base.length(), base) == 0)
    return std::string("0x") + full.substr(4, 4);
  if (full.length() <= 8) return full;
  return std::string("~") + full.substr(full.length() - 8);
}
// Friendly name for a SIG 16-bit UUID (service or characteristic); "" if custom.
static std::string sig_name(const std::string& full) {
  static const std::string base = "-0000-1000-8000-00805f9b34fb";
  if (!(full.length() == 36 && full.compare(full.length() - base.length(), base.length(), base) == 0)) return std::string();
  uint16_t u = (uint16_t)strtol(full.substr(4, 4).c_str(), nullptr, 16);
  switch (u) {
    case 0x1800: return "Generic Access";
    case 0x1801: return "Generic Attribute";
    case 0x1802: return "Immediate Alert";
    case 0x1803: return "Link Loss";
    case 0x1804: return "Tx Power";
    case 0x1805: return "Current Time";
    case 0x180A: return "Device Info";
    case 0x180D: return "Heart Rate";
    case 0x180F: return "Battery";
    case 0x1810: return "Blood Pressure";
    case 0x1811: return "Alert Notification";
    case 0x1812: return "HID";
    case 0x1816: return "Cycling Speed";
    case 0x1818: return "Cycling Power";
    case 0x1819: return "Location/Nav";
    case 0x181A: return "Environmental";
    case 0x181C: return "User Data";
    case 0x1822: return "Pulse Oximeter";
    case 0xFE2C: return "Google Fast Pair";
    case 0xFEAA: return "Eddystone";
    case 0xFD6F: return "Exposure Notif";
    case 0xFE59: return "Nordic DFU";
    case 0x2A00: return "Device Name";
    case 0x2A01: return "Appearance";
    case 0x2A04: return "Pref Conn Params";
    case 0x2A05: return "Service Changed";
    case 0x2A06: return "Alert Level";
    case 0x2A07: return "Tx Power Level";
    case 0x2A19: return "Battery Level";
    case 0x2A23: return "System ID";
    case 0x2A24: return "Model Number";
    case 0x2A25: return "Serial Number";
    case 0x2A26: return "Firmware Rev";
    case 0x2A27: return "Hardware Rev";
    case 0x2A28: return "Software Rev";
    case 0x2A29: return "Manufacturer";
    case 0x2A2A: return "IEEE Cert";
    case 0x2A2B: return "Current Time";
    case 0x2A37: return "Heart Rate Meas";
    case 0x2A38: return "Body Sensor Loc";
    case 0x2A46: return "New Alert";
    case 0x2A4A: return "HID Info";
    case 0x2A4B: return "Report Map";
    case 0x2A4D: return "HID Report";
    case 0x2A4E: return "Protocol Mode";
    case 0x2A50: return "PnP ID";
    case 0x2A6D: return "Pressure";
    case 0x2A6E: return "Temperature";
    case 0x2A6F: return "Humidity";
    default: return std::string();
  }
}

}  // namespace gatt_detail

class GattExplorerModule : public Module {
 public:
  const char* name() const override { return "BLE GATT Explorer"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::BLE);
    C6BLE::begin();           // bring up the C6 BLE RPC worker (idempotent)
    doScan(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace gatt_detail;
    // WINPUT is a hex-value text field: del must erase ('\b' in text mode), not act as
    // the global Nav::BACK (del/backspace = back-to-menu everywhere else).
    if (board().input) board().input->setTextMode(st_ == WINPUT);
    switch (st_) {
      case DEVICES:  return devices(ctx);
      case SERVICES: return services(ctx);
      case CHARS:    return chars(ctx);
      case CDETAIL:  return cdetail(ctx);
      case WINPUT:   return winput(ctx);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    if (client_.connected()) client_.disconnect();
    client_.setNotifyCb(nullptr);
    gatt_detail::g_devs.clear();
    gatt_detail::g_svcs.clear();
    gatt_detail::g_chars.clear();
    radio().release();
  }

 private:
  enum St { DEVICES, SERVICES, CHARS, CDETAIL, WINPUT };

  // ---- shared chrome (identical to the native backend) ----
  void topbar(Display& d, const char* title) {
    d.fillRect(0, 0, d.width(), lay::px(d, 14), gatt_detail::BAR);
    d.setText(color::Cyan, gatt_detail::BAR, lay::body(d));
    d.text(lay::px(d, 2), lay::px(d, 3), title);
  }
  void footer(Display& d, const char* hint) {
    int H = d.height();
    d.fillRect(0, H - lay::px(d, 14), d.width(), lay::px(d, 14), gatt_detail::BAR);
    d.setText(gatt_detail::HINT, gatt_detail::BAR, lay::body(d));
    d.text(lay::px(d, 4), H - lay::px(d, 12), hint);
  }
  void centerMsg(Display& d, Color c, int y, const char* s) {
    d.setText(c, color::Black, lay::body(d));
    d.text(lay::px(d, 8), y, s);
  }

  // ---- SCAN (blocking 4s window; C6 scan is async, reports arrive on the worker task) ----
  void doScan(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    g_devs.clear();
    d.clear(color::Black);
    topbar(d, "BLE GATT Explorer");
    centerMsg(d, color::Yellow, lay::px(d, 56), "Scanning BLE...");
    d.flush();
    C6BLE::setScanCallbacks(&scb_);
    g_scanning = true;
    C6BLE::scanStart(true, 100, 99);           // active scan, V1 interval/window
    uint32_t t0 = millis();
    while (millis() - t0 < 4000) delay(50);    // blocking window, mirrors V1 scan->start(4,false)
    g_scanning = false;
    delay(30);                                 // let any in-flight report drain before reading g_devs
    C6BLE::scanStop();
    C6BLE::setScanCallbacks(nullptr);
    selD_ = topD_ = 0; st_ = DEVICES; dirty_ = true;
  }

  // ---- DEVICES list ----
  Tick devices(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.key == 'r' || ctx.key == 'R') { doScan(ctx); return Tick::CONTINUE; }
    if (!g_devs.empty()) {
      if (ctx.nav == Nav::UP   && selD_ > 0) { selD_--; dirty_ = true; }
      if (ctx.nav == Nav::DOWN && selD_ < (int)g_devs.size() - 1) { selD_++; dirty_ = true; }
      if (ctx.nav == Nav::SELECT) { connectSel(ctx); return Tick::CONTINUE; }
    }
    if (dirty_) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      const int lineH = d.fontHeight() + lay::px(d, 6), listY = lay::px(d, 16),
                maxVis = (H - listY - lay::px(d, 14)) / lineH;
      if (selD_ < topD_) topD_ = selD_;
      if (selD_ >= topD_ + maxVis) topD_ = selD_ - maxVis + 1;
      d.clear(theme().menuBg);
      char t[28]; snprintf(t, sizeof(t), "BLE devices (%d)", (int)g_devs.size());
      topbar(d, t);
      if (g_devs.empty()) centerMsg(d, color::Gray, lay::px(d, 56), "none - R=rescan");
      for (int i = 0; i < maxVis && (topD_ + i) < (int)g_devs.size(); i++) {
        int idx = topD_ + i, y = listY + i * lineH; Dev& dv = g_devs[idx];
        if (idx == selD_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        std::string nm = dv.name.size() ? dv.name : macStr(dv.mac);
        char line[40]; snprintf(line, sizeof(line), "%-20.20s %d", nm.c_str(), dv.rssi);
        d.text(lay::px(d, 4), y + lay::px(d, 1), line);
      }
      footer(d, ";/. ENT=connect R=rescan BACK");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // ---- connect + enumerate services (blocking, guarded) ----
  void connectSel(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    Dev dev = g_devs[selD_];
    d.clear(color::Black); topbar(d, "Connecting...");
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 6), lay::px(d, 40), macStr(dev.mac).c_str()); d.flush();
    if (client_.connected()) {
      client_.disconnect();
      for (int i = 0; i < 50 && client_.connected(); i++) delay(20);
    }
    delay(100);
    bool ok = client_.connect(dev.mac, dev.type);   // mac6 MSB-first + advertised addr type
    if (!ok) {
      d.setText(color::Red, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 70), "Connect failed");
      d.flush(); delay(1200); dirty_ = true; return;
    }
    delay(200);
    g_svcs.clear(); g_chars.clear();
    if (client_.connected() && client_.discoverServices()) {
      for (auto& sv : client_.services) {
        if (!client_.connected()) break;
        if (g_svcs.size() >= 48) break;
        GSvc gs; gs.uuid = normUuid(sv.uuid); gs.start = sv.start; gs.end = sv.end;
        g_svcs.push_back(gs);
      }
    }
    if (!client_.connected()) {
      d.clear(color::Black); topbar(d, "BLE GATT Explorer");
      centerMsg(d, color::Orange, lay::px(d, 56), "Device dropped the link");
      d.flush(); delay(1300); dirty_ = true; return;
    }
    selS_ = topS_ = 0; st_ = SERVICES; dirty_ = true;
  }

  // ---- SERVICES list ----
  Tick services(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (!client_.connected()) { backToDevices(); return Tick::CONTINUE; }
    if (ctx.nav == Nav::BACK) {
      client_.disconnect();
      for (int i = 0; i < 50 && client_.connected(); i++) delay(20);
      backToDevices(); return Tick::CONTINUE;
    }
    if (!g_svcs.empty()) {
      if (ctx.nav == Nav::UP   && selS_ > 0) { selS_--; dirty_ = true; }
      if (ctx.nav == Nav::DOWN && selS_ < (int)g_svcs.size() - 1) { selS_++; dirty_ = true; }
      if (ctx.nav == Nav::SELECT) { openService(ctx); return Tick::CONTINUE; }
    }
    if (dirty_) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      const int lineH = d.fontHeight() + lay::px(d, 5), listY = lay::px(d, 16),
                maxVis = (H - listY - lay::px(d, 14)) / lineH;
      if (selS_ < topS_) topS_ = selS_;
      if (selS_ >= topS_ + maxVis) topS_ = selS_ - maxVis + 1;
      d.clear(theme().menuBg);
      char t[24]; snprintf(t, sizeof(t), "Services (%d)", (int)g_svcs.size());
      topbar(d, t);
      if (g_svcs.empty()) centerMsg(d, color::Gray, lay::px(d, 56), "no services");
      for (int i = 0; i < maxVis && (topS_ + i) < (int)g_svcs.size(); i++) {
        int idx = topS_ + i, y = listY + i * lineH;
        if (idx == selS_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        std::string nm = sig_name(g_svcs[idx].uuid);
        char line[44];
        if (nm.length()) snprintf(line, sizeof(line), "%-8s %s", short_uuid(g_svcs[idx].uuid).c_str(), nm.c_str());
        else             snprintf(line, sizeof(line), "%s", short_uuid(g_svcs[idx].uuid).c_str());
        d.text(lay::px(d, 4), y + lay::px(d, 1), line);
      }
      footer(d, ";/. ENT=open BACK=disc");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // ---- open service -> lazily discover ITS characteristics (guarded) ----
  void openService(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    GSvc svc = g_svcs[selS_];
    g_chars.clear(); partial_ = false;
    d.clear(color::Black); topbar(d, "Reading service..."); d.flush();
    if (!client_.connected() || ESP.getFreeHeap() < 14000) {
      partial_ = true;
    } else if (client_.discoverChars(svc.start, svc.end)) {
      for (auto& c : client_.chars) {
        if (!client_.connected()) break;
        if (g_chars.size() >= 60 || ESP.getFreeHeap() < 9000) { partial_ = true; break; }
        GChar g; g.svc = svc.uuid;                   // svc.uuid already normalised in connectSel
        g.uuid = normUuid(c.uuid);
        g.valHandle = c.valHandle;
        g.cccd = (uint16_t)(c.valHandle + 1);        // no per-char CCCD discovery on the C6: standard layout
        int pi = 0;
        if (c.props & 0x02)          g.props[pi++] = 'R';   // READ
        if (c.props & (0x04 | 0x08)) g.props[pi++] = 'W';   // WRITE_NR | WRITE
        if (c.props & 0x10)          g.props[pi++] = 'N';   // NOTIFY
        if (c.props & 0x20)          g.props[pi++] = 'I';   // INDICATE
        g.props[pi] = 0;
        g_chars.push_back(g);
      }
    } else {
      partial_ = true;   // discovery failed / timed out
    }
    selC_ = topC_ = 0; st_ = CHARS; dirty_ = true;
  }

  // ---- CHARACTERISTICS list (this service only) ----
  Tick chars(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (!client_.connected()) { backToDevices(); return Tick::CONTINUE; }
    if (ctx.nav == Nav::BACK) { st_ = SERVICES; dirty_ = true; return Tick::CONTINUE; }
    if (!g_chars.empty()) {
      if (ctx.nav == Nav::UP   && selC_ > 0) { selC_--; dirty_ = true; }
      if (ctx.nav == Nav::DOWN && selC_ < (int)g_chars.size() - 1) { selC_++; dirty_ = true; }
      if (ctx.nav == Nav::SELECT) { last_ = ""; subscribed_ = false; st_ = CDETAIL; dirty_ = true; return Tick::CONTINUE; }
    }
    if (dirty_) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
      const int lineH = d.fontHeight() + lay::px(d, 5), listY = lay::px(d, 16),
                maxVis = (H - listY - lay::px(d, 14)) / lineH;
      if (selC_ < topC_) topC_ = selC_;
      if (selC_ >= topC_ + maxVis) topC_ = selC_ - maxVis + 1;
      d.clear(theme().menuBg);
      char t[28]; snprintf(t, sizeof(t), "Chars (%d)%s", (int)g_chars.size(), partial_ ? " partial!" : "");
      topbar(d, t);
      if (g_chars.empty()) centerMsg(d, color::Gray, lay::px(d, 56), "no characteristics");
      for (int i = 0; i < maxVis && (topC_ + i) < (int)g_chars.size(); i++) {
        int idx = topC_ + i, y = listY + i * lineH; GChar& g = g_chars[idx];
        if (idx == selC_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        std::string nm = sig_name(g.uuid);
        char line[48];
        if (nm.length()) snprintf(line, sizeof(line), "%-9s[%s] %s", short_uuid(g.uuid).c_str(), g.props, nm.c_str());
        else             snprintf(line, sizeof(line), "%-11s [%s]", short_uuid(g.uuid).c_str(), g.props);
        d.text(lay::px(d, 4), y + lay::px(d, 1), line);
      }
      footer(d, ";/. ENT=open BACK=disc");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // ---- CHARACTERISTIC detail: R / W / N ----
  Tick cdetail(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (!client_.connected()) { st_ = CHARS; dirty_ = true; return Tick::CONTINUE; }
    GChar& g = g_chars[selC_];
    const bool canR = strchr(g.props, 'R') != nullptr;
    const bool canW = strchr(g.props, 'W') != nullptr;
    const bool canN = strchr(g.props, 'N') != nullptr;
    if (ctx.nav == Nav::BACK) {
      if (subscribed_) { client_.subscribe(g.cccd, false); client_.setNotifyCb(nullptr); subscribed_ = false; }
      st_ = CHARS; dirty_ = true; return Tick::CONTINUE;
    }
    if ((ctx.key == 'r' || ctx.key == 'R' || ctx.nav == Nav::SELECT) && canR) {   // SELECT = Nav alias for 'R' (read)
      std::string v = client_.read(g.valHandle);
      String s = "RD "; char b[4];
      for (size_t i = 0; i < v.size() && i < 16; i++) { snprintf(b, sizeof(b), "%02X ", (uint8_t)v[i]); s += b; }
      last_ = s; dirty_ = true;
    }
    if ((ctx.key == 'w' || ctx.key == 'W' || ctx.nav == Nav::UP) && canW) {        // UP = Nav alias for 'W' (write)
      winbuf_ = ""; st_ = WINPUT; dirty_ = true; return Tick::CONTINUE;
    }
    if ((ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::DOWN) && canN) {      // DOWN = Nav alias for 'N' (notify)
      subscribed_ = !subscribed_;
      client_.setNotifyCb(subscribed_ ? notify_cb : nullptr);
      client_.subscribe(g.cccd, subscribed_, true);
      g_notif = false; dirty_ = true;
    }
    if (dirty_ || (g_notif && subscribed_)) {
      d.clear(color::Black); topbar(d, "Characteristic");
      d.setText(color::White, color::Black, lay::body(d));
      char l[56];
      snprintf(l, sizeof(l), "svc %s %.16s", short_uuid(g.svc).c_str(), sig_name(g.svc).c_str());
      d.text(lay::px(d, 4), lay::px(d, 18), l);
      snprintf(l, sizeof(l), "chr %s %.16s", short_uuid(g.uuid).c_str(), sig_name(g.uuid).c_str());
      d.text(lay::px(d, 4), lay::px(d, 30), l);
      snprintf(l, sizeof(l), "handle 0x%04X [%s]", g.valHandle, g.props);
      d.text(lay::px(d, 4), lay::px(d, 42), l);
      if (last_.length()) { d.setText(color::Yellow, color::Black, lay::body(d));
        snprintf(l, sizeof(l), "%.34s", last_.c_str()); d.text(lay::px(d, 4), lay::px(d, 58), l); }
      if (subscribed_) {
        d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 74), "SUBSCRIBED");
        if (g_notif) { d.setText(color::Cyan, color::Black, lay::body(d));
          snprintf(l, sizeof(l), "%.34s", g_notif_s); d.text(lay::px(d, 4), lay::px(d, 86), l); g_notif = false; }
      }
      footer(d, "R=read W=write N=notify BACK");
      d.flush(); dirty_ = false;
    }
    (void)W; (void)H;
    return Tick::CONTINUE;
  }

  // ---- hex write input (device-agnostic replacement for V1 getUserInput) ----
  Tick winput(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    GChar& g = g_chars[selC_];
    if (ctx.nav == Nav::BACK) { st_ = CDETAIL; dirty_ = true; return Tick::CONTINUE; }
    if (ctx.key) {
      if (ctx.key == '\b') { if (winbuf_.length()) winbuf_.remove(winbuf_.length() - 1); dirty_ = true; }
      else if (ctx.key == '\r' || ctx.key == '\n' || ctx.nav == Nav::SELECT) { /* handled below */ }
      else if (winbuf_.length() < 47) { winbuf_ += ctx.key; dirty_ = true; }
    }
    if (ctx.nav == Nav::SELECT || ctx.key == '\r' || ctx.key == '\n') {
      uint8_t buf[32]; int n = 0;
      String hx = winbuf_;
      auto hv = [](char c)->int{ if(c>='0'&&c<='9')return c-'0'; c|=0x20; if(c>='a'&&c<='f')return c-'a'+10; return -1; };
      for (int i = 0; i + 1 < (int)hx.length() && n < 32; ) {
        int hi = hv(hx[i]); if (hi < 0) { i++; continue; }
        int lo = hv(hx[i+1]); if (lo < 0) { i++; continue; }
        buf[n++] = (uint8_t)((hi << 4) | lo); i += 2;
      }
      if (n > 0 && client_.connected()) { client_.write(g.valHandle, buf, n, true); last_ = String("WR ") + n + "B sent"; }
      else last_ = "WR: no hex";
      st_ = CDETAIL; dirty_ = true; return Tick::CONTINUE;
    }
    if (dirty_) {
      d.clear(color::Black); topbar(d, "Write hex");
      d.setText(color::White, color::Black, lay::body(d));
      d.text(lay::px(d, 4), lay::px(d, 24), "bytes e.g. 01 ff a0 :");
      d.setText(color::Yellow, color::Black, lay::body(d));
      char l[52]; snprintf(l, sizeof(l), "%.46s_", winbuf_.c_str()); d.text(lay::px(d, 4), lay::px(d, 44), l);
      footer(d, "type hex  ENT=send  BACK=cancel");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  void backToDevices() { st_ = DEVICES; dirty_ = true; }

  C6BLE::Client       client_;    // GATT central over the C6 (no BLEClient on the P4)
  gatt_detail::ScanCB scb_;
  St       st_ = DEVICES;
  bool     dirty_ = true, partial_ = false, subscribed_ = false;
  int      selD_ = 0, topD_ = 0, selS_ = 0, topS_ = 0, selC_ = 0, topC_ = 0;
  String   last_, winbuf_;
};

}  // namespace evil

#elif !defined(EVIL_BLE_DISABLED)  // full BLE module below; stubbed on Core2 (classic ESP32:
                          // Bluedroid BT gated out to fit the 128K IRAM budget, see tools/build.sh)
// BLE GATT Explorer - faithful port of V1 bleGattExplorerMenu(): the embedded
// "nRF Connect for pentest". scan -> connect -> enumerate services -> (lazy)
// characteristics with R/W/N/I props -> read / write hex / subscribe-notify.
// Pixel-exact screens (top bar 0x0841 + cyan title, navy selection + green
// focus, 0x5AEB footer hints, exact lineH/listY/format strings), the V1 memory
// safety (client reused-never-deleted, lazy char discovery, heap guards, and
// isConnected() re-checks everywhere so a dropped link never touches freed
// service/char pointers). NO off-screen sprite: BLE + a 240x135 canvas will not
// fit the no-PSRAM heap, exactly as V1 noted - draw direct (minor flicker).
// Device-agnostic: Display/Nav/key only; BLE via the arbiter (NimBLE on 3.x).
#include <Arduino.h>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include <map>
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEClient.h>
#include <BLEAdvertisedDevice.h>
#include "../../core/module.h"
#include "../../core/str_compat.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (scale==1.0 on the 135px Cardputer)

namespace evil {
namespace gatt_detail {

static const uint16_t BAR  = 0x0841;
static const uint16_t HINT = 0x5AEB;

struct Dev { BLEAddress addr; uint8_t type; String name; int rssi;
             Dev(BLEAddress a) : addr(a), type(0), rssi(0) {} };
static std::vector<Dev> g_devs;

class ScanCB : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice d) override {
    BLEAddress a = d.getAddress();
    for (auto& e : g_devs) if (e.addr.equals(a)) return;
    if (g_devs.size() >= 40) return;
    Dev gd(a);
    gd.type = (uint8_t)d.getAddressType();
    gd.name = d.haveName() ? String(toStd(d.getName()).c_str()) : String("");
    gd.rssi = d.getRSSI();
    g_devs.push_back(gd);
  }
};

struct GChar { String svc; String uuid; BLERemoteCharacteristic* ch; uint16_t handle; char props[5]; };
struct GSvc  { String uuid; BLERemoteService* s; };
static std::vector<GChar> g_chars;
static std::vector<GSvc>  g_svcs;

static volatile bool g_notif = false;
static char g_notif_s[80] = {0};
static void notify_cb(BLERemoteCharacteristic* c, uint8_t* data, size_t len, bool isNotify) {
  (void)c; (void)isNotify;
  int p = 0;
  for (size_t i = 0; i < len && p < (int)sizeof(g_notif_s) - 3; i++)
    p += snprintf(g_notif_s + p, sizeof(g_notif_s) - p, "%02X ", data[i]);
  g_notif = true;
}

// 16-bit SIG short form of a standard base UUID, else the tail of a 128-bit one.
static String short_uuid(const String& full) {
  if (full.length() == 36 && full.endsWith("-0000-1000-8000-00805f9b34fb"))
    return String("0x") + full.substring(4, 8);
  if (full.length() <= 8) return full;
  return String("~") + full.substring(full.length() - 8);
}
// Friendly name for a SIG 16-bit UUID (service or characteristic); "" if custom.
static String sig_name(const String& full) {
  if (!(full.length() == 36 && full.endsWith("-0000-1000-8000-00805f9b34fb"))) return String();
  uint16_t u = (uint16_t)strtol(full.substring(4, 8).c_str(), nullptr, 16);
  switch (u) {
    case 0x1800: return "Generic Access";
    case 0x1801: return "Generic Attribute";
    case 0x1802: return "Immediate Alert";
    case 0x1803: return "Link Loss";
    case 0x1804: return "Tx Power";
    case 0x1805: return "Current Time";
    case 0x180A: return "Device Info";
    case 0x180D: return "Heart Rate";
    case 0x180F: return "Battery";
    case 0x1810: return "Blood Pressure";
    case 0x1811: return "Alert Notification";
    case 0x1812: return "HID";
    case 0x1816: return "Cycling Speed";
    case 0x1818: return "Cycling Power";
    case 0x1819: return "Location/Nav";
    case 0x181A: return "Environmental";
    case 0x181C: return "User Data";
    case 0x1822: return "Pulse Oximeter";
    case 0xFE2C: return "Google Fast Pair";
    case 0xFEAA: return "Eddystone";
    case 0xFD6F: return "Exposure Notif";
    case 0xFE59: return "Nordic DFU";
    case 0x2A00: return "Device Name";
    case 0x2A01: return "Appearance";
    case 0x2A04: return "Pref Conn Params";
    case 0x2A05: return "Service Changed";
    case 0x2A06: return "Alert Level";
    case 0x2A07: return "Tx Power Level";
    case 0x2A19: return "Battery Level";
    case 0x2A23: return "System ID";
    case 0x2A24: return "Model Number";
    case 0x2A25: return "Serial Number";
    case 0x2A26: return "Firmware Rev";
    case 0x2A27: return "Hardware Rev";
    case 0x2A28: return "Software Rev";
    case 0x2A29: return "Manufacturer";
    case 0x2A2A: return "IEEE Cert";
    case 0x2A2B: return "Current Time";
    case 0x2A37: return "Heart Rate Meas";
    case 0x2A38: return "Body Sensor Loc";
    case 0x2A46: return "New Alert";
    case 0x2A4A: return "HID Info";
    case 0x2A4B: return "Report Map";
    case 0x2A4D: return "HID Report";
    case 0x2A4E: return "Protocol Mode";
    case 0x2A50: return "PnP ID";
    case 0x2A6D: return "Pressure";
    case 0x2A6E: return "Temperature";
    case 0x2A6F: return "Humidity";
    default: return String();
  }
}

}  // namespace gatt_detail

class GattExplorerModule : public Module {
 public:
  const char* name() const override { return "BLE GATT Explorer"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 45; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::BLE);
    if (!client_) client_ = BLEDevice::createClient();
    doScan(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace gatt_detail;
    // WINPUT is a hex-value text field: del must erase ('\b' in text mode), not act as
    // the global Nav::BACK (del/backspace = back-to-menu everywhere else).
    if (board().input) board().input->setTextMode(st_ == WINPUT);
    switch (st_) {
      case DEVICES:  return devices(ctx);
      case SERVICES: return services(ctx);
      case CHARS:    return chars(ctx);
      case CDETAIL:  return cdetail(ctx);
      case WINPUT:   return winput(ctx);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    if (client_ && client_->isConnected()) client_->disconnect();
    gatt_detail::g_devs.clear();
    gatt_detail::g_svcs.clear();
    gatt_detail::g_chars.clear();
    radio().release();   // deinit(false) still deletes the underlying BLEClient
    client_ = nullptr;   // drop the now-dangling pointer so next enter() recreates it (UAF fix)
  }

 private:
  enum St { DEVICES, SERVICES, CHARS, CDETAIL, WINPUT };

  // ---- shared chrome ----
  void topbar(Display& d, const char* title) {
    d.fillRect(0, 0, d.width(), lay::px(d, 14), gatt_detail::BAR);   // V1: 14px bar, list starts at 16 (2px gap)
    d.setText(color::Cyan, gatt_detail::BAR, lay::body(d));          // V1: ambient size 1, cursor (2,3)
    d.text(lay::px(d, 2), lay::px(d, 3), title);
  }
  void footer(Display& d, const char* hint) {
    int H = d.height();
    d.fillRect(0, H - lay::px(d, 14), d.width(), lay::px(d, 14), gatt_detail::BAR);
    d.setText(gatt_detail::HINT, gatt_detail::BAR, lay::body(d));
    d.text(lay::px(d, 4), H - lay::px(d, 12), hint);
  }
  void centerMsg(Display& d, Color c, int y, const char* s) {
    d.setText(c, color::Black, lay::body(d));   // V1: ambient size 1 for all status lines
    d.text(lay::px(d, 8), y, s);
  }

  // ---- SCAN (blocking 4s, as V1) ----
  void doScan(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    g_devs.clear();
    d.clear(color::Black);
    topbar(d, "BLE GATT Explorer");
    centerMsg(d, color::Yellow, lay::px(d, 56), "Scanning BLE...");
    d.flush();
    BLEScan* scan = BLEDevice::getScan();
    scan->setAdvertisedDeviceCallbacks(&scb_, true);
    scan->setActiveScan(true); scan->setInterval(100); scan->setWindow(99);
    scan->start(4, false);
    scan->stop(); scan->clearResults();
    selD_ = topD_ = 0; st_ = DEVICES; dirty_ = true;
  }

  // ---- DEVICES list ----
  Tick devices(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.key == 'r' || ctx.key == 'R') { doScan(ctx); return Tick::CONTINUE; }
    if (!g_devs.empty()) {
      if (ctx.nav == Nav::UP   && selD_ > 0) { selD_--; dirty_ = true; }
      if (ctx.nav == Nav::DOWN && selD_ < (int)g_devs.size() - 1) { selD_++; dirty_ = true; }
      if (ctx.nav == Nav::SELECT) { connectSel(ctx); return Tick::CONTINUE; }
    }
    if (dirty_) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));   // body font for the row-pitch derivation
      const int lineH = d.fontHeight() + lay::px(d, 6), listY = lay::px(d, 16),
                maxVis = (H - listY - lay::px(d, 14)) / lineH;
      if (selD_ < topD_) topD_ = selD_;
      if (selD_ >= topD_ + maxVis) topD_ = selD_ - maxVis + 1;
      d.clear(theme().menuBg);
      char t[28]; snprintf(t, sizeof(t), "BLE devices (%d)", (int)g_devs.size());
      topbar(d, t);
      if (g_devs.empty()) centerMsg(d, color::Gray, lay::px(d, 56), "none - R=rescan");
      for (int i = 0; i < maxVis && (topD_ + i) < (int)g_devs.size(); i++) {
        int idx = topD_ + i, y = listY + i * lineH; Dev& dv = g_devs[idx];
        if (idx == selD_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        String nm = dv.name.length() ? dv.name : String(dv.addr.toString().c_str());
        char line[40]; snprintf(line, sizeof(line), "%-20.20s %d", nm.c_str(), dv.rssi);
        d.text(lay::px(d, 4), y + lay::px(d, 1), line);
      }
      footer(d, ";/. ENT=connect R=rescan BACK");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // ---- connect + enumerate services (blocking, guarded, as V1) ----
  void connectSel(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    Dev dev = g_devs[selD_];
    d.clear(color::Black); topbar(d, "Connecting...");
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 6), lay::px(d, 40), dev.addr.toString().c_str()); d.flush();
    if (client_->isConnected()) {
      client_->disconnect();
      for (int i = 0; i < 50 && client_->isConnected(); i++) delay(20);
    }
    delay(100);
    bool ok = client_->connect(dev.addr, dev.type);   // V1: pass advertised addr type (random/static-random resolve)
    if (!ok) {
      d.setText(color::Red, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 70), "Connect failed");
      d.flush(); delay(1200); dirty_ = true; return;
    }
    delay(200);
    g_svcs.clear(); g_chars.clear();
    std::map<std::string, BLERemoteService*>* svcs =
        client_->isConnected() ? client_->getServices() : nullptr;
    if (svcs) for (auto& sv : *svcs) {
      if (!client_->isConnected()) break;
      BLERemoteService* s = sv.second; if (!s) continue;
      if (g_svcs.size() >= 48) break;
      GSvc gs; gs.uuid = String(s->getUUID().toString().c_str()); gs.s = s;
      g_svcs.push_back(gs);
    }
    if (!client_->isConnected()) {
      d.clear(color::Black); topbar(d, "BLE GATT Explorer");
      centerMsg(d, color::Orange, lay::px(d, 56), "Device dropped the link");
      d.flush(); delay(1300); dirty_ = true; return;
    }
    selS_ = topS_ = 0; st_ = SERVICES; dirty_ = true;
  }

  // ---- SERVICES list ----
  Tick services(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (!client_->isConnected()) { backToDevices(); return Tick::CONTINUE; }
    if (ctx.nav == Nav::BACK) {
      client_->disconnect();
      for (int i = 0; i < 50 && client_->isConnected(); i++) delay(20);
      backToDevices(); return Tick::CONTINUE;
    }
    if (!g_svcs.empty()) {
      if (ctx.nav == Nav::UP   && selS_ > 0) { selS_--; dirty_ = true; }
      if (ctx.nav == Nav::DOWN && selS_ < (int)g_svcs.size() - 1) { selS_++; dirty_ = true; }
      if (ctx.nav == Nav::SELECT) { openService(ctx); return Tick::CONTINUE; }
    }
    if (dirty_) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));   // body font for the row-pitch derivation
      const int lineH = d.fontHeight() + lay::px(d, 5), listY = lay::px(d, 16),
                maxVis = (H - listY - lay::px(d, 14)) / lineH;
      if (selS_ < topS_) topS_ = selS_;
      if (selS_ >= topS_ + maxVis) topS_ = selS_ - maxVis + 1;
      d.clear(theme().menuBg);
      char t[24]; snprintf(t, sizeof(t), "Services (%d)", (int)g_svcs.size());
      topbar(d, t);
      if (g_svcs.empty()) centerMsg(d, color::Gray, lay::px(d, 56), "no services");
      for (int i = 0; i < maxVis && (topS_ + i) < (int)g_svcs.size(); i++) {
        int idx = topS_ + i, y = listY + i * lineH;
        if (idx == selS_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        String nm = sig_name(g_svcs[idx].uuid);
        char line[44];
        if (nm.length()) snprintf(line, sizeof(line), "%-8s %s", short_uuid(g_svcs[idx].uuid).c_str(), nm.c_str());
        else             snprintf(line, sizeof(line), "%s", short_uuid(g_svcs[idx].uuid).c_str());
        d.text(lay::px(d, 4), y + lay::px(d, 1), line);
      }
      footer(d, ";/. ENT=open BACK=disc");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // ---- open service -> lazily discover ITS characteristics (guarded) ----
  void openService(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    BLERemoteService* s = g_svcs[selS_].s;
    g_chars.clear(); partial_ = false;
    d.clear(color::Black); topbar(d, "Reading service..."); d.flush();
    if (!client_->isConnected() || ESP.getFreeHeap() < 14000) {
      partial_ = true;
    } else {
      std::map<std::string, BLERemoteCharacteristic*>* chs = s ? s->getCharacteristics() : nullptr;
      if (chs) for (auto& cc : *chs) {
        if (!client_->isConnected()) break;
        BLERemoteCharacteristic* ch = cc.second; if (!ch) continue;
        if (g_chars.size() >= 60 || ESP.getFreeHeap() < 9000) { partial_ = true; break; }
        GChar g; g.svc = g_svcs[selS_].uuid;
        g.uuid = String(ch->getUUID().toString().c_str());
        g.ch = ch; g.handle = ch->getHandle();
        int pi = 0;
        if (ch->canRead()) g.props[pi++] = 'R';
        if (ch->canWrite() || ch->canWriteNoResponse()) g.props[pi++] = 'W';
        if (ch->canNotify()) g.props[pi++] = 'N';
        if (ch->canIndicate()) g.props[pi++] = 'I';
        g.props[pi] = 0;
        g_chars.push_back(g);
      }
    }
    selC_ = topC_ = 0; st_ = CHARS; dirty_ = true;
  }

  // ---- CHARACTERISTICS list (this service only) ----
  Tick chars(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (!client_->isConnected()) { backToDevices(); return Tick::CONTINUE; }
    if (ctx.nav == Nav::BACK) { st_ = SERVICES; dirty_ = true; return Tick::CONTINUE; }
    if (!g_chars.empty()) {
      if (ctx.nav == Nav::UP   && selC_ > 0) { selC_--; dirty_ = true; }
      if (ctx.nav == Nav::DOWN && selC_ < (int)g_chars.size() - 1) { selC_++; dirty_ = true; }
      if (ctx.nav == Nav::SELECT) { last_ = ""; subscribed_ = false; st_ = CDETAIL; dirty_ = true; return Tick::CONTINUE; }
    }
    if (dirty_) {
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));   // body font for the row-pitch derivation
      const int lineH = d.fontHeight() + lay::px(d, 5), listY = lay::px(d, 16),
                maxVis = (H - listY - lay::px(d, 14)) / lineH;
      if (selC_ < topC_) topC_ = selC_;
      if (selC_ >= topC_ + maxVis) topC_ = selC_ - maxVis + 1;
      d.clear(theme().menuBg);
      char t[28]; snprintf(t, sizeof(t), "Chars (%d)%s", (int)g_chars.size(), partial_ ? " partial!" : "");
      topbar(d, t);
      if (g_chars.empty()) centerMsg(d, color::Gray, lay::px(d, 56), "no characteristics");
      for (int i = 0; i < maxVis && (topC_ + i) < (int)g_chars.size(); i++) {
        int idx = topC_ + i, y = listY + i * lineH; GChar& g = g_chars[idx];
        if (idx == selC_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
        String nm = sig_name(g.uuid);
        char line[48];
        if (nm.length()) snprintf(line, sizeof(line), "%-9s[%s] %s", short_uuid(g.uuid).c_str(), g.props, nm.c_str());
        else             snprintf(line, sizeof(line), "%-11s [%s]", short_uuid(g.uuid).c_str(), g.props);
        d.text(lay::px(d, 4), y + lay::px(d, 1), line);
      }
      footer(d, ";/. ENT=open BACK=disc");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // ---- CHARACTERISTIC detail: R / W / N ----
  Tick cdetail(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    if (!client_->isConnected()) { st_ = CHARS; dirty_ = true; return Tick::CONTINUE; }
    GChar& g = g_chars[selC_];
    if (ctx.nav == Nav::BACK) {
      if (subscribed_) g.ch->registerForNotify(nullptr);
      st_ = CHARS; dirty_ = true; return Tick::CONTINUE;
    }
    if ((ctx.key == 'r' || ctx.key == 'R' || ctx.nav == Nav::SELECT) && g.ch->canRead()) {   // SELECT = Nav alias for 'R' (read) on keyboard-less devices
      String v = g.ch->readValue();   // 3.x wrapper returns Arduino String
      String s = "RD "; char b[4];
      for (size_t i = 0; i < v.length() && i < 16; i++) { snprintf(b, sizeof(b), "%02X ", (uint8_t)v[i]); s += b; }
      last_ = s; dirty_ = true;
    }
    if ((ctx.key == 'w' || ctx.key == 'W' || ctx.nav == Nav::UP) && (g.ch->canWrite() || g.ch->canWriteNoResponse())) {   // UP = Nav alias for 'W' (write) on keyboard-less devices
      winbuf_ = ""; st_ = WINPUT; dirty_ = true; return Tick::CONTINUE;
    }
    if ((ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::DOWN) && g.ch->canNotify()) {   // DOWN = Nav alias for 'N' (notify) on keyboard-less devices
      subscribed_ = !subscribed_;
      g.ch->registerForNotify(subscribed_ ? notify_cb : nullptr);
      g_notif = false; dirty_ = true;
    }
    if (dirty_ || (g_notif && subscribed_)) {
      d.clear(color::Black); topbar(d, "Characteristic");
      d.setText(color::White, color::Black, lay::body(d));
      char l[56];
      snprintf(l, sizeof(l), "svc %s %.16s", short_uuid(g.svc).c_str(), sig_name(g.svc).c_str());
      d.text(lay::px(d, 4), lay::px(d, 18), l);
      snprintf(l, sizeof(l), "chr %s %.16s", short_uuid(g.uuid).c_str(), sig_name(g.uuid).c_str());
      d.text(lay::px(d, 4), lay::px(d, 30), l);
      snprintf(l, sizeof(l), "handle 0x%04X [%s]", g.handle, g.props);
      d.text(lay::px(d, 4), lay::px(d, 42), l);
      if (last_.length()) { d.setText(color::Yellow, color::Black, lay::body(d));
        snprintf(l, sizeof(l), "%.34s", last_.c_str()); d.text(lay::px(d, 4), lay::px(d, 58), l); }
      if (subscribed_) {
        d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 74), "SUBSCRIBED");
        if (g_notif) { d.setText(color::Cyan, color::Black, lay::body(d));
          snprintf(l, sizeof(l), "%.34s", g_notif_s); d.text(lay::px(d, 4), lay::px(d, 86), l); g_notif = false; }
      }
      footer(d, "R=read W=write N=notify BACK");
      d.flush(); dirty_ = false;
    }
    (void)W; (void)H;
    return Tick::CONTINUE;
  }

  // ---- hex write input (device-agnostic replacement for V1 getUserInput) ----
  Tick winput(Context& ctx) {
    using namespace gatt_detail;
    Display& d = ctx.display;
    GChar& g = g_chars[selC_];
    if (ctx.nav == Nav::BACK) { st_ = CDETAIL; dirty_ = true; return Tick::CONTINUE; }
    if (ctx.key) {
      if (ctx.key == '\b') { if (winbuf_.length()) winbuf_.remove(winbuf_.length() - 1); dirty_ = true; }
      else if (ctx.key == '\r' || ctx.key == '\n' || ctx.nav == Nav::SELECT) { /* handled below */ }
      else if (winbuf_.length() < 47) { winbuf_ += ctx.key; dirty_ = true; }
    }
    if (ctx.nav == Nav::SELECT || ctx.key == '\r' || ctx.key == '\n') {
      uint8_t buf[32]; int n = 0;
      String hx = winbuf_;
      auto hv = [](char c)->int{ if(c>='0'&&c<='9')return c-'0'; c|=0x20; if(c>='a'&&c<='f')return c-'a'+10; return -1; };
      for (int i = 0; i + 1 < (int)hx.length() && n < 32; ) {
        int hi = hv(hx[i]); if (hi < 0) { i++; continue; }
        int lo = hv(hx[i+1]); if (lo < 0) { i++; continue; }
        buf[n++] = (uint8_t)((hi << 4) | lo); i += 2;
      }
      if (n > 0 && client_->isConnected()) { g.ch->writeValue(buf, n, true); last_ = String("WR ") + n + "B sent"; }
      else last_ = "WR: no hex";
      st_ = CDETAIL; dirty_ = true; return Tick::CONTINUE;
    }
    if (dirty_) {
      d.clear(color::Black); topbar(d, "Write hex");
      d.setText(color::White, color::Black, lay::body(d));
      d.text(lay::px(d, 4), lay::px(d, 24), "bytes e.g. 01 ff a0 :");
      d.setText(color::Yellow, color::Black, lay::body(d));
      char l[52]; snprintf(l, sizeof(l), "%.46s_", winbuf_.c_str()); d.text(lay::px(d, 4), lay::px(d, 44), l);
      footer(d, "type hex  ENT=send  BACK=cancel");
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  void backToDevices() { st_ = DEVICES; dirty_ = true; }

  static BLEClient*       client_;
  gatt_detail::ScanCB     scb_;
  St       st_ = DEVICES;
  bool     dirty_ = true, partial_ = false, subscribed_ = false;
  int      selD_ = 0, topD_ = 0, selS_ = 0, topS_ = 0, selC_ = 0, topC_ = 0;
  String   last_, winbuf_;
};

inline BLEClient* GattExplorerModule::client_ = nullptr;

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class GattExplorerModule : public Module {
 public:
  const char* name() const override { return "BLE GATT Explorer"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
