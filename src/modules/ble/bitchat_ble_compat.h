#pragma once
// Tab5 (ESP32-P4) BLE object-API compatibility shim for bitchat_poison.
//
// The P4 has no native BLE radio; it lives on the C6 (c6_ble.h: scan / client / advertise +
// the node GATT server added in evil_gatts.c). bitchat was written against the Arduino/NimBLE
// object API (BLEClient / BLERemoteCharacteristic / BLEServer / BLECharacteristic / ...). Rather
// than rewrite ~40 call sites, this header re-exposes exactly the subset bitchat uses, backed by
// C6BLE, so the module body is unchanged. Only compiled on BOARD_TAB5.
//
// Limits of the C6 bridge (acceptable for V2.0.0): GATT writes cap at 240 bytes (no long-write),
// so bitchat file-transfer fragments (CHUNK=400) truncate; chat/announce packets are small and
// fine. The node server advertises the fixed bitchat SVC/CHR UUID baked into evil_gatts.c.
#if defined(BOARD_TAB5)
#include <string>
#include <cstring>
#include <cstdint>
#include "../../core/c6_ble.h"

// NimBLE symbols bitchat references directly. The P4 Arduino core still SHIPS the NimBLE host
// C headers (the controller just never runs), so ble_gap_conn_cancel() is declared + linkable
// there (a harmless no-op without a controller). Use it when present; stub it otherwise.
#if defined(__has_include) && __has_include(<host/ble_gap.h>)
#include <host/ble_gap.h>
#else
inline void ble_gap_conn_cancel() {}
#endif
#ifndef BLE_OWN_ADDR_PUBLIC
#define BLE_OWN_ADDR_PUBLIC 0
#endif

// ---- BLEUUID: lowercase dashed string, matching c6_ble uuidToStr ----
class BLEUUID {
 public:
  std::string s;
  BLEUUID() {}
  BLEUUID(const char* u)        { set(u ? std::string(u) : std::string()); }
  BLEUUID(const std::string& u) { set(u); }
  void set(std::string x) { for (char& c : x) if (c >= 'A' && c <= 'F') c = (char)(c + 32); s = x; }
  const std::string& str() const { return s; }
  operator std::string() const { return s; }
};

using BLEAdvertisedDevice = C6BLE::AdvDevice;

// ---- scan ----
class BLEScanResults {
 public:
  std::vector<BLEAdvertisedDevice> devs;
  int getCount() { return (int)devs.size(); }
  BLEAdvertisedDevice getDevice(int i) { return devs[i]; }
};

namespace bitchat_c6 {
inline BLEScanResults& scanBuf() { static BLEScanResults r; return r; }
class ScanCollect : public C6BLE::ScanCallbacks {
 public:
  void onResult(C6BLE::AdvDevice& d) override { scanBuf().devs.push_back(d); }
};
inline ScanCollect& collector() { static ScanCollect c; return c; }
}

class BLEScan {
 public:
  bool active_ = true;
  void setActiveScan(bool a) { active_ = a; }
  void setInterval(int) {}
  void setWindow(int) {}
  BLEScanResults* start(uint32_t secs, bool) {
    bitchat_c6::scanBuf().devs.clear();
    C6BLE::setScanCallbacks(&bitchat_c6::collector());
    C6BLE::scanStart(active_, 160, 160);
    uint32_t t0 = millis();
    while (millis() - t0 < secs * 1000) delay(20);
    C6BLE::scanStop();
    C6BLE::setScanCallbacks(nullptr);
    return &bitchat_c6::scanBuf();
  }
  void clearResults() { bitchat_c6::scanBuf().devs.clear(); }
};

// ---- GATT client (central) ----
// bitchat's notify callback shape; forwarded from the C6 handle-based NotifyCb.
class BLERemoteCharacteristic;
typedef void (*BitchatNotifyFn)(BLERemoteCharacteristic*, uint8_t*, size_t, bool);

namespace bitchat_c6 {
inline C6BLE::Client& client() { static C6BLE::Client c; return c; }
inline BitchatNotifyFn& notifyFn() { static BitchatNotifyFn f = nullptr; return f; }
inline void notifyTrampoline(uint16_t, const uint8_t* d, size_t n) {
  if (notifyFn()) notifyFn()(nullptr, (uint8_t*)d, n, true);   // bitchat cbs ignore the char ptr
}
}

class BLERemoteCharacteristic {
 public:
  uint16_t valHandle = 0;
  uint8_t  props = 0;
  bool canNotify() const { return (props & 0x10) != 0; }   // BLE_GATT_CHR_PROP_NOTIFY
  bool writeValue(uint8_t* data, size_t len, bool response) {
    return bitchat_c6::client().write(valHandle, data, len, response);
  }
  void registerForNotify(BitchatNotifyFn cb) {
    bitchat_c6::notifyFn() = cb;
    bitchat_c6::client().setNotifyCb(cb ? bitchat_c6::notifyTrampoline : nullptr);
    bitchat_c6::client().subscribe((uint16_t)(valHandle + 1), cb != nullptr);  // CCCD = value handle + 1
  }
};

class BLERemoteService {
 public:
  BLERemoteCharacteristic* getCharacteristic(const BLEUUID& uuid) {
    const C6BLE::GattChr* c = bitchat_c6::client().findChar(uuid.str());
    if (!c) return nullptr;
    static BLERemoteCharacteristic chr;   // single reused char (bitchat holds one chr_)
    chr.valHandle = c->valHandle; chr.props = c->props;
    return &chr;
  }
};

class BLEClient {
 public:
  bool connect(BLEAdvertisedDevice* dev) {
    if (!dev) return false;
    uint8_t mac[6]; memcpy(mac, dev->getAddress().getNative(), 6);   // MSB-first
    return bitchat_c6::client().connect(mac, dev->getAddressType());
  }
  bool isConnected() { return bitchat_c6::client().connected(); }
  void disconnect() { bitchat_c6::client().disconnect(); }
  void setMTU(uint16_t) {}   // C6 link MTU is fixed; writes chunk at 240
  BLERemoteService* getService(const BLEUUID& uuid) {
    auto& c = bitchat_c6::client();
    if (!c.discoverServices()) return nullptr;
    const C6BLE::GattSvc* s = c.findSvc(uuid.str());
    if (!s) return nullptr;
    if (!c.discoverChars(s->start, s->end)) return nullptr;
    static BLERemoteService svc;
    return &svc;
  }
};

// ---- GATT server (node) ----
class BLEServer; class BLECharacteristic;
class BLEServerCallbacks { public: virtual ~BLEServerCallbacks() {} virtual void onConnect(BLEServer*) {} virtual void onDisconnect(BLEServer*) {} };
class BLECharacteristicCallbacks { public: virtual ~BLECharacteristicCallbacks() {} virtual void onWrite(BLECharacteristic*) {} };
class BLE2902 { public: BLE2902() {} };   // CCCD descriptor: the C6 char already has one

namespace bitchat_c6 {
inline C6BLE::Node& node() { static C6BLE::Node n; return n; }
inline BLEServer*&  srvPtr() { static BLEServer* p = nullptr; return p; }
inline BLECharacteristic*& chrPtr() { static BLECharacteristic* p = nullptr; return p; }
inline BLEServerCallbacks*& srvCb() { static BLEServerCallbacks* p = nullptr; return p; }
inline BLECharacteristicCallbacks*& chrCb() { static BLECharacteristicCallbacks* p = nullptr; return p; }
void nodeWriteTramp(const uint8_t* d, size_t n);   // defined after BLECharacteristic
void nodeConnTramp(bool connected);
}

class BLECharacteristic {
 public:
  static const uint32_t PROPERTY_READ     = 0x01;
  static const uint32_t PROPERTY_WRITE    = 0x02;
  static const uint32_t PROPERTY_WRITE_NR = 0x04;
  static const uint32_t PROPERTY_NOTIFY   = 0x10;
  std::string value_;
  void setValue(uint8_t* data, size_t len) { value_.assign((const char*)data, len); }
  std::string getValue() { return value_; }
  void notify() { bitchat_c6::node().notify((const uint8_t*)value_.data(), value_.size()); }
  void addDescriptor(BLE2902*) {}
  void setCallbacks(BLECharacteristicCallbacks* cb) { bitchat_c6::chrCb() = cb; }
};

class BLEService {
 public:
  BLECharacteristic* createCharacteristic(const char*, uint32_t) {
    static BLECharacteristic chr;
    bitchat_c6::chrPtr() = &chr;
    return &chr;
  }
  BLECharacteristic* createCharacteristic(const BLEUUID&, uint32_t p) { return createCharacteristic((const char*)nullptr, p); }
  void start() {}
};

class BLEServer {
 public:
  void setCallbacks(BLEServerCallbacks* cb) { bitchat_c6::srvCb() = cb; }
  BLEService* createService(const char*)       { static BLEService s; return &s; }
  BLEService* createService(const BLEUUID&)    { static BLEService s; return &s; }
};

namespace bitchat_c6 {
inline void nodeWriteTramp(const uint8_t* d, size_t n) {
  if (chrPtr() && chrCb()) { chrPtr()->setValue((uint8_t*)d, n); chrCb()->onWrite(chrPtr()); }
}
inline void nodeConnTramp(bool connected) {
  if (!srvCb()) return;
  if (connected) srvCb()->onConnect(srvPtr()); else srvCb()->onDisconnect(srvPtr());
}
}

class BLEAdvertising {
 public:
  void addServiceUUID(const char*) {}       // the C6 node advertises the fixed bitchat svc
  void addServiceUUID(const BLEUUID&) {}
  void setScanResponse(bool) {}
};

// ---- BLEDevice facade ----
namespace BLEDevice {
inline BLEClient* createClient() { static BLEClient c; return &c; }
inline BLEServer* createServer() {
  static BLEServer s; bitchat_c6::srvPtr() = &s;
  bitchat_c6::node().setWriteCb(bitchat_c6::nodeWriteTramp);
  bitchat_c6::node().setConnCb(bitchat_c6::nodeConnTramp);
  return &s;
}
inline BLEScan* getScan() { static BLEScan s; return &s; }
inline BLEAdvertising* getAdvertising() { static BLEAdvertising a; return &a; }
inline void startAdvertising() { bitchat_c6::node().begin(); }   // SRV_START -> C6 advertises connectable
inline void stopAdvertising()  { bitchat_c6::node().stop(); }
inline void setOwnAddrType(uint8_t) {}
inline bool getInitialized() { return true; }
inline void init(const char*) {}
}

#endif  // BOARD_TAB5
