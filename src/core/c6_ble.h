// =====================================================================
// c6ble.h — BLE natif via le C6 (esp-hosted custom RPC).
//
// Le P4 ne peut pas faire tourner la stack BT (mempool HCI hote > RAM DMA
// interne plafonnee ~64KB). Tout le BLE s'execute sur le C6 (NimBLE host+ctrl
// local, cf. slave/main/evil_ble.c) et dialogue avec le P4 en custom RPC.
//
// Cote P4, ce header reproduit l'API Arduino-BLE utilisee par les features
// (scan + advertise) : classe AdvDevice facon BLEAdvertisedDevice, callbacks
// objet facon BLEAdvertisedDeviceCallbacks. Conversion des features = minimale.
//
// IDs RPC (doivent coller a evil_ble.c) :
//   0x4601 SCAN  (P4->C6)   0x4602 ADV (P4->C6)   0x4603 SETMAC (P4->C6)
//   0x4620 ADVRPT(C6->P4)   0x4621 STATUS (C6->P4)
// =====================================================================
#pragma once
// Ported from V1 (Evil-M5Tab/c6ble.h) into the V2 modular firmware. Tab5 only: BLE runs on the
// ESP32-C6 (NimBLE host+ctrl in slave/main/evil_ble.c) and dialogues with the P4 via ESP-Hosted
// custom RPC. This header reproduces the Arduino-BLE API the modules use (scan + advertise +
// GATT client + HID), so a module needs only a BOARD_TAB5 swap to C6BLE::*.
#if defined(BOARD_TAB5)
#include <Arduino.h>
#include <string>
#include <vector>
#include <functional>
#include <esp_err.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

// ESP-Hosted custom-data channel (exported by the Arduino esp-hosted lib).
extern "C" {
  esp_err_t esp_hosted_send_custom_data(uint32_t msg_id, const uint8_t* data, size_t len);
  esp_err_t esp_hosted_register_custom_callback(uint32_t msg_id,
      void (*cb)(uint32_t id, const uint8_t* data, size_t len, void* ctx), void* ctx);
}

namespace C6BLE {

static const uint32_t MSG_SCAN   = 0x4601u;
static const uint32_t MSG_ADV    = 0x4602u;
static const uint32_t MSG_SETMAC = 0x4603u;
static const uint32_t MSG_ADVRPT = 0x4620u;
static const uint32_t MSG_STATUS = 0x4621u;

// ---- UUID minimal (toString/equals) ----
struct Uuid {
  std::string s;
  Uuid() {}
  Uuid(const std::string& v) : s(v) {}
  std::string toString() const { return s; }
  bool equals(const Uuid& o) const { return s == o.s; }
  bool operator==(const Uuid& o) const { return s == o.s; }
};

// ---- Adresse facon BLEAddress (MSB-first comme Arduino) ----
struct Addr {
  uint8_t v[6] = {0};   // stocke MSB-first (deja inverse depuis NimBLE LE)
  Addr() {}
  Addr(const uint8_t le[6]) { for (int i=0;i<6;i++) v[i]=le[5-i]; }
  uint8_t* getNative() { return v; }   // MSB-first, comme BLEAddress (non-const)
  const uint8_t* getNative() const { return v; }
  std::string toString() const {
    char b[18];
    snprintf(b,sizeof(b),"%02x:%02x:%02x:%02x:%02x:%02x",v[0],v[1],v[2],v[3],v[4],v[5]);
    return std::string(b);
  }
  bool operator==(const Addr& o) const { return memcmp(v,o.v,6)==0; }
};

// ---- Un report d'advertisement, API facon BLEAdvertisedDevice ----
class AdvDevice {
public:
  uint8_t  _mac_le[6] = {0};
  uint8_t  _addrType  = 0;
  int8_t   _rssi      = 0;
  uint8_t  _evtType   = 0;
  uint8_t  _payload[31]= {0};
  uint8_t  _plen      = 0;

  int      getRSSI()        const { return _rssi; }
  Addr     getAddress()     const { return Addr(_mac_le); }
  uint8_t  getAddressType() const { return _addrType; }
  uint8_t* getPayload()           { return _payload; }       // non-const (comme BLEAdvertisedDevice)
  const uint8_t* getPayload() const { return _payload; }
  size_t   getPayloadLength() const { return _plen; }

  // --- recherche d'une AD structure par type ---
  const uint8_t* _findAD(uint8_t type, uint8_t* outLen) const {
    size_t i = 0;
    while (i + 1 < _plen) {
      uint8_t len = _payload[i];
      if (len == 0) break;
      if (i + 1 + (len) > _plen + 1) break;
      uint8_t t = _payload[i+1];
      if (t == type) { if (outLen) *outLen = (len>0)?(len-1):0; return &_payload[i+2]; }
      i += len + 1;
    }
    if (outLen) *outLen = 0;
    return nullptr;
  }

  bool haveName() const { uint8_t l; return _findAD(0x09,&l)||_findAD(0x08,&l); }
  std::string getName() const {
    uint8_t l=0; const uint8_t* p=_findAD(0x09,&l); if(!p){p=_findAD(0x08,&l);}
    if(!p||!l) return std::string();
    return std::string((const char*)p, l);
  }

  bool haveManufacturerData() const { uint8_t l; return _findAD(0xFF,&l)!=nullptr; }
  std::string getManufacturerData() const {
    uint8_t l=0; const uint8_t* p=_findAD(0xFF,&l);
    if(!p||!l) return std::string();
    return std::string((const char*)p, l);
  }

  bool haveServiceUUID() const { uint8_t l; return _findAD(0x03,&l)||_findAD(0x02,&l)||_findAD(0x07,&l)||_findAD(0x06,&l); }
  Uuid getServiceUUID() const {
    uint8_t l=0; const uint8_t* p=_findAD(0x03,&l); if(!p)p=_findAD(0x02,&l);
    if(p&&l>=2){ char b[8]; snprintf(b,sizeof(b),"%04x",(unsigned)(p[0]|(p[1]<<8))); return Uuid(b); }
    p=_findAD(0x07,&l); if(!p)p=_findAD(0x06,&l);
    if(p&&l>=16){ char b[40]; snprintf(b,sizeof(b),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        p[15],p[14],p[13],p[12],p[11],p[10],p[9],p[8],p[7],p[6],p[5],p[4],p[3],p[2],p[1],p[0]);
      return Uuid(b); }
    return Uuid();
  }

  // teste si un service-UUID (court "fe2c" ou 128-bit complet) est annonce
  // dans les listes de service-UUID (AD 0x02/0x03 16-bit, 0x06/0x07 128-bit).
  bool isAdvertisingService(const std::string& want) const {
    auto low=[](std::string x){ for(char&c:x) if(c>='A'&&c<='F') c=(char)(c+32); return x; };
    std::string wfull = low(want);
    std::string w16 = (wfull.size()==36) ? wfull.substr(4,4) : wfull;  // base-UUID 16-bit
    uint8_t l;
    for (uint8_t t=0x02; t<=0x03; t++){ l=0; const uint8_t* p=_findAD(t,&l);
      for (int i=0;p&&i+1<l;i+=2){ char b[8]; snprintf(b,sizeof(b),"%04x",(unsigned)(p[i]|(p[i+1]<<8))); if(w16==b) return true; } }
    for (uint8_t t=0x06; t<=0x07; t++){ l=0; const uint8_t* p=_findAD(t,&l);
      for (int i=0;p&&i+15<l;i+=16){ char b[40]; snprintf(b,sizeof(b),
          "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
          p[i+15],p[i+14],p[i+13],p[i+12],p[i+11],p[i+10],p[i+9],p[i+8],p[i+7],p[i+6],p[i+5],p[i+4],p[i+3],p[i+2],p[i+1],p[i+0]);
        if(wfull==b) return true; } }
    return false;
  }

  // Service data (AD 0x16 = 16-bit UUID + data)
  int getServiceDataCount() const { uint8_t l; return _findAD(0x16,&l)?1:0; }
  Uuid getServiceDataUUID(int=0) const {
    uint8_t l=0; const uint8_t* p=_findAD(0x16,&l);
    if(p&&l>=2){ char b[8]; snprintf(b,sizeof(b),"%04x",(unsigned)(p[0]|(p[1]<<8))); return Uuid(b);} return Uuid();
  }
  std::string getServiceData(int=0) const {
    uint8_t l=0; const uint8_t* p=_findAD(0x16,&l);
    if(p&&l>2) return std::string((const char*)(p+2), l-2); return std::string();
  }

  std::string toString() const {
    std::string s = "Addr: " + getAddress().toString();
    char r[24]; snprintf(r,sizeof(r),", RSSI: %d", _rssi); s += r;
    if (haveName()) s += ", Name: " + getName();
    return s;
  }
};

// ---- callbacks objet facon BLEAdvertisedDeviceCallbacks ----
class ScanCallbacks {
public:
  virtual void onResult(AdvDevice& dev) = 0;
  virtual ~ScanCallbacks() {}
};

// ================= etat interne =================
namespace detail {
  typedef struct { uint8_t addr_type; uint8_t mac[6]; int8_t rssi; uint8_t evt; uint8_t dlen; uint8_t data[31]; } RawRpt;
  inline QueueHandle_t&  q()        { static QueueHandle_t v=nullptr; return v; }
  inline TaskHandle_t&   task()     { static TaskHandle_t v=nullptr; return v; }
  inline ScanCallbacks*& cb()       { static ScanCallbacks* v=nullptr; return v; }
  inline volatile bool&  synced()   { static volatile bool v=false; return v; }
  inline bool&           reg()      { static bool v=false; return v; }

  inline void rpt_cb(uint32_t, const uint8_t* d, size_t len, void*) {
    if (len < 10) return;
    RawRpt it;
    it.addr_type = d[0];
    memcpy(it.mac, d+1, 6);
    it.rssi = (int8_t)d[7];
    it.evt  = d[8];
    uint8_t dl = d[9]; if (dl>31) dl=31; if ((size_t)(10+dl)>len) dl=(uint8_t)(len-10);
    it.dlen = dl; if (dl) memcpy(it.data, d+10, dl);
    if (q()) xQueueSend(q(), &it, 0);
  }
  inline void status_cb(uint32_t, const uint8_t* d, size_t len, void*) {
    if (len >= 1 && d[0]==1) synced()=true;
  }
  inline void worker(void*) {
    RawRpt it;
    AdvDevice dev;
    for (;;) {
      if (xQueueReceive(q(), &it, portMAX_DELAY)==pdTRUE) {
        ScanCallbacks* c = cb();
        if (!c) continue;
        memcpy(dev._mac_le, it.mac, 6);
        dev._addrType = it.addr_type;
        dev._rssi = it.rssi;
        dev._evtType = it.evt;
        dev._plen = it.dlen;
        memcpy(dev._payload, it.data, it.dlen);
        c->onResult(dev);
      }
    }
  }
}

// ================= API publique =================
inline void begin() {
  if (detail::reg()) return;
  detail::q() = xQueueCreate(32, sizeof(detail::RawRpt));
  if (detail::q()) xTaskCreatePinnedToCore(detail::worker, "c6ble", 8192, NULL, 4, &detail::task(), 0);
  esp_hosted_register_custom_callback(MSG_ADVRPT, detail::rpt_cb, NULL);
  esp_hosted_register_custom_callback(MSG_STATUS, detail::status_cb, NULL);
  detail::reg() = true;
}

inline bool synced() { return detail::synced(); }

inline void setScanCallbacks(ScanCallbacks* c) { detail::cb() = c; }

inline bool scanStart(bool active, uint16_t itvl=160, uint16_t win=160) {
  begin();
  uint8_t cmd[6] = { 1, (uint8_t)(active?1:0),
                     (uint8_t)(itvl&0xff),(uint8_t)(itvl>>8),
                     (uint8_t)(win&0xff),(uint8_t)(win>>8) };
  return esp_hosted_send_custom_data(MSG_SCAN, cmd, 6) == ESP_OK;
}
inline bool scanStop() {
  uint8_t cmd[1] = { 0 };
  return esp_hosted_send_custom_data(MSG_SCAN, cmd, 1) == ESP_OK;
}

// Advertise legacy brut : payload (<=31), MAC random optionnel.
inline bool advRaw(const uint8_t* data, uint8_t len, const uint8_t* mac6=nullptr,
                   bool connectable=false, uint16_t imin=0x20, uint16_t imax=0x20) {
  if (len > 31) len = 31;
  uint8_t cmd[14 + 31];
  cmd[0] = 1;                       // enable
  cmd[1] = connectable ? 1 : 0;
  cmd[2] = (uint8_t)(imin&0xff); cmd[3] = (uint8_t)(imin>>8);
  cmd[4] = (uint8_t)(imax&0xff); cmd[5] = (uint8_t)(imax>>8);
  cmd[6] = mac6 ? 1 : 0;
  // MAC donnee en MSB-first (API esp_ble_gap) -> inversee en LSB-first pour NimBLE.
  if (mac6) { for (int i=0;i<6;i++) cmd[7+i] = mac6[5-i]; } else memset(cmd+7, 0, 6);
  cmd[13] = len;
  if (len) memcpy(cmd+14, data, len);
  return esp_hosted_send_custom_data(MSG_ADV, cmd, 14 + len) == ESP_OK;
}
inline bool advStop() {
  uint8_t cmd[1] = { 0 };
  return esp_hosted_send_custom_data(MSG_ADV, cmd, 1) == ESP_OK;
}
inline bool setMac(const uint8_t* mac6) {
  uint8_t le[6]; for (int i=0;i<6;i++) le[i] = mac6[5-i];   // MSB-first -> LSB-first NimBLE
  return esp_hosted_send_custom_data(MSG_SETMAC, le, 6) == ESP_OK;
}

// ================= GATT CLIENT (central), API bloquante facon BLEClient =======
static const uint32_t MSG_CONNECT=0x4610u, MSG_DISCONNECT=0x4611u, MSG_DISCSVC=0x4612u,
  MSG_DISCCHR=0x4613u, MSG_READ=0x4614u, MSG_WRITE=0x4615u, MSG_SUBSCRIBE=0x4616u, MSG_SECURE=0x4617u;
static const uint32_t MSG_CONNECTED=0x4630u, MSG_DISCONNECTED=0x4631u, MSG_SVC=0x4632u,
  MSG_CHR=0x4633u, MSG_DISCDONE=0x4634u, MSG_READRES=0x4635u, MSG_WRITERES=0x4636u, MSG_NOTIFY=0x4637u, MSG_ENCDONE=0x4638u;

struct GattSvc { uint16_t start, end; std::string uuid; };
struct GattChr { uint16_t defHandle, valHandle; uint8_t props; std::string uuid; };
typedef void (*NotifyCb)(uint16_t handle, const uint8_t* data, size_t len);

namespace gdetail {
  struct State {
    volatile bool connected=false;
    volatile uint16_t connHandle=0xFFFF;
    volatile int lastStatus=-1;
    SemaphoreHandle_t evConnect=nullptr, evDisc=nullptr, evRead=nullptr, evWrite=nullptr, evEnc=nullptr;
    std::vector<GattSvc>* svcs=nullptr;
    std::vector<GattChr>* chrs=nullptr;
    volatile int discWhat=0;
    uint8_t readBuf[251]; volatile int readLen=0; volatile int readStatus=-1;
    volatile int writeStatus=-1;
    volatile int encStatus=-1;
    NotifyCb notifyCb=nullptr;
    bool reg=false;
  };
  inline State& S(){ static State s; return s; }
  inline std::string uuidToStr(const uint8_t* u, int ul){
    char b[40];
    if (ul==2) snprintf(b,sizeof(b),"%04x",(unsigned)(u[0]|(u[1]<<8)));
    else if (ul==4) snprintf(b,sizeof(b),"%08x",(unsigned)(u[0]|(u[1]<<8)|(u[2]<<16)|((uint32_t)u[3]<<24)));
    else snprintf(b,sizeof(b),"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
      u[15],u[14],u[13],u[12],u[11],u[10],u[9],u[8],u[7],u[6],u[5],u[4],u[3],u[2],u[1],u[0]);
    return std::string(b);
  }
  inline void onConnected(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<3)return; S().lastStatus=d[0]; S().connHandle=d[1]|(d[2]<<8); S().connected=(d[0]==0);
    if(S().evConnect) xSemaphoreGive(S().evConnect);
  }
  inline void onDisconnected(uint32_t,const uint8_t*d,size_t len,void*){
    S().connected=false;
    // debloque TOUS les waiters en attente (sinon timeout 6s si le pair drop).
    S().readStatus=-1; S().writeStatus=-1; S().encStatus=-1;
    if(S().evConnect) xSemaphoreGive(S().evConnect);
    if(S().evDisc) xSemaphoreGive(S().evDisc);
    if(S().evRead) xSemaphoreGive(S().evRead);
    if(S().evWrite) xSemaphoreGive(S().evWrite);
    if(S().evEnc) xSemaphoreGive(S().evEnc);
  }
  inline void onSvc(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<7||!S().svcs)return; GattSvc s; s.start=d[2]|(d[3]<<8); s.end=d[4]|(d[5]<<8);
    int ul=d[6]; if((size_t)(7+ul)>len) ul=(int)len-7; if(ul<0)ul=0; s.uuid=uuidToStr(d+7,ul); S().svcs->push_back(s);
  }
  inline void onChr(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<8||!S().chrs)return; GattChr c; c.defHandle=d[2]|(d[3]<<8); c.valHandle=d[4]|(d[5]<<8); c.props=d[6];
    int ul=d[7]; if((size_t)(8+ul)>len) ul=(int)len-8; if(ul<0)ul=0; c.uuid=uuidToStr(d+8,ul); S().chrs->push_back(c);
  }
  inline void onDiscDone(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<4)return; S().discWhat=d[2]; if(S().evDisc) xSemaphoreGive(S().evDisc);
  }
  inline void onReadRes(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<5)return; S().readStatus=d[4]; int n=(int)len-5; if(n>251)n=251; if(n<0)n=0;
    memcpy(S().readBuf,d+5,n); S().readLen=n; if(S().evRead) xSemaphoreGive(S().evRead);
  }
  inline void onWriteRes(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<5)return; S().writeStatus=d[4]; if(S().evWrite) xSemaphoreGive(S().evWrite);
  }
  inline void onNotify(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<5)return; uint16_t h=d[2]|(d[3]<<8); if(S().notifyCb) S().notifyCb(h,d+5,len-5);
  }
  inline void onEncDone(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<3)return; S().encStatus=d[2]; if(S().evEnc) xSemaphoreGive(S().evEnc);
  }
  inline void ensureReg(){
    State& s=S(); if(s.reg)return;
    s.evConnect=xSemaphoreCreateBinary(); s.evDisc=xSemaphoreCreateBinary();
    s.evRead=xSemaphoreCreateBinary(); s.evWrite=xSemaphoreCreateBinary(); s.evEnc=xSemaphoreCreateBinary();
    esp_hosted_register_custom_callback(MSG_CONNECTED, onConnected, NULL);
    esp_hosted_register_custom_callback(MSG_DISCONNECTED, onDisconnected, NULL);
    esp_hosted_register_custom_callback(MSG_SVC, onSvc, NULL);
    esp_hosted_register_custom_callback(MSG_CHR, onChr, NULL);
    esp_hosted_register_custom_callback(MSG_DISCDONE, onDiscDone, NULL);
    esp_hosted_register_custom_callback(MSG_READRES, onReadRes, NULL);
    esp_hosted_register_custom_callback(MSG_WRITERES, onWriteRes, NULL);
    esp_hosted_register_custom_callback(MSG_NOTIFY, onNotify, NULL);
    esp_hosted_register_custom_callback(MSG_ENCDONE, onEncDone, NULL);
    s.reg=true;
  }
}

class Client {
public:
  std::vector<GattSvc> services;
  std::vector<GattChr> chars;
  uint16_t connHandle=0xFFFF;

  bool connect(const uint8_t* mac6_msb, uint8_t addrType, uint32_t timeoutMs=8000){
    begin(); gdetail::ensureReg();
    gdetail::S().connected=false; gdetail::S().lastStatus=-1;
    xSemaphoreTake(gdetail::S().evConnect,0);
    uint8_t cmd[7]; cmd[0]=addrType; for(int i=0;i<6;i++) cmd[1+i]=mac6_msb[5-i];  // MSB->LSB NimBLE
    esp_hosted_send_custom_data(MSG_CONNECT, cmd, 7);
    if(xSemaphoreTake(gdetail::S().evConnect, pdMS_TO_TICKS(timeoutMs))!=pdTRUE) return false;
    connHandle=gdetail::S().connHandle;
    return gdetail::S().connected;
  }
  bool connected(){ return gdetail::S().connected; }
  void disconnect(){
    if(!gdetail::S().connected) return;
    xSemaphoreTake(gdetail::S().evConnect,0);
    uint8_t cmd[2]={(uint8_t)connHandle,(uint8_t)(connHandle>>8)};
    esp_hosted_send_custom_data(MSG_DISCONNECT, cmd, 2);
    xSemaphoreTake(gdetail::S().evConnect, pdMS_TO_TICKS(2000));
    gdetail::S().connected=false;
  }
  bool discoverServices(uint32_t timeoutMs=6000){
    services.clear(); gdetail::S().svcs=&services; gdetail::S().discWhat=0;
    xSemaphoreTake(gdetail::S().evDisc,0);
    uint8_t cmd[2]={(uint8_t)connHandle,(uint8_t)(connHandle>>8)};
    esp_hosted_send_custom_data(MSG_DISCSVC, cmd, 2);
    bool ok=xSemaphoreTake(gdetail::S().evDisc, pdMS_TO_TICKS(timeoutMs))==pdTRUE;
    gdetail::S().svcs=nullptr; return ok;
  }
  bool discoverChars(uint16_t start,uint16_t end,uint32_t timeoutMs=6000){
    chars.clear(); gdetail::S().chrs=&chars;
    xSemaphoreTake(gdetail::S().evDisc,0);
    uint8_t cmd[6]={(uint8_t)connHandle,(uint8_t)(connHandle>>8),(uint8_t)start,(uint8_t)(start>>8),(uint8_t)end,(uint8_t)(end>>8)};
    esp_hosted_send_custom_data(MSG_DISCCHR, cmd, 6);
    bool ok=xSemaphoreTake(gdetail::S().evDisc, pdMS_TO_TICKS(timeoutMs))==pdTRUE;
    gdetail::S().chrs=nullptr; return ok;
  }
  std::string read(uint16_t valHandle,uint32_t timeoutMs=3000){
    xSemaphoreTake(gdetail::S().evRead,0); gdetail::S().readStatus=-1;
    uint8_t cmd[4]={(uint8_t)connHandle,(uint8_t)(connHandle>>8),(uint8_t)valHandle,(uint8_t)(valHandle>>8)};
    esp_hosted_send_custom_data(MSG_READ, cmd, 4);
    if(xSemaphoreTake(gdetail::S().evRead, pdMS_TO_TICKS(timeoutMs))!=pdTRUE) return std::string();
    if(gdetail::S().readStatus!=0) return std::string();
    return std::string((char*)gdetail::S().readBuf, gdetail::S().readLen);
  }
  bool write(uint16_t valHandle,const uint8_t*data,size_t len,bool withResp=true,uint32_t timeoutMs=3000){
    if(len>240) len=240;
    uint8_t cmd[5+240]; cmd[0]=connHandle; cmd[1]=connHandle>>8; cmd[2]=valHandle; cmd[3]=valHandle>>8; cmd[4]=withResp?0:1;
    memcpy(cmd+5,data,len);
    if(!withResp){ esp_hosted_send_custom_data(MSG_WRITE,cmd,5+len); return true; }
    xSemaphoreTake(gdetail::S().evWrite,0); gdetail::S().writeStatus=-1;
    esp_hosted_send_custom_data(MSG_WRITE,cmd,5+len);
    if(xSemaphoreTake(gdetail::S().evWrite, pdMS_TO_TICKS(timeoutMs))!=pdTRUE) return false;
    return gdetail::S().writeStatus==0;
  }
  bool subscribe(uint16_t cccdHandle,bool enable,bool notify=true,uint32_t timeoutMs=3000){
    xSemaphoreTake(gdetail::S().evWrite,0); gdetail::S().writeStatus=-1;
    uint8_t cmd[6]={(uint8_t)connHandle,(uint8_t)(connHandle>>8),(uint8_t)cccdHandle,(uint8_t)(cccdHandle>>8),(uint8_t)(enable?1:0),(uint8_t)(notify?1:0)};
    esp_hosted_send_custom_data(MSG_SUBSCRIBE,cmd,6);
    if(xSemaphoreTake(gdetail::S().evWrite, pdMS_TO_TICKS(timeoutMs))!=pdTRUE) return false;
    return gdetail::S().writeStatus==0;
  }
  void setNotifyCb(NotifyCb cb){ gdetail::ensureReg(); gdetail::S().notifyCb=cb; }

  // declenche le pairing/chiffrement (passkey = pin). true si lien chiffre.
  bool secure(uint32_t pin, uint32_t timeoutMs=15000){
    xSemaphoreTake(gdetail::S().evEnc,0); gdetail::S().encStatus=-1;
    uint8_t cmd[6]={(uint8_t)connHandle,(uint8_t)(connHandle>>8),
      (uint8_t)pin,(uint8_t)(pin>>8),(uint8_t)(pin>>16),(uint8_t)(pin>>24)};
    esp_hosted_send_custom_data(MSG_SECURE, cmd, 6);
    if(xSemaphoreTake(gdetail::S().evEnc, pdMS_TO_TICKS(timeoutMs))!=pdTRUE) return false;
    return gdetail::S().encStatus==0;
  }
  // dernier code de statut de chiffrement/pairing (0=ok, -1=timeout, sinon code BLE_HS_*/SM)
  int secureStatus(){ return gdetail::S().encStatus; }
  // recherche par UUID (lowercase, format comme uuidToStr). nullptr si absent.
  const GattSvc* findSvc(const std::string& uuid){
    for (auto& s : services) if (s.uuid==uuid) return &s; return nullptr;
  }
  const GattChr* findChar(const std::string& uuid){
    for (auto& c : chars) if (c.uuid==uuid) return &c; return nullptr;
  }
};

// ================= HID KEYBOARD (GATT server natif C6) =======================
static const uint32_t MSG_HID_START=0x4640u, MSG_HID_REPORT=0x4641u, MSG_HID_STOP=0x4642u, MSG_HID_STATE=0x4651u;
namespace hdetail {
  inline volatile bool& connected(){ static volatile bool v=false; return v; }
  inline volatile bool& subscribed(){ static volatile bool v=false; return v; }
  inline bool& reg(){ static bool v=false; return v; }
  inline void state_cb(uint32_t,const uint8_t*d,size_t len,void*){ if(len>=2){ connected()=d[0]!=0; subscribed()=d[1]!=0; } }
}
class HidKeyboard {
public:
  void begin(const char* name){
    C6BLE::begin();
    if(!hdetail::reg()){ esp_hosted_register_custom_callback(MSG_HID_STATE, hdetail::state_cb, NULL); hdetail::reg()=true; }
    hdetail::connected()=false; hdetail::subscribed()=false;
    esp_hosted_send_custom_data(MSG_HID_START, (const uint8_t*)name, strlen(name));
  }
  bool connected(){ return hdetail::connected(); }
  bool subscribed(){ return hdetail::subscribed(); }
  void sendReport(const uint8_t report[8]){ esp_hosted_send_custom_data(MSG_HID_REPORT, report, 8); }
  // envoie une touche puis relache (report boot-keyboard 8 octets)
  void sendKey(uint8_t modifier, uint8_t keycode){
    uint8_t r[8]={modifier,0,keycode,0,0,0,0,0}; sendReport(r);
    uint8_t z[8]={0}; sendReport(z);
  }
  void stop(){ esp_hosted_send_custom_data(MSG_HID_STOP, (const uint8_t*)"", 0); }
};

// ================= GATT SERVER / NODE (bitchat node/chat mode) ================
// The C6 slave (evil_gatts.c) hosts a fixed-UUID GATT service (bitchat's SVC/CHR) with one
// write+notify characteristic. A central (phone / other Evil / Flipper) connects, writes mesh
// packets to the char (forwarded here via the write callback) and subscribes for our notifies.
static const uint32_t MSG_SRV_START=0x4660u, MSG_SRV_STOP=0x4661u, MSG_SRV_NOTIFY=0x4662u,
                      MSG_SRV_CONNECTED=0x4663u, MSG_SRV_DISCONNECTED=0x4664u,
                      MSG_SRV_WRITE=0x4665u, MSG_SRV_SUBSCRIBE=0x4666u, MSG_SRV_STATUS=0x4667u;
typedef void (*NodeWriteCb)(const uint8_t* data, size_t len);
typedef void (*NodeConnCb)(bool connected);
namespace ndetail {
  inline volatile int&  conns(){ static volatile int v=0; return v; }
  inline volatile bool& subscribed(){ static volatile bool v=false; return v; }
  inline NodeWriteCb&   wcb(){ static NodeWriteCb f=nullptr; return f; }
  inline NodeConnCb&    ccb(){ static NodeConnCb f=nullptr; return f; }
  inline bool&          reg(){ static bool v=false; return v; }
  inline void onConn (uint32_t,const uint8_t*,size_t,void*){ conns()++; if(ccb()) ccb()(true); }
  inline void onDisc (uint32_t,const uint8_t*,size_t,void*){ if(conns()>0) conns()--; subscribed()=false; if(ccb()) ccb()(false); }
  inline void onWrite(uint32_t,const uint8_t*d,size_t len,void*){ if(len>=2 && wcb()) wcb()(d+2, len-2); }  // skip conn handle
  inline void onSub  (uint32_t,const uint8_t*d,size_t len,void*){ if(len>=3) subscribed()=d[2]!=0; }
  inline volatile int& advSetFields(){ static volatile int v=-99; return v; }
  inline volatile int& advStart(){ static volatile int v=-99; return v; }
  inline void onStatus(uint32_t,const uint8_t*d,size_t len,void*){ if(len>=2){ advSetFields()=(int8_t)d[0]; advStart()=(int8_t)d[1]; } }
}
class Node {
public:
  void begin(){
    C6BLE::begin();
    if(!ndetail::reg()){
      esp_hosted_register_custom_callback(MSG_SRV_CONNECTED,    ndetail::onConn,  NULL);
      esp_hosted_register_custom_callback(MSG_SRV_DISCONNECTED, ndetail::onDisc,  NULL);
      esp_hosted_register_custom_callback(MSG_SRV_WRITE,        ndetail::onWrite, NULL);
      esp_hosted_register_custom_callback(MSG_SRV_SUBSCRIBE,    ndetail::onSub,   NULL);
      esp_hosted_register_custom_callback(MSG_SRV_STATUS,       ndetail::onStatus,NULL);
      ndetail::reg()=true;
    }
    ndetail::conns()=0; ndetail::subscribed()=false;
    esp_hosted_send_custom_data(MSG_SRV_START, (const uint8_t*)"", 0);
  }
  void setWriteCb(NodeWriteCb cb){ ndetail::wcb()=cb; }
  void setConnCb(NodeConnCb cb){ ndetail::ccb()=cb; }
  int  connCount(){ return ndetail::conns(); }
  int  advSetFieldsRc(){ return ndetail::advSetFields(); }
  int  advStartRc(){ return ndetail::advStart(); }
  bool connected(){ return ndetail::conns()>0; }
  bool subscribed(){ return ndetail::subscribed(); }
  void notify(const uint8_t* data, size_t len){ esp_hosted_send_custom_data(MSG_SRV_NOTIFY, data, len); }
  void stop(){ esp_hosted_send_custom_data(MSG_SRV_STOP, (const uint8_t*)"", 0); ndetail::conns()=0; ndetail::wcb()=nullptr; ndetail::ccb()=nullptr; }
};

} // namespace C6BLE

// ================= ESP-NOW natif via le C6 (debloque totem/relais) ===========
namespace C6ESPNOW {
static const uint32_t MSG_INIT=0x4701u, MSG_ADDPEER=0x4702u, MSG_SEND=0x4703u, MSG_DEINIT=0x4704u, MSG_RECV=0x4720u;
typedef void (*RecvCb)(const uint8_t* src_mac, const uint8_t* data, int len);
namespace ndetail {
  inline RecvCb& cb(){ static RecvCb v=nullptr; return v; }
  inline bool& reg(){ static bool v=false; return v; }
  inline void recv_cb(uint32_t,const uint8_t*d,size_t len,void*){
    if(len<6) return; if(ndetail::cb()) ndetail::cb()(d, d+6, (int)len-6);
  }
}
inline void setRecvCb(RecvCb c){
  ndetail::cb()=c;
  if(!ndetail::reg()){ esp_hosted_register_custom_callback(MSG_RECV, ndetail::recv_cb, nullptr); ndetail::reg()=true; }
}
// init ESP-NOW sur le C6 : canal + Long Range + esp_now_init + forward recv.
inline bool init(uint8_t channel, bool lr){
  uint8_t cmd[2]={channel,(uint8_t)(lr?1:0)};
  return esp_hosted_send_custom_data(MSG_INIT, cmd, 2)==ESP_OK;
}
inline bool addPeer(const uint8_t* mac6, uint8_t channel=0){
  uint8_t cmd[7]; memcpy(cmd,mac6,6); cmd[6]=channel;
  return esp_hosted_send_custom_data(MSG_ADDPEER, cmd, 7)==ESP_OK;
}
inline bool send(const uint8_t* mac6, const uint8_t* data, size_t len){
  if(len>240) len=240;
  uint8_t cmd[6+240]; memcpy(cmd,mac6,6); memcpy(cmd+6,data,len);
  return esp_hosted_send_custom_data(MSG_SEND, cmd, 6+len)==ESP_OK;
}
inline void deinit(){ uint8_t x=0; esp_hosted_send_custom_data(MSG_DEINIT, &x, 0); }
} // namespace C6ESPNOW

namespace C6BLE {
// Coupe/rallume le controleur BT du C6 (0x4506). Le CCTV coupe le BT pour rendre
// toute la radio+CPU du C6 au WiFi (le BT toujours-actif regressait le CCTV).
inline void btRadio(bool on){ uint8_t v = on?1:0; esp_hosted_send_custom_data(0x4506u, &v, 1); }
} // namespace C6BLE
#endif  // BOARD_TAB5
