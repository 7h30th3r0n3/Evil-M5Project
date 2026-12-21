#pragma once
// Totem Compass - ESP-NOW WiFi Long-Range mesh beacon/scanner (channel 6,
// WIFI_PROTOCOL_LR, ESP-NOW LoRa-250K rate) with an optional SX1262 LoRa relay
// and a GPS compass. Faithful V2 port of the V1 totemCompassMenu() (1.5.9,
// EvilCardputer .ino lines ~43821-45642): same wire protocol (magic 0xA7 0x74,
// categories 0/1/2/7/0x7E), same peer table, pairing/bond latch, DemiGod
// controller, smart-group relay, capability discovery and GPS/bearing compass.
//
// ============================ RADIO ARBITER NOTE =============================
// V1 Totem is often described as a "WiFi+BLE coexistence" module. Reading the V1
// code closely, that is only true for ONE of its seven modes:
//
//   * Modes 1-6 (Scanner, Compass, Spoofer, DemiGod, Pair Manager, Capabilities)
//     run ESP-NOW over WiFi (Long-Range PHY) + an SX1262 LoRa relay + GPS, all on
//     SEPARATE buses (WiFi radio / SPI / UART). The BLE controller is init()ed at
//     V1 entry but the GATT server/advertising (totem_start_ble) is NEVER started
//     in these modes: totem_ble_active stays false. BLE is functionally unused.
//
//   * Mode 7 (BLE App Status) is the only mode that calls totem_start_ble(): it
//     runs the Totem GATT server (impersonating a real Totem for the phone app)
//     WHILE ESP-NOW keeps relaying peers. That genuinely needs WiFi and BLE
//     resident at the same instant.
//
// The V2 RadioArbiter default is WIFI-XOR-BLE (acquiring one deinits the other to
// reclaim heap - the structural fix for the V1 "both resident, BLE sticky" crash
// class). Modes 1-6 port cleanly: acquire(Radio::WIFI) once and run ESP-NOW + LoRa
// + GPS in parallel, never touching BLE.
//
// Mode 7 is the one mode that needs WiFi(ESP-NOW) and a BLE GATT server resident
// at the same instant. That XOR default is a HEAP policy, not a hardware limit:
// the ESP32-S3 core is compiled with software WiFi/BLE coexistence
// (CONFIG_ESP_COEX_SW_COEXIST_ENABLE=y / CONFIG_SW_COEXIST_ENABLE=y, NimBLE host),
// and V1 1.5.9 runs this exact coexistence on the SAME core/board (and with a
// ~32K M5Canvas on top, which this V2 port does not allocate). So mode 7 is
// implemented through a NARROW arbiter exception reserved for it:
// radio().bleCoexistUp()/Down() init NimBLE ALONGSIDE the live ESP-NOW stack
// WITHOUT deiniting WiFi, leaving cur_==WIFI so no other module's XOR view changes.
// Entry is gated on free heap (COEX_HEAP_FLOOR): if the menu has shrunk the heap
// below the NimBLE budget, mode 7 falls back to the honest card (drawCoex) instead
// of risking an OOM reboot. The ESP-NOW rate is switched LR->regular 11b/g/n for
// the duration (V1's own coex mitigation; the LR PHY coexists poorly with BLE),
// and restored to LR on exit.
//
// This is NOT time-slicing WiFi<->BLE: peers arrive over ESP-NOW+LoRa and BLE is a
// companion GATT channel (impersonating a real Totem for the phone app), not a
// scanner, exactly as in V1.
//
// HAT / GPS gating: the SX1262 LoRa relay is OPTIONAL (a fallback link when the
// ESP-NOW mesh goes quiet), exactly as in V1, so it is probed at runtime
// (plora::probe) and enabled only when the Cap LoRa-1262 HAT is present, rather
// than hard-gated via CAP_HAT_BUS - otherwise boards without the HAT could not
// run the core ESP-NOW mesh at all. GPS is likewise optional: the compass
// degrades to "point device North" without a fix, matching V1's own no-fix path.
//
// NEEDS: RadioLib (same dependency Cap LoRaWAN / Poison already declare), the
// arduino-esp32 3.x ESP-NOW API (esp_now_recv_info_t, as EvilChatMesh uses).
#include <Arduino.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include <esp_mac.h>     // esp_read_mac / ESP_MAC_WIFI_STA (MAC fallback)
#if !defined(EVIL_BLE_DISABLED) && !defined(BOARD_TAB5)   // mode 7 GATT server; gated out on Core2 (IRAM) and Tab5 (P4 has no native BLE; its 2-char custom-UUID server needs a C6 multi-service GATT host, out of scope here -> mode 7 falls back like Core2)
#include <BLEDevice.h>   // mode 7 (BLE App Status): GATT server alongside ESP-NOW
#include <BLEServer.h>
#include <BLE2902.h>
#endif
#include <math.h>
#include <new>
#include <M5Unified.h>   // M5.Imu gyro/accel for the compass heading (V1 parity; gated by isEnabled())
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/storage.h"
#include "../../core/board.h"                    // board().input for blocking text entry
#include "../../modules/lora/poison_radio.h"   // plora:: shared SX1262 TX/RX layer
#include "../../modules/gps/gps_core.h"         // gpsx::GpsCore + geoDistM/geoBearing
#include "../portal/text_input.h"                // shared on-device text entry (lat/lon, rename)
#include "../../core/layout.h"                   // responsive layout helpers (lay::px / body / title / scale)

namespace evil {
namespace totem {

// ---- protocol constants (V1 verbatim) ----
static constexpr int      MAX_PEERS      = 32;
static constexpr uint32_t PEER_TIMEOUT   = 60000;
static constexpr uint32_t TX_INTERVAL    = 800;
static constexpr uint8_t  CHANNEL        = 6;
static constexpr int      PAIR_SECS      = 60;
static constexpr int      BONDING_RSSI   = -55;
static constexpr uint32_t MESH_TX_MS     = 6000;
static constexpr uint8_t  MESH_HOPS      = 5;
static constexpr uint8_t  EXT_CATEGORY   = 0x7E;
static constexpr uint8_t  EXT_ACK        = 1;
static constexpr uint8_t  EXT_CAP_QUERY  = 3;
static constexpr uint8_t  EXT_CAP_REPORT = 4;
static constexpr uint8_t  ACK_STARTED    = 2;
static constexpr int      DG_RSSI_MIN    = -100;
static constexpr uint8_t  DG_FIND_SECS   = 15;
static constexpr uint8_t  DG_DELAY_SEC   = 6;
static constexpr int      SMART_GROUP_RSSI = -60;
static constexpr uint32_t CAP_FIND_ACK   = (1UL << 0);
static constexpr uint32_t CAP_PAIRING    = (1UL << 3);
static constexpr uint32_t CAP_SMART_GROUP= (1UL << 5);
static constexpr uint32_t LOCAL_CAPS     = CAP_FIND_ACK | CAP_PAIRING | CAP_SMART_GROUP;

// LoRa relay (Cap LoRa-1262). V1 totem block: 868.0 MHz, BW250, SF11, CR5,
// sync 0x34, +22 dBm, preamble 20, TCXO 3.0V. Relay only when ESP-NOW is lost.
static constexpr float    LORA_FREQ      = 868.0f;
static constexpr float    LORA_BW        = 250.0f;
static constexpr uint8_t  LORA_SF        = 11;
static constexpr uint8_t  LORA_CR        = 5;
static constexpr uint8_t  LORA_SYNC      = 0x34;
static constexpr int8_t   LORA_POWER     = 22;
static constexpr uint16_t LORA_PREAMBLE  = 20;
static constexpr uint32_t LORA_TX_INTERVAL = 4000;
static constexpr uint32_t ESPNOW_LOST_MS = 8000;

static const uint8_t BCAST[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
static const uint8_t ZERO[6]  = {0,0,0,0,0,0};

static const uint8_t DG_COLORS[][3] = {
  {0xFF,0x40,0x00}, {0x00,0xFF,0x00}, {0x00,0x00,0xFF},
  {0xFF,0xFF,0xFF}, {0xFF,0x00,0xFF}, {0xFF,0xFF,0x00}
};

struct RxFrame { uint8_t mac[6]; int8_t rssi; uint32_t receivedAt; uint16_t len; uint8_t data[250]; };
struct Peer {
  uint8_t mac[6]; float lat, lon; int rssi; int8_t sos; uint8_t cat; char name[21];
  bool bonded; bool active; unsigned long last_seen; float distance; float bearing; uint8_t hops;
};
struct Stats { uint32_t rx, relayed, bonds, meshTx, pairRx, pairTx; };
struct Recent { uint16_t tail; uint32_t expires; };

// ---- module-scoped protocol state (singleton module, mirrors V1 globals) ----
// g_peers / g_recent are heap-allocated in enter() and freed in exit() (were
// ~2.5K of permanent .bss). Only the main task touches them (the ESP-NOW and
// BLE callbacks just queue frames).
static Peer*       g_peers      = nullptr;   // [MAX_PEERS]
static int         g_peer_count = 0;
static bool        g_sos        = false;
static uint8_t     g_my_mac[6]  = {};
static QueueHandle_t g_rx_queue = nullptr;
static unsigned long g_pair_until = 0;
static bool        g_bond_latched = false;
static uint8_t     g_bond_mac[6] = {};
static Stats       g_stats       = {};
static Recent*     g_recent     = nullptr;   // [64]
static size_t      g_recent_cursor = 0;
static uint32_t    g_flash_until = 0;
static uint16_t    g_flash_color = 0xFFFF;
static uint32_t    g_cap_nonce   = 0;
static uint16_t    g_group_uid   = 0;
static uint32_t    g_group_until = 0;
static char        g_name[21]    = "Evil-Cardputer";

// live own position, refreshed each frame from the GpsCore (protocol reads these
// instead of a global TinyGPS; set in Module::service()).
static bool   g_has_fix = false;
static double g_my_lat  = 0, g_my_lon = 0;

// LoRa relay runtime state.
static bool     g_lora_on       = false;
static bool     g_relay_lora    = false;
static uint32_t g_last_espnow_rx= 0;
static uint32_t g_lora_tx_cnt   = 0, g_lora_rx_cnt = 0, g_lora_last_tx = 0;
static uint32_t g_lora_tx_gap   = LORA_TX_INTERVAL;  // V1 anti-collision jittered gap

// ---- little-endian pack/unpack (V1 totemPut*/totemGet*) ----
static inline void putF (uint8_t* b, size_t o, float v)    { memcpy(b+o,&v,4); }
static inline void putI16(uint8_t* b, size_t o, int16_t v) { memcpy(b+o,&v,2); }
static inline void putU16(uint8_t* b, size_t o, uint16_t v){ memcpy(b+o,&v,2); }
static inline void putI32(uint8_t* b, size_t o, int32_t v) { memcpy(b+o,&v,4); }
static inline void putU32(uint8_t* b, size_t o, uint32_t v){ memcpy(b+o,&v,4); }
static inline float    getF  (const uint8_t* b, size_t o){ float v;    memcpy(&v,b+o,4); return v; }
static inline int16_t  getI16(const uint8_t* b, size_t o){ int16_t v;  memcpy(&v,b+o,2); return v; }
static inline uint16_t getU16(const uint8_t* b, size_t o){ uint16_t v; memcpy(&v,b+o,2); return v; }
static inline uint32_t getU32(const uint8_t* b, size_t o){ uint32_t v; memcpy(&v,b+o,4); return v; }

static inline uint16_t rgb565(uint8_t r, uint8_t g, uint8_t b) {
  return (uint16_t)(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
}
static inline float distM(float la1,float lo1,float la2,float lo2){ return gpsx::geoDistM(la1,lo1,la2,lo2); }
static inline float azimuth(float la1,float lo1,float la2,float lo2){ return gpsx::geoBearing(la1,lo1,la2,lo2); }

static const char* dir_str(float bearing) {
  static const char* d[8] = {"N","NE","E","SE","S","SW","W","NW"};
  int i = (int)((bearing + 22.5f) / 45.0f) & 7; return d[i];
}

static uint16_t crc16(const uint8_t* data, size_t len) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < len; i++) {
    crc ^= (uint16_t)data[i] << 8;
    for (uint8_t b = 0; b < 8; b++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
  }
  return crc;
}

static bool seen_recent(uint16_t tail) {
  uint32_t now = millis();
  if (!g_recent) return true;   // buffer down: treat as seen (drop, no relay)
  for (int i = 0; i < 64; i++) if (g_recent[i].tail == tail && g_recent[i].expires > now) return true;
  g_recent[g_recent_cursor] = { tail, now + 30000 };
  g_recent_cursor = (g_recent_cursor + 1) % 64;
  return false;
}

static int find_peer(const uint8_t* mac) {
  if (!g_peers) return -1;
  for (int i = 0; i < g_peer_count; i++) if (memcmp(g_peers[i].mac, mac, 6) == 0) return i;
  if (g_peer_count >= MAX_PEERS) return -1;
  int idx = g_peer_count++;
  memset(&g_peers[idx], 0, sizeof(Peer));
  memcpy(g_peers[idx].mac, mac, 6);
  g_peers[idx].rssi = -127;
  return idx;
}

// ---- ESP-NOW peer + send (LR PHY pinned per peer, like the V1 LR mesh) ----
static void add_espnow_peer(const uint8_t* mac) {
  if (esp_now_is_peer_exist(mac)) return;
  esp_now_peer_info_t p = {};
  memcpy(p.peer_addr, mac, 6);
  p.channel = CHANNEL;
  p.encrypt = false;
  if (esp_now_add_peer(&p) != ESP_OK) return;
  // Pin the LR 250K PHY for this peer (arduino-esp32 3.x API; replaces V1's
  // esp_wifi_config_espnow_rate which was removed in IDF 5.x). WIFI_PHY_MODE_LR +
  // WIFI_PHY_RATE_LORA_250K reproduces the V1 Totem long-range link.
  esp_now_rate_config_t rc = {};
  rc.phymode = WIFI_PHY_MODE_LR;
  rc.rate    = WIFI_PHY_RATE_LORA_250K;
  rc.ersu    = false;
  rc.dcm     = false;
  esp_now_set_peer_rate_config(mac, &rc);
}
static bool send(const uint8_t* mac, const uint8_t* data, size_t len) {
  if (!esp_now_is_peer_exist(mac)) add_espnow_peer(mac);
  return esp_now_send(mac, data, len) == ESP_OK;
}

// ---- beacon builders (V1 verbatim offsets) ----
static size_t build_beacon(uint8_t* b, uint8_t cmd, uint8_t ack, float lat, float lon) {
  const size_t nameLen = strlen(g_name);
  const size_t len = 71 + nameLen + 5;   // V1: 76+nameLen incl. trailing battery byte b[o+4]=100
  memset(b, 0, len);
  b[0] = 0xA7; b[1] = 0x74; b[2] = 0; b[3] = cmd;
  putF(b, 4, lat); putF(b, 8, lon);
  b[12] = 0xFF; b[13] = 0;                // V1 reference wire format: b[12] constant 0xFF
  putI16(b, 14, 0);
  b[16] = g_sos ? 1 : 0;
  b[17] = 2; b[18] = ack;                 // V1: b[17]=2 (reference convention), ack in b[18]
  putI16(b, 19, 0); putI16(b, 21, 0); putI16(b, 23, 0);
  putI16(b, 25, 0);
  putI32(b, 27, -1); putI32(b, 31, -1);
  b[35] = 1; b[36] = 5; b[37] = 1; b[38] = 0;
  putI16(b, 39, -500);
  putU16(b, 41, (uint16_t)(millis() / 60000));
  putF(b, 43, 0.0f);
  putI16(b, 47, 0); putI16(b, 49, 0);
  putF(b, 51, 0.0f); putF(b, 55, 0.0f);
  b[59] = 0; putI32(b, 60, 0); putI32(b, 64, 0);
  b[68] = 0; b[69] = 0; b[70] = (uint8_t)nameLen;
  memcpy(b + 71, g_name, nameLen);
  size_t o = 71 + nameLen;
  b[o] = 0; b[o+1] = 1; putU16(b, o+2, 0); b[o+4] = 100;
  return len;
}
static void send_position(float lat, float lon) {
  uint8_t buf[100]; size_t n = build_beacon(buf, 0, 0, lat, lon); send(BCAST, buf, n);
}
static void send_pair_beacon(const uint8_t* mac, bool ack) {
  uint8_t buf[100];
  float lat = g_has_fix ? (float)g_my_lat : 0, lon = g_has_fix ? (float)g_my_lon : 0;
  size_t n = build_beacon(buf, 1, ack ? 1 : 0, lat, lon);
  send(ack ? mac : BCAST, buf, n);
  g_stats.pairTx++;
}
static void send_mesh(float lat, float lon) {
  uint8_t b[45]; memset(b, 0, 45);
  b[0] = 0xA7; b[1] = 0x74; b[2] = 2; b[3] = 0;
  memcpy(b + 4, g_my_mac, 6);
  putF(b, 10, lat); putF(b, 14, lon);
  b[18] = 0xFF; b[19] = g_sos ? 1 : 0;
  uint16_t tail = (uint16_t)(esp_random() % 65534 + 1);
  putU16(b, 20, tail);
  b[22] = 1; b[23] = (uint8_t)-127; b[24] = 0;
  putI16(b, 25, -1); putI16(b, 27, -1);
  b[29] = 0; b[30] = MESH_HOPS;
  putI32(b, 31, 2000000000);
  putF(b, 35, lat); putF(b, 39, lon);
  putI16(b, 43, -1);
  seen_recent(tail);
  if (send(BCAST, b, 45)) g_stats.meshTx++;
}

static void send_control_ack(const uint8_t* dest, uint8_t status, uint8_t ocat, uint8_t ocmd, uint16_t crc) {
  uint8_t ack[10] = {0xA7, 0x74, EXT_CATEGORY, EXT_ACK, status, ocat, ocmd};
  putU16(ack, 7, crc); send(dest, ack, 10);
}
static void send_cap_report(const uint8_t* dest, uint32_t nonce) {
  uint8_t r[17] = {0xA7, 0x74, EXT_CATEGORY, EXT_CAP_REPORT, 5, 1, 0};
  putU32(r, 7, LOCAL_CAPS); r[11] = 100; r[12] = 0; putU32(r, 13, nonce);
  send(dest, r, 17);
}
static void send_cap_query() {
  g_cap_nonce = esp_random(); if (!g_cap_nonce) g_cap_nonce = 1;
  uint8_t q[8] = {0xA7, 0x74, EXT_CATEGORY, EXT_CAP_QUERY};
  putU32(q, 4, g_cap_nonce); send(BCAST, q, 8);
}
static uint8_t g_dg_color = 0;
static void send_dg_find(uint8_t dur) {
  uint8_t m[29] = {0xA7, 0x74, 1, 5};
  m[13] = (uint8_t)DG_RSSI_MIN;
  for (int i = 15; i <= 24; i++) m[i] = 0xFF;
  m[25] = max((uint8_t)1, dur);
  m[26] = DG_COLORS[g_dg_color][0]; m[27] = DG_COLORS[g_dg_color][1]; m[28] = DG_COLORS[g_dg_color][2];
  for (int r = 0; r < 3; r++) { send(BCAST, m, 29); delay(120); }
}
static void send_dg_power(uint8_t mode) {
  uint8_t m[29] = {0xA7, 0x74, 1, 6};
  m[4] = mode; m[5] = (uint8_t)DG_RSSI_MIN; m[6] = DG_DELAY_SEC;
  memcpy(m + 11, ZERO, 6);
  putI32(m, 17, 0); putI32(m, 21, -1); putI32(m, 25, -1);
  for (int r = 0; r < 3; r++) { send(BCAST, m, 29); delay(120); }
}

// ---- bond persistence (V1 used NVS; V2 uses the Storage service) ----
static void save_bonds() {
  uint8_t blob[1 + 20 * 6] = {}; uint8_t cnt = 0;
  for (int i = 0; i < g_peer_count && cnt < 20; i++)
    if (g_peers[i].bonded) { memcpy(blob + 1 + cnt * 6, g_peers[i].mac, 6); cnt++; }
  blob[0] = cnt;
  fs::File f = storage().open("/evil/totem/bonds.bin", "w", true);
  if (!f) return;
  f.write(blob, 1 + cnt * 6); f.close();
}
static void load_bonds() {
  fs::File f = storage().open("/evil/totem/bonds.bin", "r", false);
  if (!f) return;
  uint8_t blob[1 + 20 * 6] = {};
  size_t n = f.read(blob, sizeof(blob)); f.close();
  if (!n) return;
  uint8_t cnt = min((int)blob[0], 20);
  for (uint8_t i = 0; i < cnt && 1 + (i + 1) * 6 <= n; i++) {
    int idx = find_peer(blob + 1 + i * 6);
    if (idx >= 0) { g_peers[idx].bonded = true; add_espnow_peer(blob + 1 + i * 6); }
  }
}

// ---- bonding state machine (V1 verbatim) ----
static void complete_bond(const uint8_t* mac) {
  add_espnow_peer(mac);
  int idx = find_peer(mac);
  if (idx >= 0) g_peers[idx].bonded = true;
  g_stats.bonds++; g_bond_latched = false; g_pair_until = 0;
  save_bonds();
}
static void handle_pair(int p, uint8_t ack, int8_t rssi) {
  if (millis() < g_group_until) return;
  if (p < 0 || g_peers[p].bonded) return;
  g_stats.pairRx++;
  if (rssi < BONDING_RSSI && rssi != -127) return;
  unsigned long now = millis();
  if (now >= g_pair_until) g_pair_until = now + PAIR_SECS * 1000;
  if (now >= g_pair_until) return;
  if (!g_bond_latched) {
    memcpy(g_bond_mac, g_peers[p].mac, 6);
    g_bond_latched = true;
    add_espnow_peer(g_bond_mac);
  }
  if (g_bond_latched && memcmp(g_peers[p].mac, g_bond_mac, 6) == 0) {
    if (ack) complete_bond(g_peers[p].mac);
    else     send_pair_beacon(g_peers[p].mac, true);
  }
}
static void handle_find(const RxFrame& f) {
  if (f.len < 29) return;
  if (memcmp(f.data + 4, ZERO, 6) != 0 && memcmp(f.data + 4, g_my_mac, 6) != 0) return;
  if (f.rssi < (int8_t)f.data[13] || f.rssi > (int8_t)f.data[14]) return;
  g_flash_until = millis() + max((uint8_t)1, f.data[25]) * 1000UL;
  g_flash_color = rgb565(f.data[26], f.data[27], f.data[28]);
  send_control_ack(f.mac, ACK_STARTED, 1, 5, crc16(f.data, f.len));
}
static void handle_extension(const RxFrame& f) {
  if (f.len < 4) return;
  if (f.data[3] == EXT_CAP_QUERY && f.len >= 8) { send_cap_report(f.mac, getU32(f.data, 4)); return; }
  if (f.data[3] == EXT_CAP_REPORT && f.len >= 17) {
    uint32_t nonce = getU32(f.data, 13);
    if (g_cap_nonce && nonce != g_cap_nonce) return;
    int p = find_peer(f.mac); if (p >= 0) g_peers[p].cat = f.data[4];
  }
}
static void send_group_join(uint16_t uid) {
  uint8_t b[16] = {0xA7, 0x74, 7, 1};
  putU16(b, 4, uid); b[6] = 1;
  float lat = g_has_fix ? (float)g_my_lat : 0, lon = g_has_fix ? (float)g_my_lon : 0;
  putF(b, 7, lat); putF(b, 11, lon); b[15] = 0xFF;
  send(BCAST, b, 16); delay(200); send(BCAST, b, 16);
}
static void handle_smart_group(const RxFrame& f) {
  if (f.len < 21 || f.data[3] != 0) return;
  int8_t instr = (int8_t)f.data[14]; uint16_t uid = getU16(f.data, 15);
  int cnt = (int8_t)f.data[17]; uint16_t timeout = getU16(f.data, 19);
  if (cnt < 0 || 21 + cnt * 16 > (int)f.len) return;
  bool mine = false;
  for (int i = 0; i < cnt; i++) if (memcmp(f.data + 21 + i * 16, g_my_mac, 6) == 0) mine = true;
  if (instr == -1) { g_group_uid = 0; g_group_until = 0; return; }
  if (instr == 1) {
    if (mine) { g_group_uid = uid; g_group_until = millis() + timeout; }
    else if (!g_group_uid && f.rssi >= SMART_GROUP_RSSI) send_group_join(uid);
    return;
  }
  if (instr == 3 && mine) {
    for (int i = 0; i < cnt; i++) {
      const uint8_t* e = f.data + 21 + i * 16;
      if (memcmp(e, g_my_mac, 6) == 0) continue;
      int p = find_peer(e); if (p < 0) continue;
      g_peers[p].lat = getF(e, 6); g_peers[p].lon = getF(e, 10);
      if (!g_peers[p].bonded) g_stats.bonds++;
      g_peers[p].bonded = true; add_espnow_peer(e);
    }
    g_group_uid = uid; g_group_until = millis() + timeout; save_bonds();
  }
}

// ---- RX handler (runs in loop(), not the ESP-NOW callback) ----
static void handle_rx(const RxFrame& f) {
  if (f.len < 4 || f.data[0] != 0xA7 || f.data[1] != 0x74) return;
  g_stats.rx++;
  uint8_t cat = f.data[2], cmd = f.data[3];
  int p = find_peer(f.mac); if (p < 0) return;
  Peer& peer = g_peers[p];
  peer.rssi = f.rssi; peer.cat = cat; peer.last_seen = millis(); peer.active = true;

  if (cat == 0 && f.len >= 19) {
    peer.lat = getF(f.data, 4); peer.lon = getF(f.data, 8); peer.sos = f.data[16];
    if (f.len >= 72 && f.data[70] > 0 && f.data[70] <= 20) {
      uint8_t n = f.data[70];
      if (71 + n <= f.len) { memcpy(peer.name, f.data + 71, n); peer.name[n] = 0; }
    }
    if (cmd == 1) handle_pair(p, (f.len > 18) ? f.data[18] : 0, f.rssi);
    if (g_has_fix && (peer.lat != 0 || peer.lon != 0)) {
      peer.distance = distM((float)g_my_lat, (float)g_my_lon, peer.lat, peer.lon);
      peer.bearing  = azimuth((float)g_my_lat, (float)g_my_lon, peer.lat, peer.lon);
    }
  }
  if (cat == 2 && f.len >= 35) {
    const uint8_t* origin = f.data + 4;
    if (memcmp(origin, g_my_mac, 6) != 0) {
      int oi = find_peer(origin);
      if (oi >= 0) {
        g_peers[oi].lat = getF(f.data, 10); g_peers[oi].lon = getF(f.data, 14);
        g_peers[oi].sos = f.data[19]; g_peers[oi].hops = f.data[29];
        g_peers[oi].cat = 2; g_peers[oi].active = true; g_peers[oi].last_seen = millis();
        if (f.data[29] == 0) g_peers[oi].rssi = f.rssi;
      }
    }
    uint16_t tail = getU16(f.data, 20); uint8_t hop = f.data[29], maxHop = f.data[30];
    if (!seen_recent(tail) && hop + 1 < maxHop) {
      uint8_t relay[250]; int rlen = min((int)f.len, 249);
      memcpy(relay, f.data, rlen); relay[29] = hop + 1;
      if (f.len >= 43 && g_has_fix) { putF(relay, 35, (float)g_my_lat); putF(relay, 39, (float)g_my_lon); }
      if (send(BCAST, relay, rlen)) g_stats.relayed++;
    }
  }
  if (cat == 1 && cmd == 5) handle_find(f);
  if (cat == 7)             handle_smart_group(f);
  if (cat == EXT_CATEGORY)  handle_extension(f);
}

// ---- ESP-NOW receive callback (arduino-esp32 3.x). RSSI comes straight from
// rx_ctrl, so the V1 promiscuous-RSSI side channel is no longer needed. ----
static void onEspNowRecv(const esp_now_recv_info_t* info, const uint8_t* data, int len) {
  if (!g_rx_queue || !info || !info->src_addr || !data || len <= 0 || len > 250) return;
  g_last_espnow_rx = millis();
  RxFrame frame = {};
  memcpy(frame.mac, info->src_addr, 6);
  frame.rssi = info->rx_ctrl ? (int8_t)info->rx_ctrl->rssi : -127;
  frame.receivedAt = millis();
  frame.len = (uint16_t)len;
  memcpy(frame.data, data, len);
  // The ESP-NOW recv callback runs in the WiFi task (not an ISR), so a plain
  // queue send is correct here (V1 totem_espnow_recv_cb / EvilChatMesh pattern).
  xQueueSend(g_rx_queue, &frame, 0);
}

// ---- LoRa relay: thin wrapper over plora:: (shared SX1262 owner) ----
static bool lora_start() {
  if (!plora::begin(LORA_FREQ, LORA_BW, LORA_SF, LORA_CR, LORA_SYNC, LORA_POWER, LORA_PREAMBLE, 2))
    return false;
  plora::startRx();
  g_lora_on = true; g_lora_tx_cnt = 0; g_lora_rx_cnt = 0;
  return true;
}
static void lora_stop() { if (g_lora_on) { plora::end(); g_lora_on = false; } }

static void lora_tx_compact(float lat, float lon) {
  // V1 compact tag 0xC0 frame: [6 mac][magic A7 74][C0][lat][lon][sos][nameLen][name]
  size_t nl = strlen(g_name); if (nl > 20) nl = 20;
  uint8_t pkt[6 + 13 + 20];
  memcpy(pkt, g_my_mac, 6);
  uint8_t* l = pkt + 6;
  l[0] = 0xA7; l[1] = 0x74; l[2] = 0xC0;
  memcpy(l + 3, &lat, 4); memcpy(l + 7, &lon, 4);
  l[11] = g_sos ? 1 : 0; l[12] = (uint8_t)nl;
  memcpy(l + 13, g_name, nl);
  if (plora::tx(pkt, 6 + 13 + nl) == 0) g_lora_tx_cnt++;
}
static void lora_rx_poll() {
  if (!g_lora_on || !plora::available()) return;
  uint8_t buf[255]; int rssi = -127;
  int n = plora::read(buf, sizeof(buf), &rssi);
  if (n < 10) return;   // V1 totem_lora_rx: accept plen >= 10
  if (buf[6] != 0xA7 || buf[7] != 0x74) return;   // magic after the 6-byte src mac
  int pi = find_peer(buf);
  if (pi >= 0 && g_peers[pi].active && millis() - g_peers[pi].last_seen < 1500) return;  // ESP-NOW fresher
  RxFrame rxf = {};
  memcpy(rxf.mac, buf, 6);
  rxf.rssi = (int8_t)rssi; rxf.receivedAt = millis();
  if (buf[8] == 0xC0) {
    // compact -> rebuild a minimal cat 0 beacon for handle_rx
    float lat, lon; memcpy(&lat, buf + 9, 4); memcpy(&lon, buf + 13, 4);
    uint8_t sos = buf[17], nl = buf[18]; if (nl > 20) nl = 20;
    uint8_t b[100]; size_t len = 71 + nl;
    memset(b, 0, len);
    b[0] = 0xA7; b[1] = 0x74; b[2] = 0; b[3] = 0;
    putF(b, 4, lat); putF(b, 8, lon); b[16] = sos; b[70] = nl;
    if (19 + (int)nl <= n) memcpy(b + 71, buf + 19, nl);
    rxf.len = (uint16_t)len; memcpy(rxf.data, b, len);
  } else {
    rxf.len = (uint16_t)(n - 6); memcpy(rxf.data, buf + 6, n - 6);
  }
  if (g_rx_queue) { xQueueSend(g_rx_queue, &rxf, 0); g_lora_rx_cnt++; }
}

// ============================================================================
//  BLE App Status (mode 7): Totem GATT server, ported verbatim from the V1
//  totem_start_ble / totem_ble_* block. It impersonates a real Totem for the
//  phone companion app (device name "totem", service 7913b588-...-cfc197cf with
//  a status + a data characteristic) and relays the ESP-NOW peer table over the
//  data char while the ESP-NOW mesh keeps running. Brought up via
//  radio().bleCoexistUp() (NimBLE alongside the live WiFi stack); never touched
//  by modes 1-6.
// ============================================================================
#if !defined(EVIL_BLE_DISABLED) && !defined(BOARD_TAB5)
struct BleFrame { uint16_t len; uint8_t data[250]; };

static bool              g_ble_active     = false;
static bool              g_ble_connected  = false;
static volatile bool     g_ble_static_req = false;
static uint8_t           g_ble_conn_mode  = 0;
static uint8_t           g_ble_schema     = 0;
static BLECharacteristic* g_ble_status_char = nullptr;
static BLECharacteristic* g_ble_data_char   = nullptr;
static QueueHandle_t     g_ble_rx_queue   = nullptr;
static QueueHandle_t     g_ble_tx_queue   = nullptr;
static TaskHandle_t      g_ble_tx_task    = nullptr;
static uint32_t          g_ble_last_sync  = 0;
static BLEServer*        g_ble_server     = nullptr;
static BLEService*       g_ble_service    = nullptr;

static void ble_notify_data(const uint8_t* data, size_t len) {
  if (!g_ble_tx_queue || !data || !len || len > 250) return;
  BleFrame frame{};
  frame.len = (uint16_t)len;
  memcpy(frame.data, data, len);
  xQueueSend(g_ble_tx_queue, &frame, 0);
}

static void ble_tx_worker(void*) {
  BleFrame frame{};
  for (;;) {
    if (!g_ble_tx_queue || xQueueReceive(g_ble_tx_queue, &frame, portMAX_DELAY) != pdTRUE) continue;
    if (!g_ble_connected || !g_ble_data_char || !frame.len) continue;
    g_ble_data_char->setValue(frame.data, frame.len);
    if (g_ble_schema) g_ble_data_char->indicate();
    else              g_ble_data_char->notify();
    vTaskDelay(pdMS_TO_TICKS(20));
  }
}

// V1 wire layout verbatim: a "static info" frame describing THIS device.
static size_t ble_build_static(uint8_t* b) {
  const char* name = g_name;
  size_t nameLen = min((size_t)strlen(name), (size_t)20);
  const char branch[] = "totem"; size_t branchLen = 5;
  size_t len = 43 + nameLen + branchLen;
  memset(b, 0, len);
  b[0] = 1; b[1] = 2; b[2] = (uint8_t)len;
  memcpy(b + 3, g_my_mac, 6);
  b[16] = 5; b[17] = 0; b[18] = 1;
  b[40] = (uint8_t)nameLen; b[41] = (uint8_t)branchLen; b[42] = 0;
  memcpy(b + 43, name, nameLen);
  memcpy(b + 43 + nameLen, branch, branchLen);
  return len;
}

static size_t ble_build_peer_ping(const Peer& p, uint8_t* b) {
  const char* name = p.name[0] ? p.name : "unknown";
  size_t nameLen = min((size_t)strlen(name), (size_t)20);
  size_t len = 53 + nameLen;
  memset(b, 0, len);
  b[0] = 6; b[1] = 2; b[2] = (uint8_t)len;
  memcpy(b + 3, p.mac, 6);
  b[9] = p.hops;
  putF(b, 10, p.lat); putF(b, 14, p.lon);
  b[18] = 0xFF; b[19] = 0xFF;
  int16_t neg1 = -1; memcpy(b + 20, &neg1, 2);
  b[22] = p.sos ? 1 : 0;
  b[24] = 80; b[25] = 0xFF;
  b[28] = (uint8_t)nameLen; b[29] = (uint8_t)p.rssi;
  memcpy(b + 50, name, nameLen);
  b[50 + nameLen] = 0xFF;
  return len;
}

static size_t ble_build_peer_sync(uint8_t* b, size_t maxLen) {
  memset(b, 0, maxLen);
  b[0] = 6; b[1] = 7;
  size_t offset = 4; uint8_t count = 0;
  for (int i = 0; i < g_peer_count; i++) {
    if (!g_peers[i].bonded || offset + 6 > maxLen) continue;
    memcpy(b + offset, g_peers[i].mac, 6);
    offset += 6; count++;
  }
  b[2] = (uint8_t)offset; b[3] = count;
  return offset;
}

static void ble_send_peer_list() {
  uint32_t now = millis();
  if (g_ble_last_sync && (int32_t)(now - g_ble_last_sync) < 2000) return;
  g_ble_last_sync = now;
  uint8_t b[200];
  size_t syncLen = ble_build_peer_sync(b, sizeof(b));
  ble_notify_data(b, syncLen);
  for (int i = 0; i < g_peer_count; i++) {
    if (!g_peers[i].bonded) continue;
    ble_notify_data(b, ble_build_peer_ping(g_peers[i], b));
  }
}

static void ble_handle_bond(const BleFrame& frame) {
  if (frame.len < 53) return;
  const uint8_t* mac = frame.data + 3;
  if (memcmp(mac, ZERO, 6) == 0 || memcmp(mac, BCAST, 6) == 0) return;
  int before = g_peer_count;
  int p = find_peer(mac);                 // V2 find_peer auto-creates (and memsets) the slot
  if (p < 0) return;
  if (g_peer_count > before) g_peers[p].active = true;  // V1: active only on a new slot
  g_peers[p].lat = getF(frame.data, 9);
  g_peers[p].lon = getF(frame.data, 13);
  g_peers[p].sos = frame.data[32] & 1;
  uint8_t nameLen = min((uint8_t)frame.data[52], (uint8_t)20);
  if ((size_t)(53 + nameLen) <= frame.len) {
    memcpy(g_peers[p].name, frame.data + 53, nameLen);
    g_peers[p].name[nameLen] = 0;
  }
  add_espnow_peer(mac);
  if (!g_peers[p].bonded) g_stats.bonds++;
  g_peers[p].bonded = true;
  save_bonds();
}

static void ble_handle_frame(const BleFrame& frame) {
  if (frame.len < 2) return;
  uint8_t cat = frame.data[0], cmd = frame.data[1];
  if (cat == 0 && cmd == 1) {
    g_ble_conn_mode = frame.len >= 3 ? frame.data[2] : 0;
    g_ble_schema    = frame.len >= 4 ? frame.data[3] : 0;
  } else if (cat == 1) {
    g_ble_static_req = true;
  } else if (cat == 12 && cmd == 3) {
    uint8_t status = 3;
    if (g_ble_status_char) { g_ble_status_char->setValue(&status, 1); g_ble_status_char->notify(); }
  } else if (cat == 6 && (cmd == 0 || cmd == 1 || cmd == 8)) {
    ble_send_peer_list();
  } else if (cat == 6 && cmd == 6) {
    ble_handle_bond(frame);
  } else if (cat == 6 && cmd == 3 && frame.len >= 12 && (frame.data[11] & 1)) {
    int p = find_peer(frame.data + 2);
    if (p >= 0) { g_peers[p].bonded = false; esp_now_del_peer(g_peers[p].mac); save_bonds(); }
  }
}

class BleServerCb : public BLEServerCallbacks {
  void onConnect(BLEServer*) override {
    g_ble_connected = true; g_ble_conn_mode = 0; g_ble_schema = 0; g_ble_last_sync = 0;
    if (g_ble_status_char) { uint8_t status = 3; g_ble_status_char->setValue(&status, 1); g_ble_status_char->notify(); }
  }
  void onDisconnect(BLEServer* server) override {
    g_ble_connected = false; g_ble_conn_mode = 0; g_ble_schema = 0; g_ble_last_sync = 0;
    if (g_ble_tx_queue) xQueueReset(g_ble_tx_queue);
    server->startAdvertising();
  }
};
class BleDataCb : public BLECharacteristicCallbacks {
  void onWrite(BLECharacteristic* c) override {
    size_t len = c->getLength();
    if (!g_ble_rx_queue || !len || len > 250) return;
    BleFrame frame{}; frame.len = (uint16_t)len;
    memcpy(frame.data, c->getData(), len);
    xQueueSend(g_ble_rx_queue, &frame, 0);
  }
};
static BleServerCb g_ble_server_cb;
static BleDataCb   g_ble_data_cb;

// Bring the Totem GATT server up ALONGSIDE the running ESP-NOW stack. The NimBLE
// controller must already be up (radio().bleCoexistUp() did it); here we only
// build the server/service/characteristics and start advertising. Returns false
// if the controller is not ready (gate failed) so the caller can keep the card.
static bool ble_start() {
  // The controller is up and already named "totem" (bleCoexistUp("totem")).
  if (!BLEDevice::getInitialized()) return false;
  BLEDevice::setMTU(200);
  if (!g_ble_server) {
    g_ble_server = BLEDevice::createServer();
    if (!g_ble_server) return false;
    g_ble_server->setCallbacks(&g_ble_server_cb);
  }
  if (!g_ble_service) {
    g_ble_service = g_ble_server->createService("7913b588-0000-4635-b066-baa2cfc197cf");
    g_ble_status_char = g_ble_service->createCharacteristic(
        "7913b588-0001-4635-b066-baa2cfc197cf",
        BLECharacteristic::PROPERTY_READ | BLECharacteristic::PROPERTY_WRITE |
        BLECharacteristic::PROPERTY_WRITE_NR | BLECharacteristic::PROPERTY_NOTIFY |
        BLECharacteristic::PROPERTY_INDICATE);
    g_ble_data_char = g_ble_service->createCharacteristic(
        "7913b588-0002-4635-b066-baa2cfc197cf",
        BLECharacteristic::PROPERTY_READ | BLECharacteristic::PROPERTY_WRITE |
        BLECharacteristic::PROPERTY_WRITE_NR | BLECharacteristic::PROPERTY_NOTIFY |
        BLECharacteristic::PROPERTY_INDICATE);
    // NimBLE auto-creates the 0x2902 CCCD for notify/indicate characteristics, so
    // no explicit BLE2902 descriptor is added here (the compat layer no-ops it).
    g_ble_status_char->setCallbacks(&g_ble_data_cb);
    g_ble_data_char->setCallbacks(&g_ble_data_cb);
    g_ble_service->start();
  } else {
    g_ble_service->start();
  }
  if (!g_ble_rx_queue) g_ble_rx_queue = xQueueCreate(8, sizeof(BleFrame));
  if (!g_ble_tx_queue) g_ble_tx_queue = xQueueCreate(16, sizeof(BleFrame));
  if (g_ble_tx_queue && !g_ble_tx_task)
    xTaskCreatePinnedToCore(ble_tx_worker, "ble-totem-tx", 4096, nullptr, 1, &g_ble_tx_task, 0);
  BLEAdvertising* adv = BLEDevice::getAdvertising();
  if (!adv) return false;                      // BLE host down (Tab5: BLE on C6, off phase 1)
  adv->addServiceUUID("7913b588-0000-4635-b066-baa2cfc197cf");
  adv->setAppearance(1361);
  adv->setScanResponse(true);
  adv->setMinPreferred(0x06);
  BLEDevice::startAdvertising();
  g_ble_active = true;
  return true;
}

static void ble_service_pump() {
  BleFrame frame;
  while (g_ble_rx_queue && xQueueReceive(g_ble_rx_queue, &frame, 0) == pdTRUE) ble_handle_frame(frame);
  if (!g_ble_static_req || !g_ble_data_char) return;
  g_ble_static_req = false;
  uint8_t data[80];
  size_t len = ble_build_static(data);
  ble_notify_data(data, len);
}

// Stop the GATT server and free its queues/task, then drop the NimBLE controller
// via the arbiter (keeping WiFi resident). The server/service objects are also
// released so a second entry rebuilds cleanly; BLEDevice::deinit(false) (inside
// bleCoexistDown) reclaims the controller heap for the menu.
static void ble_stop() {
  if (!g_ble_active) return;
  g_ble_active = false; g_ble_connected = false;
  if (g_ble_tx_task)  { vTaskDelete(g_ble_tx_task); g_ble_tx_task = nullptr; }
  if (g_ble_rx_queue) { vQueueDelete(g_ble_rx_queue); g_ble_rx_queue = nullptr; }
  if (g_ble_tx_queue) { vQueueDelete(g_ble_tx_queue); g_ble_tx_queue = nullptr; }
  if (BLEDevice::getInitialized()) BLEDevice::getAdvertising()->stop();
  if (g_ble_service) g_ble_service->stop();
  // The NimBLE deinit (bleCoexistDown) frees the whole stack, so the cached
  // server/service pointers are stale afterwards; drop them so ble_start rebuilds.
  g_ble_server = nullptr; g_ble_service = nullptr;
  g_ble_status_char = nullptr; g_ble_data_char = nullptr;
  g_ble_last_sync = 0;
  radio().bleCoexistDown();
}
#else   // ---- EVIL_BLE_DISABLED (Core2 / classic ESP32): mode 7 GATT server gated out ----
// Minimal stand-ins so the WiFi/ESP-NOW UI below compiles without any Bluedroid
// symbol. Mode 7 (enterBle) gates on ble_start() which fails here, so the module
// shows its honest coex card instead; modes 1-6 (compass/mesh) are unaffected.
static bool g_ble_active    = false;
static bool g_ble_connected = false;
static bool ble_start()        { return false; }
static void ble_stop()         {}
static void ble_service_pump() {}
#endif  // EVIL_BLE_DISABLED

}  // namespace totem


// ============================= UI MODULE =====================================
class TotemCompassModule : public Module {
 public:
  const char* name() const override { return "Totem Compass"; }
  uint32_t    caps() const override { return CAP_WIFI; }   // ESP-NOW; LoRa/GPS probed at runtime
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    ctx.display.beginBuffer(8);   // flicker-free live redraw (off-screen canvas)
    using namespace totem;
    g_peers  = (Peer*)calloc(MAX_PEERS, sizeof(Peer));
    g_recent = (Recent*)calloc(64, sizeof(Recent));
    if (!g_peers || !g_recent) { freeBufs(); ctx.display.endBuffer(); return false; }
    st_ = St::MENU; sel_ = 0; start_ = 0;
    page_ = TPAGE_PEERS; mode_ = 0; psel_ = 0; infoPeer_ = -1;
    g_peer_count = 0; g_sos = false; g_pair_until = 0; g_bond_latched = false;
    g_stats = {}; g_recent_cursor = 0;
    memset(g_recent, 0, 64 * sizeof(Recent));
    memset(g_peers, 0, MAX_PEERS * sizeof(Peer));
    g_flash_until = 0; g_group_uid = 0; g_group_until = 0;
    g_last_espnow_rx = 0; g_relay_lora = false;
    dgAll_ = false; dgHasPeer_ = false; dgColor_ = 0; dgPending_ = 0; dgPendingUntil_ = 0;
    imuAvail_ = M5.Imu.isEnabled(); imuCalib_ = false; imuHeading_ = 0.0f; imuBias_ = 0.0f; imuLastUs_ = micros();  // V1 IMU heading
    lastTx_ = 0; lastMesh_ = 0;

    // name from config (V1 totem_name). rename is deferred (needs the virtual
    // keyboard text-entry path, which this frame model does not drive yet).
    String nm = storage().cfgStr("totem_name", "Evil-Cardputer");
    strncpy(g_name, nm.c_str(), 20); g_name[20] = 0;

    // --- WiFi (ESP-NOW Long-Range) via the arbiter, like EvilChatMesh ---
    radio().acquire(Radio::WIFI);
#if defined(BOARD_TAB5)
    WiFi.disconnect(false); WiFi.mode(WIFI_STA);   // keep ESP-Hosted SDIO transport resident (deinit crashes the P4 mempool)
#else
    WiFi.disconnect(true); delay(60); WiFi.mode(WIFI_STA);
#endif
    esp_wifi_set_ps(WIFI_PS_NONE);
    esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE);
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_LR);   // long-range mesh PHY
    if (esp_now_init() != ESP_OK) { radio().release(); freeBufs(); return false; }
    g_rx_queue = xQueueCreate(24, sizeof(RxFrame));   // V1 depth: same drop-under-load headroom
    if (!g_rx_queue) { esp_now_deinit(); radio().release(); freeBufs(); return false; }
    esp_now_register_recv_cb(&totem::onEspNowRecv);
    add_espnow_peer(BCAST);
    if (esp_wifi_get_mac(WIFI_IF_STA, g_my_mac) != ESP_OK || memcmp(g_my_mac, ZERO, 6) == 0)
      esp_read_mac(g_my_mac, ESP_MAC_WIFI_STA);   // V1: fall back on error OR all-zero MAC

    // --- GPS (optional, UART) ---
    gps_.begin();

    // --- LoRa relay (optional, SX1262 HAT; probed) ---
    g_lora_on = lora_start();

    load_bonds();
    Serial.printf("[TOTEM] up mac=%02X:%02X:%02X:%02X:%02X:%02X LR/ch%d LoRa=%s\n",
                  g_my_mac[0],g_my_mac[1],g_my_mac[2],g_my_mac[3],g_my_mac[4],g_my_mac[5],
                  CHANNEL, g_lora_on ? "on" : "off");
    drawMenu(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace totem;
    service(ctx);                        // RX/TX every frame while the radio is up

    // Find flash override (DemiGod find on this device)
    if (millis() < g_flash_until) {
      ctx.display.clear(g_flash_color); ctx.display.flush();
      return Tick::CONTINUE;
    }

    switch (st_) {
      case St::MENU:      return loopMenu(ctx);
      case St::COEX_CARD: if (ctx.nav != Nav::NONE || ctx.key) { st_ = St::MENU; drawMenu(ctx); } return Tick::CONTINUE;
      case St::RUN:       return loopRun(ctx);
      case St::BLE_RUN:   return loopBle(ctx);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    ctx.display.endBuffer();
    using namespace totem;
    (void)ctx;
    // If the module is popped while mode 7 is live, drop the GATT server + NimBLE
    // first (bleCoexistDown keeps WiFi up); then the normal WiFi teardown runs.
    if (g_ble_active) ble_stop();
    lora_stop();
    save_bonds();
    esp_now_unregister_recv_cb();
    esp_now_deinit();
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
    if (g_rx_queue) { vQueueDelete(g_rx_queue); g_rx_queue = nullptr; }
    freeBufs();   // after save_bonds + ESP-NOW/BLE teardown: nothing reads them now
    gps_.end();
    radio().release();
  }

 private:
  static void freeBufs() {
    using namespace totem;
    free(g_peers);  g_peers = nullptr;  g_peer_count = 0;
    free(g_recent); g_recent = nullptr;
  }

  enum class St : uint8_t { MENU, RUN, COEX_CARD, BLE_RUN };
  static constexpr int kCount = 7;
  // Free-heap floor for the WiFi+BLE coexistence of mode 7. At this point the
  // WiFi/ESP-NOW stack is already resident, so this is the room NimBLE needs to
  // init next to it (controller + host + GATT + tx task 4K + queues) plus a
  // fragmentation margin. Below it, mode 7 keeps the honest card instead of
  // risking a bad_alloc->terminate reboot. V1 runs the same coex on this board;
  // this is the one constant to tune on hardware from the "[TOTEM] mode7 heap="
  // serial line printed at entry.
  static constexpr uint32_t COEX_HEAP_FLOOR = 56 * 1024;
  static constexpr uint16_t VIOLET = 0x901A;            // color565(148,0,211)
  static constexpr uint16_t HDRBG  = 0x0841;
  static constexpr uint16_t HINT   = 0x5AEB;
  static constexpr uint16_t GOOD   = 0x5FF0;            // color565(90,255,130)
  static constexpr uint16_t WARN   = 0xFA8A;            // color565(255,80,80)
  static constexpr uint16_t ORANGE = 0xFC60;            // color565(255,140,0)
  static constexpr uint16_t DARKGREEN = 0x03E0;         // TFT_DARKGREEN (menu footer BLE:off)

  // page model (subset of V1 TotemPage: no BLE status/results which need coex)
  enum TPage : uint8_t { TPAGE_PEERS, TPAGE_INFO, TPAGE_COMPASS, TPAGE_DEMIGOD, TPAGE_PAIR, TPAGE_CAP };

  // ---- per-frame radio service (RX drain + periodic TX) ----
  void service(Context& ctx) {
    using namespace totem;
    (void)ctx;
    gps_.feed();
    g_has_fix = gps_.fix();
    if (g_has_fix) { g_my_lat = gps_.lat(); g_my_lon = gps_.lon(); }

    lora_rx_poll();
    RxFrame rxf;
    while (g_rx_queue && xQueueReceive(g_rx_queue, &rxf, 0) == pdTRUE) handle_rx(rxf);

    // live bearing/distance refresh for coherence (list <-> compass)
    if (g_has_fix) {
      for (int i = 0; i < g_peer_count; i++)
        if (g_peers[i].lat != 0 || g_peers[i].lon != 0) {
          g_peers[i].distance = distM((float)g_my_lat, (float)g_my_lon, g_peers[i].lat, g_peers[i].lon);
          g_peers[i].bearing  = azimuth((float)g_my_lat, (float)g_my_lon, g_peers[i].lat, g_peers[i].lon);
        }
    }

    // expire pair latch + stale peers
    unsigned long now = millis();
    if (g_bond_latched && now >= g_pair_until) g_bond_latched = false;
    if (g_group_until && now >= g_group_until) { g_group_uid = 0; g_group_until = 0; }
    for (int i = 0; i < g_peer_count; i++)
      if (g_peers[i].active && (int32_t)(now - g_peers[i].last_seen) > (int32_t)PEER_TIMEOUT)
        g_peers[i].active = false;

    // TX only while a mode is running (menu/coex stay passive, like V1)
    if (st_ != St::RUN) return;
    bool pairing = (now < g_pair_until);
    unsigned long interval = pairing ? (50 + (esp_random() % 51)) : TX_INTERVAL;
    if (now - lastTx_ >= interval) {
      lastTx_ = now;
      if (pairing) {
        if (g_bond_latched) send_pair_beacon(g_bond_mac, true);
        else                send_pair_beacon(BCAST, false);
      } else if (mode_ == 3) {              // Spoofer: fixed coordinates
        send_position(spoofLat_, spoofLon_);
      } else {
        float lat = g_has_fix ? (float)g_my_lat : 0, lon = g_has_fix ? (float)g_my_lon : 0;
        send_position(lat, lon);
      }
      // LoRa relay: only when the ESP-NOW mesh has gone quiet, rate-limited
      g_relay_lora = (int32_t)(now - g_last_espnow_rx) > (int32_t)ESPNOW_LOST_MS;
      if (g_lora_on && !pairing && g_relay_lora && now - g_lora_last_tx >= g_lora_tx_gap) {
        g_lora_last_tx = now;
        // V1 half-duplex anti-collision jitter: INTERVAL - 600 + rand%1201 (3400-4600ms)
        g_lora_tx_gap = LORA_TX_INTERVAL - 600 + (esp_random() % 1201);
        float lat = mode_ == 3 ? spoofLat_ : (g_has_fix ? (float)g_my_lat : 0);
        float lon = mode_ == 3 ? spoofLon_ : (g_has_fix ? (float)g_my_lon : 0);
        lora_tx_compact(lat, lon);
      }
    }
    if (MESH_TX_MS > 0 && now - lastMesh_ >= MESH_TX_MS) {
      lastMesh_ = now;
      float lat = g_has_fix ? (float)g_my_lat : 0, lon = g_has_fix ? (float)g_my_lon : 0;
      send_mesh(lat, lon);
    }
  }

  // ---- sorted active-peer order (by RSSI) ----
  int buildOrder(int* order) {
    using namespace totem;
    int oc = 0;
    for (int i = 0; i < g_peer_count; i++) if (g_peers[i].active) order[oc++] = i;
    for (int i = 0; i < oc - 1; i++)
      for (int j = i + 1; j < oc; j++)
        if (g_peers[order[j]].rssi > g_peers[order[i]].rssi) { int t = order[i]; order[i] = order[j]; order[j] = t; }
    return oc;
  }

  // =============================== MENU ====================================
  void drawMenu(Context& ctx) {
    static const char* items[kCount] = {
      "Scanner", "Compass (Need GPS)", "Spoofer", "DemiGod Controller",
      "Pair Manager", "Capabilities", "BLE App Status" };
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    const int listY = lay::px(d, 18);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const int lineH = d.fontHeight() + lay::px(d, 4);   // title 12 + 4 = 16 on Cardputer
    const int maxVis = (H - listY - lay::px(d, 14)) / lineH;
    if (sel_ < start_) start_ = sel_;
    if (sel_ >= start_ + maxVis) start_ = sel_ - maxVis + 1;
    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 16), HDRBG);
    d.drawFastHLine(0, lay::px(d, 16), W, VIOLET);
    d.setText(VIOLET, HDRBG, lay::title(d)); d.text(lay::px(d, 40), lay::px(d, 2), "Totem Compass");
    for (int i = 0; i < maxVis && (start_ + i) < kCount; i++) {
      int idx = start_ + i, y = listY + i * lineH;
      if (idx == sel_) { d.fillRect(0, y, W, lineH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
      else             { d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d)); }
      d.text(lay::px(d, 10), y + lay::px(d, 2), items[idx]);   // V1 setCursor(10, y+2)
    }
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), HDRBG);
    // V1 menu footer: all-slot peer count + BLE state (off/ADV/CONN), coloured by
    // totem_ble_active (TotemCardputer L44944-44947). BLE is only live in mode 7.
    char foot[40];
    snprintf(foot, sizeof(foot), d.width() < 240 ? "[%dp]B:%s" : "[%d peers] BLE:%s", totem::g_peer_count,
             totem::g_ble_active ? (totem::g_ble_connected ? "CONN" : "ADV") : "off");
    d.setText(totem::g_ble_active ? color::Green : DARKGREEN, HDRBG, lay::body(d)); d.text(lay::px(d, 4), H - lay::px(d, 12), foot);
    d.setText(HINT, HDRBG, lay::body(d));
    const char* tcHint = d.width() < 240 ? ";/. ENT BK" : ";/. ENT BACK";   // AWOK Mini: shorter + right-anchored so it clears the peer-count footer
    int tcHx = d.width() < 240 ? d.width() - d.textWidth(tcHint) - lay::px(d, 2) : lay::rx(d, 160);
    d.text(tcHx, H - lay::px(d, 12), tcHint);   // V1 setCursor(160,...)
    d.flush();
  }

  Tick loopMenu(Context& ctx) {
    switch (ctx.nav) {
      case Nav::BACK:   return Tick::DONE;
      case Nav::UP:     sel_ = (sel_ - 1 + kCount) % kCount; drawMenu(ctx); break;  // V1 wraps (;/.)
      case Nav::DOWN:   sel_ = (sel_ + 1) % kCount;          drawMenu(ctx); break;
      case Nav::SELECT: enterMode(ctx, sel_ + 1);      break;
      default: break;
    }
    return Tick::CONTINUE;
  }

  void enterMode(Context& ctx, int mode) {
    if (mode == 7) { enterBle(ctx); return; }   // BLE App Status (WiFi+BLE coex)
    mode_ = mode; st_ = St::RUN; psel_ = 0; infoPeer_ = -1;
    if (mode == 4)      page_ = TPAGE_DEMIGOD;
    else if (mode == 5) page_ = TPAGE_PAIR;
    else if (mode == 6) { page_ = TPAGE_CAP; totem::send_cap_query(); }
    else                page_ = TPAGE_PEERS;   // mode 1 Scanner AND mode 2 Compass land on PEERS (V1)
    // Mode 2 (Compass): V1 shows a 1s GPS-wait splash at entry when there is no
    // fix, then lands on the peer list; the compass view is reached via INFO 'c'
    // on a chosen peer (not auto-entered). Faithful to totemCompassMenu L45037-45044.
    if (mode == 2 && !totem::g_has_fix) {
      Display& d = ctx.display;
      d.clear(color::Black);
      d.setText(color::Yellow, color::Black, lay::body(d));
      d.text(lay::px(d, 10), lay::px(d, 30), "Waiting for GPS fix...");
      d.text(lay::px(d, 10), lay::px(d, 50), "Compass will activate");
      d.text(lay::px(d, 10), lay::px(d, 62), "when satellites found.");
      d.flush();
      delay(1000);
    }
    if (mode == 3) {
      // Spoofer: type the fake coordinates. Text mode makes '.' and '-' typable
      // on the Cardputer, so real decimal coordinates are enterable. Empty or
      // cancel keeps the current value (48.8566,2.3522 Paris on first use).
      String la, lo;
      if (promptStr(ctx, "Spoof latitude:", String(spoofLat_, 6).c_str(), la)) {
        la.trim(); if (la.length()) spoofLat_ = la.toFloat();
        if (promptStr(ctx, "Spoof longitude:", String(spoofLon_, 6).c_str(), lo)) {
          lo.trim(); if (lo.length()) spoofLon_ = lo.toFloat();
        }
      }
    }
    drawRun(ctx);
  }

  // ======================= BLE App Status (mode 7) =========================
  // Heap-gate fallback card. Mode 7 runs real WiFi+BLE coexistence when the free
  // heap clears COEX_HEAP_FLOOR (see enterBle); this card is shown only when it
  // does not, so the device degrades honestly instead of risking an OOM reboot.
  void drawCoex(Context& ctx) {
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 14), HDRBG);
    d.setText(VIOLET, HDRBG, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), "BLE App Status");
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    const char* lines[] = {
      "This mode runs the Totem GATT",
      "server (phone companion) WHILE",
      "ESP-NOW keeps relaying peers.",
      "",
      "Not enough free heap right now to",
      "bring NimBLE up next to WiFi without",
      "risking an OOM. Free some RAM (exit",
      "other work) and retry. Modes 1-6",
      "(ESP-NOW + LoRa + GPS) stay fully",
      "active regardless." };
    int y = lay::px(d, 18); const int rh = d.fontHeight() + lay::px(d, 3);   // body 8 + 3 = 11 on Cardputer
    for (auto* s : lines) { d.text(lay::px(d, 5), y, s); y += rh; }
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), HDRBG);
    d.setText(HINT, HDRBG, lay::body(d)); d.text(lay::px(d, 5), H - lay::px(d, 12), "BACK / any key = menu");
    d.flush();
  }

  // ESP-NOW rate switch for the BLE coexistence window. V1 moves ESP-NOW off the
  // Long-Range PHY to regular 11b/g/n while BLE is up (LR + BLE coexist poorly),
  // and restores LR on exit. Both keep channel 6 and the broadcast peer.
  void espnowSetRegular() {
    using namespace totem;
    esp_now_unregister_recv_cb();
    esp_now_deinit();
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
    esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE);
    esp_now_init();
    esp_now_register_recv_cb(&totem::onEspNowRecv);
    // Add the broadcast peer WITHOUT pinning the LR 250K rate (add_espnow_peer
    // would): the PHY is now 11b/g/n, so an LR per-peer rate would make relay
    // sends fail. Regular-rate broadcast is exactly V1's mode-7 behaviour.
    if (!esp_now_is_peer_exist(BCAST)) {
      esp_now_peer_info_t pr = {};
      memcpy(pr.peer_addr, BCAST, 6);
      pr.channel = CHANNEL; pr.encrypt = false;
      esp_now_add_peer(&pr);
    }
  }
  void espnowSetLR() {
    using namespace totem;
    esp_now_unregister_recv_cb();
    esp_now_deinit();
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_LR);
    esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE);
    esp_now_init();
    esp_now_register_recv_cb(&totem::onEspNowRecv);
    add_espnow_peer(BCAST);
  }

  // Mode 7 entry: gate on heap, bring NimBLE up next to the live ESP-NOW stack,
  // start the Totem GATT server. On any failure fall back to the honest card so
  // the device never reboots from an OOM.
  void enterBle(Context& ctx) {
    using namespace totem;
    uint32_t freeHeap = ESP.getFreeHeap();
    Serial.printf("[TOTEM] mode7 heap=%u floor=%u\n", (unsigned)freeHeap, (unsigned)COEX_HEAP_FLOOR);
    if (freeHeap < COEX_HEAP_FLOOR) { st_ = St::COEX_CARD; drawCoex(ctx); return; }

    espnowSetRegular();                       // LR -> regular for BLE coex (V1 mitigation)
    if (!radio().bleCoexistUp("totem") || !ble_start()) {
      // Controller could not come up alongside WiFi (heap race): undo and be honest.
      ble_stop();                             // safe even if partly up (guards on g_ble_active)
      radio().bleCoexistDown();
      espnowSetLR();
      st_ = St::COEX_CARD; drawCoex(ctx); return;
    }
    Serial.printf("[TOTEM] mode7 BLE+ESP-NOW coex up heap=%u\n", (unsigned)ESP.getFreeHeap());
    mode_ = 7; st_ = St::BLE_RUN;
    drawBle(ctx);
  }

  // Mode 7 loop: ESP-NOW RX/relay + GPS keep running via service(); the GATT pump
  // drains app writes and answers static/peer-list requests. No periodic position
  // TX (V1 mode 7 is passive on the mesh, it relays what it hears to the app).
  Tick loopBle(Context& ctx) {
    using namespace totem;
    service(ctx);                             // st_ != RUN, so RX/relay only, no TX
    ble_service_pump();
    if (ctx.nav == Nav::BACK) {
      ble_stop();                             // drops GATT + NimBLE, keeps WiFi
      espnowSetLR();                          // restore the Long-Range mesh PHY
      st_ = St::MENU; drawMenu(ctx); return Tick::CONTINUE;
    }
    unsigned long now = millis();
    if (ctx.nav != Nav::NONE || ctx.key || now - lastDraw_ >= 100) { lastDraw_ = now; drawBle(ctx); }   // V1 100ms
    return Tick::CONTINUE;
  }

  void drawBle(Context& ctx) {
    using namespace totem;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    d.clear(color::Black);
    d.fillRect(0, 0, W, lay::px(d, 13), HDRBG);
    d.setText(ORANGE, HDRBG, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3),
      g_ble_connected ? "TOTEM BLE LINKED" : "TOTEM BLE Advertising");
    d.drawFastHLine(0, lay::px(d, 13), W, color::Green);
    d.setText(GOOD, color::Black, lay::body(d));
    const int rh = d.fontHeight() + lay::px(d, 3);   // body 8 + 3 = 11 on Cardputer
    int y = lay::px(d, 18);
    char b[48];
    snprintf(b, sizeof(b), "App: %s", g_ble_connected ? "CONNECTED" : "waiting...");
    d.text(lay::px(d, 2), y, b); y += rh;
    int peerCount = 0, bondCount = 0;
    for (int i = 0; i < g_peer_count; i++)
      if (g_peers[i].active) { peerCount++; if (g_peers[i].bonded) bondCount++; }
    d.setText(color::White, color::Black, lay::body(d));
    snprintf(b, sizeof(b), "Peers: %d  Bonded: %d", peerCount, bondCount);
    d.text(lay::px(d, 2), y, b); y += rh;
    int shown = 0;
    for (int i = 0; i < g_peer_count && shown < 5 && y < H - lay::px(d, 14); i++) {
      if (!g_peers[i].active) continue;
      uint32_t age = (millis() - g_peers[i].last_seen) / 1000;
      d.setText(g_peers[i].bonded ? GOOD : color::Gray, color::Black, lay::body(d));
      snprintf(b, sizeof(b), "%s %ddBm %lus",
               g_peers[i].name[0] ? g_peers[i].name : "???", g_peers[i].rssi, (unsigned long)age);
      d.text(lay::px(d, 2), y, b); y += d.fontHeight() + lay::px(d, 2); shown++;
    }
    if (peerCount == 0) {
      d.setText(color::DarkGray, color::Black, lay::body(d));
      d.text(lay::px(d, 2), y, "Scan peers in mode 1-6 first");
    }
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), HDRBG);
    d.setText(HINT, HDRBG, lay::body(d)); d.text(lay::px(d, 2), H - lay::px(d, 12), "BACK=menu  BLE+ESP-NOW active");
    d.flush();
  }

  // =============================== RUN =====================================
  Tick loopRun(Context& ctx) {
    using namespace totem;
    int order[MAX_PEERS]; int oc = buildOrder(order);
    char k = ctx.key ? (ctx.key | 0x20) : 0;   // case-insensitive letter commands

    // BACK: compass->info->peers->menu (V1 nav), else leave mode
    if (ctx.nav == Nav::BACK) {
      if (page_ == TPAGE_COMPASS) { page_ = TPAGE_INFO; drawRun(ctx); return Tick::CONTINUE; }  // V1: COMPASS->INFO always
      if (page_ == TPAGE_INFO) { page_ = TPAGE_PEERS; drawRun(ctx); return Tick::CONTINUE; }
      st_ = St::MENU; drawMenu(ctx); return Tick::CONTINUE;
    }

    if (page_ == TPAGE_PEERS) {
      if (ctx.nav == Nav::DOWN) { if (oc > 0) psel_ = min(psel_ + 1, oc - 1); }
      if (ctx.nav == Nav::UP)   { psel_ = max(0, psel_ - 1); }
      if (ctx.nav == Nav::SELECT && psel_ < oc) { infoPeer_ = order[psel_]; page_ = TPAGE_INFO; }
      if (k == 's') g_sos = !g_sos;
      if (k == 'm') { float la = g_has_fix ? (float)g_my_lat : 0, lo = g_has_fix ? (float)g_my_lon : 0; send_mesh(la, lo); }
      if (k == 'x') for (int i = 0; i < g_peer_count; i++) if (!g_peers[i].bonded) g_peers[i].active = false;
      if (k == 'r') {                 // rename this device (V1 'r'/'R' on PEERS; persists to config totem_name)
        String nm;
        if (promptStr(ctx, "Device name:", g_name, nm)) {
          nm.trim();
          if (nm.length()) {
            strncpy(g_name, nm.c_str(), 20); g_name[20] = 0;
            storage().cfgSetStr("totem_name", g_name);
          }
        }
        drawRun(ctx); return Tick::CONTINUE;
      }
    } else if (page_ == TPAGE_INFO) {
      // SELECT toggles bond on the focused peer: 'b'/'u' are outside the stick PICKSET
      // (unreachable on every button board), SELECT is free on this page and reaches the nav floor.
      if (ctx.nav == Nav::SELECT && infoPeer_ >= 0) {
        bool nb = !g_peers[infoPeer_].bonded; g_peers[infoPeer_].bonded = nb;
        if (nb) add_espnow_peer(g_peers[infoPeer_].mac); save_bonds();
      }
      if (k == 'b' && infoPeer_ >= 0) { g_peers[infoPeer_].bonded = true; add_espnow_peer(g_peers[infoPeer_].mac); save_bonds(); }
      if (k == 'u' && infoPeer_ >= 0) { g_peers[infoPeer_].bonded = false; save_bonds(); }
      if (k == 'c' && infoPeer_ >= 0) page_ = TPAGE_COMPASS;
    } else if (page_ == TPAGE_COMPASS) {
      if ((k == 'n' || k == 'N') && imuAvail_) {   // V1: calibrate yaw bias (hold still ~0.8s)
        float sum = 0; int ns = 0; uint32_t t0 = millis();
        while (millis() - t0 < 800) {
          M5.Imu.update(); float ax, ay, az, gx, gy, gz;
          if (M5.Imu.getAccel(&ax, &ay, &az) && M5.Imu.getGyro(&gx, &gy, &gz)) {
            float an = sqrtf(ax*ax + ay*ay + az*az);
            if (an > 0.1f) { ax/=an; ay/=an; az/=an; sum += gx*ax + gy*ay + gz*az; ns++; }
          }
          delay(5);
        }
        imuBias_ = ns ? sum / ns : 0; imuHeading_ = 0; imuCalib_ = true; imuLastUs_ = micros();
      }
    } else if (page_ == TPAGE_DEMIGOD) {
      if (k == 't') dgAll_ = !dgAll_;
      if (k == 'c') { dgColor_ = (dgColor_ + 1) % 6; g_dg_color = dgColor_; }
      if (k == 'f') send_dg_find(DG_FIND_SECS);
      if (ctx.nav == Nav::DOWN && oc > 0) { psel_ = min(psel_ + 1, oc - 1); dgHasPeer_ = true; memcpy(dgPeer_, g_peers[order[psel_]].mac, 6); dgAll_ = false; }
      if (ctx.nav == Nav::UP)            { psel_ = max(0, psel_ - 1); if (psel_ < oc) { dgHasPeer_ = true; memcpy(dgPeer_, g_peers[order[psel_]].mac, 6); dgAll_ = false; } }
      if (k == 'o' || k == 'r') {
        unsigned long now = millis();
        if (dgPending_ == k && now < dgPendingUntil_) { send_dg_power(k == 'o' ? 3 : 1); dgPending_ = 0; }
        else { dgPending_ = k; dgPendingUntil_ = now + 5000; }
      }
    } else if (page_ == TPAGE_PAIR) {
      if (ctx.nav == Nav::DOWN && oc > 0) psel_ = min(psel_ + 1, oc - 1);
      if (ctx.nav == Nav::UP)             psel_ = max(0, psel_ - 1);
      if (k == 'p') { g_pair_until = millis() + PAIR_SECS * 1000; g_bond_latched = false; }
      // SELECT toggles bond on the selected peer ('b'/'u' are outside the stick PICKSET; SELECT is free here).
      if (ctx.nav == Nav::SELECT && psel_ < oc) {
        int idx = order[psel_]; bool nb = !g_peers[idx].bonded; g_peers[idx].bonded = nb;
        if (nb) add_espnow_peer(g_peers[idx].mac); save_bonds();
      }
      if (k == 'b' && psel_ < oc) { int idx = order[psel_]; g_peers[idx].bonded = true; add_espnow_peer(g_peers[idx].mac); save_bonds(); }
      if (k == 'u' && psel_ < oc) { g_peers[order[psel_]].bonded = false; save_bonds(); }
    } else if (page_ == TPAGE_CAP) {
      if (ctx.nav == Nav::SELECT) send_cap_query();
    }

    // V1 IMU gyro integration (yaw projected on gravity; ZUPT refines bias when still,
    // deadband integrates when turning - zero drift at rest). Runs every frame so the
    // heading tracks continuously; no-op when no IMU on this board.
    if (imuAvail_ && imuCalib_) {
      unsigned long nu = micros(); float dt = (nu - imuLastUs_) / 1000000.0f; imuLastUs_ = nu;
      if (dt > 0 && dt < 0.5f) {
        M5.Imu.update(); float ax, ay, az, gx, gy, gz;
        if (M5.Imu.getGyro(&gx, &gy, &gz) && M5.Imu.getAccel(&ax, &ay, &az)) {
          float an = sqrtf(ax*ax + ay*ay + az*az);
          if (an > 0.1f) {
            ax/=an; ay/=an; az/=an;
            float yawRate = gx*ax + gy*ay + gz*az, gmag = sqrtf(gx*gx + gy*gy + gz*gz);
            if (gmag < 2.0f) imuBias_ += 0.02f * (yawRate - imuBias_);
            else { float rate = yawRate - imuBias_; if (fabsf(rate) > 0.6f) { imuHeading_ -= rate * dt; imuHeading_ = fmodf(imuHeading_ + 360.0f, 360.0f); } }
          }
        }
      }
    } else imuLastUs_ = micros();

    // redraw ~5 Hz (and immediately on input)
    unsigned long now = millis();
    if (ctx.nav != Nav::NONE || ctx.key || now - lastDraw_ >= 200) { lastDraw_ = now; drawRun(ctx); }
    return Tick::CONTINUE;
  }

  // ---- common header + stats ----
  int drawHeader(Display& d, int W, int oc) {
    using namespace totem;
    bool pairing = (millis() < g_pair_until);
    const char* state = pairing ? (g_bond_latched ? "PAIR>" : "PAIR.") : (g_group_until ? "GRP" : "idle");
    d.fillRect(0, 0, W, lay::px(d, 13), HDRBG);
    char h[48]; snprintf(h, sizeof(h), "TOTEM %s [%d] %s%s%s", state, oc,
                         g_has_fix ? "GPS " : "", g_lora_on ? "LR+ " : "", g_sos ? "SOS" : "");
    d.setText(g_sos ? WARN : (pairing ? GOOD : 0xFC00), HDRBG, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 3), h);  // V1 idle 0xFC00
    d.drawFastHLine(0, lay::px(d, 13), W, DARKGREEN);   // V1 header underline 0x03E0
    char s[48];
    if (g_lora_on) snprintf(s, sizeof(s), "%c rx%lu b%lu Ltx%lu Lrx%lu", g_relay_lora ? 'L' : 'E',
                            (unsigned long)g_stats.rx, (unsigned long)g_stats.bonds,
                            (unsigned long)g_lora_tx_cnt, (unsigned long)g_lora_rx_cnt);
    else           snprintf(s, sizeof(s), "rx%lu b%lu p%lu r%lu", (unsigned long)g_stats.rx,
                            (unsigned long)g_stats.bonds, (unsigned long)g_stats.pairRx, (unsigned long)g_stats.relayed);
    d.setText(DARKGREEN, color::Black, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 15), s);   // V1 stats row TFT_DARKGREEN on black
    return lay::px(d, 26);
  }

  void drawRun(Context& ctx) {
    using namespace totem;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    int order[MAX_PEERS]; int oc = buildOrder(order);
    d.clear(color::Black);
    int y = drawHeader(d, W, oc);

    if (page_ == TPAGE_PEERS) {
      int top = max(0, psel_ - 7);
      for (int oi = top; oi < oc && y < H - lay::px(d, 14); oi++) {
        Peer& p = g_peers[order[oi]]; bool sel = (oi == psel_);
        int rowH = (p.lat != 0 || p.lon != 0) ? lay::px(d, 20) : lay::px(d, 10);
        if (sel) d.fillRect(0, y, W, rowH, color::Navy);
        uint16_t fg = sel ? color::Green : (p.sos ? WARN : (p.bonded ? GOOD : color::White));
        char ln[40]; snprintf(ln, sizeof(ln), "%02x:%02x:%02x %4d %s", p.mac[3], p.mac[4], p.mac[5], p.rssi, p.name[0] ? p.name : "?");
        d.setText(fg, sel ? color::Navy : color::Black, lay::body(d)); d.text(lay::px(d, 2), y, ln); y += lay::px(d, 10);
        if (y < H - lay::px(d, 14) && (p.lat != 0 || p.lon != 0)) {
          char ex[32];
          if (p.distance > 0 && g_has_fix) {
            if (p.distance >= 1000) snprintf(ex, sizeof(ex), "%.1fkm %s", p.distance / 1000.0f, dir_str(p.bearing));
            else                    snprintf(ex, sizeof(ex), "%.0fm %s", p.distance, dir_str(p.bearing));
          } else snprintf(ex, sizeof(ex), "%.4f,%.4f", p.lat, p.lon);
          d.setText(sel ? color::Cyan : DARKGREEN, sel ? color::Navy : color::Black, lay::body(d)); d.text(lay::px(d, 4), y, ex); y += lay::px(d, 10);  // V1 PEERS coord row TFT_DARKGREEN
        }
      }
      if (oc == 0) { d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 55), "Waiting for Totem devices..."); }
      footer(d, W, H, ";/. ENTER=info s=SOS r=name");
    }
    else if (page_ == TPAGE_INFO && infoPeer_ >= 0 && infoPeer_ < g_peer_count) {
      Peer& p = g_peers[infoPeer_]; char b[40];
      d.setText(GOOD, color::Black, lay::body(d));
      const int rh = d.fontHeight() + lay::px(d, 3);   // body 8 + 3 = 11 on Cardputer
      snprintf(b, sizeof(b), "MAC  %02x:%02x:%02x:%02x:%02x:%02x", p.mac[0],p.mac[1],p.mac[2],p.mac[3],p.mac[4],p.mac[5]); d.text(lay::px(d, 2), y, b); y += rh;
      snprintf(b, sizeof(b), "Name %s", p.name[0] ? p.name : "--"); d.text(lay::px(d, 2), y, b); y += rh;
      d.setText(color::White, color::Black, lay::body(d));
      snprintf(b, sizeof(b), "RSSI %d  Cat %d", p.rssi, p.cat); d.text(lay::px(d, 2), y, b); y += rh;
      snprintf(b, sizeof(b), "Lat  %.5f", p.lat); d.text(lay::px(d, 2), y, b); y += rh;
      snprintf(b, sizeof(b), "Lon  %.5f", p.lon); d.text(lay::px(d, 2), y, b); y += rh;
      snprintf(b, sizeof(b), "Hops %d  SOS %s", p.hops, p.sos ? "YES" : "no"); d.text(lay::px(d, 2), y, b); y += rh;
      snprintf(b, sizeof(b), "Bond %s  Seen %lus", p.bonded ? "YES" : "no", (millis() - p.last_seen) / 1000); d.text(lay::px(d, 2), y, b); y += rh;
      if (p.distance >= 1000) snprintf(b, sizeof(b), "Dist %.1fkm %s", p.distance / 1000.0f, p.distance > 0 ? dir_str(p.bearing) : "--");
      else                    snprintf(b, sizeof(b), "Dist %.0fm %s", p.distance, p.distance > 0 ? dir_str(p.bearing) : "--");
      d.text(lay::px(d, 2), y, b);
      footer(d, W, H, "b=bond u=unbond c=compass BACK");
    }
    else if (page_ == TPAGE_COMPASS) { drawCompass(ctx, d, W, H, y); }
    else if (page_ == TPAGE_DEMIGOD) {
      const uint8_t* c = DG_COLORS[dgColor_]; char b[40];
      d.setText(GOOD, color::Black, lay::body(d)); d.text(lay::px(d, 2), y, "-- DEMI-GOD --"); y += lay::px(d, 12);
      d.setText(dgAll_ ? WARN : GOOD, color::Black, lay::body(d));
      if (dgAll_) snprintf(b, sizeof(b), "Target: ALL (broadcast)");
      else if (dgHasPeer_) snprintf(b, sizeof(b), "Target: peer %x:%x", dgPeer_[4], dgPeer_[5]);  // V1 String(,HEX): no leading zeros
      else snprintf(b, sizeof(b), "Target: ALL");
      d.text(lay::px(d, 2), y, b); y += lay::px(d, 12);
      d.setText(color::White, color::Black, lay::body(d));
      snprintf(b, sizeof(b), "Colour: (%d,%d,%d)", c[0], c[1], c[2]); d.text(lay::px(d, 2), y, b); y += lay::px(d, 14);
      d.setText(color::Cyan, color::Black, lay::body(d)); d.text(lay::px(d, 2), y, "t=target c=colour"); y += lay::px(d, 11);
      d.text(lay::px(d, 2), y, "f=FIND  o=OFF  r=REBOOT"); y += lay::px(d, 11);
      if (dgPending_) { d.setText(WARN, color::Black, lay::body(d)); snprintf(b, sizeof(b), "CONFIRM: press %c again!", dgPending_); d.text(lay::px(d, 2), y, b); }
      footer(d, W, H, ";/.=tgt t=ALL f o r BACK");
    }
    else if (page_ == TPAGE_PAIR) {
      bool pairing = (millis() < g_pair_until); char b[48];
      d.setText(GOOD, color::Black, lay::body(d)); d.text(lay::px(d, 2), y, "-- PAIR MANAGER --"); y += lay::px(d, 11);
      d.setText(color::White, color::Black, lay::body(d));
      snprintf(b, sizeof(b), "State: %s  Bonds: %lu", pairing ? (g_bond_latched ? "LATCHED" : "ARMED") : "idle", (unsigned long)g_stats.bonds);
      d.text(lay::px(d, 2), y, b); y += lay::px(d, 11);
      for (int oi = 0; oi < oc && y < H - lay::px(d, 14); oi++) {
        Peer& p = g_peers[order[oi]]; bool sel = (oi == psel_);
        if (sel) d.fillRect(0, y, W, lay::px(d, 10), color::Navy);
        d.setText(sel ? color::Green : (p.bonded ? GOOD : color::White), sel ? color::Navy : color::Black, lay::body(d));
        snprintf(b, sizeof(b), "%s %02x:%02x:%02x %4d %s", p.bonded ? "[B]" : "[ ]", p.mac[3], p.mac[4], p.mac[5], p.rssi, p.name[0] ? p.name : "?");
        d.text(lay::px(d, 2), y, b); y += lay::px(d, 10);
      }
      footer(d, W, H, ";/. b=bond u=unbond p=pair");
    }
    else if (page_ == TPAGE_CAP) {
      char b[40];
      d.setText(GOOD, color::Black, lay::body(d)); d.text(lay::px(d, 2), y, "-- CAPABILITIES --"); y += lay::px(d, 12);
      for (int oi = 0; oi < oc && y < H - lay::px(d, 14); oi++) {
        Peer& p = g_peers[order[oi]];
        d.setText(color::White, color::Black, lay::body(d));
        snprintf(b, sizeof(b), "%02x:%02x v%d.%d.%d B%d%%", p.mac[4], p.mac[5], p.cat, 0, 0, 100);
        d.text(lay::px(d, 2), y, b); y += lay::px(d, 10);
      }
      footer(d, W, H, "ENTER=refresh  BACK=menu");
    }
    d.flush();
  }

  void drawCompass(Context& ctx, Display& d, int W, int H, int y) {
    using namespace totem;
    (void)ctx;
    if (infoPeer_ < 0 || infoPeer_ >= g_peer_count) {
      // mode 2 entered with no selected peer yet: pick the strongest active one
      int order[MAX_PEERS]; int oc = buildOrder(order);
      if (oc > 0) infoPeer_ = order[0];
      else { d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 55), "No peer yet (mode 1 to scan)"); footer(d, W, H, "BACK=menu"); return; }
    }
    Peer& p = g_peers[infoPeer_];
    bool hasPos = g_has_fix && (p.lat != 0 || p.lon != 0);
    float bearing = hasPos ? azimuth((float)g_my_lat, (float)g_my_lon, p.lat, p.lon) : 0;
    float dist    = hasPos ? distM((float)g_my_lat, (float)g_my_lon, p.lat, p.lon) : 0;

    // heading (V1): GPS course when moving (drift-free, with hysteresis), else the IMU
    // gyro heading (relative, zero-drift at rest) when available+calibrated, else fall
    // back to "point the device North". GPS also re-syncs the IMU to kill its drift.
    float devHeading = 0; bool hasHeading = false; int headSrc = 0;   // 0=none 1=GPS 2=IMU
    TinyGPSPlus& tg = gps_.raw();
    float spd = gps_.kmph();
    if (tg.course.isValid() && (spd > 3.0f || (gpsHeadLock_ && spd > 1.0f))) {
      gpsHeadLock_ = true;
      devHeading = tg.course.deg(); hasHeading = true; headSrc = 1;
      if (imuAvail_) { imuHeading_ = devHeading; imuCalib_ = true; }   // re-sync IMU to GPS (drift correction)
    } else {
      gpsHeadLock_ = false;
      if (imuAvail_ && imuCalib_) { devHeading = imuHeading_; hasHeading = true; headSrc = 2; }
    }

    float arrowAngle = hasPos ? (bearing - devHeading) : 0;
    float rad = arrowAngle * 0.017453292f;
    int cx = W / 2, cy = lay::px(d, 82), cr = lay::px(d, 32);
    d.drawCircle(cx, cy, cr, DARKGREEN);       // V1 compass circle TFT_DARKGREEN
    d.drawCircle(cx, cy, cr - lay::px(d, 1), DARKGREEN);
    const char* cn[4] = {"N", "E", "S", "W"};
    for (int c = 0; c < 4; c++) {
      float ca = (c * 90.0f - devHeading) * 0.017453292f;
      int lx = cx + (int)(sinf(ca) * (cr + lay::px(d, 7))) - lay::px(d, 3), ly = cy - (int)(cosf(ca) * (cr + lay::px(d, 7))) - lay::px(d, 3);
      d.setText(c == 0 ? color::Red : DARKGREEN, color::Black, lay::body(d)); d.text(lx, ly, cn[c]);  // V1 cardinals TFT_DARKGREEN, N red
    }
    if (hasPos) {
      uint16_t col = hasHeading ? color::Green : ORANGE;
      int ax = cx + (int)(sinf(rad) * (cr - lay::px(d, 6))), ay = cy - (int)(cosf(rad) * (cr - lay::px(d, 6)));
      int bx = cx + (int)(sinf(rad - 2.8f) * lay::px(d, 10)), by = cy - (int)(cosf(rad - 2.8f) * lay::px(d, 10));
      int dx = cx + (int)(sinf(rad + 2.8f) * lay::px(d, 10)), dy = cy - (int)(cosf(rad + 2.8f) * lay::px(d, 10));
      d.fillTriangle(ax, ay, bx, by, dx, dy, col);
      d.fillCircle(cx, cy, lay::px(d, 2), color::White);
      if (!hasHeading) { d.setText(ORANGE, color::Black, lay::body(d)); d.text(cx - lay::px(d, 16), cy + cr + lay::px(d, 10), "N-up"); }
    } else { d.setText(color::Yellow, color::Black, lay::body(d)); d.text(cx - lay::px(d, 20), cy - lay::px(d, 3), "No GPS"); }

    char b[40];
    d.setText(color::Green, color::Black, lay::body(d));
    snprintf(b, sizeof(b), "%02x:%02x:%02x %s", p.mac[3], p.mac[4], p.mac[5], p.name[0] ? p.name : "?"); d.text(lay::px(d, 2), y, b); y += lay::px(d, 10);
    d.setText(color::Cyan, color::Black, lay::body(d));
    if (hasPos) {
      if (dist >= 1000) snprintf(b, sizeof(b), "%.1fkm %s %.0f", dist / 1000.0f, dir_str(bearing), bearing);
      else              snprintf(b, sizeof(b), "%.0fm %s %.0f", dist, dir_str(bearing), bearing);
      d.text(lay::px(d, 2), y, b);
    }
    y += lay::px(d, 10);
    if (headSrc == 1)      { d.setText(color::Green, color::Black, lay::body(d)); snprintf(b, sizeof(b), "GPS %.0f", devHeading); d.text(lay::px(d, 2), y, b); }
    else if (headSrc == 2) { d.setText(color::Cyan, color::Black, lay::body(d));  snprintf(b, sizeof(b), "IMU %.0f", devHeading); d.text(lay::px(d, 2), y, b); }
    else                   { d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 2), y, "No heading: point top North"); }
    footer(d, W, H, imuAvail_ ? "n=calib(North)  BACK=info" : "BACK=info/menu");
  }

  void footer(Display& d, int W, int H, const char* s) {
    d.fillRect(0, H - lay::px(d, 14), W, lay::px(d, 14), HDRBG);
    d.setText(HINT, HDRBG, lay::body(d));
    if (d.width() < 240) {   // AWOK Mini: cut the hint legend to the drawable width (no-op on >=240)
      char t[48]; strncpy(t, s, sizeof(t) - 1); t[sizeof(t) - 1] = 0;
      int mc = (W - lay::px(d, 2)) / 6; if (mc > 0 && mc < (int)sizeof(t) && (int)strlen(t) > mc) t[mc] = 0;
      d.text(lay::px(d, 2), H - lay::px(d, 12), t);
    } else {
      d.text(lay::px(d, 2), H - lay::px(d, 12), s);
    }
  }

  // Blocking text prompt (V1 getUserInput style) used for the Spoofer
  // coordinates and the device rename. The shared TextInput puts the board in
  // text mode so '.', '-' and ',' are typable (real coordinates). service() is
  // pumped every frame so ESP-NOW RX and GPS stay live during entry; ENTER
  // confirms, BACK ('`') cancels (returns false, buffer discarded).
  bool promptStr(Context& ctx, const char* prompt, const char* preset, String& out) {
    Display& d = ctx.display; Input* in = board().input;
    portal_detail::TextInput ti; ti.reset();
    if (preset) for (const char* p = preset; *p; ++p) ti.feed(*p);
    // swallow the keypress that opened the prompt (so it is not read as input)
    for (int g = 0; g < 200; ++g) { in->update(); if (in->next() == Nav::NONE && in->nextChar() == 0) break; delay(5); }
    for (;;) {
      service(ctx);                 // keep the mesh/GPS serviced while typing
      ti.draw(d, prompt, "ENTER ok   ` cancel");
      in->update();
      Nav n = in->next();
      if (n == Nav::SELECT) { out = ti.value(); return true; }   // ti dtor restores nav on return
      if (n == Nav::BACK)   return false;
      char c; while ((c = in->nextChar())) ti.feed(c);
      delay(20);
    }
  }

  // ---- state ----
  St       st_ = St::MENU;
  int      sel_ = 0, start_ = 0;
  int      mode_ = 0;
  TPage    page_ = TPAGE_PEERS;
  int      psel_ = 0, infoPeer_ = -1;
  unsigned long lastTx_ = 0, lastMesh_ = 0, lastDraw_ = 0;
  float    spoofLat_ = 48.8566f, spoofLon_ = 2.3522f;
  bool     gpsHeadLock_ = false;   // V1 heading hysteresis (hold when speed>1 once locked)
  // V1 IMU heading (gyro yaw, ZUPT + deadband; gated by M5.Imu.isEnabled()).
  bool     imuAvail_ = false, imuCalib_ = false;
  float    imuHeading_ = 0.0f, imuBias_ = 0.0f;
  unsigned long imuLastUs_ = 0;
  // DemiGod controller state
  bool     dgAll_ = false, dgHasPeer_ = false;
  uint8_t  dgPeer_[6] = {}; uint8_t dgColor_ = 0;
  char     dgPending_ = 0; unsigned long dgPendingUntil_ = 0;
  gpsx::GpsCore gps_;
};

}  // namespace evil
