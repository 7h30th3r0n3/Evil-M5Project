#pragma once
// ---------------------------------------------------------------------------
// Tab5 (ESP32-P4) ESP-NOW shim: the P4 has no WiFi radio, so the native esp_now_*
// calls compile (esp_now.h is present) but do nothing at runtime. This shim
// redirects the esp_now_* CALLS to the ESP32-C6 co-processor over ESP-Hosted
// (C6ESPNOW in c6_ble.h), so every ESP-NOW module (EvilChatMesh, Totem compass,
// WarDriving master, handshake relay, CAP-NFC relay, CSI-radar discovery) runs
// unchanged. Same macro-shim technique as c6_wifi_shim.h: include <esp_now.h>
// FIRST (real declarations + its include guard), then this header; module
// re-includes of <esp_now.h> are then no-ops and only their esp_now_* calls
// expand to the C6 routes.
//
// Only one BLE/ESP-NOW module is active at a time (the RadioArbiter), so a single
// current-callback slot is sufficient. The IDF5 recv callback shape is
//   void(const esp_now_recv_info_t*, const uint8_t* data, int len)
// while C6ESPNOW delivers (src_mac, data, len); the adapter below rebuilds a
// minimal esp_now_recv_info_t (src_addr set, des_addr/rx_ctrl null). Modules that
// read info->rx_ctrl->rssi already null-guard it (degraded: no per-packet RSSI
// over the C6 bridge, which is acceptable for mesh/relay use).
// ---------------------------------------------------------------------------
#if defined(BOARD_TAB5)

#include <esp_now.h>          // real esp_now_recv_info_t / esp_now_peer_info_t / esp_err_t
#include "c6_ble.h"           // namespace C6ESPNOW (init/addPeer/send/setRecvCb/deinit)
#include <cstring>

namespace evil {
namespace c6espnow_shim {

typedef void (*EspNowRecvFn)(const esp_now_recv_info_t*, const uint8_t*, int);
inline EspNowRecvFn& curRecv() { static EspNowRecvFn f = nullptr; return f; }

// C6ESPNOW::RecvCb -> module's IDF5-shaped callback.
inline void adapter(const uint8_t* src_mac, const uint8_t* data, int len) {
  EspNowRecvFn f = curRecv();
  if (!f) return;
  esp_now_recv_info_t info;
  memset(&info, 0, sizeof(info));
  info.src_addr = (uint8_t*)src_mac;   // the only field the modules rely on
  f(&info, data, len);
}

inline esp_err_t doRegister(EspNowRecvFn f) {
  curRecv() = f;
  C6ESPNOW::setRecvCb(f ? adapter : nullptr);
  return ESP_OK;
}

}  // namespace c6espnow_shim
}  // namespace evil

// Default ESP-NOW channel for the C6 when esp_now_init() carries none; a module
// that calls esp_wifi_set_channel(N) afterwards (routed to the C6 WiFi via
// c6_wifi_shim.h) re-tunes the shared radio the C6 ESP-NOW rides on.
#ifndef EVIL_C6_ESPNOW_CH
#define EVIL_C6_ESPNOW_CH 1
#endif

// --- call redirections (match the native esp_now_* return contracts) ---
#define esp_now_init()                 (::C6ESPNOW::init(EVIL_C6_ESPNOW_CH, false) ? ESP_OK : ESP_FAIL)
#define esp_now_deinit()               (::C6ESPNOW::deinit(), ESP_OK)
#define esp_now_register_recv_cb(cb)   (::evil::c6espnow_shim::doRegister((cb)))
#define esp_now_unregister_recv_cb()   (::evil::c6espnow_shim::doRegister(nullptr))
#define esp_now_register_send_cb(cb)   (ESP_OK)   /* no send-status callback over the C6 bridge */
#define esp_now_unregister_send_cb()   (ESP_OK)
#define esp_now_add_peer(pinfo)        (::C6ESPNOW::addPeer((pinfo)->peer_addr, (pinfo)->channel), ESP_OK)
#define esp_now_del_peer(mac)          (ESP_OK)
#define esp_now_is_peer_exist(mac)     (false)    /* always (re)add; C6 addPeer is idempotent */
#define esp_now_send(mac, data, len)   (::C6ESPNOW::send((mac), (data), (len)) ? ESP_OK : ESP_FAIL)

#endif  // BOARD_TAB5
