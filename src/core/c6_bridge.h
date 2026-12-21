#pragma once
// Tab5 C6 radio bridge. The WiFi/BLE radio lives on the ESP32-C6 (ESP-Hosted over SDIO); the
// stock esp_wifi promiscuous / raw-TX paths do NOT cross that link. The custom C6 slave
// (evil_engine) captures in promiscuous and forwards frames, and injects raw frames on command.
// These functions mirror the esp_wifi_* signatures exactly so a shared macro shim
// (c6_wifi_shim.h) can route every WiFi TX/sniff module to the C6 with zero per-site edits.
// Ported from V1 (Evil-M5Tab): ~5ms TX throttle + a decoupled RX queue+task so the deep
// sniffer path (SD/display) never runs on the hosted RPC event task (EAPOL/handshake safety).
#if defined(BOARD_TAB5)
#include <cstdint>
#include <esp_wifi.h>   // wifi_interface_t, wifi_promiscuous_cb_t, wifi_second_chan_t, esp_err_t

namespace evil {

// esp_wifi_* drop-in replacements routed to the custom C6 (see c6_wifi_shim.h macros).
esp_err_t c6_80211_tx(wifi_interface_t ifx, const void* buffer, int len, bool en_sys_seq);
esp_err_t c6_set_promiscuous(bool en);
esp_err_t c6_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb);
esp_err_t c6_set_channel(uint8_t primary, wifi_second_chan_t second);

}  // namespace evil
#endif
