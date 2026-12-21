#pragma once
// Tab5 WiFi routing shim. On BOARD_TAB5 the WiFi radio lives on the ESP32-C6 (ESP-Hosted);
// the stock esp_wifi_* raw-TX / promiscuous / set-channel calls never reach it. This header
// macro-redirects those exact calls to the c6_bridge drop-ins, so EVERY attack/sniff module
// routes to the C6 with no per-site edits. Include it ONCE in registry.cpp AFTER <esp_wifi.h>
// (so the real declarations are already in via the include guard) and BEFORE the module
// headers (so their CALLS expand to the C6 routes; their own guarded <esp_wifi.h> re-includes
// are no-ops and are never re-declared through the macro). No effect on other boards.
#if defined(BOARD_TAB5)
#include "c6_bridge.h"
#define esp_wifi_80211_tx(ifx, buf, len, seq)   ::evil::c6_80211_tx((ifx), (buf), (len), (seq))
#define esp_wifi_set_promiscuous(en)            ::evil::c6_set_promiscuous((en))
#define esp_wifi_set_promiscuous_rx_cb(cb)      ::evil::c6_set_promiscuous_rx_cb((cb))
#define esp_wifi_set_channel(primary, second)   ::evil::c6_set_channel((primary), (second))
#endif
