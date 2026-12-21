// ESP-NOW weak stubs for the M5Stack Tab5 (ESP32-P4) ONLY.
//
// ESP-NOW is a radio feature; on the Tab5 the radio lives on the ESP32-C6 companion and the P4
// Arduino toolchain links no esp_now implementation, so the ~6 ESP-NOW modules fail at LINK with
// "undefined reference to esp_now_*". These no-op definitions let everything link and the firmware
// boot; ESP-NOW is inert on the Tab5 (esp_now_init returns ESP_FAIL, so each module's init-check
// takes its "unavailable" path) until the C6 esp_now bridge is wired in a later phase.
//
// Guarded so this translation unit is EMPTY on every other board (which links the real esp_now from
// the WiFi libs); only BOARD_TAB5 gets the stubs. boards/core2 is the shared M5Unified backend dir,
// reused by the Tab5 build.
#if defined(BOARD_TAB5)

#include <esp_now.h>

extern "C" {

esp_err_t esp_now_init(void)                                                      { return ESP_FAIL; }
esp_err_t esp_now_deinit(void)                                                    { return ESP_OK; }
esp_err_t esp_now_add_peer(const esp_now_peer_info_t *)                           { return ESP_FAIL; }
esp_err_t esp_now_del_peer(const uint8_t *)                                       { return ESP_OK; }
bool      esp_now_is_peer_exist(const uint8_t *)                                  { return false; }
esp_err_t esp_now_register_recv_cb(esp_now_recv_cb_t)                             { return ESP_FAIL; }
esp_err_t esp_now_unregister_recv_cb(void)                                        { return ESP_OK; }
esp_err_t esp_now_send(const uint8_t *, const uint8_t *, size_t)                  { return ESP_FAIL; }
esp_err_t esp_now_set_peer_rate_config(const uint8_t *, esp_now_rate_config_t *)  { return ESP_FAIL; }

}  // extern "C"

#endif  // BOARD_TAB5
