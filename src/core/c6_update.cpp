#if defined(BOARD_TAB5)
#include "c6_update.h"
#include <Arduino.h>
#include <Preferences.h>
#include <esp_err.h>
#include "esp32-hal-hosted.h"   // hostedIsInitialized()
#include "display.h"
#include "layout.h"

// The embedded C6 slave image, placed in flash .rodata by tools/build.sh (c6_fw.S, .incbin of
// boards/core2/c6_slave.bin). Only linked for tab5/corep4x, which is exactly where BOARD_TAB5 is set.
extern const uint8_t evil_c6_fw[];
extern const uint8_t evil_c6_fw_end[];

// ESP-Hosted host primitives exported by the Arduino esp-hosted lib (same ones the `c6flash` cmd uses).
extern "C" {
  esp_err_t rpc_ota_begin(void);
  esp_err_t rpc_ota_write(uint8_t* ota_data, uint32_t ota_data_len);
  esp_err_t rpc_ota_end(void);
  esp_err_t rpc_ota_activate(void);
  esp_err_t esp_hosted_send_custom_data(uint32_t msg_id, const uint8_t* data, size_t len);
  esp_err_t esp_hosted_register_custom_callback(uint32_t msg_id,
      void (*cb)(uint32_t id, const uint8_t* data, size_t len, void* ctx), void* ctx);
}

namespace evil {

// Beacon-engine probe: our slave (evil_engine.c) answers 0x450A with 0x452A; stock firmware has no
// handler and stays silent. ssid_len=0 means "stop beaconing" = a harmless no-op that still replies.
static const uint32_t C6_MSG_BEACON     = 0x450A;
static const uint32_t C6_MSG_BEACON_RES = 0x452A;
static volatile bool s_probeGot = false;
static void probe_cb(uint32_t, const uint8_t*, size_t, void*) { s_probeGot = true; }

static bool c6IsEvil(uint32_t timeoutMs) {
  s_probeGot = false;
  // Uses one of the 3 host callback slots; freed again below so features keep all three.
  esp_hosted_register_custom_callback(C6_MSG_BEACON_RES, probe_cb, nullptr);
  uint8_t stop[2] = { 1, 0 };   // channel 1, ssid_len 0 = stop beacon (no-op, replies with running=0)
  esp_hosted_send_custom_data(C6_MSG_BEACON, stop, 2);
  uint32_t t0 = millis();
  while (!s_probeGot && (millis() - t0) < timeoutMs) delay(10);
  esp_hosted_register_custom_callback(C6_MSG_BEACON_RES, nullptr, nullptr);
  return s_probeGot;
}

static void banner(Display& d, const char* l1, const char* l2, Color c) {
  d.clear(color::Black);
  d.setText(c, color::Black, lay::body(d));
  d.text(lay::px(d, 8), lay::px(d, 40), l1);
  if (l2 && *l2) { d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 58), l2); }
  d.flush();
}

void c6MaybeUpdate(Display& d) {
  if (!hostedIsInitialized()) {
    // No co-processor answered (CoreP4X without the Stamp-AddOn C6 fitted). Nothing to flash.
    Serial.println("[C6] co-processor not initialized (C6 add-on absent?) - skipping update");
    return;
  }

  Preferences nvs;
  if (c6IsEvil(1500)) {
    Serial.println("[C6] evil slave firmware already present");
    nvs.begin("c6ota", false);                       // clear the retry counter so a future bump can flash again
    if (nvs.getUInt("try", 0)) nvs.putUInt("try", 0);
    nvs.end();
    return;
  }

  nvs.begin("c6ota", false);
  uint32_t tries = nvs.getUInt("try", 0);
  if (tries >= 2) {
    Serial.println("[C6] auto-flash failed twice already - leaving stock firmware (WiFi/BLE limited). "
                   "Run 'c6flash' from serial or clear NVS namespace 'c6ota' to retry.");
    nvs.end();
    return;
  }
  nvs.putUInt("try", tries + 1);   // count BEFORE flashing: a crash or hang mid-flash still bounds the loop
  nvs.end();

  const size_t total = (size_t)(evil_c6_fw_end - evil_c6_fw);
  Serial.printf("[C6] stock/old slave detected -> flashing embedded evil firmware (%u bytes), attempt %u/2\n",
                (unsigned)total, (unsigned)(tries + 1));
  banner(d, "Updating Wi-Fi co-processor", "Do not unplug...", color::Yellow);

  esp_err_t r = rpc_ota_begin();
  if (r != ESP_OK) { Serial.printf("[C6] ota_begin FAILED r=%d\n", r); return; }

  const uint8_t* p = evil_c6_fw;
  size_t sent = 0;
  while (sent < total) {
    uint32_t n = (uint32_t)((total - sent) > 4096 ? 4096 : (total - sent));
    r = rpc_ota_write((uint8_t*)p, n);
    if (r != ESP_OK) { Serial.printf("[C6] ota_write FAILED at %u r=%d\n", (unsigned)sent, r); return; }
    p += n; sent += n;
    if ((sent % 262144) < 4096) Serial.printf("[C6] %u/%u\n", (unsigned)sent, (unsigned)total);
  }

  r = rpc_ota_end();
  Serial.printf("[C6] ota_end r=%d\n", r);
  if (r != ESP_OK) return;
  r = rpc_ota_activate();
  Serial.printf("[C6] ota_activate r=%d\n", r);
  if (r != ESP_OK) return;

  // The C6 reboots into the new slave; the host SDIO link must re-sync. Restart the host so the
  // next boot probes a clean link - there c6IsEvil() verifies the flash really took (not the OTA
  // "OK") and clears the retry counter; if it did not take, the bounded retry above flashes once
  // more then gives up. (V1 Evil-M5Tab likewise rebooted after activate.)
  Serial.println("[C6] activated - rebooting host to re-sync the new slave");
  banner(d, "Wi-Fi co-processor updated", "Rebooting...", color::Green);
  delay(1500);
  ESP.restart();
}

}  // namespace evil
#endif
