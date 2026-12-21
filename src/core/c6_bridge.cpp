#if defined(BOARD_TAB5)
#include "c6_bridge.h"
#include <Arduino.h>
#include <cstring>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>

extern "C" {
  esp_err_t esp_hosted_send_custom_data(uint32_t msg_id, const uint8_t* data, size_t len);
  esp_err_t esp_hosted_register_custom_callback(uint32_t msg_id,
      void (*cb)(uint32_t id, const uint8_t* data, size_t len, void* ctx), void* ctx);
}

namespace evil {

// evil_engine custom-data message IDs (slave/main/evil_engine.c)
static const uint32_t MSG_RAWTX   = 0x4503;   // P4->C6 {ifx(1), frame...}
static const uint32_t MSG_PROMISC = 0x4504;   // P4->C6 {enable(1), channel(1)}
static const uint32_t MSG_SETCH   = 0x4505;   // P4->C6 {channel(1)}
static const uint32_t MSG_RXFRAME = 0x4520;   // C6->P4 {type,rssi,ch,len_lo,len_hi, frame...}

// ---- Decoupled RX path (V1 design): the hosted RPC event task only enqueues; a dedicated
// 8K-stack task rebuilds a wifi_promiscuous_pkt_t and runs the module callback (which may touch
// SD/display). Without this, deep work on the small RPC task crashes under EAPOL/handshake load.
typedef struct { uint8_t type; int8_t rssi; uint8_t ch; uint16_t len; uint8_t data[512]; } RxItem;
static QueueHandle_t          s_rxq  = nullptr;
static TaskHandle_t           s_rxt  = nullptr;
static wifi_promiscuous_cb_t  s_cb   = nullptr;
static bool                   s_reg  = false;

static void rx_task(void*) {
  static uint8_t pktbuf[sizeof(wifi_promiscuous_pkt_t) + 520];
  RxItem* it = (RxItem*)heap_caps_malloc(sizeof(RxItem), MALLOC_CAP_SPIRAM);
  if (!it) { vTaskDelete(nullptr); return; }
  for (;;) {
    if (xQueueReceive(s_rxq, it, portMAX_DELAY) == pdTRUE && s_cb) {
      wifi_promiscuous_pkt_t* p = (wifi_promiscuous_pkt_t*)pktbuf;
      memset(&p->rx_ctrl, 0, sizeof(p->rx_ctrl));
      p->rx_ctrl.sig_len = it->len; p->rx_ctrl.rssi = it->rssi; p->rx_ctrl.channel = it->ch;
      memcpy(p->payload, it->data, it->len);
      s_cb(p, (wifi_promiscuous_pkt_type_t)it->type);
    }
  }
}

// Runs on the hosted event task: LIGHT, enqueue only (drop if full, never block).
static void rxframe_cb(uint32_t id, const uint8_t* d, size_t n, void* ctx) {
  (void)id; (void)ctx;
  if (n < 5 || !s_cb || !s_rxq) return;
  static RxItem item;   // event task is single-threaded
  item.type = d[0]; item.rssi = (int8_t)d[1]; item.ch = d[2];
  uint16_t flen = (uint16_t)(d[3] | (d[4] << 8));
  if ((size_t)(5 + flen) > n) flen = (uint16_t)(n - 5);
  if (flen > 512) flen = 512;
  item.len = flen; memcpy(item.data, d + 5, flen);
  xQueueSend(s_rxq, &item, 0);
}

esp_err_t c6_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) { s_cb = cb; return ESP_OK; }

esp_err_t c6_set_promiscuous(bool en) {
  if (!s_reg) {
    s_rxq = xQueueCreate(12, sizeof(RxItem));
    if (s_rxq) xTaskCreatePinnedToCore(rx_task, "c6rx", 8192, nullptr, 4, &s_rxt, 0);
    esp_hosted_register_custom_callback(MSG_RXFRAME, rxframe_cb, nullptr);
    s_reg = true;
  }
  uint8_t cmd[2] = { (uint8_t)(en ? 1 : 0), 0 };
  return esp_hosted_send_custom_data(MSG_PROMISC, cmd, 2);
}

esp_err_t c6_set_channel(uint8_t primary, wifi_second_chan_t second) {
  (void)second;   // C6 set-channel is primary-only for now (CSI HT40 degrades to HT20)
  return esp_hosted_send_custom_data(MSG_SETCH, &primary, 1);
}

// Raw 802.11 injection routed to the C6, with the V1 ~5ms throttle: tight inject loops
// (CSA/beacon/karma) otherwise flood the hosted RPC and crash. ~200 frames/s is plenty.
esp_err_t c6_80211_tx(wifi_interface_t ifx, const void* buffer, int len, bool en_sys_seq) {
  (void)en_sys_seq;
  static uint32_t s_lastUs = 0;
  uint32_t now = micros();
  int32_t dt = (int32_t)(now - s_lastUs);
  if (dt >= 0 && dt < 5000) delayMicroseconds(5000 - dt);
  s_lastUs = micros();
  static uint8_t cmd[1500];
  if (len > 1499) len = 1499;
  if (len < 0) len = 0;
  cmd[0] = (ifx == WIFI_IF_AP) ? 1 : 0;
  memcpy(cmd + 1, buffer, len);
  return esp_hosted_send_custom_data(MSG_RAWTX, cmd, (size_t)len + 1);
}

}  // namespace evil
#endif
