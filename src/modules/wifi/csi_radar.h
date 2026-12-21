#pragma once
// CSI Radar - FAITHFUL port of V1 csiRadarMenu()/csiRadarLoop() (ino 41200-41740),
// the ESPectre WiFi Channel-State-Information presence/motion detector. Pipeline
// byte-for-byte: CV-normalized spatial turbulence -> Hampel -> Butterworth
// lowpass -> moving variance -> P95 calibration, plus breathing (bandpass +
// autocorrelation). Oscilloscope render pixel-exact (scope grid, threshold line,
// waveform, vertical meter, breathing mini-wave, bottom status bar). Two modes:
// Single Beacon (connect to a CSI-Beacon AP) and Multi Beacons (ESP-NOW discover).
// V1 drew into an 8bpp M5Canvas; here the Display facade's off-screen buffer
// (beginBuffer) gives the same flicker-free scope. Device-agnostic: Display/Nav/
// key + RadioArbiter only.
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <esp_wifi.h>
#include <esp_now.h>
#include <math.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/layout.h"   // responsive layout helpers (lay::)

namespace evil {
namespace csi {

static constexpr int   NUM_SUB        = 64;
static constexpr int   MAX_BEACONS    = 8;
static constexpr int   SELECTED_COUNT = 12;
static constexpr int   TURB_HISTORY   = 200;
static constexpr int   HAMPEL_WIN     = 7;
static constexpr float HAMPEL_THRESH  = 5.0f;
static constexpr float MAD_SCALE      = 1.4826f;
static constexpr int   CAL_FRAMES     = 200;
static constexpr int   MV_WIN         = 50;
static constexpr float LP_CUTOFF      = 11.0f;
static constexpr float LP_SRATE       = 100.0f;
static constexpr int   BREATH_BUF     = 512;

// ESPectre default subcarriers (12 stable, non-adjacent, excluding guard+DC).
static const int SELECTED_SC[SELECTED_COUNT] = {12,14,16,18,20,24,28,36,40,44,48,52};

// amplitudes / turb_history / cal_values / breath_filtered are calloc'd in
// enter() and freed in exit() (were ~3.9K of permanent .bss). The CSI callback
// bails while amplitudes is null; the rest is main-task only.
static volatile float*   amplitudes = nullptr;   // [NUM_SUB]
static volatile bool     data_ready = false;
static volatile uint32_t frame_count = 0;
static volatile uint8_t  last_mac[6];
static volatile bool     filter_beacons = false;
static uint8_t  known_macs[MAX_BEACONS][6];
static volatile int known_count = 0;

static float* turb_history = nullptr;   // [TURB_HISTORY]
static int   turb_idx = 0, turb_count = 0;
static float sensitivity = 1.0f;
static float threshold = 0.0f;
static bool  calibrated = false;
static int   cal_count = 0;
static float* cal_values = nullptr;     // [CAL_FRAMES]

static float hampel_buf[HAMPEL_WIN];
static int   hampel_idx = 0, hampel_count = 0;

static float lp_b0 = 0, lp_a1 = 0;
static float lp_x_prev = 0, lp_y_prev = 0;

static float mv_buf[MV_WIN];
static int   mv_idx = 0, mv_count = 0;

static float* breath_filtered = nullptr;   // [BREATH_BUF]
static int   breath_idx = 0, breath_count = 0;
static float bpm = 0;
static unsigned long breath_last_update = 0;
static float hp_state[4] = {0,0,0,0};
static float lp_breath_state[4] = {0,0,0,0};
static float hp_b[3], hp_a[3];
static float lp_br_b[3], lp_br_a[3];

// RGB565 helper (the facade has no color565()).
static constexpr Color rgb(uint8_t r, uint8_t g, uint8_t b) {
  return (Color)(((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3));
}
static constexpr Color C_GREEN = 0x07E0, C_DGREEN = 0x03E0, C_CYAN = 0x07FF;
static constexpr Color C_YELLOW = 0xFFE0, C_RED = 0xF800, C_BLACK = 0x0000;

static bool is_known_beacon(const uint8_t* a) {
  for (int i = 0; i < known_count; i++)
    if (memcmp(known_macs[i], a, 6) == 0) return true;
  return false;
}

// CSI RX callback (IRAM), identical to V1 csi_rx_callback.
static void IRAM_ATTR rx_callback(void* ctx, wifi_csi_info_t* info) {
  (void)ctx;
  if (!info || !info->buf || info->len < 2 || !amplitudes) return;
  const uint8_t* src = (const uint8_t*)&(info->mac);
  if (filter_beacons && known_count > 0) {
    bool match = false;
    for (int k = 0; k < known_count; k++)
      if (memcmp(src, known_macs[k], 6) == 0) { match = true; break; }
    if (!match) return;
  }
  int pairs = info->len / 2;
  if (pairs > NUM_SUB) pairs = NUM_SUB;
  const int8_t* buf = (const int8_t*)info->buf;
  for (int i = 0; i < pairs; i++) {
    float q = (float)buf[i * 2];
    float ii = (float)buf[i * 2 + 1];
    amplitudes[i] = sqrtf(q * q + ii * ii);
  }
  memcpy((void*)last_mac, src, 6);
  frame_count++;
  data_ready = true;
}

// ESP-NOW discovery recv cb (IDF5 signature: esp_now_recv_info_t*).
static void onEspNowRecv(const esp_now_recv_info_t* info, const uint8_t* data, int len) {
  (void)data; (void)len;
  const uint8_t* mac = info->src_addr;
  for (int i = 0; i < known_count; i++)
    if (memcmp(known_macs[i], mac, 6) == 0) return;
  if (known_count < MAX_BEACONS) memcpy(known_macs[known_count++], mac, 6);
}

// ---- ESPectre pipeline (verbatim) ----
static float compute_turbulence(const volatile float* amps) {
  float sum = 0, sq_sum = 0; int n = 0;
  for (int i = 0; i < SELECTED_COUNT; i++) {
    int sc = SELECTED_SC[i];
    if (sc < NUM_SUB) { float v = amps[sc]; sum += v; sq_sum += v * v; n++; }
  }
  if (n < 2) return 0;
  float mean = sum / n;
  float var = (sq_sum / n) - (mean * mean);
  float std_val = (var > 0) ? sqrtf(var) : 0;
  return (mean > 0.1f) ? (std_val / mean) : std_val;
}

static float hampel_filter(float value) {
  hampel_buf[hampel_idx] = value;
  hampel_idx = (hampel_idx + 1) % HAMPEL_WIN;
  if (hampel_count < HAMPEL_WIN) hampel_count++;
  float sorted[HAMPEL_WIN];
  memcpy(sorted, hampel_buf, hampel_count * sizeof(float));
  for (int i = 1; i < hampel_count; i++) {
    float key = sorted[i]; int j = i - 1;
    while (j >= 0 && sorted[j] > key) { sorted[j + 1] = sorted[j]; j--; }
    sorted[j + 1] = key;
  }
  float median = sorted[hampel_count / 2];
  float diffs[HAMPEL_WIN];
  for (int i = 0; i < hampel_count; i++) diffs[i] = fabsf(hampel_buf[i] - median);
  for (int i = 1; i < hampel_count; i++) {
    float key = diffs[i]; int j = i - 1;
    while (j >= 0 && diffs[j] > key) { diffs[j + 1] = diffs[j]; j--; }
    diffs[j + 1] = key;
  }
  float mad = diffs[hampel_count / 2] * MAD_SCALE;
  if (mad > 0 && fabsf(value - median) > HAMPEL_THRESH * mad) return median;
  return value;
}

static void lowpass_init() {
  float wc = tanf(PI * LP_CUTOFF / LP_SRATE);
  float k = 1.0f + wc;
  lp_b0 = wc / k; lp_a1 = (wc - 1.0f) / k;
  lp_x_prev = 0; lp_y_prev = 0;
}
static float lowpass_apply(float x) {
  float y = lp_b0 * x + lp_b0 * lp_x_prev - lp_a1 * lp_y_prev;
  lp_x_prev = x; lp_y_prev = y;
  return y;
}

static float moving_variance(float value) {
  mv_buf[mv_idx] = value;
  mv_idx = (mv_idx + 1) % MV_WIN;
  if (mv_count < MV_WIN) mv_count++;
  float sum = 0, sq = 0;
  for (int i = 0; i < mv_count; i++) { sum += mv_buf[i]; sq += mv_buf[i] * mv_buf[i]; }
  float mean = sum / mv_count;
  return (sq / mv_count) - (mean * mean);
}

static float percentile(float* arr, int n, float pct) {
  float* s = (float*)malloc(n * sizeof(float));
  if (!s) return arr[0];
  memcpy(s, arr, n * sizeof(float));
  for (int i = 1; i < n; i++) {
    float key = s[i]; int j = i - 1;
    while (j >= 0 && s[j] > key) { s[j + 1] = s[j]; j--; }
    s[j + 1] = key;
  }
  int idx = (int)(pct / 100.0f * (n - 1));
  if (idx >= n) idx = n - 1;
  float val = s[idx]; free(s); return val;
}

static float biquad_apply(float s[4], const float b[3], const float a[3], float x) {
  float y = b[0]*x + b[1]*s[0] + b[2]*s[1] - a[1]*s[2] - a[2]*s[3];
  s[1] = s[0]; s[0] = x; s[3] = s[2]; s[2] = y;
  return y;
}
static void breath_init() {
  memset(breath_filtered, 0, BREATH_BUF * sizeof(float));
  breath_idx = 0; breath_count = 0; bpm = 0; breath_last_update = 0;
  memset(hp_state, 0, sizeof(hp_state));
  memset(lp_breath_state, 0, sizeof(lp_breath_state));
  float wc = tanf(PI * 0.1f / 100.0f);
  float k = 1.0f + 1.41421f * wc + wc * wc;
  hp_b[0] = 1.0f/k; hp_b[1] = -2.0f/k; hp_b[2] = 1.0f/k;
  hp_a[1] = 2.0f*(wc*wc - 1.0f)/k; hp_a[2] = (1.0f - 1.41421f*wc + wc*wc)/k;
  wc = tanf(PI * 0.5f / 100.0f);
  k = 1.0f + 1.41421f * wc + wc * wc;
  lp_br_b[0] = wc*wc/k; lp_br_b[1] = 2.0f*wc*wc/k; lp_br_b[2] = wc*wc/k;
  lp_br_a[1] = 2.0f*(wc*wc - 1.0f)/k; lp_br_a[2] = (1.0f - 1.41421f*wc + wc*wc)/k;
}
static float breathing_detect(float* buf, int len) {
  float max_corr = -1e9f; int best_lag = 0;
  int max_lag = (len / 2 < 500) ? len / 2 : 500;
  for (int lag = 20; lag < max_lag; lag++) {
    float sum = 0;
    for (int i = 0; i < len - lag; i++) sum += buf[i] * buf[i + lag];
    float corr = sum / (float)(len - lag);
    if (corr > max_corr) { max_corr = corr; best_lag = lag; }
  }
  if (best_lag < 20) return 0;
  float period_s = (float)best_lag / LP_SRATE;
  float b = 60.0f / period_s;
  if (b < 6.0f || b > 30.0f) return 0;
  return b;
}

static void resetState() {
  memset((void*)amplitudes, 0, NUM_SUB * sizeof(float));
  memset(turb_history, 0, TURB_HISTORY * sizeof(float));
  memset(hampel_buf, 0, sizeof(hampel_buf));
  memset(mv_buf, 0, sizeof(mv_buf));
  memset(cal_values, 0, CAL_FRAMES * sizeof(float));
  data_ready = false; frame_count = 0;
  turb_idx = 0; turb_count = 0; hampel_idx = 0; hampel_count = 0;
  mv_idx = 0; mv_count = 0;
  sensitivity = 1.0f; threshold = 0.0f; calibrated = false; cal_count = 0;
  lowpass_init(); breath_init();
}

static void freeBufs() {
  free((void*)amplitudes); amplitudes = nullptr;
  free(turb_history);      turb_history = nullptr;
  free(cal_values);        cal_values = nullptr;
  free(breath_filtered);   breath_filtered = nullptr;
}
static bool allocBufs() {
  amplitudes      = (volatile float*)calloc(NUM_SUB, sizeof(float));
  turb_history    = (float*)calloc(TURB_HISTORY, sizeof(float));
  cal_values      = (float*)calloc(CAL_FRAMES, sizeof(float));
  breath_filtered = (float*)calloc(BREATH_BUF, sizeof(float));
  if (amplitudes && turb_history && cal_values && breath_filtered) return true;
  freeBufs();
  return false;
}

}  // namespace csi

class CsiRadarModule : public Module {
 public:
  const char* name() const override { return "CSI Radar"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    // Reserve the oscilloscope double-buffer on the CLEAN heap BEFORE WiFi: the 8bpp canvas
    // (32K) fits the ~37K largest free block here, but once the CSI/promiscuous WiFi stack is
    // up the largest block collapses below 32K, so a beginBuffer in startRun() fell back to
    // direct mode and the scope flickered. Held through the menu (drawMenu flushes fine).
    buffered_ = ctx.display.beginBuffer(8);
    if (!csi::allocBufs()) { if (buffered_) { ctx.display.endBuffer(); buffered_ = false; } return false; }
    radio().acquire(Radio::WIFI);
    phase_ = MENU;
    multi_ = false; csiOn_ = false; promisc_ = false; espnow_ = false;
    drawMenu(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    switch (phase_) {
      case MENU:      return pMenu(ctx);
      case SCAN1:     return pScan1(ctx);
      case NOBEACON1: return pNoBeacon1(ctx);
      case CONNECT1:  return pConnect1(ctx);
      case DISCOVER2: return pDiscover2(ctx);
      case RUN:       return pRun(ctx);
      case FAILHOLD:  return pFailHold(ctx);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    teardownRadio();
    delay(10);         // let an in-flight CSI callback finish before freeing
    csi::freeBufs();   // CSI cb / promiscuous already off (teardownRadio)
    if (buffered_) { ctx.display.endBuffer(); buffered_ = false; }
    radio().release();
  }

 private:
  enum Phase { MENU, SCAN1, NOBEACON1, CONNECT1, DISCOVER2, RUN, FAILHOLD };
  Phase phase_;
  bool multi_, csiOn_, promisc_, espnow_, buffered_;
  bool scan1Retried_ = false;  // V1: exactly one no-beacon retry, then auto-exit
  uint32_t t0_ = 0, tLastDraw_ = 0, tLastPing_ = 0, tLastKey_ = 0;
  String beaconSSID_;
  // scope run state
  bool  hasSignal_ = false;
  float curTurb_ = 0, curVar_ = 0, turbMax_ = 1.0f;
  const char* status_ = "CALIBRATING";
  WiFiUDP pudp_;

  // ---------- phase: mode menu (pixel-exact) ----------
  void drawMenu(Context& ctx) {
    Display& d = ctx.display;
    d.clear(csi::C_BLACK);
    if (d.width() < 240)   // AWOK Mini: shorten + center (the full centered title still clips a 128px panel)
      lay::centered(d, "CSI Radar Mode", lay::px(d, 4), csi::C_GREEN, csi::C_BLACK, lay::body(d));
    else { d.setText(csi::C_GREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 55), lay::px(d, 4), "CSI RADAR - Select Mode"); }
    d.drawLine(0, lay::px(d, 16), d.width(), lay::px(d, 16), csi::rgb(0, 40, 0));
    d.setText(csi::C_CYAN, csi::C_BLACK, lay::body(d));   d.text(lay::px(d, 8), lay::px(d, 28), "1. Single Beacon");
    d.setText(csi::C_DGREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 16), lay::px(d, 40), d.width() < 240 ? "1 ESP32 as beacon" : "1 ESP32 as CSI-Beacon AP");
    d.setText(csi::C_CYAN, csi::C_BLACK, lay::body(d));   d.text(lay::px(d, 8), lay::px(d, 60), "2. Multi Beacons");
    d.setText(csi::C_DGREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 16), lay::px(d, 72), d.width() < 240 ? "2+ ESP32 beacons" : "2+ ESP32 beacons, better");
    d.setText(csi::C_YELLOW, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 100), d.width() < 240 ? "Press 1/2  BACK" : "Press 1 or 2  |  BACK=exit");
    d.flush();
  }
  Tick pMenu(Context& ctx) {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.key == '1') { multi_ = false; scan1Retried_ = false; startScan1(ctx); }
    else if (ctx.key == '2') { multi_ = true; startDiscover2(ctx); }
    // Nav aliases for keyboard-less devices (StickS3/StickC/Fire): SELECT/LEFT=mode1, DOWN/RIGHT=mode2
    else if (ctx.nav == Nav::SELECT || ctx.nav == Nav::LEFT)  { multi_ = false; scan1Retried_ = false; startScan1(ctx); }
    else if (ctx.nav == Nav::DOWN   || ctx.nav == Nav::RIGHT) { multi_ = true; startDiscover2(ctx); }
    return Tick::CONTINUE;
  }

  // ---------- mode 1: scan for CSI-Beacon AP ----------
  void startScan1(Context& ctx) {
    Display& d = ctx.display;
    d.clear(csi::C_BLACK);
    d.setText(csi::C_GREEN, csi::C_BLACK, lay::body(d));
    d.text(lay::px(d, 10), lay::px(d, 20), "Scanning for CSI-Beacon...");
    d.flush();
    phase_ = SCAN1;
  }
  Tick pScan1(Context& ctx) {
    WiFi.mode(WIFI_STA);
    int n = WiFi.scanNetworks();
    int found = 0; beaconSSID_ = "";
    for (int i = 0; i < n; i++) {
      if (WiFi.SSID(i).startsWith("CSI-Beacon")) {
        found++; if (beaconSSID_.length() == 0) beaconSSID_ = WiFi.SSID(i);
      }
    }
    WiFi.scanDelete();
    if (found == 0) {
      // V1: first 0-found shows the retry prompt; a second 0-found (after ENTER)
      // auto-exits to the menu (WiFi.mode(WIFI_OFF); inMenu=true). No endless retry.
      if (scan1Retried_) return Tick::DONE;
      drawNoBeacon(ctx); phase_ = NOBEACON1; return Tick::CONTINUE;
    }
    Display& d = ctx.display;
    d.clear(csi::C_BLACK);
    d.setText(csi::C_GREEN, csi::C_BLACK, lay::body(d));
    char l[48];
    snprintf(l, sizeof(l), "Found %d beacon(s)", found); d.text(lay::px(d, 10), lay::px(d, 30), l);
    snprintf(l, sizeof(l), "Connecting: %s", beaconSSID_.c_str()); d.text(lay::px(d, 10), lay::px(d, 50), l);
    d.flush();
    WiFi.begin(beaconSSID_.c_str());
    t0_ = millis(); phase_ = CONNECT1;
    return Tick::CONTINUE;
  }
  void drawNoBeacon(Context& ctx) {
    Display& d = ctx.display;
    d.clear(csi::C_BLACK);
    d.setText(csi::C_GREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 20), "Scanning for CSI-Beacon...");
    d.setText(csi::C_RED, csi::C_BLACK, lay::body(d));    d.text(lay::px(d, 10), lay::px(d, 40), "No CSI-Beacon found!");
    d.setText(csi::C_YELLOW, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 58), "Flash CSI-Beacon firmware");
    d.text(lay::px(d, 10), lay::px(d, 70), "on any ESP32 (C3/C6/S3)");
    d.setText(csi::C_DGREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 90), "BACK=exit  ENTER=retry");
    d.flush();
  }
  Tick pNoBeacon1(Context& ctx) {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::SELECT) { scan1Retried_ = true; startScan1(ctx); }
    return Tick::CONTINUE;
  }
  Tick pConnect1(Context& ctx) {
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B|WIFI_PROTOCOL_11G|WIFI_PROTOCOL_11N);
    if (ctx.nav == Nav::BACK) { WiFi.disconnect(); return Tick::DONE; }
    if (WiFi.status() == WL_CONNECTED) {
      Display& d = ctx.display;
      char l[48];
      snprintf(l, sizeof(l), "Connected! IP:%s", WiFi.localIP().toString().c_str());
      d.setText(csi::C_GREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 70), l); d.flush();
      delay(500);
      wifi_csi_config_t cfg = {};
#if !defined(BOARD_TAB5) && !defined(CONFIG_IDF_TARGET_ESP32P4) && !defined(CONFIG_IDF_TARGET_ESP32C5)   // P4/C5 CSI struct (wifi_csi_acquire_config_t) differs
      cfg.lltf_en = true; cfg.htltf_en = true; cfg.stbc_htltf2_en = true;
      cfg.ltf_merge_en = true; cfg.channel_filter_en = false;
      cfg.manu_scale = false; cfg.shift = false;
#endif
      esp_wifi_set_csi_config(&cfg);
      esp_wifi_set_csi_rx_cb(csi::rx_callback, NULL);
      esp_wifi_set_csi(true); csiOn_ = true;
      startRun(ctx);
      return Tick::CONTINUE;
    }
    if (millis() - t0_ >= 8000) {
      Display& d = ctx.display;
      d.setText(csi::C_RED, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 70), "Connection FAILED!"); d.flush();
      t0_ = millis(); phase_ = FAILHOLD;
    }
    return Tick::CONTINUE;
  }

  // ---------- mode 2: ESP-NOW discover ----------
  void startDiscover2(Context& ctx) {
    Display& d = ctx.display;
    d.clear(csi::C_BLACK);
    d.setText(csi::C_GREEN, csi::C_BLACK, lay::body(d));  d.text(lay::px(d, 10), lay::px(d, 20), "Multi-Beacon ESP-NOW mode");
    d.setText(csi::C_YELLOW, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 40), "Discovering beacons..."); d.flush();
    WiFi.mode(WIFI_STA);
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT40);
    esp_wifi_set_ps(WIFI_PS_NONE);
    esp_wifi_set_channel(11, WIFI_SECOND_CHAN_BELOW);
    delay(50);
    if (esp_now_init() != ESP_OK) {
      d.setText(csi::C_RED, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 60), "ESP-NOW init failed!"); d.flush();
      t0_ = millis(); phase_ = FAILHOLD; return;
    }
    espnow_ = true;
    csi::known_count = 0; csi::filter_beacons = true;
    esp_now_register_recv_cb(csi::onEspNowRecv);
    wifi_csi_config_t cfg = {};
#if !defined(BOARD_TAB5) && !defined(CONFIG_IDF_TARGET_ESP32P4) && !defined(CONFIG_IDF_TARGET_ESP32C5)   // P4/C5 CSI struct (wifi_csi_acquire_config_t) differs
    cfg.lltf_en = true; cfg.htltf_en = true; cfg.stbc_htltf2_en = true;
    cfg.ltf_merge_en = true; cfg.channel_filter_en = true;
    cfg.manu_scale = false; cfg.shift = false;
#endif
    esp_wifi_set_csi_config(&cfg);
    esp_wifi_set_csi_rx_cb(csi::rx_callback, NULL);
    esp_wifi_set_csi(true); csiOn_ = true;
    esp_wifi_set_promiscuous(true); promisc_ = true;
    t0_ = millis(); tLastDraw_ = 0; phase_ = DISCOVER2;
  }
  Tick pDiscover2(Context& ctx) {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.nav == Nav::SELECT && csi::known_count > 0) { beginRunScreen(ctx); return Tick::CONTINUE; }
    uint32_t now = millis();
    if (now - tLastDraw_ >= 200) {
      tLastDraw_ = now;
      Display& d = ctx.display;
      d.fillRect(lay::px(d, 10), lay::px(d, 55), d.width() - lay::px(d, 20), lay::px(d, 30), csi::C_BLACK);
      char l[48];
      snprintf(l, sizeof(l), "Beacons found: %d  F:%lu", csi::known_count, (unsigned long)csi::frame_count);
      d.setText(csi::known_count > 0 ? csi::C_GREEN : csi::C_YELLOW, csi::C_BLACK, lay::body(d));
      d.text(lay::px(d, 10), lay::px(d, 55), l);
      d.setText(csi::C_DGREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 70), "ENTER=start  BACK=exit");
      d.flush();
    }
    if (now - t0_ >= 8000) {
      if (csi::known_count == 0) {
        Display& d = ctx.display;
        d.setText(csi::C_RED, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 85), "No beacons! Flash CSI-Beacon");
        d.flush();
        t0_ = millis(); phase_ = FAILHOLD;
      } else {
        beginRunScreen(ctx);
      }
    }
    return Tick::CONTINUE;
  }
  void beginRunScreen(Context& ctx) {
    Display& d = ctx.display;
    d.clear(csi::C_BLACK);
    char l[48];
    snprintf(l, sizeof(l), "%d beacon(s) found, starting...", csi::known_count);
    d.setText(csi::C_GREEN, csi::C_BLACK, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 50), l); d.flush();
    delay(500);
    startRun(ctx);
  }

  // ---------- RUN: oscilloscope ----------
  void startRun(Context& ctx) {
    csi::resetState();
    // double-buffer already reserved in enter() (before WiFi) - do not re-allocate here
    hasSignal_ = false; curTurb_ = 0; curVar_ = 0; turbMax_ = 1.0f; status_ = "CALIBRATING";
    tLastDraw_ = 0; tLastPing_ = 0; tLastKey_ = 0;
    phase_ = RUN;
  }
  Tick pRun(Context& ctx) {
    using namespace csi;
    uint32_t now = millis();
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    // Sensitivity on the nav floor: '+'/'-' are outside the stick PICKSET, so bind UP=+ / DOWN=-
    // (free in RUN); SELECT raises with wrap so the 2-button StickS3 (DOWN only) still reaches
    // the whole 0.2..5.0 range. Keyboard '+'/'-' stay as bonus below.
    if (ctx.nav == Nav::UP)   { sensitivity += 0.2f; if (sensitivity > 5.0f) sensitivity = 5.0f; }
    else if (ctx.nav == Nav::DOWN) { sensitivity -= 0.2f; if (sensitivity < 0.2f) sensitivity = 0.2f; }
    else if (ctx.nav == Nav::SELECT) { sensitivity += 0.2f; if (sensitivity > 5.0f) sensitivity = 0.2f; }
    if (now - tLastKey_ > 200) {
      char k = ctx.key;
      if (k == '+' || k == '=') { sensitivity += 0.2f; if (sensitivity > 5.0f) sensitivity = 5.0f; tLastKey_ = now; }
      else if (k == '-' || k == '_') { sensitivity -= 0.2f; if (sensitivity < 0.2f) sensitivity = 0.2f; tLastKey_ = now; }
      else if (k == 'r' || k == 'R') {
        calibrated = false; cal_count = 0; hampel_idx = 0; hampel_count = 0;
        mv_idx = 0; mv_count = 0; lowpass_init(); threshold = 0; status_ = "CALIBRATING"; tLastKey_ = now;
      }
    }
    // active ping (single-beacon STA mode)
    if (!multi_ && now - tLastPing_ >= 80 && WiFi.status() == WL_CONNECTED) {
      tLastPing_ = now;
      pudp_.beginPacket(WiFi.gatewayIP(), 55555);
      pudp_.write((uint8_t)0x42);
      pudp_.endPacket();
      pudp_.stop();
    }
    if (data_ready) runPipeline(now);
    if (now - tLastDraw_ >= 50) { tLastDraw_ = now; render(ctx.display); }
    return Tick::CONTINUE;
  }

  void runPipeline(uint32_t now) {
    using namespace csi;
    data_ready = false; hasSignal_ = true;
    float raw = compute_turbulence(amplitudes);
    float filtered = hampel_filter(raw);
    float smoothed = lowpass_apply(filtered);
    curTurb_ = smoothed;
    turb_history[turb_idx] = smoothed;
    turb_idx = (turb_idx + 1) % TURB_HISTORY;
    if (turb_count < TURB_HISTORY) turb_count++;
    curVar_ = moving_variance(smoothed);
    if (!calibrated) {
      if (cal_count < CAL_FRAMES) cal_values[cal_count++] = curVar_;
      if (cal_count >= CAL_FRAMES) {
        threshold = percentile(cal_values, cal_count, 95.0f) * 1.1f;
        if (threshold < 1e-6f) threshold = 1e-6f;
        calibrated = true;
      }
      status_ = "CALIBRATING";
    } else {
      float thr = threshold * sensitivity;
      if (curVar_ > thr * 3.0f) status_ = "PRESENCE";
      else if (curVar_ > thr) status_ = "MOTION";
      else status_ = "IDLE";
    }
    if (curTurb_ > turbMax_ * 0.8f) turbMax_ = curTurb_ * 1.3f;
    if (turbMax_ < 0.1f) turbMax_ = 0.1f;
    turbMax_ = turbMax_ * 0.998f + 0.5f * 0.002f;
    // breathing
    float bp = biquad_apply(hp_state, hp_b, hp_a, smoothed);
    bp = biquad_apply(lp_breath_state, lp_br_b, lp_br_a, bp);
    breath_filtered[breath_idx] = bp;
    breath_idx = (breath_idx + 1) % BREATH_BUF;
    if (breath_count < BREATH_BUF) breath_count++;
    if (breath_count > BREATH_BUF * 4 / 5 && now - breath_last_update > 2000) {
      if (strcmp(status_, "IDLE") == 0) {
        float lin[BREATH_BUF];
        for (int i = 0; i < breath_count; i++) {
          int ri = (breath_idx - breath_count + i + BREATH_BUF) % BREATH_BUF;
          lin[i] = breath_filtered[ri];
        }
        bpm = breathing_detect(lin, breath_count);
      } else bpm = 0;
      breath_last_update = now;
    }
  }

  void render(Display& d) {
    using namespace csi;
    // Geometry anchored to live screen size: on the Cardputer (240x135) these reduce to the
    // original W=240 H=135 TOP_H=12 BOT_H=18 SCOPE_X=2 SCOPE_Y=13 SCOPE_W=215 SCOPE_H=103
    // METER_X=222 METER_W=16; on a taller/wider panel the scope and meter grow to fit.
    const int W = d.width(), H = d.height();
    const int TOP_H = lay::px(d, 12), BOT_H = lay::px(d, 18);
    const int SCOPE_X = lay::px(d, 2), SCOPE_Y = TOP_H + lay::px(d, 1);
    const int METER_W = lay::px(d, 16), METER_X = W - lay::px(d, 18);
    const int SCOPE_W = METER_X - SCOPE_X - lay::px(d, 5), SCOPE_H = H - TOP_H - BOT_H - lay::px(d, 2);
    char l[40];
    d.clear(C_BLACK);
    // top bar
    d.setText(C_GREEN, C_BLACK, lay::body(d));
    snprintf(l, sizeof(l), "CSI [%s] CV", multi_ ? "MULTI" : "BEACON"); d.text(lay::px(d, 2), lay::px(d, 2), l);
    d.setText(C_DGREEN, C_BLACK, lay::body(d));
    snprintf(l, sizeof(l), "F:%lu", (unsigned long)frame_count); d.text(W - lay::px(d, 50), lay::px(d, 2), l);
    // breathing mini-wave
    if (bpm > 0 && breath_count > 60) {
      int bw_x = lay::px(d, 100), bw_y = lay::px(d, 1), bw_h = lay::px(d, 10); float bmax = 0.001f;
      for (int i = 0; i < 60; i++) {
        int ri = (breath_idx - 60 + i + BREATH_BUF) % BREATH_BUF;
        float av = fabsf(breath_filtered[ri]); if (av > bmax) bmax = av;
      }
      for (int i = 1; i < 60; i++) {
        int ri0 = (breath_idx - 60 + i - 1 + BREATH_BUF) % BREATH_BUF;
        int ri1 = (breath_idx - 60 + i + BREATH_BUF) % BREATH_BUF;
        int y0 = bw_y + bw_h/2 - (int)(breath_filtered[ri0] / bmax * bw_h / 2);
        int y1 = bw_y + bw_h/2 - (int)(breath_filtered[ri1] / bmax * bw_h / 2);
        d.drawLine(bw_x + i - 1, y0, bw_x + i, y1, C_CYAN);
      }
    }
    // oscilloscope grid
    Color grid = rgb(0, 25, 0);
    d.drawRect(SCOPE_X, SCOPE_Y, SCOPE_W, SCOPE_H, grid);
    for (int g = 1; g < 4; g++) {
      int gy = SCOPE_Y + (SCOPE_H * g) / 4;
      for (int gx = SCOPE_X + 2; gx < SCOPE_X + SCOPE_W - 2; gx += 4) d.drawPixel(gx, gy, grid);
    }
    for (int g = 1; g < 4; g++) {
      int gx2 = SCOPE_X + (SCOPE_W * g) / 4;
      for (int gy2 = SCOPE_Y + 2; gy2 < SCOPE_Y + SCOPE_H - 2; gy2 += 4) d.drawPixel(gx2, gy2, grid);
    }
    // threshold line
    if (calibrated) {
      float thr = threshold * sensitivity;
      float thr_turb = (thr > 0) ? sqrtf(thr) : 0;
      int thr_y = SCOPE_Y + SCOPE_H - 1 - (int)((thr_turb / turbMax_) * (SCOPE_H - 2));
      if (thr_y > SCOPE_Y && thr_y < SCOPE_Y + SCOPE_H - 1)
        for (int tx = SCOPE_X + 1; tx < SCOPE_X + SCOPE_W - 1; tx += 3) d.drawPixel(tx, thr_y, C_RED);
    }
    // waveform
    int num_pts = (turb_count < SCOPE_W - 2) ? turb_count : SCOPE_W - 2;
    int prev_y = -1;
    for (int px = 0; px < num_pts; px++) {
      int hi = (turb_idx - num_pts + px + TURB_HISTORY) % TURB_HISTORY;
      float val = turb_history[hi];
      float norm = val / turbMax_; if (norm > 1.0f) norm = 1.0f;
      int y = SCOPE_Y + SCOPE_H - 1 - (int)(norm * (SCOPE_H - 2));
      int x = SCOPE_X + 1 + px;
      bool above = false;
      if (calibrated) { float tt = sqrtf(threshold * sensitivity); above = (val > tt); }
      Color lc = above ? C_YELLOW : rgb(0, 200, 0);
      if (above && calibrated && val > sqrtf(threshold * sensitivity * 3.0f)) lc = C_RED;
      if (prev_y >= 0) d.drawLine(x - 1, prev_y, x, y, lc);
      prev_y = y;
    }
    // vertical meter
    d.drawRect(METER_X, SCOPE_Y, METER_W, SCOPE_H, grid);
    if (hasSignal_) {
      float norm = curTurb_ / turbMax_; if (norm > 1.0f) norm = 1.0f;
      int bar_h = (int)(norm * (SCOPE_H - 2));
      for (int by = 0; by < bar_h; by++) {
        float frac = (float)by / (SCOPE_H - 2);
        Color bc = rgb((uint8_t)(frac * 255), (uint8_t)((1.0f - frac) * 255), 0);
        d.drawFastHLine(METER_X + 1, SCOPE_Y + SCOPE_H - 1 - by, METER_W - 2, bc);
      }
    }
    // bottom bar
    Color bar_bg = rgb(0, 12, 0);
    d.fillRect(0, H - BOT_H, W, BOT_H, bar_bg);
    if (!hasSignal_) {
      d.setText(C_YELLOW, bar_bg, lay::body(d)); d.text(lay::px(d, 3), H - BOT_H + lay::px(d, 2), "WAITING");
    } else {
      Color sc = C_GREEN;
      if (strcmp(status_, "MOTION") == 0) sc = C_YELLOW;
      else if (strcmp(status_, "PRESENCE") == 0) sc = C_RED;
      else if (strcmp(status_, "CALIBRATING") == 0) sc = C_CYAN;
      d.setText(sc, bar_bg, lay::body(d)); d.text(lay::px(d, 3), H - BOT_H + lay::px(d, 2), status_);
    }
    d.setText(C_GREEN, bar_bg, lay::body(d));
    snprintf(l, sizeof(l), "T:%.2f", curTurb_); d.text(lay::px(d, 80), H - BOT_H + lay::px(d, 2), l);
    d.setText(C_DGREEN, bar_bg, lay::body(d));
    snprintf(l, sizeof(l), "S:%.1f", sensitivity); d.text(lay::rx(d, 130), H - BOT_H + lay::px(d, 2), l);
    if (bpm > 0) {
      d.setText(C_CYAN, bar_bg, lay::body(d));
      snprintf(l, sizeof(l), "BPM:%.0f", bpm); d.text(lay::rx(d, 175), H - BOT_H + lay::px(d, 2), l);
    }
    d.setText(rgb(0, 60, 0), bar_bg, lay::body(d)); d.text(lay::px(d, 3), H - BOT_H + lay::px(d, 10), "+/-=sens R=cal BACK=exit");
    d.flush();
  }

  Tick pFailHold(Context& ctx) {
    (void)ctx;
    if (millis() - t0_ >= 2000) return Tick::DONE;
    return Tick::CONTINUE;
  }

  void teardownRadio() {
    if (csiOn_) { esp_wifi_set_csi(false); esp_wifi_set_csi_rx_cb(NULL, NULL); csiOn_ = false; }
    if (espnow_) { esp_now_deinit(); espnow_ = false; }
    if (promisc_) { esp_wifi_set_promiscuous(false); promisc_ = false; }
    csi::filter_beacons = false;
    WiFi.disconnect();
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B|WIFI_PROTOCOL_11G|WIFI_PROTOCOL_11N);
  }
};

}  // namespace evil
