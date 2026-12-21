// SSH backend - all libssh use is isolated here (see ssh_backend.h). This .cpp
// never includes M5GFX, so libssh's POSIX/socket headers cannot clash with the
// graphics stack. Implements the V1 sshConnectTask/sshTask flow: connect, auth,
// open an interactive shell, pump I/O between the remote channel and two rings.
// EVIL_LITE (4MB boards, e.g. StickC-Plus v1.1): SSH Shell is excluded from the menu, so skip the
// whole libssh backend here too, otherwise LibSSH + mbedTLS (~400KB) would still link and overflow.
#ifndef EVIL_LITE
#include "ssh_backend.h"
#include <Arduino.h>
#include <string.h>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <libssh_esp32.h>
#include <libssh/libssh.h>

namespace evil {
namespace sshbe {

static volatile int   s_phase = IDLE;
static TaskHandle_t   s_task  = nullptr;
static volatile bool  s_stop  = false;
static portMUX_TYPE   s_mux   = portMUX_INITIALIZER_UNLOCKED;
static char           s_err[80];
static char           s_host[80], s_user[48], s_pass[80];
static int            s_port = 22;

// The I/O rings are heap-allocated in start() and freed in stop() once the task
// is gone (were 2.3K of permanent .bss). Every ring access bails while null.
static const int OUT_SZ = 2048, IN_SZ = 256;
static char* s_out = nullptr; static volatile int s_oH = 0, s_oT = 0;   // [OUT_SZ]
static char* s_in  = nullptr; static volatile int s_iH = 0, s_iT = 0;   // [IN_SZ]

static void outPush(const char* d, int n) {
  portENTER_CRITICAL(&s_mux);
  if (!s_out) { portEXIT_CRITICAL(&s_mux); return; }
  for (int i = 0; i < n; ++i) { int nh = (s_oH + 1) % OUT_SZ; if (nh != s_oT) { s_out[s_oH] = d[i]; s_oH = nh; } }
  portEXIT_CRITICAL(&s_mux);
}
int popOut() {
  int c = -1; portENTER_CRITICAL(&s_mux);
  if (s_out && s_oT != s_oH) { c = (unsigned char)s_out[s_oT]; s_oT = (s_oT + 1) % OUT_SZ; }
  portEXIT_CRITICAL(&s_mux); return c;
}
void pushKey(char ch) {
  portENTER_CRITICAL(&s_mux);
  if (!s_in) { portEXIT_CRITICAL(&s_mux); return; }
  int nh = (s_iH + 1) % IN_SZ; if (nh != s_iT) { s_in[s_iH] = ch; s_iH = nh; }
  portEXIT_CRITICAL(&s_mux);
}
static int inPop() {
  int c = -1; portENTER_CRITICAL(&s_mux);
  if (s_in && s_iT != s_iH) { c = (unsigned char)s_in[s_iT]; s_iT = (s_iT + 1) % IN_SZ; }
  portEXIT_CRITICAL(&s_mux); return c;
}
static void setErr(const char* m) {
  portENTER_CRITICAL(&s_mux); strncpy(s_err, m, sizeof(s_err) - 1); s_err[sizeof(s_err) - 1] = 0; portEXIT_CRITICAL(&s_mux);
}

int         phase() { return s_phase; }
const char* err()   { return s_err; }

static void task(void*) {
  libssh_begin();
  ssh_session session = ssh_new();
  ssh_channel channel = nullptr;
  if (!session) { setErr("ssh_new failed"); s_phase = FAILED; s_task = nullptr; vTaskDelete(nullptr); return; }

  long timeout = 15;
  ssh_options_set(session, SSH_OPTIONS_HOST, s_host);
  ssh_options_set(session, SSH_OPTIONS_USER, s_user);
  ssh_options_set(session, SSH_OPTIONS_PORT, &s_port);
  ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);

  if (ssh_connect(session) != SSH_OK) { setErr(ssh_get_error(session)); s_phase = FAILED; goto done; }
  if (ssh_userauth_password(session, nullptr, s_pass) != SSH_AUTH_SUCCESS) { setErr("Auth failed"); s_phase = FAILED; goto done; }

  channel = ssh_channel_new(session);
  if (!channel || ssh_channel_open_session(channel) != SSH_OK) { setErr("Channel open failed"); s_phase = FAILED; goto done; }
  ssh_channel_request_pty(channel);
  ssh_channel_change_pty_size(channel, 40, 11);
  if (ssh_channel_request_shell(channel) != SSH_OK) { setErr("Shell request failed"); s_phase = FAILED; goto done; }

  s_phase = READY;
  {
    char buf[256];
    while (!s_stop && ssh_channel_is_open(channel) && !ssh_channel_is_eof(channel)) {
      int c; while ((c = inPop()) >= 0) { char ch = (char)c; ssh_channel_write(channel, &ch, 1); }
      int n = ssh_channel_read_nonblocking(channel, buf, sizeof(buf), 0);
      if (n > 0) outPush(buf, n);
      else if (n == SSH_ERROR) break;
      vTaskDelay(10 / portTICK_PERIOD_MS);
    }
  }
  if (s_phase == READY) s_phase = CLOSED;

done:
  if (channel) { ssh_channel_close(channel); ssh_channel_free(channel); }
  if (session) { ssh_disconnect(session); ssh_free(session); }
  // #35 self-check: report the minimum free stack seen over the task's life, so the
  // 20480 size can be verified as safe empirically (words -> bytes). Big free = room
  // to shrink further; near zero = bump it back up.
  Serial.printf("[SSH] stack high-water: %u bytes free of %u\n",
                (unsigned)(uxTaskGetStackHighWaterMark(nullptr) * 4), 20480u);
  s_task = nullptr;
  vTaskDelete(nullptr);
}

void start(const char* host, const char* user, const char* pass, int port) {
  // A session task may still be alive (e.g. stuck in a slow connect that stop()'s 3s wait gave up on).
  // Spawning a second task into &s_task would clobber task #1's handle; task #1 then nulls s_task on
  // exit, so stop() frees the rings out from under task #2 -> use-after-free / heap corruption. Refuse.
  if (s_task) return;
  strncpy(s_host, host, sizeof(s_host) - 1); s_host[sizeof(s_host) - 1] = 0;
  strncpy(s_user, user, sizeof(s_user) - 1); s_user[sizeof(s_user) - 1] = 0;
  strncpy(s_pass, pass, sizeof(s_pass) - 1); s_pass[sizeof(s_pass) - 1] = 0;
  s_port = port ? port : 22;
  // Reuse the rings if a previous task outlived stop()'s wait (it may still write them).
  if (!s_out || !s_in) {
    char* o = s_out ? s_out : (char*)calloc(OUT_SZ, 1);
    char* i = s_in  ? s_in  : (char*)calloc(IN_SZ, 1);
    if (!o || !i) {
      if (o != s_out) free(o);
      if (i != s_in)  free(i);
      setErr("Out of memory"); s_phase = FAILED; return;
    }
    portENTER_CRITICAL(&s_mux); s_out = o; s_in = i; portEXIT_CRITICAL(&s_mux);
  }
  s_oH = s_oT = s_iH = s_iT = 0; s_err[0] = 0; s_stop = false; s_phase = CONNECTING;
  // The SSH task needs a ~40K contiguous stack. On V2 the heap is tighter and
  // fragments, so this create can FAIL - and a failed create used to leave the
  // phase stuck at CONNECTING forever (the "reste en connecting..." bug). Check
  // the result and surface it as FAILED instead of hanging. (SshShellModule drops
  // the display canvas before calling start() to free the needed block.)
  // #35 diagnostic: the create needs a ~40K CONTIGUOUS internal-RAM block for the
  // task stack. Print free internal heap and the LARGEST contiguous block right
  // before the attempt, plus the outcome, so a failure on hardware tells us exactly
  // how far short the biggest block is (the number that decides whether to shrink
  // the stack, free more up front, or move buffers out). Pure instrumentation.
  // #35 "no ram for ssh task" ROOT CAUSE: V2 asked for a 40960-byte task stack,
  // which the tighter/fragmented V2 heap often can't satisfy as ONE contiguous
  // internal block. V1 (Evil-Cardputer-v1-5-9.ino:14814/14893) ran SSH reliably
  // with 16392-byte stacks - but V1 SPLIT it into two sequential tasks
  // (sshConnectTask then sshTask), so each phase's peak was ~16K. V2 merged connect
  // -> auth -> shell into this single task(), but they still run SEQUENTIALLY, so
  // the peak stack is ONE phase (~16K, proven by V1), not the sum. 40960 was an
  // un-measured over-provision. 20480 gives comfortable margin over V1's proven 16392
  // while HALVING the contiguous block needed -> fits where 40960 failed, no regression.
  static const uint32_t SSH_STACK = 20480;   // V1 per-phase 16392 + margin for the merged task
  size_t freeInt = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  size_t bigInt  = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  Serial.printf("[SSH] pre-create: free internal=%u largest block=%u (need %u for stack)\n",
                (unsigned)freeInt, (unsigned)bigInt, (unsigned)SSH_STACK);
  BaseType_t ok = xTaskCreatePinnedToCore(task, "ssh", SSH_STACK, nullptr, 5, &s_task, 0);
  Serial.printf("[SSH] xTaskCreate %u -> %s\n", (unsigned)SSH_STACK, ok == pdPASS ? "OK" : "FAILED (no contiguous RAM)");
  if (ok != pdPASS) { s_task = nullptr; setErr("No RAM for SSH task"); s_phase = FAILED; }
}

void stop() {
  if (s_task) {
    s_stop = true;
    uint32_t t0 = millis();
    while (s_task && millis() - t0 < 3000) delay(20);
  }
  if (s_task) return;   // task still alive (e.g. stuck in connect): keep the rings, start() reuses them
  portENTER_CRITICAL(&s_mux);
  char* o = s_out; char* i = s_in; s_out = nullptr; s_in = nullptr;
  s_oH = s_oT = s_iH = s_iT = 0;
  portEXIT_CRITICAL(&s_mux);
  free(o); free(i);
}

}  // namespace sshbe
}  // namespace evil
#endif  // EVIL_LITE
