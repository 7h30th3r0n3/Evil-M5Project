#pragma once
// EvilChatMesh - faithful port of V1 EvilChatMesh(): a serverless ESP-NOW
// broadcast group chat. Same MeshMessage wire format (id[9]+from[16]+body[100]
// + CRC16-CCITT), same dedup history, 500ms presence ping, 2s timeout, and the
// /nick //me /clear /people /help commands. Device-agnostic: ctx.display/ctx.key
// + RadioArbiter (ESP-NOW rides the WiFi STA stack).
#include <Arduino.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include <vector>
#include <array>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // board().input: text mode so chat messages can contain '.' ',' '/'
#include "../../core/layout.h"

namespace evil {
namespace ecm {

static constexpr int MAX_MSG_LEN = 100;
static constexpr int MAX_HISTORY = 32;
static constexpr int MAX_NODES   = 30;
static constexpr unsigned long TIMEOUT_PRESENCE = 2000;
static constexpr unsigned long PING_INTERVAL    = 500;

struct MeshMessage { char id[9]; char from[16]; char body[MAX_MSG_LEN]; };
struct NodePresence { char nick[16]; unsigned long lastSeen; };

static const uint8_t BCAST[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};

// Callback -> loop() hand-off (V1 packetBuffer/newPacketPending pattern).
static volatile bool    s_pending = false;
static volatile int     s_pktLen  = 0;
static volatile uint8_t s_pkt[sizeof(MeshMessage) + sizeof(uint16_t)];
static portMUX_TYPE     s_mux = portMUX_INITIALIZER_UNLOCKED;

inline void onRecv(const esp_now_recv_info_t* info, const uint8_t* data, int len) {
  (void)info;
  if (len > (int)sizeof(s_pkt)) return;
  // The ESP-NOW callback runs on the WiFi task (possibly the other core), so
  // noInterrupts() in the consumer does not exclude it. Guard with a portMUX.
  portENTER_CRITICAL(&s_mux);
  memcpy((void*)s_pkt, data, len);
  s_pktLen = len;
  s_pending = true;
  portEXIT_CRITICAL(&s_mux);
}

inline uint16_t crc16(const uint8_t* d, size_t n) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < n; ++i) {
    crc ^= (uint16_t)d[i] << 8;
    for (int j = 0; j < 8; ++j) crc = (crc & 0x8000) ? (crc << 1) ^ 0x1021 : (crc << 1);
  }
  return crc;
}
inline void simpleHash(const char* s, char* out) {
  uint32_t h = 5381; while (*s) h = ((h << 5) + h) + (uint8_t)(*s++);
  snprintf(out, 9, "%08X", h);
}

}  // namespace ecm

class EvilChatMeshModule : public Module {
 public:
  const char* name() const override { return "EvilChatMesh"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 20; }

  bool enter(Context& ctx) override {
    using namespace ecm;
    radio().acquire(Radio::WIFI);
#if defined(BOARD_TAB5)
    // Tab5 (C6 over ESP-Hosted SDIO): disconnect(true)/mode(OFF) tears down the SDIO
    // transport; re-init then fails to recreate the DMA mempool on fragmented internal
    // RAM and crashes (sdio_mempool_create). Keep the transport resident.
    WiFi.disconnect(false); WiFi.mode(WIFI_STA);
#else
    WiFi.disconnect(true); delay(100); WiFi.mode(WIFI_STA);
#endif
    if (esp_now_init() != ESP_OK) return false;
    esp_now_register_recv_cb(&ecm::onRecv);
    esp_now_peer_info_t peer = {};
    memcpy(peer.peer_addr, BCAST, 6); peer.channel = 0; peer.encrypt = false;
    if (!esp_now_is_peer_exist(peer.peer_addr)) esp_now_add_peer(&peer);

    nodes_.clear(); nodes_.resize(MAX_NODES); nodesCount_ = 0;
    seen_.clear(); seen_.resize(MAX_HISTORY); seenIdx_ = 0;
    msgHead_ = msgCount_ = 0; input_[0] = 0; lastPing_ = 0;
    for (auto& m : msgs_) m[0] = 0;
    // Nick persistence (V1 restoreConfigParameter("evilChatNickname") at boot):
    // read the stored nick at enter; generate + persist a default if none.
    if (currentNick_[0] == 0) {
      String saved = storage().cfgStr("evilChatNickname", "");
      if (saved.length() > 0) {
        strncpy(currentNick_, saved.c_str(), sizeof(currentNick_) - 1);
        currentNick_[sizeof(currentNick_) - 1] = 0;
      } else {
        snprintf(currentNick_, sizeof(currentNick_), "noname%04d", (int)random(0, 10000));
        storage().cfgSetStr("evilChatNickname", currentNick_);
      }
    }
    s_pending = false;
    board().input->setTextMode(true);   // chat is always typing: '.' ',' '/' are message chars (BACK still exits)

    draw(ctx);
    char j[MAX_MSG_LEN]; snprintf(j, sizeof(j), "%s enter the chat!", currentNick_);
    broadcast(ctx, "System", j);
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace ecm;
    if (s_pending) {
      uint8_t local[sizeof(s_pkt)]; int len;
      portENTER_CRITICAL(&s_mux); len = s_pktLen; memcpy(local, (const void*)s_pkt, len); s_pending = false; portEXIT_CRITICAL(&s_mux);
      incoming(ctx, local, len);
    }
    unsigned long now = millis();
    if (now - lastPing_ > PING_INTERVAL) { lastPing_ = now; ping(); }
    presenceTimeouts(ctx);

    if (ctx.nav == Nav::BACK) {
      char m[MAX_MSG_LEN]; snprintf(m, sizeof(m), "%s left the chat!", currentNick_);
      broadcast(ctx, "System", m);
      leftScreen(ctx);                 // V1 waitAndReturnToMenu("Left the chat...")
      return Tick::DONE;
    }
    if (ctx.key) keyboard(ctx, ctx.key);
    else if (ctx.nav == Nav::SELECT) keyboard(ctx, '\r');   // ENTER in text mode is delivered as Nav::SELECT (no char), so route it to send the message
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    board().input->setTextMode(false);
    esp_now_unregister_recv_cb();
    esp_now_deinit();
#if !defined(BOARD_TAB5)
    WiFi.mode(WIFI_OFF);   // Tab5: keep the ESP-Hosted SDIO transport resident (see enter)
#endif
    radio().release();
  }

 private:
  // --- dedup history ---
  bool seenId(const char* id) {
    for (auto& e : seen_) if (strncmp(e.data(), id, 8) == 0) return true;
    return false;
  }
  void rememberId(const char* id) {
    strncpy(seen_[seenIdx_].data(), id, 8); seen_[seenIdx_].data()[8] = 0;
    seenIdx_ = (seenIdx_ + 1) % ecm::MAX_HISTORY;
  }
  void addMessage(const char* m) {
    strncpy(msgs_[msgHead_], m, ecm::MAX_MSG_LEN - 1); msgs_[msgHead_][ecm::MAX_MSG_LEN - 1] = 0;
    msgHead_ = (msgHead_ + 1) % 20;
    if (msgCount_ < 20) msgCount_++;
  }

  void draw(Context& ctx) {
    using namespace ecm;
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    char h[24]; snprintf(h, sizeof(h), "Connected: %d", nodesCount_);
    d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 4), h);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const int lines = 7, y0 = lay::px(d, 18), lh = lay::px(d, 14);
    int start = (msgCount_ < lines) ? 0 : (msgHead_ + 20 - lines) % 20;
    for (int i = 0; i < (msgCount_ < lines ? msgCount_ : lines); ++i) {
      int idx = (start + i) % 20;
      if (d.width() < 240) { char ln[40]; snprintf(ln, sizeof ln, "%.*s", d.width() / 6, msgs_[idx]); d.text(lay::px(d, 5), y0 + i * lh, ln); }   // clamp chat line to narrow width
      else d.text(lay::px(d, 5), y0 + i * lh, msgs_[idx]);
    }
    // V1 drawChatWindow() draws ONLY the header + message log and does NOT
    // repaint the '> input' prompt (that line is painted solely by keyboard()
    // on a keypress). After an incoming message or any redraw the input bar is
    // blanked until the next key, exactly as in V1 -- so do NOT call drawInput here.
    d.flush();
  }
  void drawInput(Context& ctx) {
    Display& d = ctx.display;
    d.fillRect(0, d.height() - lay::px(d, 15), d.width(), lay::px(d, 16), color::Navy);
    d.setText(color::Yellow, color::Navy, lay::title(d));
    char l[ecm::MAX_MSG_LEN + 4]; snprintf(l, sizeof(l), "> %s", input_);
    const char* draw = l;                                    // on the 128 Mini show the tail (active typing end) so the input stays on screen
    if (d.width() < 240) { int mx = d.width() / 6, n = (int)strlen(l); if (n > mx) draw = l + (n - mx); }
    d.text(lay::px(d, 5), d.height() - lay::px(d, 13), draw);
  }
  // V1 waitAndReturnToMenu("Left the chat..."): clears the screen, prints the
  // message centered at text size 1.5 in menuTextUnFocusedColor, then holds for
  // ~1.5 s before the menu is redrawn. V1 centers with charWidth=10 and a
  // 12 px line height (single line here).
  void leftScreen(Context& ctx) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    const char* msg = "Left the chat...";
    const int charWidth = lay::px(d, 10);
    int startX = (d.width()  - (int)strlen(msg) * charWidth) / 2; if (startX < 0) startX = 0;   // clamp so a narrow panel never starts off-screen left
    int startY = (d.height() - lay::px(d, 12)) / 2;
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);
  }

  void incoming(Context& ctx, const uint8_t* data, int len) {
    using namespace ecm;
    if (len != (int)(sizeof(MeshMessage) + sizeof(uint16_t))) return;
    uint16_t rxCrc; memcpy(&rxCrc, data + sizeof(MeshMessage), 2);
    if (rxCrc != crc16(data, sizeof(MeshMessage))) return;
    MeshMessage msg; memcpy(&msg, data, sizeof(MeshMessage));
    msg.from[sizeof(msg.from) - 1] = '\0';   // an untrusted peer may send unterminated fixed fields;
    msg.body[sizeof(msg.body) - 1] = '\0';   // terminate before strcmp/strstr/%s read past the struct
    if (seenId(msg.id)) return;
    rememberId(msg.id);
    if (strcmp(msg.body, "PING") == 0) { updatePresence(msg.from); esp_now_send(BCAST, data, len); return; }
    if (!strcmp(msg.from, "System") && strstr(msg.body, currentNick_)) return;
    char line[ecm::MAX_MSG_LEN + 16]; snprintf(line, sizeof(line), "%s: %s", msg.from, msg.body);
    addMessage(line); draw(ctx);
    esp_now_send(BCAST, data, len);  // relay
  }

  void sendMsg(const ecm::MeshMessage& msg) {
    using namespace ecm;
    uint8_t pkt[sizeof(MeshMessage) + 2];
    memcpy(pkt, &msg, sizeof(MeshMessage));
    uint16_t crc = crc16((const uint8_t*)&msg, sizeof(MeshMessage));
    memcpy(pkt + sizeof(MeshMessage), &crc, 2);
    esp_now_send(ecm::BCAST, pkt, sizeof(pkt));
  }
  void broadcast(Context& ctx, const char* from, const char* body) {
    using namespace ecm;
    MeshMessage msg; char hash[9], tmp[ecm::MAX_MSG_LEN + 32];
    snprintf(tmp, sizeof(tmp), "%s%s%lu", from, body, millis());
    simpleHash(tmp, hash);
    strncpy(msg.id, hash, 8); msg.id[8] = 0;
    strncpy(msg.from, from, 15); msg.from[15] = 0;
    strncpy(msg.body, body, ecm::MAX_MSG_LEN - 1); msg.body[ecm::MAX_MSG_LEN - 1] = 0;
    sendMsg(msg); rememberId(msg.id);
    char line[ecm::MAX_MSG_LEN + 32]; snprintf(line, sizeof(line), "%s: %s", from, body);
    addMessage(line); draw(ctx);
  }
  void ping() {
    using namespace ecm;
    MeshMessage msg; char hash[9], tmp[32];
    snprintf(tmp, sizeof(tmp), "%sPING%lu", currentNick_, millis());
    simpleHash(tmp, hash);
    strncpy(msg.id, hash, 8); msg.id[8] = 0;
    strncpy(msg.from, currentNick_, 15); msg.from[15] = 0;
    strncpy(msg.body, "PING", ecm::MAX_MSG_LEN - 1); msg.body[ecm::MAX_MSG_LEN - 1] = 0;
    sendMsg(msg); rememberId(msg.id);
  }
  void updatePresence(const char* nick) {
    using namespace ecm;
    for (int i = 0; i < nodesCount_; ++i)
      if (!strcmp(nodes_[i].nick, nick)) { nodes_[i].lastSeen = millis(); return; }
    if (nodesCount_ < MAX_NODES) {
      strncpy(nodes_[nodesCount_].nick, nick, 15); nodes_[nodesCount_].nick[15] = 0;
      nodes_[nodesCount_].lastSeen = millis(); ++nodesCount_;
    }
  }
  void presenceTimeouts(Context& ctx) {
    using namespace ecm;
    unsigned long now = millis();
    for (int i = 0; i < nodesCount_; ++i)
      if ((now - nodes_[i].lastSeen) > TIMEOUT_PRESENCE) {
        char m[ecm::MAX_MSG_LEN]; snprintf(m, sizeof(m), "%s left the chat!", nodes_[i].nick);
        broadcast(ctx, "System", m);
        for (int j = i; j < nodesCount_ - 1; ++j) nodes_[j] = nodes_[j + 1];
        --nodesCount_; --i;
      }
  }
  void command(Context& ctx, const char* in) {
    if (!strncmp(in, "/nick ", 6)) {
      // V1 handleCommand(): /nick updates currentNick in RAM only and never
      // writes it back. The nick is persisted solely via the external config/
      // settings path (restoreConfigParameter("evilChatNickname")), not from
      // inside the chat command -- so do NOT save here.
      strncpy(currentNick_, in + 6, 15); currentNick_[15] = 0;
      char l[ecm::MAX_MSG_LEN]; snprintf(l, sizeof(l), "Nickname set to: %s", currentNick_);
      addMessage(l); draw(ctx);
    } else if (!strcmp(in, "/clear")) { msgCount_ = msgHead_ = 0; draw(ctx);
    } else if (!strncmp(in, "/me ", 4)) {
      char act[ecm::MAX_MSG_LEN]; snprintf(act, sizeof(act), "* %s %s", currentNick_, in + 4);
      broadcast(ctx, currentNick_, act);
    } else if (!strcmp(in, "/people")) {
      addMessage("-> Users online:");
      char b[ecm::MAX_MSG_LEN];
      for (int i = 0; i < nodesCount_; ++i) { snprintf(b, sizeof(b), " %s", nodes_[i].nick); addMessage(b); }
      draw(ctx);
    } else if (!strcmp(in, "/help")) {
      addMessage("/nick <name> : change pseudo");
      addMessage("/me <action> : action roleplay");
      addMessage("/clear       : clear the chat");
      addMessage("/people      : list connected");
      draw(ctx);
    } else { addMessage("Unknown command. /help"); draw(ctx); }
  }
  void keyboard(Context& ctx, char c) {
    if (c == '\b') { int n = strlen(input_); if (n) input_[n - 1] = 0; }
    else if (c == '\r' || c == '\n') {
      if (input_[0]) {
        if (input_[0] == '/') command(ctx, input_);
        else broadcast(ctx, currentNick_, input_);
        input_[0] = 0;
      }
    } else {
      int n = strlen(input_);
      if (n < ecm::MAX_MSG_LEN - 2 && c >= ' ' && c < 127) { input_[n] = c; input_[n + 1] = 0; }
    }
    drawInput(ctx); ctx.display.flush();
  }

  std::vector<ecm::NodePresence>    nodes_;
  std::vector<std::array<char, 9>>  seen_;
  int   nodesCount_ = 0, seenIdx_ = 0;
  char  msgs_[20][ecm::MAX_MSG_LEN];
  int   msgHead_ = 0, msgCount_ = 0;
  char  input_[ecm::MAX_MSG_LEN] = "";
  unsigned long lastPing_ = 0;
  // Nick persists across reboots: read from config (evilChatNickname) at enter,
  // written on /nick. The static mirrors V1's global within a session.
  static char currentNick_[16];
};

inline char EvilChatMeshModule::currentNick_[16] = "";

}  // namespace evil
