#pragma once
// Handshake / Deauth Sniffing - FAITHFUL port of V1 deauthDetect() (ino:12610)
// plus its full helper chain (snifferCallback, estUnPaquetEAPOL, the HsCap SPSC
// ring, enregistrerDansFichierPCAP/ecrireEntetePCAP, the pwnagotchi reassembly
// and the 2nd "pwnagotchi seen" window). Passive only: it NEVER transmits. It
// counts EAPOL handshakes + deauth frames + pwnagotchi beacons while hopping (or
// locked to) channels, and RESTORES the per-AP SD PCAP capture the draft dropped
// (/evil/handshakes/HS_<ap>.pcap, LINKTYPE 105), byte-compatible with V1.
//
// Just like V1 the promiscuous callback runs in the WiFi task and must never
// touch the screen or the SD (concurrent SPI breaks the bus). The callback only
// counts and pushes the frame into an HsCap ring; loop() drains it on the app
// task (PCAP writes, pwnagotchi JSON parse) and renders through an off-screen
// buffer. Device-agnostic: Display / Nav / key / Storage / radio only.
#include <Arduino.h>
#include <cstring>
#include <set>
#include <esp_wifi.h>
#include <esp_task_wdt.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/wifi_bands.h"   // dual-band hop plan (adds 5GHz on EVIL_DUALBAND / C5)

namespace evil {

class HsDeauthSniffModule : public Module {
 public:
  const char* name() const override { return "Handshake/Deauth Sniffing"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 20; }  // ring ~3.5K + working set; 64K buffer is best-effort

  bool enter(Context& ctx) override {
    eapol_ = handshakes_ = deauth_ = pwna_ = 0;
    pktAcc_ = pps_ = dropped_ = 0;
    head_ = tail_ = 0;
    haveDeauth_ = false; lastDRssi_ = 0; lastDCh_ = 0;
    lastHsAp_[0] = 0; pwnaName_ = ""; pwnaPwnd_ = ""; pwnaN_ = 0;
    showPwna_ = false; autoHop_ = false; chan_ = 1;   // V1 default: STATIC, CH locked (user presses 'm' to hop)
    lastHop_ = lastPps_ = millis();
    regBeacons_.clear();

    // V1 deauthDetect() REQUIRES /evil/handshakes: if the dir can't be created it
    // ABORTS via waitAndReturnToMenu("Cannot create /evil/handshakes") and never
    // runs (it never captures without SD). Mirror that exactly - check before
    // acquiring any resource so the abort is clean (exit() is not called).
    sdOk_ = false;
    if (storage().sdOk() && storage().mkdirs("/evil/handshakes")) sdOk_ = true;
    if (!sdOk_) { waitMsg(ctx, "Cannot create /evil/handshakes"); return false; }

    // Double-buffer BEFORE WiFi (V1 M5Canvas 8bpp, zero-flicker dual window): the 32K canvas
    // needs one contiguous block, which the promiscuous WiFi stack shatters below 32K once up.
    // Allocated on the clean menu heap it fits (largest free block ~37K) -> flicker-free.
    ctx.display.beginBuffer(8);
    radio().acquire(Radio::WIFI);
    capQ_ = (HsCap*)malloc(sizeof(HsCap) * HS_CAPQ);
    if (!capQ_) { ctx.display.endBuffer(); radio().release(); waitMsg(ctx, "Out of memory"); return false; }  // V1

    s_self = this;
    WiFi.mode(WIFI_STA);
    bands::ensureDualBand();              // allow 5GHz channels on the C5 (no-op elsewhere)
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(&rxTrampoline);
    esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE);
    return true;
  }

  Tick loop(Context& ctx) override {
    evilWdtFeed();
    uint32_t now = millis();

    drainRing();

    if (now - lastPps_ >= 1000) { lastPps_ = now; pps_ = pktAcc_; pktAcc_ = 0; }

    // keys: ENTER/BACK = quit, 'p' = pwnagotchi window, 'm' = auto/static,
    // ,// (Nav LEFT/RIGHT) = channel in static mode.
    if (ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) return Tick::DONE;
    if (ctx.key == 'p') showPwna_ = !showPwna_;
    if (ctx.key == 'm') autoHop_ = !autoHop_;
    if (!autoHop_) {
      // LEFT/RIGHT plus UP/DOWN (free) so the 2-button StickS3 (no LEFT/RIGHT) can step channel; wrap lets DOWN cover all.
      if (ctx.nav == Nav::LEFT  || ctx.nav == Nav::DOWN) { chan_ = bands::prev(chan_); esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE); }
      if (ctx.nav == Nav::RIGHT || ctx.nav == Nav::UP)   { chan_ = bands::next(chan_); esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE); }
    } else if (now - lastHop_ > kHopMs) {
      chan_ = bands::next(chan_);               // 2.4GHz + 5GHz (36-112) on dual-band C5
      esp_wifi_set_channel(chan_, WIFI_SECOND_CHAN_NONE);
      lastHop_ = now;
    }

    // Dirty-gate the redraw. In direct mode (the double-buffer rarely fits once the WiFi
    // promiscuous stack is up on this PSRAM-less heap) a full clear+redraw every tick
    // flickered badly. Only redraw when a displayed value actually changed; the pwna view
    // also refreshes ~1/s for its live age counters. A key/nav event always forces a redraw.
    uint32_t sig = (uint32_t)pps_
        ^ ((uint32_t)chan_ << 8) ^ ((uint32_t)autoHop_ << 16) ^ ((uint32_t)showPwna_ << 17)
        ^ ((uint32_t)haveDeauth_ << 18) ^ ((uint32_t)pwnaN_ << 21)
        ^ ((uint32_t)handshakes_ * 2654435761u) ^ ((uint32_t)eapol_ * 40503u)
        ^ ((uint32_t)deauth_ * 2246822519u) ^ ((uint32_t)pwna_ * 3266489917u);
    if (showPwna_) sig ^= (uint32_t)(now / 1000);           // live ages -> ~1/s refresh
    if (sig != lastSig_ || ctx.key || ctx.nav != Nav::NONE) { lastSig_ = sig; render(ctx); }
    delay(8);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    ctx.display.endBuffer();
    esp_wifi_set_promiscuous_rx_cb(nullptr);
    esp_wifi_set_promiscuous(false);
    s_self = nullptr;
    drainRing();                       // flush whatever is left
    HsCap* tmp = capQ_; capQ_ = nullptr; free(tmp);  // cb sees nullptr before free -> no UAF
    radio().release();
    waitMsg(ctx, "Stop detection...");  // V1: full esp_wifi teardown then waitAndReturnToMenu("Stop detection...")
  }

 private:
  // V1 waitAndReturnToMenu(): clear, size 1.5, menuTextUnfoc, single line centered
  // horizontally (charWidth 10) and vertically, held a fixed 1500ms (NO key wait).
  void waitMsg(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (W - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 charWidth = 10
    if (startX < 0) startX = 0;
    int startY = (H - lay::px(d, 12)) / 2;                        // V1: single line, 12px tall
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                      // V1: 1.5s hold then drawMenu()
  }

  // ---- V1 HsCap ring (full captured frame + kind) ----
  static constexpr uint8_t  HS_CAPQ = 8;
  static constexpr uint16_t HS_CAP_BUF = sizeof(wifi_pkt_rx_ctrl_t) + 400;
  struct HsCap { uint16_t total; uint8_t kind; uint8_t raw[HS_CAP_BUF]; };  // kind 0=eapol 1=beacon 2=pwnagotchi

  static constexpr uint8_t  kMaxCh = 13;
  static constexpr uint32_t kHopMs = 5000;   // V1 channelHopInterval = 5000ms (hop every 5s)

  struct __attribute__((packed)) PcapHdr {
    uint32_t magic; uint16_t vmaj, vmin; int32_t zone; uint32_t sig, snap, net;
  };
  struct __attribute__((packed)) RecHdr {
    uint32_t ts_sec, ts_usec, incl_len, orig_len;
  };

  // --- EAPOL detection (V1 estUnPaquetEAPOL, verbatim) ---
  static bool isEapol(const uint8_t* p, int len) {
    if (len < (24 + 8 + 4)) return false;
    if (p[24]==0xAA&&p[25]==0xAA&&p[26]==0x03&&p[27]==0x00&&p[28]==0x00&&p[29]==0x00&&p[30]==0x88&&p[31]==0x8E) return true;
    if ((p[0] & 0x0F) == 0x08) {
      if (p[26]==0xAA&&p[27]==0xAA&&p[28]==0x03&&p[29]==0x00&&p[30]==0x00&&p[31]==0x00&&p[32]==0x88&&p[33]==0x8E) return true;
    }
    return false;
  }

  // --- RX callback (WiFi task): count + enqueue. No SD / no screen here. ---
  void onRx(const wifi_promiscuous_pkt_t* pkt, wifi_promiscuous_pkt_type_t type) {
    pktAcc_++;
    if (type != WIFI_PKT_DATA && type != WIFI_PKT_MGMT) return;
    if (!capQ_) return;
    const uint8_t* frame = pkt->payload;
    uint16_t len = pkt->rx_ctrl.sig_len;
    if (len < 24) return;
    const uint16_t fc = (uint16_t)frame[0] | ((uint16_t)frame[1] << 8);
    const uint8_t fType = (fc & 0x0C) >> 2, fSub = (fc & 0xF0) >> 4;

    if (isEapol(frame, len)) { eapol_++; enqueue(pkt, len, 0); }

    if (fType == 0x00 && fSub == 0x08) {                       // beacon
      const uint8_t* s = frame + 10;
      bool pwna = (s[0]==0xDE&&s[1]==0xAD&&s[2]==0xBE&&s[3]==0xEF&&s[4]==0xDE&&s[5]==0xAD);
      if (pwna) pwna_++;
      enqueue(pkt, len, pwna ? 2 : 1);
    }

    if (fType == 0x00 && fSub == 0x0C) {                       // deauth
      deauth_++;
      const uint8_t* src = frame + 10;
      for (int i = 0; i < 6; i++) lastDS_[i] = src[i];
      lastDRssi_ = pkt->rx_ctrl.rssi; lastDCh_ = pkt->rx_ctrl.channel; haveDeauth_ = true;
    }
  }

  void enqueue(const wifi_promiscuous_pkt_t* pkt, uint16_t len, uint8_t kind) {
    uint8_t next = (head_ + 1) % HS_CAPQ;
    if (next == tail_) { dropped_++; return; }                 // ring full -> drop (count already done)
    HsCap& c = capQ_[head_];
    uint16_t total = sizeof(wifi_pkt_rx_ctrl_t) + len;
    if (total > HS_CAP_BUF) total = HS_CAP_BUF;
    memcpy(c.raw, pkt, total);
    // memcpy clamps the stored payload to HS_CAP_BUF; pin sig_len to what we actually stored so the
    // pcap writer never reads past c.raw (ordinary beacons exceed the buffer).
    uint16_t stored = total - (uint16_t)sizeof(wifi_pkt_rx_ctrl_t);
    if (kind == 1 && stored >= 4) stored -= 4;  // beacon: drop FCS (as V1)
    ((wifi_promiscuous_pkt_t*)c.raw)->rx_ctrl.sig_len = stored;
    c.total = total; c.kind = kind;
    head_ = next;
  }

  // --- drain ring on the app task: PCAP writes + pwnagotchi parse ---
  void drainRing() {
    // Bound to one ring's worth per call: each frame costs a vTaskDelay(10) + SD exists()/write,
    // so an unbounded drain in a beacon-dense area never returns to loop() (input freezes). Draining
    // at most HS_CAPQ frames per tick guarantees loop() returns to poll BACK/SELECT every pass.
    int guard = 0;
    while (tail_ != head_ && guard++ < HS_CAPQ) {
      HsCap& c = capQ_[tail_];
      wifi_promiscuous_pkt_t* pk = (wifi_promiscuous_pkt_t*)c.raw;
      if (c.kind == 0) {                                       // EAPOL -> PCAP + note AP
        writePcap(pk, false);
        const uint8_t* a1 = pk->payload + 4; const uint8_t* a2 = pk->payload + 10; const uint8_t* bs = pk->payload + 16;
        const uint8_t* ap = (memcmp(a1, bs, 6) == 0) ? a1 : a2;
        snprintf(lastHsAp_, sizeof lastHsAp_, "%02X%02X%02X%02X%02X%02X", ap[0],ap[1],ap[2],ap[3],ap[4],ap[5]);
      } else if (c.kind == 1) {                                // associated beacon (AP context)
        writePcap(pk, true);
      } else {                                                 // pwnagotchi -> reassemble 0xDE IEs, parse JSON
        parsePwnagotchi(pk);
      }
      tail_ = (tail_ + 1) % HS_CAPQ;
    }
  }

  // V1 enregistrerDansFichierPCAP: per-AP file /evil/handshakes/HS_<ap>.pcap.
  void writePcap(const wifi_promiscuous_pkt_t* pk, bool beacon) {
    if (!sdOk_) { if (!beacon) handshakes_++; return; }        // no SD: still count handshakes
    evilWdtFeed();
    vTaskDelay(pdMS_TO_TICKS(10));
    const uint8_t* a1 = pk->payload + 4; const uint8_t* a2 = pk->payload + 10; const uint8_t* bs = pk->payload + 16;
    const uint8_t* ap = (memcmp(a1, bs, 6) == 0) ? a1 : a2;
    char path[52];
    snprintf(path, sizeof path, "/evil/handshakes/HS_%02X%02X%02X%02X%02X%02X.pcap",
             ap[0],ap[1],ap[2],ap[3],ap[4],ap[5]);
    bool fileExists = storage().exists(path);
    if (beacon && !fileExists) return;                         // beacon only recorded into an existing HS file

    if (beacon && fileExists) {                                // one beacon per BSSID
      String key((const char*)ap, 6);
      if (regBeacons_.count(key)) return;
      regBeacons_.insert(key);
    }

    fs::File f = storage().open(path, fileExists ? "a" : "w", true);
    if (!f) return;
    if (!beacon && !fileExists) {                              // new file -> global header + count a handshake
      PcapHdr h; h.magic = 0xa1b2c3d4; h.vmaj = 2; h.vmin = 4; h.zone = 0;
      h.sig = 0; h.snap = 65535; h.net = 105;                 // LINKTYPE_IEEE802_11
      f.write((const uint8_t*)&h, sizeof h);
      handshakes_++;
    }
    RecHdr rh;
    rh.ts_sec  = pk->rx_ctrl.timestamp / 1000000;
    rh.ts_usec = pk->rx_ctrl.timestamp % 1000000;
    rh.incl_len = pk->rx_ctrl.sig_len;
    rh.orig_len = pk->rx_ctrl.sig_len;
    f.write((const uint8_t*)&rh, sizeof rh);
    f.write(pk->payload, pk->rx_ctrl.sig_len);
    f.close();
  }

  // Reassemble the pwnagotchi JSON from the 0xDE (tag 222) IEs, then pull name/
  // face/pwnd_tot with a tiny field scanner (no ArduinoJson dependency).
  void parsePwnagotchi(const wifi_promiscuous_pkt_t* pk) {
    const uint8_t* f = pk->payload; int ln = (int)pk->rx_ctrl.sig_len;
    String essid;
    for (int off = 36; off + 2 <= ln; ) {
      uint8_t tag = f[off], l = f[off + 1];
      if (off + 2 + (int)l > ln) break;
      if (tag == 0xDE) for (int k = 0; k < (int)l; k++) essid += (char)f[off + 2 + k];
      off += 2 + (int)l;
    }
    int js = essid.indexOf('{');
    if (js < 0) return;
    String json = essid.substring(js);
    String nm = jsonStr(json, "name");
    String pw = jsonStr(json, "pwnd_tot");
    String fc = jsonStr(json, "face");
    if (nm.length()) { pwnaName_ = nm; pwnaPwnd_ = pw; pwnaUpsert(nm, fc, pw.toInt(), pk->rx_ctrl.rssi); }
  }

  // Minimal "key":"value" / "key":value extractor.
  static String jsonStr(const String& j, const char* key) {
    String pat = String("\"") + key + "\"";
    int k = j.indexOf(pat); if (k < 0) return "";
    int c = j.indexOf(':', k + pat.length()); if (c < 0) return "";
    int i = c + 1;
    while (i < (int)j.length() && (j[i] == ' ' || j[i] == '\t')) i++;
    if (i >= (int)j.length()) return "";
    if (j[i] == '"') {                                         // quoted string
      int e = j.indexOf('"', i + 1); if (e < 0) return "";
      return j.substring(i + 1, e);
    }
    int e = i;                                                 // number / bareword
    while (e < (int)j.length() && j[e] != ',' && j[e] != '}' && j[e] != ' ') e++;
    return j.substring(i, e);
  }

  struct PwnaRec { char name[18]; char face[14]; int pwnd; int8_t rssi; uint32_t last; };
  void pwnaUpsert(const String& name, const String& face, int pwnd, int8_t rssi) {
    for (int i = 0; i < pwnaN_; i++) {
      if (strncmp(pwnaList_[i].name, name.c_str(), sizeof pwnaList_[i].name) == 0) {
        strncpy(pwnaList_[i].face, face.c_str(), sizeof pwnaList_[i].face - 1); pwnaList_[i].face[sizeof pwnaList_[i].face - 1] = 0;
        pwnaList_[i].pwnd = pwnd; pwnaList_[i].rssi = rssi; pwnaList_[i].last = millis();
        return;
      }
    }
    if (pwnaN_ < (int)(sizeof pwnaList_ / sizeof pwnaList_[0])) {
      PwnaRec& r = pwnaList_[pwnaN_++];
      strncpy(r.name, name.c_str(), sizeof r.name - 1); r.name[sizeof r.name - 1] = 0;
      strncpy(r.face, face.c_str(), sizeof r.face - 1); r.face[sizeof r.face - 1] = 0;
      r.pwnd = pwnd; r.rssi = rssi; r.last = millis();
    }
  }

  // --- faithful V1 dual-window render (text size 1 / 2, exact coords/colours) ---
  void render(Context& ctx) {
    Display& d = ctx.display;
    const int W = d.width(), H = d.height();
    char l[64];

    if (showPwna_) {                                           // 2nd window: pwnagotchi seen
      d.clear(theme().menuBg);
      d.fillRect(0, 0, W, lay::px(d, 15), theme().menuSelBg);
      d.setText(color::Yellow, theme().menuSelBg, lay::body(d));
      snprintf(l, sizeof l, "PWNAGOTCHI SEEN %d", pwnaN_); d.text(lay::px(d, 4), lay::px(d, 4), l);
      d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d)); d.text(W - lay::px(d, 42), lay::px(d, 4), "p=back");
      if (pwnaN_ == 0) { d.setText(color::DarkGray, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 40), d.width() < 240 ? "none yet..." : "none yet - sniff a pwnagotchi"); }
      int yy = lay::px(d, 20);
      for (int i = 0; i < pwnaN_ && yy < H - lay::px(d, 10); i++) {
        uint32_t age = (millis() - pwnaList_[i].last) / 1000;
        d.setText(age < 8 ? theme().menuTextFocus : color::DarkGray, theme().menuBg, lay::body(d));
        snprintf(l, sizeof l, "%-6.6s %-9.9s pwnd%d %ddBm %lus", pwnaList_[i].face, pwnaList_[i].name, pwnaList_[i].pwnd, pwnaList_[i].rssi, (unsigned long)age);
        d.text(lay::px(d, 4), yy, l); yy += d.fontHeight() + lay::px(d, 4);
      }
      d.flush();
      return;
    }

    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 15), theme().menuSelBg);
    d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 4), d.width() < 240 ? "HS/DEAUTH SNIFF" : "HANDSHAKE / DEAUTH SNIFF");
    d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d));
    snprintf(l, sizeof l, "PPS%3lu", (unsigned long)pps_); d.text(W - lay::px(d, 52), lay::px(d, 4), l);
    d.setText(color::Cyan, theme().menuBg, lay::big(d));
    snprintf(l, sizeof l, "CH %2d", chan_); d.text(lay::px(d, 4), lay::px(d, 20), l);
    d.setText(autoHop_ ? color::Orange : color::DarkGray, theme().menuBg, lay::body(d));
    { const char* hop = autoHop_ ? "AUTO HOP" : "STATIC";
      d.text(d.width() < 240 ? d.width() - d.textWidth(hop) - lay::px(d, 2) : lay::rx(d, 108), lay::px(d, 22), hop); }   // AWOK Mini: rx(108) underflows off-screen -> right-anchor
    d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d));
    snprintf(l, sizeof l, d.width() < 240 ? "HS files: %d" : "Handshakes (AP files): %d", (int)handshakes_); d.text(lay::px(d, 4), lay::px(d, 44), l);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    snprintf(l, sizeof l, d.width() < 240 ? "EAPOL: %d" : "EAPOL frames         : %d", (int)eapol_); d.text(lay::px(d, 4), lay::px(d, 56), l);
    d.setText(deauth_ ? color::Red : theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    snprintf(l, sizeof l, d.width() < 240 ? "Deauth: %d" : "Deauth frames : %d", (int)deauth_); d.text(lay::px(d, 4), lay::px(d, 68), l);
    d.setText(pwna_ ? color::Yellow : color::DarkGray, theme().menuBg, lay::body(d));
    snprintf(l, sizeof l, "Pwn: %lu", (unsigned long)pwna_); d.text(d.width() < 240 ? d.width() - d.textWidth(l) - lay::px(d, 2) : lay::rx(d, 140), lay::px(d, 68), l);   // AWOK Mini: right-anchor so it clears the Deauth line
    int yb = lay::px(d, 82);
    if (lastHsAp_[0]) { d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); snprintf(l, sizeof l, d.width() < 240 ? "HS AP %s" : "last HS AP %s", lastHsAp_); d.text(lay::px(d, 4), yb, l); yb += lay::px(d, 12); }
    if (haveDeauth_) {
      d.setText(color::Orange, theme().menuBg, lay::body(d));
      if (d.width() < 240)   // AWOK Mini: drop the "deauth" label + show only the last 3 MAC bytes to fit 128px
        snprintf(l, sizeof l, "ch%d %ddBm %02X%02X%02X", lastDCh_, lastDRssi_, lastDS_[3],lastDS_[4],lastDS_[5]);
      else
        snprintf(l, sizeof l, "deauth ch%d %ddBm %02X:%02X:%02X:%02X:%02X:%02X",
                 lastDCh_, lastDRssi_, lastDS_[0],lastDS_[1],lastDS_[2],lastDS_[3],lastDS_[4],lastDS_[5]);
      d.text(lay::px(d, 4), yb, l); yb += lay::px(d, 12);
    }
    if (pwnaName_.length()) { d.setText(color::Yellow, theme().menuBg, lay::body(d)); snprintf(l, sizeof l, "Pwn: %s (%s)", pwnaName_.c_str(), pwnaPwnd_.c_str()); d.text(lay::px(d, 4), yb, l); }
    d.fillRect(0, H - lay::px(d, 22), W, lay::px(d, 22), theme().menuSelBg);
    d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d));
    d.text(lay::px(d, 4), H - lay::px(d, 19), d.width() < 240 ? (autoHop_ ? "m=static p=pwna" : "m=auto ,//ch p=pwna") : (autoHop_ ? "m=static  p=pwnagotchi" : "m=auto ,//=ch  p=pwnagotchi"));
    d.setText(color::DarkGray, theme().menuSelBg, lay::body(d));
    d.text(lay::px(d, 4), H - lay::px(d, 9), d.width() < 240 ? "ENT/DEL back" : "ENT/DEL=back /evil/handshakes");
    d.flush();
  }

  static void rxTrampoline(void* buf, wifi_promiscuous_pkt_type_t type) {
    if (s_self) s_self->onRx((wifi_promiscuous_pkt_t*)buf, type);
  }

  static HsDeauthSniffModule* s_self;

  HsCap* capQ_ = nullptr;
  volatile uint8_t head_ = 0, tail_ = 0;
  volatile uint32_t eapol_, deauth_, pwna_, pktAcc_, dropped_;
  volatile uint32_t handshakes_;           // written only on the app task (new AP files)
  uint32_t pps_ = 0, lastPps_ = 0, lastHop_ = 0;
  uint32_t lastSig_ = 0xFFFFFFFFu;   // dirty-gate: last rendered value signature
  // last deauth (cb -> ui)
  volatile uint8_t lastDS_[6];
  volatile int8_t  lastDRssi_ = 0;
  volatile uint8_t lastDCh_ = 0;
  volatile bool    haveDeauth_ = false;
  // pwnagotchi
  char   lastHsAp_[14] = {0};
  String pwnaName_, pwnaPwnd_;
  PwnaRec pwnaList_[12];
  int    pwnaN_ = 0;
  std::set<String> regBeacons_;
  // ui / state
  bool    sdOk_ = false, showPwna_ = false, autoHop_ = true;
  uint8_t chan_ = 1;
};

inline HsDeauthSniffModule* HsDeauthSniffModule::s_self = nullptr;

}  // namespace evil
