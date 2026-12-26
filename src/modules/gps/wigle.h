#pragma once
// Wigle - faithful port of V1 wigleMenu()/wigleStatusM5()/wgListSessions()/
// wgSessionStats()/wigleUpload() (src/wigle_geofence.h). Dashboard (WiFi/token/
// sessions) -> session list -> per-session stats -> multipart upload to
// api.wigle.net (streamed from SD, adaptive heap pacing, byte-exact). Creds read
// from /evil/wardriving/wigle.txt ("apiname:apitoken", never hard-coded/shown).
// Needs a connected STA (set via Connect to network; keys wifi_ssid/wifi_pass).
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <esp_heap_caps.h>
#include "mbedtls/base64.h"
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/list_view.h"   // shared themed card list (session picker)

// --- shared narrow-panel text clamp (defined once per TU) --------------------------
// On >=240px panels returns the string unchanged (byte-identical on Cardputer/Core2/...);
// only on a narrower panel (AWOK Mini 128) is it truncated to fit [x .. width-margin].
#ifndef EVIL_UI_FIT_HELPERS
#define EVIL_UI_FIT_HELPERS
namespace evil { namespace uifit {
inline String clampX(Display& d, String s, int x, int margin = 2) {
  if (d.width() >= 240) return s;
  int avail = d.width() - x - margin;
  while (s.length() && d.textWidth(s.c_str()) > avail) s.remove(s.length() - 1);
  return s;
}
}}  // namespace evil::uifit
#endif

namespace evil {
namespace wgl {

static String b64(const uint8_t* data, size_t len) {
  size_t outLen = 0, outSize = 4 * ((len + 2) / 3) + 1;
  unsigned char* out = (unsigned char*)malloc(outSize);
  if (!out) return String("");
  if (mbedtls_base64_encode(out, outSize, &outLen, data, len) != 0) { free(out); return String(""); }
  out[outLen] = 0; String s((char*)out); free(out); return s;
}

// V1 wgSplit(): simple CSV split, indexed from the END by the caller so an SSID
// containing commas never skews the tail columns (AuthMode..Type).
static int split(const String& line, String* tok, int maxTok) {
  int n = 0, start = 0;
  while (n < maxTok) {
    int c = line.indexOf(',', start);
    if (c < 0) { tok[n++] = line.substring(start); break; }
    tok[n++] = line.substring(start, c); start = c + 1;
  }
  return n;
}

// V1 g_wigleLastCode/g_wigleLastMsg: last upload result, persisted across module
// re-entry (static, 0 RAM boot), shown as the dashboard "Dernier :" line.
static int    g_lastCode = 0;
static String g_lastMsg  = "(aucun upload)";

static void listSessions(std::vector<String>& out) {
  fs::File dir = storage().open("/evil/wardriving", "r", false);
  if (!dir) return; fs::File e;
  while ((e = dir.openNextFile())) {
    if (!e.isDirectory()) { String n = e.name(); int sl = n.lastIndexOf('/'); if (sl >= 0) n = n.substring(sl + 1);
      String low = n; low.toLowerCase(); if (low.endsWith(".csv") || low.endsWith(".wiglecsv")) out.push_back(n); }
    e.close();
  }
  dir.close();
}

}  // namespace wgl

class WigleModule : public Module {
 public:
  const char* name() const override { return "Wigle"; }
  bool        needsNetHeap() const override { return true; }   // blocking HTTPS upload: free heap for the TLS handshake
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    // V1 wigleMenu never connects WiFi itself; it only checks WiFi.status() and
    // assumes the user connected STA elsewhere (Connect to network). In V2 the
    // shared RadioArbiter.acquire(WIFI) already re-asserts/reconnects the saved
    // STA link transparently, so NO blocking per-module auto-connect here.
    radio().acquire(Radio::WIFI);
    wgl::listSessions(sessions_);
    sel_ = 0; emptySel_ = 0; state_ = DASH; dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    if (state_ == DASH) {
      if (ctx.nav == Nav::BACK) return Tick::DONE;
      if (ctx.nav == Nav::SELECT) { sessions_.clear(); wgl::listSessions(sessions_); sel_ = 0; emptySel_ = 0; state_ = sessions_.empty() ? EMPTY : LIST; dirty_ = true; }
      // #108: a SELECT here flips state_ to LIST/EMPTY; guard on state_ so the
      // old DASH draw does not consume dirty_ and the new view paints next tick
      // (V1 showed the list on the first ENTER, not only after a DOWN press).
      if (dirty_ && state_ == DASH) { drawDash(d); dirty_ = false; }
      return Tick::CONTINUE;
    }
    // V1 'no session' = interactive wgSelect("Wigle - no session", {Rescan, Back}).
    if (state_ == EMPTY) {
      if (ctx.nav == Nav::BACK) { state_ = DASH; dirty_ = true; }
      else if (ctx.nav == Nav::UP || ctx.nav == Nav::DOWN) { emptySel_ ^= 1; dirty_ = true; }
      else if (ctx.nav == Nav::SELECT) {
        if (emptySel_ == 0) { sessions_.clear(); wgl::listSessions(sessions_); if (!sessions_.empty()) { sel_ = 0; state_ = LIST; } }
        else state_ = DASH;
        dirty_ = true;
      }
      if (dirty_ && state_ == EMPTY) { drawEmpty(d); dirty_ = false; }  // #108: same guard
      return Tick::CONTINUE;
    }
    if (state_ == LIST) {
      int count = (int)sessions_.size() + 1;   // + "** Rescan **" synthetic row (V1)
      if (ctx.nav == Nav::BACK) { state_ = DASH; dirty_ = true; }
      else if (ctx.nav == Nav::UP)   { sel_ = (sel_ + count - 1) % count; dirty_ = true; }
      else if (ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % count; dirty_ = true; }
      else if (ctx.nav == Nav::SELECT) {
        if (sel_ == (int)sessions_.size()) {                 // "** Rescan **" row
          sessions_.clear(); wgl::listSessions(sessions_);
          if (sessions_.empty()) { state_ = EMPTY; emptySel_ = 0; }
          else if (sel_ > (int)sessions_.size()) sel_ = 0;
        } else {
          drawLoading(d, sel_); parseSession(sel_); state_ = STATS;   // V1: Loading... then per-session stats
        }
        dirty_ = true;
      }
      if (dirty_ && state_ == LIST) { drawList(d); dirty_ = false; }  // #108: same guard (LIST->STATS keeps dirty_)
      return Tick::CONTINUE;
    }
    // STATS: V1 wgSessionStats. ;/.(UP/DOWN)=switch session (re-parse), ENTER=upload,
    // 'd'=delete (confirm), DEL(BACK)=back to list.
    if (ctx.nav == Nav::BACK) { state_ = LIST; dirty_ = true; }
    else if (ctx.nav == Nav::UP)   { sel_ = (sel_ + (int)sessions_.size() - 1) % (int)sessions_.size(); drawLoading(d, sel_); parseSession(sel_); dirty_ = true; }
    else if (ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % (int)sessions_.size(); drawLoading(d, sel_); parseSession(sel_); dirty_ = true; }
    else if (ctx.key == 'd') {
      if (confirmDelete(d, sessions_[sel_])) {
        String p = "/evil/wardriving/" + sessions_[sel_];
        storage().remove(p.c_str());
        sessions_.erase(sessions_.begin() + sel_);
        if (sessions_.empty()) { state_ = EMPTY; emptySel_ = 0; dirty_ = true; return Tick::CONTINUE; }
        if (sel_ >= (int)sessions_.size()) sel_ = (int)sessions_.size() - 1;
        parseSession(sel_);
      }
      dirty_ = true;
    }
    else if (ctx.nav == Nav::SELECT) {
      // Show what is about to be sent (file, net counts, size) and require a
      // confirm before uploading to Wigle, instead of sending blind on ENTER.
      if (confirmUpload(d, sel_)) doUpload(d, sel_);
      parseSession(sel_);        // V1: return to the same session's stats after upload/cancel
      dirty_ = true;
    }
    if (dirty_ && state_ == STATS) { drawStats(d, sel_); dirty_ = false; }  // #108: same guard (BACK->LIST keeps dirty_)
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; sessions_.clear(); radio().release(); }

 private:
  enum State { DASH, EMPTY, LIST, STATS };

  // V1 wgStatus("Loading...", file, TFT_CYAN): a big CSV parse takes time, so show
  // this feedback screen before parseSession - missing in V2 made session switches
  // look frozen between file details.
  void drawLoading(Display& d, int idx) {
    d.clear(color::Black);
    d.setText(color::Cyan, color::Black, lay::body(d));  d.text(lay::px(d, 4), lay::px(d, 20), "Loading...");
    if (idx >= 0 && idx < (int)sessions_.size()) {
      d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 40), sessions_[idx].c_str());
    }
    d.flush();
  }

  // V1 wgSessionStats: fully parse a session CSV into the stat members below.
  // Encryption from the AuthMode column, bands from channel, unique channels,
  // best RSSI, first/last timestamps. Indexed from the tail so comma SSIDs are safe.
  void parseSession(int idx) {
    nets_ = gps_ = wifi_ = ble_ = 0; opn_ = wep_ = wpa_ = wpa2_ = wpa3_ = 0;
    b24_ = b5_ = 0; bestRssi_ = -127; rssiSeen_ = false; chCount_ = 0;
    firstTs_ = ""; lastTs_ = "";
    if (sessions_.empty() || idx < 0 || idx >= (int)sessions_.size()) return;
    String path = "/evil/wardriving/" + sessions_[idx];
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return;
    bool chSeen[201]; for (int i = 0; i < 201; i++) chSeen[i] = false;
    int lineNo = 0; String tok[20];
    while (f.available()) {
      String l = f.readStringUntil('\n'); l.trim(); lineNo++;
      if (lineNo <= 2 || !l.length()) continue;             // 2 WigleWifi header lines
      nets_++;
      int n = wgl::split(l, tok, 20);
      if (n >= 9) {
        String type = tok[n - 1]; type.trim(); type.toUpperCase();
        bool isWifi = (type == "WIFI" || type.length() == 0);
        if (!isWifi) ble_++; else wifi_++;
        String lat = tok[n - 5], lon = tok[n - 4];
        if (lat.toFloat() != 0.0f || lon.toFloat() != 0.0f) gps_++;
        int ch = tok[n - 7].toInt();
        if (ch >= 0 && ch <= 200 && !chSeen[ch]) { chSeen[ch] = true; chCount_++; }
        if (isWifi && ch > 0) { if (ch <= 14) b24_++; else b5_++; }
        int rssi = tok[n - 6].toInt();
        if (rssi < 0 && rssi > -120) { rssiSeen_ = true; if (rssi > bestRssi_) bestRssi_ = rssi; }
        String fss = tok[n - 8]; fss.trim();
        if (fss.length()) { if (!firstTs_.length() || fss < firstTs_) firstTs_ = fss; if (fss > lastTs_) lastTs_ = fss; }
        if (isWifi) {                                         // encryption from AuthMode col
          String am = tok[n - 9]; am.toUpperCase();
          if (am.indexOf("WPA3") >= 0 || am.indexOf("SAE") >= 0) wpa3_++;
          else if (am.indexOf("WPA2") >= 0 || am.indexOf("RSN") >= 0) wpa2_++;
          else if (am.indexOf("WPA") >= 0) wpa_++;
          else if (am.indexOf("WEP") >= 0) wep_++;
          else opn_++;
        }
      }
    }
    f.close();
  }

  // V1 confirmPopup("Delete X ?"): centered msg size 1.5, Y green (60,110),
  // N red (width-60,110); only 'y'/'n' decide. Blocking, like V1.
  bool confirmDelete(Display& d, const String& base) {
    d.clear(color::Black);
    String msg = "Delete " + base + " ?";
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int startX = (d.width() - d.textWidth(msg.c_str())) / 2; if (startX < 0) startX = 0;   // measure at live size so narrow panels don't go off-screen left
    d.text(startX, d.height() / 2, msg.c_str());
    d.setText(color::Green, color::Black, lay::title(d)); d.text(d.width() < 240 ? d.width() / 4 : lay::px(d, 60), lay::px(d, 110), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(d.width() < 240 ? d.width() * 3 / 4 : d.width() - lay::px(d, 60), lay::px(d, 110), "N"); d.flush();
    Input* in = board().input;
    in->setConfirmMode(true);   // touch: tap the "Y" (left) / "N" (right) half to answer
    for (;;) { in->update(); char k = in->nextChar(); Nav n = in->next();
      if (k == 'y' || n == Nav::LEFT  || n == Nav::SELECT) { in->setConfirmMode(false); return true; }
      if (k == 'n' || n == Nav::RIGHT || n == Nav::BACK)   { in->setConfirmMode(false); return false; }
      delay(10);
    }
  }

  // Pre-upload confirmation: show the CSV name, parsed net counts and file size so
  // the user sees exactly what is about to be sent to Wigle, then y/n. Blocking
  // (like confirmDelete); 'y' sends, 'n'/BACK cancels.
  bool confirmUpload(Display& d, int idx) {
    if (idx < 0 || idx >= (int)sessions_.size()) return false;
    String base = sessions_[idx];
    size_t sz = 0;
    { fs::File f = storage().open(("/evil/wardriving/" + base).c_str(), "r", false);
      if (f) { sz = f.size(); f.close(); } }
    d.clear(color::Black);
    d.setText(color::Cyan, color::Black, lay::body(d));  d.text(lay::px(d, 4), lay::px(d, 6), "Upload to Wigle?");
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 22), base.substring(0, lay::fit(39, d.width() / 6)).c_str());
    char ln[48];
    snprintf(ln, sizeof ln, "Nets %ld (WiFi %ld / BLE %ld)", nets_, wifi_, ble_); d.text(lay::px(d, 4), lay::px(d, 40), ln);
    snprintf(ln, sizeof ln, "GPS %ld   Size %u KB", gps_, (unsigned)(sz / 1024));  d.text(lay::px(d, 4), lay::px(d, 54), ln);
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 72), "-> api.wigle.net");
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 90), "Y=send   N/DEL=cancel");
    d.setText(color::Green, color::Black, lay::title(d)); d.text(d.width() < 240 ? d.width() / 4 : lay::px(d, 60), lay::px(d, 110), "Y");
    d.setText(color::Red,   color::Black, lay::title(d)); d.text(d.width() < 240 ? d.width() * 3 / 4 : d.width() - lay::px(d, 60), lay::px(d, 110), "N");
    d.flush();
    Input* in = board().input;
    in->setConfirmMode(true);   // touch: tap the "Y" (left) / "N" (right) half to answer
    for (;;) {
      in->update();
      char k = in->nextChar(); Nav n = in->next();
      if (k == 'y' || k == 'Y' || n == Nav::LEFT  || n == Nav::SELECT) { in->setConfirmMode(false); return true; }
      if (k == 'n' || k == 'N' || n == Nav::RIGHT || n == Nav::BACK)   { in->setConfirmMode(false); return false; }
      evilWdtFeed(); delay(10);
    }
  }

  // V1 wigleUploadUI: own fullscreen (title + filename + result), auto-dismiss
  // after 6000ms OR any key. ENTER with no WiFi = wgStatus message, no upload.
  void doUpload(Display& d, int idx) {
    String base = sessions_[idx];
    String path = "/evil/wardriving/" + base;
    if (WiFi.status() != WL_CONNECTED) {
      d.clear(color::Black);
      d.setText(color::Red, color::Black, lay::body(d));   d.text(lay::px(d, 4), lay::px(d, 20), "WiFi not connected");
      d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 40), "connect (STA) first"); d.flush();
      uint32_t t0 = millis(); Input* in = board().input;
      while (millis() - t0 < 1500) { in->update(); in->next(); delay(10); }
      return;
    }
    d.clear(color::Black);
    d.setText(color::Cyan, color::Black, lay::body(d));  d.text(lay::px(d, 4), lay::px(d, 8), "WIGLE UPLOAD");
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 28), base.c_str()); d.flush();
    String msg;
    int code = upload(d, path.c_str(), msg);       // draws Connecting / bar / Waiting
    wgl::g_lastCode = code; wgl::g_lastMsg = msg;   // persist for the dashboard synthesis line
    d.clear(color::Black);
    d.setText(color::Cyan, color::Black, lay::body(d));  d.text(lay::px(d, 4), lay::px(d, 8), "WIGLE UPLOAD");
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 28), base.c_str());
    d.setText((code == 200) ? color::Green : color::Red, color::Black, lay::title(d)); d.text(lay::px(d, 4), lay::px(d, 104), msg.c_str());
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 124), "Press any key"); d.flush();
    uint32_t t0 = millis(); Input* in = board().input;
    while (millis() - t0 < 6000) { in->update(); if (in->next() != Nav::NONE || in->nextChar()) break; delay(10); }
  }

  // V1 wigleUpload(): multipart stream with adaptive heap pacing. Blocking with
  // a progress bar (an upload is inherently blocking); BACK aborts.
  int upload(Display& d, const char* csvPath, String& outMsg) {
    if (WiFi.status() != WL_CONNECTED) { outMsg = "WiFi non connecte"; return -10; }
    fs::File cf = storage().open("/evil/wardriving/wigle.txt", "r", false);
    if (!cf) { outMsg = "No wigle.txt (apiname:apitoken)"; return -1; }
    String creds = cf.readStringUntil('\n'); cf.close(); creds.trim();
    if (creds.indexOf(':') < 0) { outMsg = "wigle.txt invalide"; return -2; }
    String auth = wgl::b64((const uint8_t*)creds.c_str(), creds.length()); creds = "";
    if (!auth.length()) { outMsg = "Base64 echec"; return -5; }
    fs::File up = storage().open(csvPath, "r", false);
    if (!up) { outMsg = "CSV introuvable"; return -3; }
    size_t fsz = up.size();
    const char* boundary = "----EvilCardputerWigle";
    String fname = String(csvPath); int sl = fname.lastIndexOf('/'); if (sl >= 0) fname = fname.substring(sl + 1);
    String head = String("--") + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + fname + "\"\r\nContent-Type: text/csv\r\n\r\n";
    String tail = String("\r\n--") + boundary + "--\r\n";
    size_t clen = head.length() + fsz + tail.length();
    WiFiClientSecure client; client.setInsecure(); client.setTimeout(20000);
    // mbedtls needs a ~16KB CONTIGUOUS IN buffer + handshake state; on classic ESP32 heap this
    // fails around 55-60k free even though the gate "passed", because the block is fragmented.
    // Gate on the LARGEST free block (not total free) so we only attempt when the 16KB alloc can
    // actually succeed, and give an actionable message (reboot gives the most contiguous heap).
    uint32_t blk = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    // ESP32-S3 without PSRAM (Cardputer/ADV): the old "free < 62000" gate (tuned on classic ESP32) refused every
    // upload. Only the contiguous-block check matters for the 16KB mbedTLS buffer; connect() fails cleanly otherwise.
    if (blk < 20000) {
      up.close();
      outMsg = "Heap insuffisant (" + String(ESP.getFreeHeap() / 1024) + "k, bloc " + String(blk / 1024) + "k) - reboot puis upload direct";
      return -11;
    }
    d.clear(color::Black); d.setText(color::Cyan, color::Black, lay::body(d)); d.text(lay::px(d, 8), lay::px(d, 52), "Connecting TLS..."); d.flush();
    bool tls = client.connect("api.wigle.net", 443);
    if (!tls) { delay(400); tls = client.connect("api.wigle.net", 443); }   // one retry: transient alloc may free
    if (!tls) { up.close(); outMsg = "TLS echec (heap " + String(ESP.getFreeHeap() / 1024) + "k, bloc " + String(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) / 1024) + "k)"; return -4; }
    client.print("POST /api/v2/file/upload HTTP/1.1\r\nHost: api.wigle.net\r\n");
    client.print("Authorization: Basic " + auth + "\r\nAccept: application/json\r\nUser-Agent: Evil-Cardputer\r\n");
    client.print("Content-Type: multipart/form-data; boundary=" + String(boundary) + "\r\n");
    client.print("Content-Length: " + String((unsigned)clen) + "\r\nConnection: close\r\n\r\n");
    client.print(head);
    const int bx = lay::px(d, 8), bw = d.width() - lay::px(d, 16), by = lay::px(d, 70), bh = lay::px(d, 16);
    d.drawRect(bx, by, bw, bh, color::White);
    uint8_t buf[512]; size_t sent = 0, wrote = 0; uint32_t lastDraw = 0, minHeap = 0xFFFFFFFF; bool earlyResp = false, txErr = false; String body;
    Input* in = board().input;
    while (up.available()) {
      while (client.available() && body.length() < 2048) body += (char)client.read();
      if (body.length()) { earlyResp = true; break; }
      int r = up.read(buf, sizeof(buf)); if (r <= 0) break;
      int off = 0; while (off < r) { if (!client.connected()) { txErr = true; break; } int w = client.write(buf + off, r - off); if (w > 0) { off += w; wrote += w; } else { txErr = true; break; } }
      sent += off; if (txErr) break;
      uint32_t fh = ESP.getFreeHeap(); if (fh < minHeap) minHeap = fh; if (fh < 18000) delay(18); else if (fh < 30000) delay(6); else delay(1);
      if (millis() - lastDraw > 100) {
        lastDraw = millis(); int pct = fsz ? (int)(wrote * 100 / fsz) : 100; if (pct > 100) pct = 100;
        d.fillRect(bx + lay::px(d, 1), by + lay::px(d, 1), (bw - lay::px(d, 2)) * pct / 100, bh - lay::px(d, 2), color::Green);
        char l[40]; snprintf(l, sizeof l, "Uploading %d%%  %u/%u B", pct, (unsigned)wrote, (unsigned)fsz);
        d.setText(color::White, color::Black, lay::body(d)); d.text(bx, lay::px(d, 52), l); d.text(bx, by + bh + lay::px(d, 4), "BKSP=annuler"); d.flush();
        in->update(); if (in->next() == Nav::BACK) { txErr = true; break; }
      }
    }
    up.close();
    if (!earlyResp && !txErr) client.print(tail);
    d.setText(color::Cyan, color::Black, lay::body(d)); d.text(bx, by + bh + lay::px(d, 4), "Waiting Wigle response..."); d.flush();
    uint32_t t0 = millis();
    while (client.connected() && millis() - t0 < 20000 && body.length() < 4096) {
      int got = 0; while (client.available() && body.length() < 4096) { body += (char)client.read(); got = 1; t0 = millis(); }
      if (!got) { in->update(); delay(10); }
    }
    client.stop();
    int code = 0; int hp = body.indexOf("HTTP/1."); if (hp >= 0) { int sp = body.indexOf(' ', hp); if (sp > 0) code = body.substring(sp + 1, sp + 5).toInt(); }
    Serial.printf("[WIGLE] fsz=%u wrote=%u clen=%u early=%d txErr=%d code=%d minHeap=%u\n", (unsigned)fsz, (unsigned)wrote, (unsigned)clen, earlyResp, txErr, code, (unsigned)(minHeap == 0xFFFFFFFF ? 0 : minHeap));
    Serial.print("[WIGLE] resp: "); Serial.println(body.substring(0, 320));
    bool ok = (body.indexOf("\"success\":true") >= 0) || (body.indexOf("\"success\": true") >= 0);
    outMsg = "HTTP " + String(code) + (ok ? " OK" : (code == 200 ? " (verifier)" : " ECHEC"));
    return code;
  }

  void header(Display& d, const char* t) {
    d.clear(color::Black); d.fillRect(0, 0, d.width(), lay::px(d, 16), theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 4), t);
  }
  void drawDash(Display& d) {
    bool narrow = d.width() < 240;
    header(d, narrow ? "WIGLE upload" : "WIGLE  upload wardriving");   // narrow: short header so it fits the bar
    bool wifiOk = (WiFi.status() == WL_CONNECTED);
    bool tokOk = (bool)storage().exists("/evil/wardriving/wigle.txt");
    char b[48];
    d.setText(wifiOk ? color::Green : color::Red, color::Black, lay::body(d)); snprintf(b, sizeof b, "WiFi    : %s", wifiOk ? "connecte" : "non connecte"); d.text(lay::px(d, 6), lay::px(d, 22), uifit::clampX(d, b, lay::px(d, 6)).c_str());
    d.setText(tokOk ? color::Green : color::Red, color::Black, lay::body(d)); snprintf(b, sizeof b, "Token   : %s", tokOk ? "OK" : "ABSENT"); d.text(lay::px(d, 6), lay::px(d, 34), uifit::clampX(d, b, lay::px(d, 6)).c_str());
    d.setText(color::White, color::Black, lay::body(d)); snprintf(b, sizeof b, "Sessions: %d CSV", (int)sessions_.size()); d.text(lay::px(d, 6), lay::px(d, 46), uifit::clampX(d, b, lay::px(d, 6)).c_str());
    // Short endpoint: the full "/api/v2/file/upload" path (32 ch) clipped on the big-font 320x240
    // panels (~30 ch/body line) where the 240x135 sticks (~40 ch) fit it. Host alone identifies it.
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 58), "-> api.wigle.net");
    // V1: last-upload synthesis line, green on 200, grey when none, red otherwise.
    Color cc = (wgl::g_lastCode == 200) ? color::Green : (wgl::g_lastCode == 0 ? color::DarkGray : color::Red);
    d.setText(cc, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 72), uifit::clampX(d, "Dernier : " + wgl::g_lastMsg, lay::px(d, 6)).c_str());
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 6), d.height() - lay::px(d, 20), narrow ? (tokOk ? "ENTER=sessions" : "need wigle.txt") : (tokOk ? "ENTER=sessions/upload" : "-> /evil/wardriving/wigle.txt")); d.text(lay::px(d, 6), d.height() - lay::px(d, 10), "DEL=back"); d.flush();
  }
  // V1 'no session' = wgSelect("Wigle - no session", {Rescan, Back}).
  void drawEmpty(Display& d) {
    header(d, "Wigle - no session");
    const char* rows[2] = { "Rescan", "Back" };
    for (int i = 0; i < 2; i++) {
      int y = lay::px(d, 24) + i * lay::px(d, 14);
      if (i == emptySel_) { d.fillRect(0, y - lay::px(d, 1), d.width(), lay::px(d, 14), theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
      else d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
      d.text(lay::px(d, 6), y, rows[i]);
    }
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 10), d.width() < 240 ? "-> /evil/wardriving/" : "Put CSVs in /evil/wardriving/"); d.flush();
  }
  void drawList(Display& d) {
    int count = (int)sessions_.size() + 1;                 // + "** Rescan **" row
    evil::drawCardList(d, "Wigle Sessions", count, sel_,
      [this](int i) { return (i == (int)sessions_.size()) ? String("** Rescan **") : sessions_[i]; });
  }
  // V1 wgSessionStats M5GFX screen (navy header, cyan filename, stats + stacked
  // encryption bar + channels/RSSI + From/To timestamps + two footer lines).
  void drawStats(Display& d, int idx) {
    const int W = d.width(), H = d.height();
    d.clear(theme().menuBg);
    d.fillRect(0, 0, W, lay::px(d, 14), theme().menuSelBg);
    d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 3), "WIGLE SESSION");
    char idc[16]; snprintf(idc, sizeof idc, "%d/%d", idx + 1, (int)sessions_.size());
    d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d)); d.text(W - lay::px(d, 34), lay::px(d, 3), idc);
    d.setText(color::Cyan, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 17), uifit::clampX(d, sessions_[idx], lay::px(d, 4)).c_str());
    int y = lay::px(d, 30); char ln[48];
    int gpsPct = nets_ ? (int)(gps_ * 100 / nets_) : 0;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    snprintf(ln, sizeof ln, "Nets %ld  WiFi %ld  BLE %ld", nets_, wifi_, ble_); d.text(lay::px(d, 4), y, uifit::clampX(d, ln, lay::px(d, 4)).c_str()); y += lay::px(d, 11);
    snprintf(ln, sizeof ln, "GPS %ld (%d%%)  2.4G %ld  5G %ld", gps_, gpsPct, b24_, b5_); d.text(lay::px(d, 4), y, uifit::clampX(d, ln, lay::px(d, 4)).c_str()); y += lay::px(d, 11);
    snprintf(ln, sizeof ln, "OPN %ld WEP %ld WPA %ld W2 %ld W3 %ld", opn_, wep_, wpa_, wpa2_, wpa3_); d.text(lay::px(d, 4), y, uifit::clampX(d, ln, lay::px(d, 4)).c_str()); y += lay::px(d, 11);
    long encTot = opn_ + wep_ + wpa_ + wpa2_ + wpa3_; if (encTot < 1) encTot = 1;
    int bx = lay::px(d, 4), bw = W - lay::px(d, 8), by = y; y += lay::px(d, 10);
    struct { long v; Color c; } seg[5] = { {opn_, color::DarkGray}, {wep_, color::Red}, {wpa_, color::Orange}, {wpa2_, theme().menuTextFocus}, {wpa3_, color::Cyan} };
    int cx = bx;
    for (int i = 0; i < 5; i++) { int sw = (int)(seg[i].v * bw / encTot); if (seg[i].v && sw < lay::px(d, 2)) sw = lay::px(d, 2); d.fillRect(cx, by, sw, lay::px(d, 7), seg[i].c); cx += sw; }
    d.drawRect(bx, by, bw, lay::px(d, 7), theme().menuTextUnfoc);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d));
    if (rssiSeen_) snprintf(ln, sizeof ln, "Chans %d   best RSSI %d dBm", chCount_, bestRssi_);
    else           snprintf(ln, sizeof ln, "Chans %d", chCount_);
    d.text(lay::px(d, 4), y, uifit::clampX(d, ln, lay::px(d, 4)).c_str()); y += lay::px(d, 11);
    d.setText(color::DarkGray, theme().menuBg, lay::body(d));
    d.text(lay::px(d, 4), y, uifit::clampX(d, "From " + firstTs_, lay::px(d, 4)).c_str()); y += lay::px(d, 10);
    d.text(lay::px(d, 4), y, uifit::clampX(d, "To   " + lastTs_, lay::px(d, 4)).c_str());
    d.fillRect(0, H - lay::px(d, 22), W, lay::px(d, 22), theme().menuSelBg);
    d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d));
    d.text(lay::px(d, 4), H - lay::px(d, 19), d.width() < 240 ? "ENT=up ;/.=sess d=del" : "ENT=upload ;/.=session d=del");
    d.text(lay::px(d, 4), H - lay::px(d, 9), d.width() < 240 ? "DEL=bk gry/red/grn=enc" : "DEL=bk gry=opn red=wep grn=w2"); d.flush();
  }

  State state_ = DASH; std::vector<String> sessions_; int sel_ = 0; int emptySel_ = 0; bool dirty_ = true;
  long nets_ = 0, gps_ = 0, wifi_ = 0, ble_ = 0;
  long opn_ = 0, wep_ = 0, wpa_ = 0, wpa2_ = 0, wpa3_ = 0, b24_ = 0, b5_ = 0;
  int  bestRssi_ = -127, chCount_ = 0; bool rssiSeen_ = false;
  String firstTs_, lastTs_;
};

}  // namespace evil
