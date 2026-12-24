#pragma once
// Casting Chrome - faithful port of V1 src/casting.h castingMenu() + castv2.h.
// Discovers cast targets on the LAN (SSDP DIAL/Roku + raw mDNS googlecast), lists
// them, and opens a per-target action sub-menu:
//   - Roku  : ECP action menu (Home / Play URL / Launch YouTube / Launch Netflix)
//             + live remote keypad + type-text (per-char Lit_ keypress),
//   - Chromecast : Cast v2 + YouTube Lounge real playback (castv2.h) + a live
//             remote (volume / mute / stop + play / pause / next / prev),
//   - DIAL  : YouTube from the SD video list / videoId input / app-by-name / Stop.
// Videos come from /evil/casting/casting_videos.txt (name|videoId), auto-seeded
// with the V1 default list (rickroll + Evil-M5project channel). The earlier V2
// draft had collapsed all of this to a single hard-coded rickroll URL.
// Device-agnostic: screen via the Display facade, input via board(), SD via
// storage(). Cosmetic note: V1's Chromecast remote used an M5Canvas sprite with
// drawArc speaker waves; here the same controls are drawn with facade primitives
// (no arc waves), behaviour identical.
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <HTTPClient.h>
#include <vector>
#include <utility>
#include "../../core/module.h"
#include "../../core/board.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive layout helpers (lay::)
#include "castv2.h"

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

class CastingModule : public Module {
 public:
  const char* name() const override { return "Casting Chrome"; }
  bool        needsNetHeap() const override { return true; }   // YouTube Lounge HTTPS: free heap for the TLS handshake
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 16; }

  enum CastKind : uint8_t { CAST_ROKU = 0, CAST_DIAL = 1, CAST_CHROMECAST = 2 };
  struct CastTarget { String name; IPAddress ip; uint16_t port; uint8_t kind; String appUrl; String location; };

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    // acquire() already (re)starts the STA link from the saved creds when it is down; a second
    // WiFi.begin() here restarted an association in progress ("sta is connecting, cannot set
    // config") and dropped the link kept up since boot.
    started_ = false;
    return true;
  }

  Tick loop(Context& ctx) override {
    if (!started_) { started_ = true; run(ctx.display); return Tick::DONE; }
    return Tick::DONE;
  }

  void exit(Context& ctx) override { (void)ctx; if (board().input) board().input->setTextMode(false); radio().release(); }   // keep the STA link; arbiter decides

 private:
  bool started_ = false;

  // ---- input helpers (blocking, board-driven) ----
  Nav waitNav() { Input* in = board().input; for (;;) { in->update(); Nav n = in->next(); if (n != Nav::NONE) return n; delay(8); } }

  void status(Display& d, const char* l1, const char* l2 = nullptr, Color col = color::White) {
    // Keep the title text SIZE (fixed centrally); only clamp the content length on a narrow (<240)
    // panel so a long status line (e.g. the videos path) does not run off the 128px screen.
    const int mx = (d.width() - lay::px(d, 4)) / 6;
    d.clear(color::Black);
    d.setText(col, color::Black, lay::title(d));
    String s1(l1); if (d.width() < 240 && (int)s1.length() > mx) s1 = s1.substring(0, mx);
    d.text(lay::px(d, 4), lay::px(d, 24), s1.c_str());
    if (l2) { d.setText(col, color::Black, lay::title(d)); String s2(l2); if (d.width() < 240 && (int)s2.length() > mx) s2 = s2.substring(0, mx); d.text(lay::px(d, 4), lay::px(d, 44), s2.c_str()); }  // V1: both lines in passed color
    d.flush();
  }

  // Blocking list select, returns index or -1 on BACK.
  int castSelect(Display& d, const char* title, const std::vector<String>& rows, const char* help = "ENT=ok  `=back") {
    if (rows.empty()) return -1;
    int sel = 0; bool dirty = true; const int top = lay::px(d, 22), lh = lay::px(d, 14);
    Input* in = board().input;
    for (;;) {
      if (dirty) {
        d.clear(theme().menuBg);
        d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 4), title);
        int maxRows = (d.height() - top - lay::px(d, 16)) / lh; if (maxRows < 1) maxRows = 1;
        int first = 0;
        if ((int)rows.size() > maxRows) { first = sel - maxRows / 2; if (first < 0) first = 0; if (first > (int)rows.size() - maxRows) first = rows.size() - maxRows; }
        for (int r = 0; r < maxRows && first + r < (int)rows.size(); r++) {
          int i = first + r, y = top + r * lh; bool f = (i == sel);
          if (f) d.fillRect(0, y - lay::px(d, 2), d.width(), lh, theme().menuSelBg);
          d.setText(f ? theme().menuTextFocus : theme().menuTextUnfoc, f ? theme().menuSelBg : theme().menuBg, lay::body(d));
          size_t mx = (d.width() >= 240) ? 38 : (size_t)(d.width() / 6);
          String s = rows[i]; if (s.length() > mx) s = s.substring(0, mx);
          d.text(lay::px(d, 6), y, s.c_str());
        }
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 12), help);
        d.flush(); dirty = false;
      }
      in->update(); Nav n = in->next();
      if (n == Nav::BACK)   return -1;
      if (n == Nav::SELECT) return sel;
      if (n == Nav::UP)   { sel = (sel + rows.size() - 1) % rows.size(); dirty = true; }
      if (n == Nav::DOWN) { sel = (sel + 1) % rows.size(); dirty = true; }
      delay(8);
    }
  }

  // Blocking text entry (keyboard via nextChar; ENTER confirms, BACK cancels).
  String promptInput(Display& d, const char* prompt) {
    String s; Input* in = board().input; bool dirty = true;
    // Text mode for the whole entry so a URL / videoId can contain '.' '/' ','.
    if (in) in->setTextMode(true);
    for (;;) {
      if (dirty) {
        d.clear(color::Black); d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 8), uifit::clampX(d, prompt, lay::px(d, 5)).c_str());
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 34), ("> " + s + "_").c_str());
        d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "ENTER=ok  BACK=cancel");
        d.flush(); dirty = false;
      }
      in->update();
      char c = in->nextChar();
      if (c == '\b') { if (s.length()) { s.remove(s.length() - 1); dirty = true; } continue; }
      if (c >= ' ' && c < 127) { s += c; dirty = true; continue; }
      Nav n = in->next();
      if (n == Nav::SELECT) { in->setTextMode(false); return s; }
      if (n == Nav::BACK)   { in->setTextMode(false); return String(""); }
      delay(8);
    }
  }

  // ---- SSDP header parse (case-insensitive) ----
  static String castHeader(const String& pkt, const char* key) {
    String low = pkt; low.toLowerCase(); String k = key; k.toLowerCase();
    int p = low.indexOf(k); if (p < 0) return "";
    p += k.length();
    int e = pkt.indexOf('\r', p); if (e < 0) e = pkt.indexOf('\n', p); if (e < 0) e = pkt.length();
    String v = pkt.substring(p, e); v.trim(); return v;
  }
  static bool hasTarget(const std::vector<CastTarget>& v, const IPAddress& ip, uint8_t kind) {
    for (auto& t : v) if (t.ip == ip && t.kind == kind) return true; return false;
  }

  // ---- SSDP discovery (DIAL + Roku) ----
  void discoverSSDP(std::vector<CastTarget>& out, uint32_t budgetMs) {
    WiFiUDP udp; if (!udp.begin(0)) return;
    IPAddress grp(239, 255, 255, 250);
    const char* STS[] = { "urn:dial-multiscreen-org:service:dial:1", "roku:ecp", "ssdp:all" };
    for (const char* st : STS) {
      String msg = String("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ") + st + "\r\n\r\n";
      udp.beginPacket(grp, 1900); udp.write((const uint8_t*)msg.c_str(), msg.length()); udp.endPacket(); delay(30);
    }
    uint32_t t0 = millis(); char buf[1024];
    Input* in = board().input;
    while (millis() - t0 < budgetMs) {
      in->update(); if (in->next() == Nav::BACK) break;
      int n = udp.parsePacket(); if (n <= 0) { delay(10); continue; }
      IPAddress src = udp.remoteIP(); int len = udp.read((uint8_t*)buf, sizeof(buf) - 1); if (len <= 0) continue; buf[len] = 0;
      String pkt(buf);
      String server = castHeader(pkt, "SERVER:"), st = castHeader(pkt, "ST:"), loc = castHeader(pkt, "LOCATION:");
      bool isRoku = server.indexOf("Roku") >= 0 || st.indexOf("roku:ecp") >= 0 || pkt.indexOf("roku:ecp") >= 0;
      bool isDial = st.indexOf("dial-multiscreen") >= 0 || loc.length() > 0;
      if (isRoku && !hasTarget(out, src, CAST_ROKU)) {
        CastTarget t; t.ip = src; t.port = 8060; t.kind = CAST_ROKU; t.location = loc; t.name = "Roku " + src.toString();
        out.push_back(t);
      } else if (isDial && !hasTarget(out, src, CAST_DIAL) && !hasTarget(out, src, CAST_ROKU)) {
        CastTarget t; t.ip = src; t.kind = CAST_DIAL; t.location = loc; t.port = 80;
        int pp = loc.indexOf("://");
        if (pp >= 0) { int c = loc.indexOf(':', pp + 3); int s = loc.indexOf('/', pp + 3);
          if (c >= 0 && (s < 0 || c < s)) t.port = loc.substring(c + 1, s < 0 ? loc.length() : s).toInt(); }
        t.name = "DIAL " + src.toString();
        out.push_back(t);
      }
    }
    udp.stop();
  }

  // ---- raw mDNS googlecast discovery ----
  static void buildMdnsQuery(std::vector<uint8_t>& q) {
    const uint8_t hdr[12] = {0,0, 0,0, 0,1, 0,0, 0,0, 0,0};
    q.insert(q.end(), hdr, hdr + 12);
    const char* labels[] = {"_googlecast", "_tcp", "local"};
    for (const char* l : labels) { uint8_t n = strlen(l); q.push_back(n); q.insert(q.end(), l, l + n); }
    q.push_back(0); q.push_back(0); q.push_back(12); q.push_back(0); q.push_back(1);
  }
  static String mdnsFriendly(const uint8_t* buf, int len) {
    for (int i = 0; i + 3 < len; i++)
      if (buf[i] == 'f' && buf[i+1] == 'n' && buf[i+2] == '=') {
        int j = i + 3; String s;
        while (j < len && buf[j] >= 0x20 && buf[j] < 0x7f && s.length() < 40) s += (char)buf[j++];
        if (s.length()) return s;
      }
    return "";
  }
  void discoverMDNS(std::vector<CastTarget>& out, uint32_t budgetMs) {
    WiFiUDP udp; IPAddress grp(224, 0, 0, 251);
    if (!udp.beginMulticast(grp, 5353)) { if (!udp.begin(5353)) return; }
    std::vector<uint8_t> q; buildMdnsQuery(q);
    udp.beginPacket(grp, 5353); udp.write(q.data(), q.size()); udp.endPacket();
    uint32_t t0 = millis(); uint8_t buf[1024];
    Input* in = board().input;
    while (millis() - t0 < budgetMs) {
      in->update(); if (in->next() == Nav::BACK) break;
      int n = udp.parsePacket(); if (n <= 0) { delay(10); continue; }
      IPAddress src = udp.remoteIP(); int len = udp.read(buf, sizeof(buf)); if (len <= 0) continue;
      bool gc = false; for (int i = 0; i + 10 < len; i++) if (memcmp(buf + i, "_googlecast", 11) == 0) { gc = true; break; }
      if (!gc) continue;
      if (hasTarget(out, src, CAST_CHROMECAST)) continue;
      CastTarget t; t.ip = src; t.port = 8008; t.kind = CAST_CHROMECAST;
      String fn = mdnsFriendly(buf, len); t.name = (fn.length() ? fn : String("Chromecast")) + " " + src.toString();
      out.push_back(t);
    }
    udp.stop();
  }

  // ---- HTTP helpers ----
  int httpPost(const String& url, const String& body = "", const char* ctype = "text/plain") {
    HTTPClient http; WiFiClient cli; if (!http.begin(cli, url)) return -1;
    http.addHeader("Content-Type", ctype);
    int code = http.POST((uint8_t*)body.c_str(), body.length()); http.end(); return code;
  }
  int rokuKey(const CastTarget& t, const char* key) { return httpPost("http://" + t.ip.toString() + ":8060/keypress/" + key); }
  int rokuLaunch(const CastTarget& t, const String& appId, const String& query = "") {
    String u = "http://" + t.ip.toString() + ":8060/launch/" + appId; if (query.length()) u += "?" + query; return httpPost(u);
  }
  String dialAppUrl(CastTarget& t) {
    if (t.appUrl.length()) return t.appUrl;
    String loc = t.location.length() ? t.location : ("http://" + t.ip.toString() + ":" + String(t.port) + "/ssdp/device-desc.xml");
    HTTPClient http; WiFiClient cli;
    if (http.begin(cli, loc)) {
      const char* hdrs[] = { "Application-URL" }; http.collectHeaders(hdrs, 1);
      int code = http.GET();
      if (code > 0) { String au = http.header("Application-URL"); au.trim(); if (au.length()) { if (!au.endsWith("/")) au += "/"; t.appUrl = au; } }
      http.end();
    }
    if (!t.appUrl.length()) t.appUrl = "http://" + t.ip.toString() + ":" + String(t.port) + "/apps/";
    return t.appUrl;
  }
  int dialLaunch(CastTarget& t, const String& app, const String& body) {
    String base = dialAppUrl(t); if (!base.endsWith("/")) base += "/";
    return httpPost(base + app, body, "application/x-www-form-urlencoded");
  }
  int dialStop(CastTarget& t, const String& app) {
    String base = dialAppUrl(t); if (!base.endsWith("/")) base += "/";
    HTTPClient http; WiFiClient cli; if (!http.begin(cli, base + app + "/run")) return -1;
    int code = http.sendRequest("DELETE"); http.end(); return code;
  }

  // ---- SD video list (name|videoId) ----
  void loadVideos(std::vector<std::pair<String, String>>& out) {
    out.clear();
    fs::File f = storage().open("/evil/casting/casting_videos.txt", "r", false);
    if (!f) return;
    while (f.available() && out.size() < 60) {
      String l = f.readStringUntil('\n'); l.trim();
      if (!l.length() || l[0] == '#') continue;
      int bar = l.indexOf('|'); if (bar <= 0) continue;
      String name = l.substring(0, bar); name.trim();
      String id = l.substring(bar + 1); id.trim();
      if (name.length() && id.length()) out.push_back({ name, id });
    }
    f.close();
  }
  void ensureDefaultVideos() {
    if (storage().exists("/evil/casting/casting_videos.txt")) return;
    String s =
      "# Casting : videos YouTube predefinies. Format : nom|videoId\n"
      "# videoId = the part after watch?v= in the YouTube URL\n"
      "# --- Evil-M5project / hacking (chaine @Evil-M5project) ---\n"
      "Evil-Cardputer - ESL price tag hack|-oXhbQDvTdw\n"
      "Evil-Cardputer v1.4.4 - NTLMv2/WPAD|5y7kdX2kWMY\n"
      "Evil-Cardputer - MacOS karma+ntlm|VOny5gG08fs\n"
      "Evil-Cardputer - Network Hijacking|0ZemhpPprFA\n"
      "Evil-Cardputer - Honeypot|P73wcEghjso\n"
      "Evil-Cardputer - Wall Of Flipper|rr5Z0bpm4dI\n"
      "Evil-Cardputer - Probe Attack|HxjIs7i9Hjk\n"
      "Evil-Cardputer - CCTV toolkit|-pBtSKjXAqc\n"
      "Evil-Cardputer - FlipperZero NFCGate|lc6wKesM4Y0\n"
      "RaspyJack on Cardputer Zero (HDMI)|dqP1mlIliyk\n"
      "Evil-M5Core2|NUFqVAKZHM8\n"
      "# --- classiques hacker ---\n"
      "DEFCON - The Full Documentary|3ctQOmjQyYg\n"
      "DEF CON 25 - Weaponizing ML|wbRx18VZlYA\n"
      "Rick Astley - Never Gonna Give You Up|dQw4w9WgXcQ\n";
    storage().writeText("/evil/casting/casting_videos.txt", s);
  }

  // ===== Roku action sub-menu =====
  void actRoku(Display& d, CastTarget& t) {
    for (;;) {
      std::vector<String> acts = { "Home", "Play URL (Media Player)", "Launch YouTube", "Launch Netflix", "Remote keypad", "Type text", "Back" };
      int a = castSelect(d, ("Roku " + t.ip.toString()).c_str(), acts);
      if (a < 0 || a == 6) return;
      int code = 0;
      if (a == 0) code = rokuKey(t, "Home");
      else if (a == 1) { String url = promptInput(d, "Media URL (mp4) >"); code = rokuLaunch(t, "2213", "t=v&u=" + url + "&videoName=cast&videoFormat=mp4"); }
      else if (a == 2) { String v = promptInput(d, "YouTube videoId >"); code = rokuLaunch(t, "837", "contentId=" + v + "&mediaType=live"); }
      else if (a == 3) code = rokuLaunch(t, "12");
      else if (a == 4) { rokuRemote(d, t); continue; }
      else if (a == 5) {
        String txt = promptInput(d, "Text to type >");
        for (uint16_t i = 0; i < txt.length(); i++) rokuKey(t, ("Lit_" + String((char)txt[i])).c_str());
        code = 200;
      }
      status(d, code > 0 && code < 400 ? "OK" : "Echec", ("HTTP " + String(code)).c_str(), code > 0 && code < 400 ? color::Green : color::Red);
      delay(900);
    }
  }
  void rokuRemote(Display& d, CastTarget& t) {
    // V1: live remote. Arrows=;/., ENT=Select, DEL=Roku Back (stays), h=Home, `=quit instantly.
    status(d, "Remote: fleches=;/. OK=ENT", "Back=DEL Home=h  `=quit", color::Cyan);
    Input* in = board().input;
    for (;;) {
      in->update();
      char c = in->nextChar();            // DEL -> '\b' = Roku Back ; 'h' = Home (keyboard boards)
      if (c == 'h')  { rokuKey(t, "Home"); delay(160); continue; }
      if (c == '\b') { rokuKey(t, "Back"); delay(160); continue; }
      Nav n = in->next();
      if (n == Nav::BACK)        return;                          // ` : quit instantly
      else if (n == Nav::UP)     { rokuKey(t, "Up");     delay(160); }
      else if (n == Nav::DOWN)   { rokuKey(t, "Down");   delay(160); }
      else if (n == Nav::LEFT)   { rokuKey(t, "Left");   delay(160); }
      else if (n == Nav::RIGHT)  { rokuKey(t, "Right");  delay(160); }
      else if (n == Nav::SELECT) { rokuKey(t, "Select"); delay(160); }
      delay(8);
    }
  }

  // ===== Chromecast Cast v2 play (real playback via Lounge) =====
  void ccPlay(Display& d, CastTarget& t) {
    std::vector<std::pair<String, String>> vids; loadVideos(vids);
    if (vids.empty()) { status(d, "No video", "Edit /evil/casting/casting_videos.txt", color::Red); delay(1500); return; }
    std::vector<String> names; for (auto& v : vids) names.push_back(v.first);
    int vi = castSelect(d, "Video (Cast v2)", names);
    if (vi < 0) return;
    status(d, "Cast v2 en cours...", "LAUNCH + Lounge (qq s)", color::Cyan);
    String log; int rc = castv2::flingYouTube(t.ip, vids[vi].second, log);
    Serial.println("[CAST] castv2 rc=" + String(rc) + " " + log);   // echo serie (pilotage agent)
    status(d, rc == 0 ? "Video lancee !" : "Cast v2 echec", rc == 0 ? vids[vi].first.c_str() : log.c_str(), rc == 0 ? color::Green : color::Red);
    delay(1700);
  }

  // ===== Chromecast live remote (volume/mute/stop + play/pause/next/prev) =====
  void ccRemote(Display& d, CastTarget& t) {
    status(d, "Remote: init...", "bind Lounge + volume", color::Cyan);
    String screenId, log; castv2::LoungeSession se; bool lounge = false;
    if (castv2::castGetScreenId(t.ip, screenId, log)) lounge = castv2::castLoungeBind(screenId, se);
    float lvl = 0.5; bool muted = false, playing = true;
    castv2::castV2GetVolume(t.ip, lvl, muted);
    Input* in = board().input; bool dirty = true;
    for (;;) {
      if (dirty) {
        const int W = d.width(), H = d.height();
        d.clear(color::Black);
        d.fillRect(0, 0, W, lay::px(d, 20), theme().menuSelBg);
        d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 6), "REMOTE");
        d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d)); d.text(lay::px(d, 54), lay::px(d, 6), t.name.substring(0, (d.width() >= 240) ? 20 : (unsigned)((W - lay::px(d, 54)) / 6)).c_str());  // V1: WHT inline after "REMOTE  "
        // volume (V1 drew a speaker icon at x=12; V2 omits it, so text stays left-aligned)
        d.setText(muted ? color::Red : color::Green, color::Black, lay::body(d));
        char vb[20]; if (muted) snprintf(vb, sizeof vb, "MUTE"); else snprintf(vb, sizeof vb, "VOLUME %d%%", (int)(lvl * 100 + 0.5));
        d.text(lay::px(d, 14), lay::px(d, 33), vb);
        int gx = lay::px(d, 14), gy = lay::px(d, 50), gw = W - lay::px(d, 28), gh = lay::px(d, 18);
        d.drawRoundRect(gx, gy, gw, gh, lay::px(d, 4), color::White);
        int fw = (int)((gw - lay::px(d, 4)) * (muted ? 0 : lvl));
        if (fw > 0) d.fillRoundRect(gx + lay::px(d, 2), gy + lay::px(d, 2), fw, gh - lay::px(d, 4), lay::px(d, 3), muted ? color::Red : color::Green);
        // play/pause
        int py = lay::px(d, 78);
        if (playing) d.fillTriangle(lay::px(d, 14), py, lay::px(d, 14), py + lay::px(d, 12), lay::px(d, 26), py + lay::px(d, 6), color::Green);
        else { d.fillRect(lay::px(d, 14), py, lay::px(d, 4), lay::px(d, 12), color::White); d.fillRect(lay::px(d, 22), py, lay::px(d, 4), lay::px(d, 12), color::White); }
        char sb[28]; snprintf(sb, sizeof sb, "%s   Lounge:%s", playing ? "PLAY" : "PAUSE", lounge ? "ok" : "--");
        d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 34), py + lay::px(d, 2), sb);
        d.fillRect(0, H - lay::px(d, 26), W, lay::px(d, 26), theme().menuSelBg);  // V1: two filled NAVY footer bars
        d.setText(theme().menuTextUnfoc, theme().menuSelBg, lay::body(d));
        d.text(lay::px(d, 6), H - lay::px(d, 22), d.width() < 240 ? ";/.=vol m=mut ENT=pp" : ";/.=vol m=mute ENT=play/pause");
        d.text(lay::px(d, 6), H - lay::px(d, 12), d.width() < 240 ? "/=nxt ,=prv s=stp `=q" : "/=next ,=prev s=stop `=quit");
        d.flush(); dirty = false;
      }
      in->update();
      char c = in->nextChar();   // keyboard boards: m=mute, s=stop (V1 keys)
      if (c == 'm') { muted = !muted; castv2::castV2SetMute(t.ip, muted); dirty = true; continue; }
      if (c == 's') { castv2::castV2StopApp(t.ip); playing = false; dirty = true; continue; }
      // '+'/'-' volume via picker: StickS3 has no UP for vol-up (nav floor), both chars are in the picker set
      if (c == '+') { lvl += 0.1; if (lvl > 1) lvl = 1; castv2::castV2SetVolume(t.ip, lvl); muted = false; dirty = true; continue; }
      if (c == '-') { lvl -= 0.1; if (lvl < 0) lvl = 0; castv2::castV2SetVolume(t.ip, lvl); muted = false; dirty = true; continue; }
      Nav n = in->next();
      if (n == Nav::BACK) return;
      if (n == Nav::UP)   { lvl += 0.1; if (lvl > 1) lvl = 1; castv2::castV2SetVolume(t.ip, lvl); muted = false; dirty = true; }
      if (n == Nav::DOWN) { lvl -= 0.1; if (lvl < 0) lvl = 0; castv2::castV2SetVolume(t.ip, lvl); muted = false; dirty = true; }
      if (n == Nav::SELECT) { playing = !playing; if (lounge) castv2::castLoungeCmd(se, playing ? "play" : "pause"); dirty = true; }
      if (n == Nav::RIGHT) { if (lounge) castv2::castLoungeCmd(se, "next"); }
      if (n == Nav::LEFT)  { if (lounge) castv2::castLoungeCmd(se, "previous"); }
      delay(8);
    }
  }

  // ===== DIAL / Chromecast action sub-menu =====
  void actDial(Display& d, CastTarget& t) {
    ensureDefaultVideos();
    bool cc = (t.kind == CAST_CHROMECAST);
    for (;;) {
      std::vector<String> acts;
      if (cc) { acts.push_back("Cast v2 YouTube (SD)"); acts.push_back("Remote (sound/play)"); }
      acts.push_back("DIAL YouTube (SD)");
      acts.push_back("DIAL videoId (input)");
      acts.push_back("App by name (Netflix...)");
      acts.push_back("Stop YouTube");
      acts.push_back("Back");
      int a = castSelect(d, (String(cc ? "Chromecast " : "DIAL ") + t.ip.toString()).c_str(), acts);
      if (a < 0) return;
      String act = acts[a];
      if (act == "Back") return;
      int code = 0;
      if (act == "Cast v2 YouTube (SD)") { ccPlay(d, t); continue; }
      if (act == "Remote (sound/play)") { ccRemote(d, t); continue; }
      if (act == "DIAL YouTube (SD)") {
        std::vector<std::pair<String, String>> vids; loadVideos(vids);
        if (vids.empty()) { status(d, "No video", "Edit /evil/casting/casting_videos.txt", color::Red); delay(1500); continue; }
        std::vector<String> names; for (auto& v : vids) names.push_back(v.first);
        int vi = castSelect(d, "Video to cast (DIAL)", names);
        if (vi < 0) continue;
        code = dialLaunch(t, "YouTube", "v=" + vids[vi].second);
      } else if (act == "DIAL videoId (input)") { String v = promptInput(d, "YouTube videoId >"); code = dialLaunch(t, "YouTube", "v=" + v); }
      else if (act == "App by name (Netflix...)") { String app = promptInput(d, "App name (ex Netflix) >"); code = dialLaunch(t, app, ""); }
      else if (act == "Stop YouTube") { code = dialStop(t, "YouTube"); }
      Serial.printf("[CAST] push %s -> HTTP %d\n", t.ip.toString().c_str(), code);  // echo serie (pilotage agent)
      status(d, code > 0 && code < 400 ? "OK" : "Fail/limit", ("HTTP " + String(code)).c_str(), code > 0 && code < 400 ? color::Green : color::Red);
      delay(1100);
    }
  }

  // ===== main flow (V1 castingMenu) =====
  void run(Display& d) {
    status(d, "Connecting WiFi...", nullptr, color::Cyan);
    uint32_t t0 = millis(); while (WiFi.status() != WL_CONNECTED && millis() - t0 < 12000) delay(100);
    if (WiFi.status() != WL_CONNECTED) {
      status(d, "WiFi not connected.", "Set wifi_ssid first.", color::Red);
      Input* in = board().input; uint32_t te = millis();         // V1: poll up to 2500ms, breakable by ` or ENTER
      while (millis() - te < 2500) { in->update(); Nav n = in->next(); if (n == Nav::BACK || n == Nav::SELECT) break; delay(10); }
      return;
    }

    std::vector<CastTarget> targets;
    for (;;) {
      status(d, "Scanning cast...", "SSDP + mDNS (`=stop)", color::Cyan);
      targets.clear();
      discoverSSDP(targets, 2500);
      status(d, "Scanning Chromecast...", "mDNS googlecast", color::Cyan);
      discoverMDNS(targets, 2500);

      if (targets.empty()) {
        std::vector<String> none = { "Rescan", "Back" };
        int a = castSelect(d, "No target found", none, "ENT=ok");
        if (a == 0) continue;
        return;
      }

      std::vector<String> rows;
      for (size_t i = 0; i < targets.size(); i++) {
        auto& t = targets[i];
        const char* k = t.kind == CAST_ROKU ? "[Roku]" : t.kind == CAST_CHROMECAST ? "[Cast]" : "[DIAL]";
        rows.push_back(String(k) + " " + t.name);
        Serial.printf("[CAST] %u %s %s %s\n", (unsigned)i, k, t.name.c_str(), t.ip.toString().c_str());  // echo serie (pilotage agent)
      }
      rows.push_back("** Rescan **");
      int sel = castSelect(d, "Cast targets", rows, "ENT=select  `=quit");
      if (sel < 0) return;
      if (sel == (int)rows.size() - 1) continue;  // rescan

      CastTarget& t = targets[sel];
      if (t.kind == CAST_ROKU) actRoku(d, t);
      else                     actDial(d, t);  // DIAL + Chromecast
    }
  }
};

}  // namespace evil
