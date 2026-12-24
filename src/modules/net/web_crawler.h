#pragma once
// Web Crawler - faithful port of V1 webCrawling() + the UrlPartsCrawl/parseUrl/
// buildUrl/httpGetWithRedirects helpers (ino 15309-15660). Enter an IP/domain,
// probe every path in /evil/crawler_wordlist.txt over HTTP(S) (redirects
// followed), collect the 200-OK paths into a scrollable, deduped list. Needs a
// live STA connection (the Connect module / stored wifi_ssid+wifi_pass).
// Device-agnostic: Display/Nav/key/Storage/radio only.
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // board().input: text mode so a URL can contain '.' '/'
#include "../../core/kernel.h"  // kernelLaunchArg(): V1 webCrawling(ip) pre-filled launch
#include "../../core/theme.h"   // confirmPopup colors (V1 menuTextUnFocused / green / red)
#include "../../core/layout.h"  // responsive helpers (lay::px / lay::body / lay::title)

namespace evil {
namespace crawl {

static const uint16_t HTTP_TIMEOUT_MS = 1200;
static const uint8_t  MAX_REDIRECTS   = 5;

struct Url { String scheme; String host; uint16_t port; String path; };

inline bool isDigitC(char c) { return c >= '0' && c <= '9'; }

inline bool parseUrl(const String& raw, Url& out) {
  String s = raw; s.trim();
  int sp = s.indexOf("://");
  if (sp >= 0) { out.scheme = s.substring(0, sp); s = s.substring(sp + 3); }
  else out.scheme = "http";
  out.scheme.toLowerCase();
  String hostPort, path; int sl = s.indexOf('/');
  if (sl >= 0) { hostPort = s.substring(0, sl); path = s.substring(sl); }
  else { hostPort = s; path = "/"; }
  int cp = hostPort.indexOf(':');
  if (cp >= 0) { out.host = hostPort.substring(0, cp);
    String ps = hostPort.substring(cp + 1); int i = 0;
    while (i < (int)ps.length() && isDigitC(ps[i])) i++;
    out.port = (uint16_t)ps.substring(0, i).toInt();
  } else { out.host = hostPort; out.port = 0; }
  if (out.host.length() == 0) return false;
  out.path = path.length() ? path : "/";
  if (!out.path.startsWith("/")) out.path = "/" + out.path;
  if (out.port == 0) out.port = (out.scheme == "https") ? 443 : 80;
  return true;
}

inline String buildUrl(const Url& u) {
  bool nd = (u.scheme == "http" && u.port != 80) || (u.scheme == "https" && u.port != 443);
  String url = u.scheme + "://" + u.host;
  if (nd) { url += ":"; url += String(u.port); }
  url += u.path; return url;
}

inline String resolveRedirect(const Url& base, const String& locRaw) {
  String loc = locRaw; loc.trim();
  if (loc.length() == 0) return buildUrl(base);
  if (loc.startsWith("http://") || loc.startsWith("https://")) return loc;
  if (loc.startsWith("//")) return base.scheme + ":" + loc;
  if (loc.startsWith("/")) { Url u = base; u.path = loc; return buildUrl(u); }
  String dir = base.path; int ls = dir.lastIndexOf('/');
  dir = (ls >= 0) ? dir.substring(0, ls + 1) : "/";
  String c = dir + loc;
  while (c.indexOf("/./") >= 0) c.replace("/./", "/");
  int idx;
  while ((idx = c.indexOf("/../")) > 0) {
    int prev = c.lastIndexOf('/', idx - 1);
    if (prev >= 0) c.remove(prev, idx - prev + 3); else break;
  }
  Url u = base; u.path = c.startsWith("/") ? c : ("/" + c); return buildUrl(u);
}

// FAITHFUL V1 confirmPopup() (ino 7338): clear to menuBg, centered size-1.5
// message (width = len*9), green "Y" @ (60,110) / red "N" @ (w-60,110), then a
// blocking poll. V1 accepts only 'y'/'n'; keyboard-less boards use LEFT=Yes /
// RIGHT=No (the established V2 confirmPopup convention).
inline bool confirmPopupCrawl(Context& ctx, const String& message) {
  Display& d = ctx.display;
  d.clear(theme().menuBg);
  d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
  int w = (int)message.length() * lay::px(d, 9);  // V1: messageWidth = len * 9 (9 = size-1.5 char width)
  int sx = (d.width() - w) / 2; if (sx < 0) sx = 0;
  d.text(sx, d.height() / 2, message.c_str());    // print() renders the '\n's
  d.setText(color::Green, theme().menuBg, lay::title(d)); d.text(lay::px(d, 60), d.height() - lay::px(d, 25), "Y");
  d.setText(color::Red, theme().menuBg, lay::title(d));   d.text(d.width() - lay::px(d, 60), d.height() - lay::px(d, 25), "N");
  d.flush();
  Input* in = board().input;
  in->setConfirmMode(true);   // touch: tap the "Y" (left) / "N" (right) half to answer
  for (;;) {
    in->update();
    Nav n = in->next();
    char k = in->nextChar();
    if (k == 'y' || n == Nav::LEFT  || n == Nav::SELECT) { in->setConfirmMode(false); return true; }   // V1 kp('y')
    if (k == 'n' || n == Nav::RIGHT || n == Nav::BACK)   { in->setConfirmMode(false); return false; }  // V1 kp('n')
    delay(10);
  }
}

// Returns true on a final 200. On every redirect hop (301/302/303/307/308) it
// asks confirmPopupCrawl("Redirection detected.\nFollow?\n"+loc) and aborts the
// probe if the user declines - FAITHFUL to V1 httpGetWithRedirectsCrawl (15476).
inline bool httpGet(Url& url, int& lastCode, Context& ctx) {
  WiFiClient client; WiFiClientSecure sclient; Url cur = url;
  for (uint8_t hop = 0; hop <= MAX_REDIRECTS; ++hop) {
    HTTPClient http;
    if (cur.scheme == "https") { sclient.setInsecure(); http.begin(sclient, cur.host, cur.port, cur.path, true); }
    else http.begin(client, cur.host, cur.port, cur.path);
    http.setTimeout(HTTP_TIMEOUT_MS);
    http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
    lastCode = http.GET();
    Serial.printf("[HTTP] GET %s -> %d\n", buildUrl(cur).c_str(), lastCode);  // V1 ino 15485
    if (lastCode == 200) { http.end(); url = cur; return true; }
    if (lastCode == 301 || lastCode == 302 || lastCode == 303 || lastCode == 307 || lastCode == 308) {
      String loc = http.getLocation(); http.end();
      if (!confirmPopupCrawl(ctx, "Redirection detected.\nFollow?\n" + loc)) return false;
      Url next; if (!parseUrl(resolveRedirect(cur, loc), next)) return false;
      cur = next; continue;
    }
    http.end(); return false;
  }
  return false;
}

}  // namespace crawl

class WebCrawlerModule : public Module {
 public:
  const char* name() const override { return "Web Crawler"; }
  bool        needsNetHeap() const override { return true; }   // blocking HTTPS: free heap for the TLS handshake
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    found_.clear(); top_ = 0; input_ = ""; code_ = 0; base_url_ = ""; autoExit_ = false;
    if (WiFi.localIP().toString() == "0.0.0.0") { st_ = NOCONN; draw(ctx); return true; }
    // V1 webCrawling(const String&) overload (ino 15521): when launched pre-filled
    // on a host (inputBase != ""), it skips the getUserInput() prompt and crawls
    // that target straight away. V2: a sibling module can request us via
    // kernelRequestModule("Web Crawler", host) and we read it here.
    const char* arg = kernelLaunchArg();
    if (arg && arg[0]) {
      input_ = arg;
      // startCrawl() mirrors V1's test-base path including its blocking error
      // screens + delays; on failure V1 does waitAndReturnToMenu(). We must not
      // return false from enter() (the Kernel skips exit(), leaking the radio),
      // so flag a clean loop-exit instead so exit() releases it.
      if (!startCrawl(ctx)) autoExit_ = true;
      return true;
    }
    st_ = ST_INPUT; draw(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    if (autoExit_) return Tick::DONE;   // pre-filled launch whose base test failed
    // Text mode only while typing the URL; the result LIST uses UP/DOWN nav.
    board().input->setTextMode(st_ == ST_INPUT);
    switch (st_) {
      case NOCONN: if (ctx.nav != Nav::NONE) return Tick::DONE; break;
      case ST_INPUT:
        if (ctx.nav == Nav::BACK) return Tick::DONE;   // V2 affordance: leave the module
        if (ctx.nav == Nav::SELECT) { if (input_.length() && !startCrawl(ctx)) return Tick::DONE; }
        else if (ctx.key == '\b') { if (input_.length()) { input_.remove(input_.length() - 1); draw(ctx); } }
        else if (ctx.key >= ' ' && ctx.key < 127) { input_ += ctx.key; draw(ctx); }
        break;
      case CRAWLING:
        crawlStep(ctx);
        // V1 stops the crawl only on KEY_ENTER, flashing "Crawling Stopped!".
        if (st_ == CRAWLING && ctx.nav == Nav::SELECT) {
          bottomLine(ctx, "Crawling Stopped!"); delay(500); finishCrawl(ctx);
        }
        break;
      case LIST:
        // V1 finished loop: ENTER or BACKSPACE both exit; ';'=up / '.'=down scroll.
        if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE;
        if (ctx.nav == Nav::UP && top_ > 0) { top_--; draw(ctx); }
        if (ctx.nav == Nav::DOWN) {
          if (top_ + kLines < (int)found_.size()) { top_++; draw(ctx); }
          else { top_ = 0; draw(ctx); }   // StickS3 (no UP): DOWN past the bottom wraps to top
        }
        break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; board().input->setTextMode(false); if (wl_) { wl_.close(); } base_url_ = ""; radio().release(); }

 private:
  enum St { NOCONN, ST_INPUT, CRAWLING, LIST };
  static constexpr int kLines = 11;  // V1 maxDisplayLines (size-1 result rows)

  // Returns false when the module should exit to the menu (V1 waitAndReturnToMenu
  // paths). Returns true once the crawl is running.
  bool startCrawl(Context& ctx) {
    String base = input_;
    IPAddress ip;
    if (ip.fromString(base)) base = "http://" + base;
    else if (!base.startsWith("http://") && !base.startsWith("https://")) base = "http://" + base;
    if (!crawl::parseUrl(base, base_)) { msg(ctx, "Invalid URL/IP"); delay(1500); return false; }  // V1: waitAndReturnToMenu
    base_url_ = crawl::buildUrl(base_);
    // test base
    msg(ctx, "Testing base...");
    int c = 0; bool ok = crawl::httpGet(base_, c, ctx);
    if (!ok && base_.scheme == "http" && crawl::confirmPopupCrawl(ctx, "HTTP failed. Try HTTPS?")) {
      base_.scheme = "https"; base_.port = 443; base_.path = "/";
      msg(ctx, "Testing HTTPS...");                      // V1 shows this before the retry
      ok = crawl::httpGet(base_, c, ctx);
    }
    if (!ok) { msg(ctx, "URL not accessible."); delay(2000); return false; }  // V1: delay 2000 then menu
    base_url_ = crawl::buildUrl(base_);
    wl_ = storage().open("/evil/crawler_wordlist.txt", "r", false);
    if (!wl_) { msg(ctx, "Failed open wordlist"); delay(1200); return false; }  // V1: waitAndReturnToMenu
    Serial.println("-------- Starting crawling on: " + base_url_);  // V1 ino 15595
    st_ = CRAWLING; draw(ctx);
    return true;
  }

  void crawlStep(Context& ctx) {
    if (!wl_ || !wl_.available()) { finishCrawl(ctx); return; }
    String path = wl_.readStringUntil('\n'); path.trim();
    if (path.length() == 0) return;
    if (!path.startsWith("/")) path = "/" + path;
    cur_ = path;
    crawl::Url probe = base_; probe.path = path;
    int c = 0;
    if (crawl::httpGet(probe, c, ctx)) {
      addUrl(probe.path);
      Serial.println("------------------------------------ 200 : " + crawl::buildUrl(probe));  // V1 ino 15617
    }
    draw(ctx);
  }

  void finishCrawl(Context& ctx) {
    if (wl_) wl_.close();
    st_ = LIST; cur_ = ""; draw(ctx);
  }

  void addUrl(const String& u) {
    for (auto& x : found_) if (x == u) return;
    found_.push_back(u);
    if ((int)found_.size() > kLines) top_ = found_.size() - kLines;
  }

  // V1 transient screens ("Testing base...", "URL not accessible.", ...) are
  // size-1 white text at cursor(5,10).
  void msg(Context& ctx, const char* m) {
    Display& d = ctx.display;
    d.clear(color::Black); d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 5), lay::px(d, 10), m); d.flush();
  }

  // V1 displayUrls(): size-1 list, maxDisplayLines(=11) rows at y=10+i*10 with
  // modulo-wrap indexing, plus the counter header at (5,5) " a-b of N on base".
  // Finishes with a bottom status line (On:/Finished/Stopped) at height-10.
  void drawList(Context& ctx, const char* bottom) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::body(d));
    const int rowH = d.fontHeight() + lay::px(d, 2);    // V1 10px pitch at size 1 (fontHeight 8 + 2)
    const int rowY0 = lay::px(d, 10);
    int total = (int)found_.size();
    int displayCount = total < kLines ? total : kLines;
    for (int i = 0; i < displayCount; ++i) {
      int di = (top_ + i) % (total == 0 ? 1 : total);   // V1 circular wrap
      if (total > 0) d.text(lay::px(d, 5), rowY0 + i * rowH, found_[di].c_str());
    }
    char hdr[96];
    snprintf(hdr, sizeof(hdr), " %d-%d of %d on %s",
             total == 0 ? 0 : top_ + 1,
             total == 0 ? 0 : top_ + displayCount,
             total, base_url_.c_str());
    d.text(lay::px(d, 5), lay::px(d, 5), hdr);           // V1 counter header
    d.text(lay::px(d, 5), d.height() - lay::px(d, 10), bottom);  // V1 status line (white, size 1)
    d.flush();
  }

  void bottomLine(Context& ctx, const char* b) { drawList(ctx, b); }

  void draw(Context& ctx) {
    Display& d = ctx.display;
    if (st_ == NOCONN) { d.clear(color::Black); d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); d.text(lay::px(d, 5), d.height()/2, "Not connected..."); d.flush(); return; }  // V1 waitAndReturnToMenu color = menuTextUnFocusedColor
    if (st_ == ST_INPUT) {
      d.clear(color::Black);
      d.setText(color::White, color::Black, lay::body(d));  // V1 label: setTextSize(1)
      d.text(lay::px(d, 5), lay::px(d, 10), "Enter IP/Domain[:port]:");
      d.setText(color::White, color::Black, lay::title(d)); // V1 getUserInput echo: size 1.5 white
      d.text(lay::px(d, 5), lay::px(d, 30), input_.c_str());
      d.flush(); return;
    }
    if (st_ == CRAWLING) drawList(ctx, (String("On: ") + cur_).c_str());  // V1 "On: %s"
    else                 drawList(ctx, "Finished Crawling!");             // V1 finished footer
  }

  St   st_ = ST_INPUT;
  crawl::Url base_;
  String input_, cur_, base_url_;   // base_url_ = V1 urlBase, shown in list header
  int code_ = 0, top_ = 0;
  bool autoExit_ = false;   // pre-filled launch failed the base test -> exit cleanly
  std::vector<String> found_;
  fs::File wl_;
};

}  // namespace evil
