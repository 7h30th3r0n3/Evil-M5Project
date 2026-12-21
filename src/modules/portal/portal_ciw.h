#pragma once
// ===================================================================================
// CIW Zeroclick captive-portal route cluster - faithful V1->V2 port.
//
// Mirrors the 7 V1 web handlers (EvilCardputer-v-1-5-9.ino ~40747-40949):
//   /ciw                 GET   handleCiwDashboard   - themed Zeroclick dashboard
//   /api/ciw/payloads    GET   handleCiwPayloads    - payload table (optional ?cat=)
//   /api/ciw/deploy      POST  handleCiwDeploy      - start broadcast with a filter
//   /api/ciw/stop        POST  handleCiwStop        - stop broadcast
//   /api/ciw/status      GET   handleCiwStatus      - live broadcast status JSON
//   /api/ciw/devices     GET   handleCiwDevicesApi  - connected-station list JSON
//   /api/ciw/alerts      GET   handleCiwAlertsApi   - crash-alert list JSON
//
// V1 was a global background broadcaster that these handlers drove directly. V2 drives
// the broadcast from CiwZeroclickModule, so:
//   - /payloads, /status, /devices, /alerts read the always-available static state in
//     namespace evil::ciw (kPayloads[]/kCatNames[]/s_devs/s_alerts/s_curIdx/...) and emit
//     the SAME JSON/HTML shapes as V1.
//   - /deploy stages the web-chosen category bitmask (+ optional rotation) into
//     ciw::s_webCats / s_webRotationMs, raises ciw::s_webLaunch, and asks the Kernel to
//     run "CIW Zeroclick". The module's enter() honors s_webLaunch and starts the
//     broadcast immediately, skipping the on-device menu - same net effect as V1 deploy.
//   - /stop raises ciw::s_webStop; the module's loop() returns Tick::DONE on it, which
//     triggers the module exit() -> stopBroadcast() teardown.
//
// Included by captive_portal.h AFTER g_srv / wrapAdminPage / storage() / kernelRequestModule
// already exist, inside namespace evil::portal_run_detail. registerCiwRoutes() is called
// from registerExtraRoutes().
#include <Arduino.h>
#include <WebServer.h>
#include "../wifi/ciw.h"           // namespace evil::ciw + CiwZeroclickModule ("CIW Zeroclick")

namespace evil {
namespace portal_run_detail {

// ---- JSON string escaping (verbatim V1 behavior) ---------------------------------
// V1 /status escapes \  "  \n  \r ; /devices and /alerts escape only \  and  " .
inline String ciwJsonEscape(const String& in, bool full) {
  String s = in;
  s.replace("\\", "\\\\");
  s.replace("\"", "\\\"");
  if (full) { s.replace("\n", "\\n"); s.replace("\r", "\\r"); }
  return s;
}

// ---- category name -> enum index (V1 ciwCatFromStr, over V2 kCatNames) -----------
inline uint8_t ciwCatFromStr(const char* s) {
  for (uint8_t i = 0; i < ciw::CAT_COUNT; i++)
    if (strcmp(s, ciw::kCatNames[i]) == 0) return i;
  return 0xFF;
}

// ---- /ciw (GET) : themed Zeroclick dashboard -------------------------------------
// V1 served this page verbatim via send_P from PROGMEM; reproduced byte-for-byte.
inline void handleCiwDashboard() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;

  static const char CIW_HTML[] PROGMEM = R"HTML(<!doctype html><html lang=en>
<meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>CIW Zeroclick</title>
<style>
:root{--bg:#0b1020;--card:rgba(255,255,255,.08);--txt:#e9eefc;--mut:#8892a6;--acc:#4c7dff;--grn:#22c55e;--red:#ef4444;--r:12px}
*{box-sizing:border-box;margin:0}body{background:var(--bg);color:var(--txt);font-family:system-ui;padding:16px;max-width:700px;margin:auto}
h1{font-size:20px;margin-bottom:16px}
.card{background:var(--card);border-radius:var(--r);padding:14px;margin-bottom:12px}
.card h2{font-size:15px;margin-bottom:8px;color:var(--acc)}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px}
button{background:var(--acc);color:#fff;border:none;padding:8px 16px;border-radius:8px;cursor:pointer;font-size:13px}
button:hover{opacity:.85}button.stop{background:var(--red)}
.cats{display:flex;flex-wrap:wrap;gap:6px}
.cat{background:rgba(255,255,255,.06);padding:4px 10px;border-radius:6px;font-size:12px;cursor:pointer;border:1px solid rgba(255,255,255,.1)}
.cat.on{border-color:var(--acc);background:rgba(76,125,255,.2)}
.status{font-size:13px;color:var(--mut);line-height:1.6}
.status .live{color:var(--grn);font-weight:700}
.status .off{color:var(--red)}
.alert-item{background:rgba(239,68,68,.1);border-left:3px solid var(--red);padding:8px;margin:4px 0;border-radius:0 8px 8px 0;font-size:12px}
.dev-item{background:rgba(76,125,255,.1);padding:6px 8px;margin:3px 0;border-radius:6px;font-size:12px}
a.back{color:var(--acc);text-decoration:none;font-size:13px}
</style>
<body>
<a class=back href=/evil-menu>&larr; Admin</a>
<h1>CIW Zeroclick Dashboard</h1>
<div class=card><h2>Categories</h2><div class=cats id=cats></div></div>
<div class=card><h2>Control</h2><div class=row>
<button onclick=deploy() id=startBtn>Start Broadcast</button>
<button class=stop onclick=stop()>Stop</button></div>
<div class=status id=status>Loading...</div></div>
<div class=card><h2>Devices</h2><div id=devices></div></div>
<div class=card><h2>Alerts</h2><div id=alerts></div></div>
<script>
const cats=["wifi_cmd","wifi_overflow","wifi_fmt","wifi_probe","wifi_esc","wifi_serial","wifi_enc","wifi_chain","wifi_heap","wifi_xss","wifi_path","wifi_crlf","wifi_jndi","wifi_nosql"];
let sel=new Set(cats);
const ce=document.getElementById("cats");
cats.forEach(c=>{const d=document.createElement("div");d.className="cat on";d.textContent=c.replace("wifi_","");d.onclick=()=>{sel.has(c)?sel.delete(c):sel.add(c);d.className="cat"+(sel.has(c)?" on":"")};ce.appendChild(d)});
function deploy(){fetch("/api/ciw/deploy",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"cats="+[...sel].join(",")}).then(r=>r.json()).then(d=>{if(d.ok)poll();else alert(d.error||"Failed")})}
function stop(){fetch("/api/ciw/stop",{method:"POST"}).then(r=>r.json())}
function poll(){
fetch("/api/ciw/status").then(r=>r.json()).then(d=>{
const s=document.getElementById("status");
if(d.broadcasting){s.innerHTML='<span class=live>BROADCASTING</span> | SSID: '+esc(d.ssid)+' | '+d.index+'/'+d.total+' | Devices: '+d.devices+' | Alerts: '+d.alerts;document.getElementById("startBtn").textContent="Broadcasting..."}
else{s.innerHTML='<span class=off>STOPPED</span> | Devices: '+d.devices+' | Alerts: '+d.alerts;document.getElementById("startBtn").textContent="Start Broadcast"}
});
fetch("/api/ciw/devices").then(r=>r.json()).then(d=>{const el=document.getElementById("devices");el.innerHTML=d.length?d.map(x=>'<div class=dev-item>'+esc(x.mac)+' | '+esc(x.ssid)+'</div>').join(""):"<div style='color:var(--mut);font-size:13px'>No devices</div>"});
fetch("/api/ciw/alerts").then(r=>r.json()).then(d=>{const el=document.getElementById("alerts");el.innerHTML=d.length?d.map(x=>'<div class=alert-item>'+esc(x.mac)+' | '+esc(x.ssid)+' | '+x.duration+'ms</div>').join(""):"<div style='color:var(--mut);font-size:13px'>No alerts</div>"});
}
function esc(s){const d=document.createElement("div");d.textContent=s;return d.innerHTML}
poll();setInterval(poll,2000);
</script></body></html>)HTML";

  g_srv->send_P(200, "text/html", CIW_HTML);
}

// ---- /api/ciw/payloads (GET) : the payload table ---------------------------------
// V1 streamed /evil/ciw/payloads.json ({"t","c","d"} objects), filtering by ?cat= when
// present. V2 has no SD JSON file (the module header documents dropping it); the same
// payloads live in ciw::kPayloads[], so they are emitted from the static table. The "d"
// description field is not reproduced - the V2 PayloadDef table carries only {t,cat}.
inline void handleCiwPayloads() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;

  String catFilter = g_srv->hasArg("cat") ? g_srv->arg("cat") : "";
  bool   filtered  = catFilter.length() > 0;

  String json = "[";
  bool first = true;
  for (int i = 0; i < ciw::kPayloadCount; i++) {
    const char* cat = ciw::kCatNames[ciw::kPayloads[i].cat];
    if (filtered && catFilter != cat) continue;
    if (!first) json += ",";
    first = false;
    json += "{\"t\":\"" + ciwJsonEscape(String(ciw::kPayloads[i].t), true) +
            "\",\"c\":\"" + String(cat) + "\"}";
  }
  json += "]";
  g_srv->send(200, "application/json", json);
}

// ---- /api/ciw/deploy (POST) : start broadcasting a category filter ---------------
// V1: parse the "cats" CSV into a bitmask (empty -> 0xFFFF = all), load the matching
// payloads, 400 if none, else start the global broadcast and reply {ok,count}. V2: the
// broadcast lives in CiwZeroclickModule, so stage the bitmask (+ optional rotation) and
// ask the Kernel to launch it; the empty-filter check runs here against kPayloads[] so
// the same 400 is returned before launching. Reply JSON matches V1 exactly.
inline void handleCiwDeploy() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;

  String catsArg = g_srv->hasArg("cats") ? g_srv->arg("cats") : "";

  uint16_t mask = 0;
  if (catsArg.length() > 0) {
    int start = 0;
    while (start < (int)catsArg.length()) {
      int comma = catsArg.indexOf(',', start);
      if (comma < 0) comma = catsArg.length();
      String cat = catsArg.substring(start, comma);
      cat.trim();
      uint8_t idx = ciwCatFromStr(cat.c_str());
      if (idx < ciw::CAT_COUNT) mask |= (1 << idx);
      start = comma + 1;
    }
  } else {
    mask = 0xFFFF;
  }

  // Count the payloads that pass the filter (V1 ciwLoadPayloads + empty check).
  int count = 0;
  for (int i = 0; i < ciw::kPayloadCount; i++)
    if (mask & (1 << ciw::kPayloads[i].cat)) count++;

  if (count == 0) {
    g_srv->send(400, "application/json",
                "{\"ok\":false,\"error\":\"No payloads for selected categories\"}");
    return;
  }

  // Stage the web-chosen filter for CiwZeroclickModule::enter() and launch it. The
  // dashboard does not send a rotation; honor one only if a client supplies it.
  ciw::s_webCats = mask;
  if (g_srv->hasArg("rotation")) {
    long r = g_srv->arg("rotation").toInt();
    if (r >= 1 && r <= 3600) ciw::s_webRotationMs = (unsigned long)r * 1000UL;
  }
  ciw::s_webStop   = false;
  ciw::s_webLaunch = true;
  kernelRequestModule("CIW Zeroclick");

  g_srv->send(200, "application/json", "{\"ok\":true,\"count\":" + String(count) + "}");
}

// ---- /api/ciw/stop (POST) : stop broadcasting ------------------------------------
// V1 called ciwStopBroadcast() directly; V2 raises the stop flag the running module's
// loop() consumes (returns Tick::DONE -> exit() -> stopBroadcast()). Same reply.
inline void handleCiwStop() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;
  ciw::s_webStop = true;
  g_srv->send(200, "application/json", "{\"ok\":true}");
}

// ---- /api/ciw/status (GET) : live broadcast status -------------------------------
// Mirrors V1 field-for-field: broadcasting, (ssid,index,total only while broadcasting),
// devices, alerts. ssid comes from ciw::s_curSsid (the current payload literal).
inline void handleCiwStatus() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;

  String json = "{\"broadcasting\":" + String(ciw::s_broadcasting ? "true" : "false");
  if (ciw::s_broadcasting && ciw::s_activeCount > 0) {
    String ssid = ciwJsonEscape(String(ciw::s_curSsid ? ciw::s_curSsid : ""), true);
    json += ",\"ssid\":\"" + ssid + "\"";
    json += ",\"index\":" + String(ciw::s_curIdx + 1);
    json += ",\"total\":" + String(ciw::s_activeCount);
  }
  json += ",\"devices\":" + String(ciw::s_devCount);
  json += ",\"alerts\":" + String(ciw::s_alertCount);
  json += "}";

  g_srv->send(200, "application/json", json);
}

// ---- /api/ciw/devices (GET) : connected-station list -----------------------------
// V1 emitted [{"mac","ssid"}] over ciwDeviceCount. V2 reads ciw::s_devs/s_devCount; the
// SSID a station connected under is captured in Dev::ssid (a kPayloads literal pointer).
inline void handleCiwDevicesApi() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;

  String json = "[";
  for (int i = 0; i < ciw::s_devCount; i++) {
    if (i > 0) json += ",";
    const uint8_t* m = ciw::s_devs[i].mac;
    char mac[18];
    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    String ssid = ciwJsonEscape(String(ciw::s_devs[i].ssid ? ciw::s_devs[i].ssid : ""), false);
    json += "{\"mac\":\"" + String(mac) + "\",\"ssid\":\"" + ssid + "\"}";
  }
  json += "]";
  g_srv->send(200, "application/json", json);
}

// ---- /api/ciw/alerts (GET) : crash-alert list ------------------------------------
// V1 emitted [{"mac","ssid","duration"}] over the 10-slot ring. V2 reads the identical
// ciw::s_alerts ring (s_alertHead/s_alertCount, ssid[33], durationMs).
inline void handleCiwAlertsApi() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (!g_srv) return;

  String json = "[";
  for (int i = 0; i < ciw::s_alertCount; i++) {
    if (i > 0) json += ",";
    int idx = (ciw::s_alertHead - ciw::s_alertCount + i + 10) % 10;
    const uint8_t* m = ciw::s_alerts[idx].mac;
    char mac[18];
    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    String ssid = ciwJsonEscape(String(ciw::s_alerts[idx].ssid), false);
    json += "{\"mac\":\"" + String(mac) + "\",\"ssid\":\"" + ssid +
            "\",\"duration\":" + String(ciw::s_alerts[idx].durationMs) + "}";
  }
  json += "]";
  g_srv->send(200, "application/json", json);
}

// ---- route table (EXACT V1 methods) ----------------------------------------------
inline void registerCiwRoutes(WebServer& s) {
  s.on("/ciw",              HTTP_GET,  handleCiwDashboard);
  s.on("/api/ciw/payloads", HTTP_GET,  handleCiwPayloads);
  s.on("/api/ciw/deploy",   HTTP_POST, handleCiwDeploy);
  s.on("/api/ciw/stop",     HTTP_POST, handleCiwStop);
  s.on("/api/ciw/status",   HTTP_GET,  handleCiwStatus);
  s.on("/api/ciw/devices",  HTTP_GET,  handleCiwDevicesApi);
  s.on("/api/ciw/alerts",   HTTP_GET,  handleCiwAlertsApi);
}

}  // namespace portal_run_detail
}  // namespace evil
