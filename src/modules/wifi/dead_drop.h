#pragma once
// WiFi Dead Drop - faithful port of V1 WifiDeadDrop(): raises an open softAP
// (clone SSID), captive DNS + OS-probe responders, and a WebServer that lets
// connected clients upload/download files and leave notes kept on the SD under
// /evil/deaddrop. Filenames are sanitized (ddSafeName, path-traversal fix).
// Live dashboard: tiles (Clients/Uploads/Downloads/Files/IO) + sparklines
// (clients history, throughput up/down). /dd-status serves stats as JSON.
// BACK tears everything down. Device-agnostic.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive layout helpers (lay::)
#include "../../core/board.h"   // board().input: poll BACK to abort a transfer mid-stream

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

namespace deaddrop {
inline const char* BASE = "/evil/deaddrop";
inline const char* NOTES = "/evil/deaddrop/notes.txt";
constexpr Color DarkCyan = 0x03EF;  // TFT_DARKCYAN

// V1 ddSafeName: strip path-traversal and shell-ish chars from a client filename.
inline String safeName(const String& in) {
  String s = in;
  s.replace("\\", "_"); s.replace("/", "_"); s.replace("..", "_");
  s.replace("%", "_"); s.replace(":", "_");
  s.replace("\"", "_"); s.replace("'", "_");
  s.trim();
  if (s.length() == 0) s = "drop.bin";
  return s;
}
inline String htmlEscape(const String& in) {
  String o; o.reserve(in.length() + 8);
  for (size_t i = 0; i < in.length(); i++) {
    char c = in[i];
    if (c == '&') o += "&amp;"; else if (c == '<') o += "&lt;";
    else if (c == '>') o += "&gt;"; else if (c == '"') o += "&quot;";
    else o += c;
  }
  return o;
}
// V1 ddUrlEncode: percent-encode an unsafe query/filename value.
inline String urlEncode(const String& in) {
  String o; o.reserve(in.length() * 3);
  for (size_t i = 0; i < in.length(); i++) {
    char c = in[i];
    bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
    if (safe) o += c;
    else { char buf[4]; snprintf(buf, sizeof(buf), "%%%02X", (unsigned char)c); o += buf; }
  }
  return o;
}
// V1 ddMimeFromExt: map a file extension to its content type.
inline String mimeFromExt(const String& name) {
  int dot = name.lastIndexOf('.');
  String ext = (dot >= 0) ? name.substring(dot + 1) : "";
  ext.toLowerCase();
  if (ext == "txt") return "text/plain";
  if (ext == "htm" || ext == "html") return "text/html";
  if (ext == "json") return "application/json";
  if (ext == "jpg" || ext == "jpeg") return "image/jpeg";
  if (ext == "png") return "image/png";
  if (ext == "gif") return "image/gif";
  if (ext == "pdf") return "application/pdf";
  if (ext == "csv") return "text/csv";
  if (ext == "mp3") return "audio/mpeg";
  if (ext == "mp4") return "video/mp4";
  if (ext == "zip") return "application/zip";
  return "application/octet-stream";
}
}  // namespace deaddrop

class DeadDropModule : public Module {
 public:
  const char* name() const override { return "WiFi Dead Drop"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    storage().mkdirs(deaddrop::BASE);
    // V1 broadcasts the live clonedSSID (persisted as the cloned/portal AP SSID,
    // default "Evil-Cardputer"). V2's convention for that value is "portal_ssid".
    String ssid = storage().cfgStr("portal_ssid", "Evil-Cardputer");
    if (ssid.length() == 0) ssid = "Evil-Cardputer";
    uploads_ = downloads_ = notes_ = 0; bytesIn_ = bytesOut_ = 0;
    lastBytesIn_ = lastBytesOut_ = 0; histHead_ = 0; lastTick_ = millis();
    inited_ = false; wantExit_ = false; xferDone_ = false; lastXferUi_ = 0;
    uiLastClients_ = uiLastFiles_ = -1;
    uiLastUp_ = uiLastDown_ = (unsigned long)-1;
    memset(clientsHist_, 0, sizeof(clientsHist_));
    memset(inHist_, 0, sizeof(inHist_));
    memset(outHist_, 0, sizeof(outHist_));
    WiFi.mode(WIFI_MODE_AP);
    WiFi.softAP(ssid.c_str(), nullptr, 1, false, 10);
    ip_ = WiFi.softAPIP();
    esp_wifi_set_ps(WIFI_PS_NONE);   // V1: disable WiFi power-save for throughput
    dns_.start(53, "*", ip_);
    self_ = this;
    srv_.on("/", HTTP_GET, [] { self_->handleRoot(); });
    srv_.on("/dd-list", HTTP_GET, [] { self_->handleList(); });
    srv_.on("/dd-upload", HTTP_POST,
            // 200 + meta-refresh works for BOTH clients: the XHR path ignores the
            // body and its onload navigates to /dd-list, while the <noscript>
            // native form renders the body and the refresh sends it to /dd-list.
            [] { self_->srv_.send(200, "text/html",
                 "<!doctype html><meta http-equiv='refresh' content='0;url=/dd-list'>OK"); },
            [] { self_->handleUpload(); });
    srv_.on("/dd-get", HTTP_GET, [] { self_->handleDownload(); });
    srv_.on("/dd-note", HTTP_POST, [] { self_->handleNote(); });
    srv_.on("/dd-status", HTTP_GET, [] { self_->handleStatus(); });
    // Captive OS probes (force the captive-portal UI to pop).
    srv_.on("/generate_204", HTTP_GET, [] { self_->srv_.send(200, "text/plain", "OK"); });
    srv_.on("/gen_204", HTTP_GET, [] { self_->srv_.send(200, "text/plain", "OK"); });
    srv_.on("/hotspot-detect.html", HTTP_GET, [] { self_->srv_.send(200, "text/html", "<html><head><title>Success</title></head><body>Success</body></html>"); });
    srv_.on("/ncsi.txt", HTTP_GET, [] { self_->srv_.send(200, "text/plain", "Microsoft NCSI"); });
    srv_.on("/connecttest.txt", HTTP_GET, [] { self_->srv_.send(200, "text/plain", "Microsoft Connect Test"); });
    srv_.on("/favicon.ico", HTTP_GET, [] { self_->srv_.send(204); });
    srv_.onNotFound([] { self_->srv_.sendHeader("Location", "/"); self_->srv_.send(302); });
    srv_.begin();
    ssid_ = ssid;
    return true;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    d_ = &ctx.display;                 // for the transfer overlay (handlers have no ctx)
    dns_.processNextRequest();
    srv_.handleClient();               // a transfer handler may run here and pump the UI itself
    if (wantExit_) return Tick::DONE;  // BACK pressed during a blocking transfer
    if (xferDone_) { xferDone_ = false; inited_ = false; }  // rebuild dashboard after a transfer
    Display& d = ctx.display;
    if (!inited_) { dashInit(d); inited_ = true; lastTick_ = millis(); }
    uint32_t now = millis();
    if (now - lastTick_ >= 400) {          // V1 ddUiTask 400ms throughput/history tick
      uint32_t tickMs = now - lastTick_; lastTick_ = now;
      int clients = WiFi.softAPgetStationNum();
      int files   = fileCount();
      uint32_t inDelta = bytesIn_ - lastBytesIn_, outDelta = bytesOut_ - lastBytesOut_;
      lastBytesIn_ = bytesIn_; lastBytesOut_ = bytesOut_;
      inKBs_  = (inDelta  * 1000UL) / (tickMs * 1024UL);
      outKBs_ = (outDelta * 1000UL) / (tickMs * 1024UL);
      // V1 incremental partial redraw: only changed tile values + sparklines.
      updateTileClients(d, clients);
      updateTileUploads(d, uploads_);
      updateTileDownloads(d, downloads_);
      updateTileFiles(d, files);
      updateTileIO(d, inKBs_, outKBs_);
      uint8_t cScaled = (clients > 10) ? 100 : (uint8_t)(clients * 10);
      uint32_t ik = inKBs_ > 200 ? 200 : inKBs_, ok = outKBs_ > 200 ? 200 : outKBs_;
      pushHistory(d, cScaled, (uint8_t)((ik * 100UL) / 200UL), (uint8_t)((ok * 100UL) / 200UL));
      d.flush();
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    srv_.stop(); dns_.stop();
    WiFi.softAPdisconnect(true);
    radio().release();
    self_ = nullptr;
  }

 private:
  // ---------------- HTTP ----------------
  void handleRoot() {
    String html;
    html += "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>";
    html += "<title>WiFi Dead Drop</title>";
    html += "<style>";
    html += "body{background:#111;color:#ddd;font-family:Consolas,monospace;text-align:center;margin:0;padding:0;}";
    html += ".container{max-width:500px;margin:40px auto;padding:20px;}";
    html += "h2{color:#0ff;margin-bottom:10px;text-shadow:0 0 6px #0ff;}";
    html += "h3{color:#0ff;margin-top:30px;}";
    html += "p{font-size:14px;line-height:1.5;color:#aaa;}";
    html += ".block{width:100%;margin:8px 0;box-sizing:border-box;}";
    html += "input,textarea,button{width:100%;padding:10px;border:1px solid #0ff;background:#111;color:#0ff;font-family:Consolas,monospace;font-size:14px;display:block;}";
    html += "textarea{resize:vertical;}";
    html += "button{cursor:pointer;transition:all 0.2s;}button:hover{background:#0ff;color:#111;}";
    html += "progress{width:100%;height:14px;margin:8px 0;}";
    html += "#status{font-size:13px;margin-top:6px;color:#aaa;}";
    html += "a{color:#0ff;text-decoration:none;}a:hover{text-decoration:underline;}";
    html += "@media(max-width:600px){.container{max-width:100%;margin:0;padding:15px;}}";
    html += "</style></head><body>";

    html += "<div class='container'>";
    html += "<h2>WiFi Dead Drop</h2>";
    html += "<p>Welcome to the underground dead drop. Share files or leave notes.</p>";

    // Upload section - V1 UX restored (JS XHR + live progress). The device file
    // input + Upload button behave exactly like V1. A <noscript> native multipart
    // form is kept as a fallback so a browser with JS disabled can still deposit.
    // Note: a captive-portal mini-browser (the popup on joining the AP) can refuse
    // to open the OS file picker at all; the hint tells the user to open the page
    // in a real browser (http://<ip>/) where the file button works.
    html += "<h3>Upload a File</h3>";
    // #73: the NATIVE multipart <form> is now the PRIMARY path. A captive-portal mini-browser
    // runs JS but sandboxes XHR/FileReader, so the old JS-only upload silently dropped the
    // picked file ("on selectionne un fichier mais il n'est pas pris en compte"). A real form
    // POST is delivered natively by the webview and always carries the file. The JS block
    // below is a progressive enhancement (live progress bar) that falls back to this native
    // submit on any error.
    html += "<form id='uf' method='post' action='/dd-upload' enctype='multipart/form-data'>";
    html += "<input id='f' name='data' class='block' type='file' onchange='sel()' required>";
    html += "<div id='sel' style='font-size:13px;color:#0ff;margin:4px 0;'></div>";
    html += "<button class='block' type='submit'>Upload</button>";
    html += "</form>";
    html += "<progress id='prog' value='0' max='100' style='display:none;width:100%'></progress>";
    html += "<div id='status'></div>";
    html += "<p style='font-size:12px;color:#666'>Nothing happens on select? Open http://" + ip_.toString() + "/ in a real browser.</p>";

    // Note section
    html += "<h3>Leave a Note</h3>";
    html += "<form method='post' action='/dd-note'>";
    html += "<textarea class='block' name='msg' rows='3' maxlength='1024' placeholder='Drop your message here...'></textarea>";
    html += "<button class='block' type='submit'>Publish</button></form>";

    // Link to deposits
    html += "<p style='margin-top:20px'><a href='/dd-list'>&#128193; View Deposits</a></p>";

    // Footer
    html += "<hr style='border:0;border-top:1px solid #333;margin:20px 0'>";
    html += "<small>Connected to <span style='color:#0ff'>" + ip_.toString() + "</span></small>";

    // V1 upload script: onchange shows the selection, Upload button POSTs via XHR
    // with a live percent/speed progress bar, then jumps to /dd-list.
    html += "<script>";
    html += "function human(x){if(x<1024)return x+' B';if(x<1048576)return(x/1024).toFixed(1)+' KB';if(x<1073741824)return(x/1048576).toFixed(1)+' MB';return(x/1073741824).toFixed(1)+' GB';}";
    html += "function sel(){var i=document.getElementById('f');var f=(i&&i.files)?i.files[0]:null;document.getElementById('sel').textContent=f?('Selected: '+f.name+' ('+human(f.size)+')'):'';}";
    // Progressive enhancement: intercept the native form submit for a live progress bar ONLY
    // when XHR + the File API actually work; on any failure (or in a sandboxed captive webview)
    // fall through / fall back to the native multipart POST so the file is never dropped.
    html += "var uf=document.getElementById('uf');";
    html += "if(uf&&window.FormData&&window.XMLHttpRequest&&document.getElementById('f').files){";
    html += " uf.addEventListener('submit',function(ev){";
    html += "  var f=document.getElementById('f').files[0]; if(!f){return;}";            // no file -> native 'required' handles it
    html += "  ev.preventDefault();";
    html += "  var p=document.getElementById('prog'),s=document.getElementById('status');";
    html += "  p.style.display='block';p.value=0;s.textContent='Starting upload...';";
    html += "  var start=Date.now(),xhr=new XMLHttpRequest();xhr.open('POST','/dd-upload',true);";
    html += "  xhr.upload.onprogress=function(e){if(e.lengthComputable){var pc=Math.floor((e.loaded/e.total)*100),el=(Date.now()-start)/1000,sp=(e.loaded/1024/el).toFixed(1);p.value=pc;s.textContent='Uploading '+pc+'% ('+human(e.loaded)+' / '+human(e.total)+', '+sp+' KB/s)';}};";
    html += "  xhr.onload=function(){s.textContent='Upload complete';window.location='/dd-list';};";
    html += "  xhr.onerror=function(){s.textContent='Falling back to native upload...';uf.submit();};"; // form.submit() does NOT re-fire this listener
    html += "  var fd=new FormData();fd.append('data',f,f.name);xhr.send(fd);";
    html += " });";
    html += "}";
    html += "</script>";

    html += "</div></body></html>";
    srv_.send(200, "text/html", html);
  }

  void handleList() {
    fs::File dir = storage().open(deaddrop::BASE, "r", false);
    if (!dir || !dir.isDirectory()) {        // V1: 500 if the deaddrop dir isn't ready
      if (dir) dir.close();
      srv_.send(500, "text/plain", "SD not ready");
      return;
    }
    String h = "<!doctype html><html><head><meta charset='utf-8'>";
    h += "<meta name='viewport' content='width=device-width,initial-scale=1'>";
    h += "<title>Deposits</title><style>";
    h += "body{background:#0a0a0a;color:#e0e0e0;font-family:monospace;margin:20px;}";
    h += "h3{color:#ff00aa;text-shadow:0 0 8px #ff00aa;}";
    h += "a{color:#00b7ff;text-decoration:none;}a:hover{text-shadow:0 0 6px #00b7ff;}";
    h += "table{width:100%;border-collapse:collapse;margin-top:10px;}";
    h += "th,td{text-align:left;padding:6px;border-bottom:1px solid #222;}";
    h += "th{color:#0ff;font-size:14px;} td{font-size:13px;}";
    h += "</style></head><body>";
    h += "<h3>\xF0\x9F\x93\x82 Uploaded Files</h3><table><tr><th>Name</th><th>Size</th></tr>";
    {
      fs::File e;
      while ((e = dir.openNextFile())) {
        if (!e.isDirectory()) {
          String n = e.name(); int s = n.lastIndexOf('/'); if (s >= 0) n = n.substring(s + 1);
          if (n != "notes.txt") {            // notes store, rendered below, not a file
            unsigned long sz = e.size(); String ss;
            if (sz > 1000000000) ss = String((float)sz / 1000000000.0, 2) + " GB";
            else if (sz > 1000000) ss = String((float)sz / 1000000.0, 2) + " MB";
            else if (sz > 1000) ss = String((float)sz / 1000.0, 1) + " KB";
            else ss = String(sz) + " B";
            h += "<tr><td><a href='/dd-get?f=" + deaddrop::urlEncode(n) + "'>" + deaddrop::htmlEscape(n) + "</a></td><td>" + ss + "</td></tr>";
          }
        }
        e.close();
      }
      dir.close();
    }
    h += "</table><h3>&#128221; Notes</h3>";
    int shown = 0;
    storage().forEachLine(deaddrop::NOTES, [&](const String& raw) -> bool {
      String ln = raw; ln.trim();
      if (ln.length() && shown < 150 && h.length() < 24000) {
        h += "<div style='border-bottom:1px solid #222;padding:6px 0;text-align:left;'>" + deaddrop::htmlEscape(ln) + "</div>"; shown++;
      }
      return h.length() < 24000;
    });
    if (shown == 0) h += "<p style='color:#666'>No notes yet.</p>";
    h += "<p><a href='/'>\xE2\xAC\x85 Back</a></p></body></html>";   // V1 byte-parity: U+2B05 arrow + space
    srv_.send(200, "text/html", h);
  }

  void handleUpload() {
    HTTPUpload& up = srv_.upload();
    if (up.status == UPLOAD_FILE_START) {
      storage().mkdirs(deaddrop::BASE);     // V1 re-mkdirs BASE at index==0
      curUpName_ = deaddrop::safeName(up.filename);
      String p = String(deaddrop::BASE) + "/" + curUpName_;
      uf_ = storage().open(p.c_str(), "w", true);
      lastXferUi_ = 0;
    } else if (up.status == UPLOAD_FILE_WRITE) {
      if (uf_) { uf_.write(up.buf, up.currentSize); bytesIn_ += up.currentSize; }
      // Keep the device screen + watchdog alive during a large upload (handleClient
      // blocks here until the whole body arrives); BACK aborts the module.
      xferPump("Receiving", curUpName_, up.totalSize, 0);
    } else if (up.status == UPLOAD_FILE_END) {
      if (uf_) { uf_.close(); uploads_++; }
      xferDone_ = true;
    } else if (up.status == UPLOAD_FILE_ABORTED) {
      if (uf_) uf_.close();
      xferDone_ = true;
    }
  }

  void handleDownload() {
    if (!srv_.hasArg("f")) { srv_.send(400, "text/plain", "Missing f"); return; }
    String f = deaddrop::safeName(srv_.arg("f"));
    String p = String(deaddrop::BASE) + "/" + f;
    if (!storage().exists(p.c_str())) { srv_.send(404, "text/plain", "Not found"); return; }
    fs::File fl = storage().open(p.c_str(), "r", false);
    if (!fl) { srv_.send(500, "text/plain", "Failed to open file"); return; }
    downloads_++;
    srv_.sendHeader("Content-Disposition",
                    "attachment; filename=\"" + f + "\"; filename*=UTF-8''" + deaddrop::urlEncode(f));
    // Chunked manual stream instead of srv_.streamFile(): streamFile blocks the
    // whole transfer inside handleClient() (UI frozen, keys dead, WDT risk on big
    // files). Here we pump the device UI + watchdog between chunks and let BACK
    // abort. setContentLength + send("") flushes headers, then we write the body.
    size_t total = fl.size();
    srv_.setContentLength(total);
    srv_.send(200, deaddrop::mimeFromExt(f), "");
    WiFiClient client = srv_.client();
    uint8_t buf[1024];
    uint32_t sent = 0; lastXferUi_ = 0;
    while (fl.available() && client.connected()) {
      size_t n = fl.read(buf, sizeof(buf));
      if (!n) break;
      if (!coopWrite(client, buf, n, "Serving", f, sent, total)) break;  // BACK/stall/gone
      sent += n;
    }
    fl.close();
    xferDone_ = true;
  }

  // Pump the device UI + watchdog during a blocking transfer, and report BACK.
  // cur/total in bytes (total 0 = unknown, show bytes only). Returns true if the
  // user pressed BACK (abort): also sets wantExit_ so loop() leaves the module.
  bool xferPump(const char* verb, const String& name, uint32_t cur, uint32_t total) {
    evilWdtFeed();
    uint32_t now = millis();
    if (d_ && now - lastXferUi_ >= 200) {
      lastXferUi_ = now;
      Display& d = *d_;
      d.fillRect(0, lay::px(d, 20), d.width(), d.height() - lay::px(d, 20), color::Black);
      d.setText(color::Cyan, color::Black, lay::body(d));
      String l = String(verb) + ": " + name; int cap = lay::fit(30, d.width() / 6); if ((int)l.length() > cap) l = l.substring(0, cap);
      d.text(lay::px(d, 6), lay::px(d, 44), l.c_str());
      char b[48];
      if (total) snprintf(b, sizeof b, "%d%%  %lu/%lu KB", (int)((uint64_t)cur * 100 / total),
                          (unsigned long)(cur / 1024), (unsigned long)(total / 1024));
      else       snprintf(b, sizeof b, "%lu KB", (unsigned long)(cur / 1024));
      d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 60), b);
      d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 80), "BACK = abort");
      d.flush();
    }
    board().input->update();
    if (board().input->next() == Nav::BACK) { wantExit_ = true; return true; }
    return false;
  }

  // Cooperative write: deliver 'buf' to the client reliably, pumping the device
  // UI/WDT/BACK between chunks. The previous version gated each write on
  // client.availableForWrite(); that ESP32 API is unreliable (it can report 0
  // persistently), which stalled the whole stream until DD_STALL_MS and made
  // downloads silently fail ("download ne marche plus"). We now hand the bytes
  // straight to client.write(), which runs the core's own send loop (same path
  // streamFile used, so same reliability), and we keep the module responsive by
  // pumping the UI + feeding the watchdog + polling BACK between 1KB chunks rather
  // than during the write. Only a true error/dead-client (w==0 past DD_STALL_MS)
  // bails. Updates bytesOut_ as bytes leave.
  bool coopWrite(WiFiClient& client, const uint8_t* buf, size_t n,
                 const char* verb, const String& name, uint32_t sent, uint32_t total) {
    const uint32_t DD_STALL_MS = 15000;
    size_t off = 0;
    uint32_t stallStart = millis();
    while (off < n) {
      if (!client.connected()) return false;
      size_t w = client.write(buf + off, n - off);     // core send loop -> reliable delivery
      if (w == 0) {                                     // transient: pump, retry, bail if dead
        if (xferPump(verb, name, sent + off, total)) return false;   // BACK
        if (millis() - stallStart > DD_STALL_MS) return false;       // client dead
        delay(2);
        continue;
      }
      off += w; bytesOut_ += w; stallStart = millis();
      if (xferPump(verb, name, sent + off, total)) return false;     // BACK, pump UI between chunks
    }
    return true;
  }

  void handleNote() {
    String msg = srv_.arg("msg"); msg.trim();
    if (msg.length() > 0) {
      storage().mkdirs(deaddrop::BASE);
      if (storage().appendLine(deaddrop::NOTES, msg)) notes_++;
    }
    srv_.sendHeader("Location", "/dd-list"); srv_.send(302);  // V1 req->redirect = HTTP 302
  }

  void handleStatus() {
    String j = "{\"clients\":" + String(WiFi.softAPgetStationNum()) +
               ",\"uploads\":" + String(uploads_) +
               ",\"downloads\":" + String(downloads_) +
               ",\"notes\":" + String(notes_) +
               ",\"bytesIn\":" + String(bytesIn_) +
               ",\"bytesOut\":" + String(bytesOut_) + "}";
    srv_.send(200, "application/json", j);
  }

  int fileCount() {
    int c = 0; fs::File dir = storage().open(deaddrop::BASE, "r", false);
    if (dir) {
      fs::File e;
      while ((e = dir.openNextFile())) {
        if (!e.isDirectory()) { String n = e.name(); int s = n.lastIndexOf('/'); if (s >= 0) n = n.substring(s + 1); if (n != "notes.txt") ++c; }
        e.close();
      }
      dir.close();
    }
    return c;
  }

  // ---------------- Dashboard (V1 tiles + sparklines) ----------------
  // Responsive tile/sparkline grid derived from the live width so it fills a wider panel.
  // On the Cardputer (240px) these reduce to the original V1 values: margin 6, column
  // width 72, column x 6/84/162, wide (2-col) IO tile 150, sparkline x 6/126 width 108.
  int gM(Display& d)  { return lay::px(d, 6); }                            // outer margin == inter-column gap
  int gCW(Display& d) { return (d.width() - 4 * gM(d)) / 3; }              // single column width
  int gCX(Display& d, int col) { return gM(d) + col * (gCW(d) + gM(d)); }  // column x
  int gWW(Display& d) { return gCW(d) * 2 + gM(d); }                       // wide (2-col) tile width
  int spW(Display& d) { return (d.width() - 2 * gM(d) - lay::px(d, 12)) / 2; }   // sparkline width
  int spX(Display& d, int col) { return gM(d) + col * (spW(d) + lay::px(d, 12)); }  // sparkline x
  void tileFrame(Display& d, int x, int y, int w, int h, const char* cap) {
    d.drawRoundRect(x, y, w, h, lay::px(d, 5), color::DarkGray);
    d.setText(color::Cyan, color::Black, lay::body(d));
    d.text(x + lay::px(d, 6), y + lay::px(d, 4), cap);
  }
  // V1 ddDrawValueInTile: clear the value area, print the new value only.
  void drawValueInTile(Display& d, int x, int y, int w, int h, const char* v) {
    int clearY = y + lay::px(d, 13);
    d.fillRect(x + lay::px(d, 1), clearY, w - lay::px(d, 2), h - (clearY - y) - lay::px(d, 2), color::Black);
    d.setText(color::White, color::Black, lay::body(d));
    d.text(x + lay::px(d, 6), y + h - lay::px(d, 10), v);
  }
  // V1 ddUpdateTile*: change caches so only a changed tile value is repainted.
  void updateTileClients(Display& d, int v) {
    if (v == uiLastClients_) return; uiLastClients_ = v;
    char b[8]; snprintf(b, sizeof(b), "%d", v); drawValueInTile(d, gCX(d, 0), lay::px(d, 48), gCW(d), lay::px(d, 28), b);
  }
  void updateTileUploads(Display& d, unsigned long v) {
    if (v == uiLastUp_) return; uiLastUp_ = v;
    char b[12]; snprintf(b, sizeof(b), "%lu", v); drawValueInTile(d, gCX(d, 1), lay::px(d, 48), gCW(d), lay::px(d, 28), b);
  }
  void updateTileDownloads(Display& d, unsigned long v) {
    if (v == uiLastDown_) return; uiLastDown_ = v;
    char b[12]; snprintf(b, sizeof(b), "%lu", v); drawValueInTile(d, gCX(d, 2), lay::px(d, 48), gCW(d), lay::px(d, 28), b);
  }
  void updateTileFiles(Display& d, int v) {
    if (v == uiLastFiles_) return; uiLastFiles_ = v;
    char b[12]; snprintf(b, sizeof(b), "%d", v); drawValueInTile(d, gCX(d, 0), lay::px(d, 78), gCW(d), lay::px(d, 24), b);
  }
  void updateTileIO(Display& d, unsigned long inKBs, unsigned long outKBs) {
    char b[24]; snprintf(b, sizeof(b), "%lu / %lu", inKBs, outKBs);
    drawValueInTile(d, gCX(d, 1), lay::px(d, 78), gWW(d), lay::px(d, 24), b);   // V1: always repainted (no cache)
  }
  // V1 ddPushHistory: append a sample then redraw all three sparklines.
  void pushHistory(Display& d, uint8_t c, uint8_t in, uint8_t out) {
    clientsHist_[histHead_] = c; inHist_[histHead_] = in; outHist_[histHead_] = out;
    histHead_ = (histHead_ + 1) % HIST;
    sparkline(d, spX(d, 0), lay::px(d, 115), spW(d), lay::px(d, 18), clientsHist_, histHead_, color::Green,  true);
    sparkline(d, spX(d, 1), lay::px(d, 115), spW(d), lay::px(d, 18), inHist_,      histHead_, color::Cyan,   true);
    sparkline(d, spX(d, 1), lay::px(d, 115), spW(d), lay::px(d, 18), outHist_,     histHead_, color::Yellow, false);
  }
  void sparkline(Display& d, int x, int y, int w, int h, uint8_t* hist, int head, Color c, bool clear) {
    if (clear) {
      d.fillRect(x, y, w, h, color::Black);
      for (int gx = 0; gx < w; gx += lay::px(d, 16)) d.drawFastVLine(x + gx, y, h, color::DarkGray);
      for (int gy = 0; gy < h; gy += lay::px(d, 10)) d.drawFastHLine(x, y + gy, w, color::DarkGray);
    }
    int len = HIST; if (len < 2) return;
    int prevX = x, v0 = hist[head % len];
    int prevY = y + h - 1 - (v0 * (h - 1)) / 100;
    for (int i = 1; i < len; ++i) {
      int v = hist[(head + i) % len];
      int px = x + (i * (w - 1)) / (len - 1);
      int py = y + h - 1 - (v * (h - 1)) / 100;
      d.drawLine(prevX, prevY, px, py, c);
      prevX = px; prevY = py;
    }
  }

  // V1 ddDashboardInit: draw the static dashboard ONCE; per-tick updates then
  // repaint only changed tile values + the sparklines (no full-screen clear).
  void dashInit(Display& d) {
    const int W = d.width();
    d.clear(color::Black);
    // Header
    d.fillRect(0, 0, W, lay::px(d, 18), deaddrop::DarkCyan);
    d.drawFastHLine(0, lay::px(d, 18), W, color::Black);
    d.setText(color::Black, deaddrop::DarkCyan, lay::body(d));
    d.text(lay::px(d, 6), lay::px(d, 4), "WiFi Dead Drop");
    // SSID / IP
    auto kv = [&](int y, const char* k, const char* v) {
      d.setText(color::Cyan, color::Black, lay::body(d)); d.text(lay::px(d, 6), y, k);
      d.setText(color::White, color::Black, lay::body(d));
      int vx = lay::px(d, 6) + lay::px(d, 56);
      d.text(vx, y, uifit::clampX(d, v, vx).c_str());   // clamp a long SSID/IP value on the Mini
    };
    kv(lay::px(d, 22), "SSID", ssid_.c_str());
    kv(lay::px(d, 34), "IP  ", ip_.toString().c_str());
    // Tiles (frames only; values filled by the first tick). The 3-column grid is tuned for the
    // 240px Cardputer; on the 128px Mini a tile is ~34px (~4 chars) so the captions are shortened
    // there to stay inside the tile (and off the right edge). >=240px keeps the full V1 labels.
    bool narrow = d.width() < 240;
    tileFrame(d, gCX(d, 0), lay::px(d, 48), gCW(d), lay::px(d, 28), narrow ? "Cli" : "Clients");
    tileFrame(d, gCX(d, 1), lay::px(d, 48), gCW(d), lay::px(d, 28), narrow ? "Up"  : "Uploads");
    tileFrame(d, gCX(d, 2), lay::px(d, 48), gCW(d), lay::px(d, 28), narrow ? "Dn"  : "Downloads");
    tileFrame(d, gCX(d, 0), lay::px(d, 78), gCW(d), lay::px(d, 24), narrow ? "Fil" : "Files");
    tileFrame(d, gCX(d, 1), lay::px(d, 78), gWW(d), lay::px(d, 24), narrow ? "IO KB/s" : "IO KB/s (up/down)");
    // Sparkline labels + initial graphs
    d.setText(color::Cyan, color::Black, lay::body(d));
    d.text(spX(d, 0), lay::px(d, 106), "Clients"); d.text(spX(d, 1), lay::px(d, 106), narrow ? "Rate" : "Throughput");
    sparkline(d, spX(d, 0), lay::px(d, 115), spW(d), lay::px(d, 18), clientsHist_, histHead_, color::Green,  true);
    sparkline(d, spX(d, 1), lay::px(d, 115), spW(d), lay::px(d, 18), inHist_,      histHead_, color::Cyan,   true);
    sparkline(d, spX(d, 1), lay::px(d, 115), spW(d), lay::px(d, 18), outHist_,     histHead_, color::Yellow, false);
    d.flush();
  }

  static DeadDropModule* self_;
  WebServer  srv_{80};
  DNSServer  dns_;
  IPAddress  ip_;
  fs::File   uf_;
  String     ssid_;
  bool       inited_ = false;
  Display*   d_ = nullptr;          // set each loop() tick for the transfer overlay
  bool       wantExit_ = false;     // BACK pressed during a blocking transfer
  bool       xferDone_ = false;     // a transfer just finished -> rebuild dashboard
  uint32_t   lastXferUi_ = 0;       // transfer-overlay throttle
  String     curUpName_;            // current upload filename (for the overlay)
  // V1 UI change caches (redraw a tile only when its value changed).
  int           uiLastClients_ = -1, uiLastFiles_ = -1;
  unsigned long uiLastUp_ = (unsigned long)-1, uiLastDown_ = (unsigned long)-1;

  // Counters / history
  static const int HIST = 64;
  unsigned long uploads_ = 0, downloads_ = 0, notes_ = 0;
  unsigned long bytesIn_ = 0, bytesOut_ = 0, lastBytesIn_ = 0, lastBytesOut_ = 0;
  unsigned long inKBs_ = 0, outKBs_ = 0, lastTick_ = 0;
  uint8_t clientsHist_[HIST], inHist_[HIST], outHist_[HIST];
  int histHead_ = 0;
};

inline DeadDropModule* DeadDropModule::self_ = nullptr;

}  // namespace evil
