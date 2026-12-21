#pragma once
// ============================================================================
// TagTinker (ESL) captive-portal route cluster - faithful V1->V2 port.
//
// V1 source of truth: firmwares/EvilCardputer-v-1-5-9.ino, server.on("/tt...")
// block (ino lines 4985-5194). Every handler below mirrors its V1 counterpart's
// HTTP method, server.arg(...) names, response content-type and body, and the
// backend call it makes (V1 called tt_handle_serial / ttWebSendBmp / ttWebImage /
// ttAddTag / tt_get_*_json / tt_wifi_icon_* / tt_nfc_to_barcode / ... as
// display-free globals).
//
// Backend wiring: V2 moved the on-device TagTinker into a Context-bound module
// (src/modules/ble/tagtinker.h, class TagTinkerModule), so the portal handlers
// (no display, no module instance) cannot call those methods. tagtinker.h now
// re-exposes the exact V1 behavior as free functions in namespace evil::tt
// (webHandleSerial / webSendBmp / webImage / webGetTagsJson / webAddTag / ... ),
// built on the same tt:: frame/IR/encode primitives. IR is plain GPIO bit-bang,
// exactly as V1 ran it straight from the web server task.
//
// Integration: this file is #included by captive_portal.h AFTER g_srv,
// wrapAdminPage(), storage() and kernelRequestModule() are defined in namespace
// evil::portal_run_detail, and registerTtRoutes(server) is called from the route
// registration block. Nothing here edits captive_portal.h.
//
// Deviations from V1 (see end-of-task report):
//   * DELIBERATE HARDENING: every /tt route IS gated by guardAdmin() here, matching
//     V2's other admin routes (/evil-menu, /credentials, /upload, ...). V1 left the
//     /tt family ungated (an inconsistency); V2 gates them so the ESL web UI and the
//     'tag blink' action require the admin password like the rest of the admin surface.
//   * /tt/api/online: V1's tt_run_online_web() fired the display-bound online
//     flow (fetch -> on-device preview -> ENTER-to-push). V2's online plugins are
//     Context-bound (city/username pickers + preview + confirm), so a headless
//     web push cannot be reproduced. The route keeps V1's args + response and
//     launches the TagTinker module via kernelRequestModule() so the operator
//     completes the push on-device (closest faithful analog: V1 also required an
//     on-device confirm).
// ============================================================================
#include <WebServer.h>
#include <cstdlib>
#include "../ble/tagtinker.h"

namespace evil {
namespace portal_run_detail {

// ---- /tt and /tt/quagga.min.js : stream the web UI from SD (V1 ino:4985-4994) ----
inline void handleTt() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  fs::File f = storage().open("/evil/esl/webui.html", "r", false);
  if (f) { g_srv->streamFile(f, "text/html"); f.close(); }
  else g_srv->send(404, "text/plain", "Upload webui.html to /evil/esl/");
}
inline void handleTtQuagga() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  fs::File f = storage().open("/evil/esl/quagga.min.js", "r", false);
  if (f) { g_srv->streamFile(f, "application/javascript"); f.close(); }
  else g_srv->send(404, "text/plain", "quagga.min.js not found on SD");
}

// ---- broadcast quick actions (V1 ino:4995-5011) ----
inline void handleTtBlink() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  tt::webHandleSerial("tag blink");
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"blink\"}");
}
inline void handleTtBlinkAlert() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  tt::webHandleSerial("tag blink_alert");
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"blink_alert\"}");
}
inline void handleTtDebug() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  tt::webHandleSerial("tag debug");
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"debug\"}");
}
inline void handleTtPage() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String pg = g_srv->arg("n");
  tt::webHandleSerial("tag page " + pg);
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"page\",\"n\":" + pg + "}");
}

// ---- targeted LED / text / tags / rawsend (V1 ino:5012-5034) ----
inline void handleTtLed() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  String dur = g_srv->arg("dur");
  if (dur.length() == 0) dur = "5";
  tt::webHandleSerial("tag led " + bc + " " + dur);
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"led\"}");
}
inline void handleTtText() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  String txt = g_srv->arg("text");
  tt::webHandleSerial("tag text " + bc + " " + txt);
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"text\"}");
}
inline void handleTtTags() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  g_srv->send(200, "application/json", tt::webGetTagsJson());
}
inline void handleTtRawsend() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String hex = g_srv->arg("hex");
  String count = g_srv->arg("count");
  if (count.length() == 0) count = String(hex.length() / 3 + 1);
  tt::webHandleSerial("tag rawsend " + count + " " + hex);
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"rawsend\"}");
}

// ---- image upload -> SD, then send from SD (V1 ino:5037-5067) ----
static fs::File s_ttUploadFile;
inline void handleTtImageUploadDone() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  g_srv->send(200, "application/json", "{\"ok\":true,\"file\":\"/evil/esl/web_image.bmp\"}");
}
inline void handleTtImageUpload() {
  if (!guardAdmin()) return;  // V1 gated BOTH the upload-data and completion lambdas (ino:5037);
                              // without this an unauth POST could overwrite the staging BMP.
  HTTPUpload& upload = g_srv->upload();
  if (upload.status == UPLOAD_FILE_START) {
    s_ttUploadFile = storage().open("/evil/esl/web_image.bmp", "w", true);  // makeParent = mkdir /evil/esl
    Serial.printf("[TT] Upload start: %s\n", upload.filename.c_str());
  } else if (upload.status == UPLOAD_FILE_WRITE) {
    if (s_ttUploadFile) s_ttUploadFile.write(upload.buf, upload.currentSize);
  } else if (upload.status == UPLOAD_FILE_END) {
    if (s_ttUploadFile) { s_ttUploadFile.close(); Serial.printf("[TT] Upload done: %d bytes\n", (int)upload.totalSize); }
  }
}
inline void handleTtImageSend() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  String file = g_srv->arg("file");
  int pg = g_srv->arg("page").toInt();
  if (file.length() == 0) file = "/evil/esl/web_image.bmp";
  if (pg < 1) pg = 1;
  if (bc.length() < 17) { g_srv->send(400, "application/json", "{\"ok\":false,\"err\":\"bad barcode\"}"); return; }
  if (!storage().exists(file.c_str())) { g_srv->send(400, "application/json", "{\"ok\":false,\"err\":\"file not found\"}"); return; }
  g_srv->send(200, "application/json", "{\"ok\":true,\"sending\":true}");
  delay(10);
  tt::webSendBmp(bc, file, pg);
}

// ---- legacy hex image POST (V1 ino:5070-5106) ----
inline void handleTtImage() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  int imgW = g_srv->arg("w").toInt();
  int imgH = g_srv->arg("h").toInt();
  int pg = g_srv->arg("page").toInt();
  Serial.printf("[TT] web image: w=%d h=%d pg=%d heap=%d\n", imgW, imgH, pg, ESP.getFreeHeap());
  if (bc.length() < 17 || imgW < 1 || imgH < 1) { g_srv->send(400, "application/json", "{\"ok\":false,\"err\":\"bad\"}"); return; }
  size_t pc = (size_t)imgW * imgH;
  String hex = g_srv->arg("plain");
  if (hex.length() < 4) hex = g_srv->arg("hex");
  if ((int)hex.length() < 4) { g_srv->send(400, "application/json", "{\"ok\":false,\"err\":\"no data\"}"); return; }
  size_t packed_sz = (pc + 7) / 8;
  uint8_t* pixels = (uint8_t*)calloc(packed_sz + 1, 1);
  if (!pixels) { g_srv->send(500, "application/json", "{\"ok\":false,\"err\":\"oom\"}"); return; }
  pixels[0] = 0xFE;
  size_t hexLen = hex.length();
  for (size_t i = 0; i + 1 < hexLen; i += 2) {
    char hc2[3] = {hex[i], hex[i+1], 0};
    uint8_t bt = (uint8_t)strtol(hc2, NULL, 16);
    for (int b = 7; b >= 0; b--) {
      size_t px = (i/2) * 8 + (7 - b);
      if (px < pc) { if ((bt >> b) & 1) pixels[1 + px/8] |= (1 << (7 - (px%8))); }
    }
  }
  hex = "";
  g_srv->send(200, "application/json", "{\"ok\":true,\"bytes\":" + String(hexLen/2) + "}");
  delay(10);
  tt::webImage(bc, imgW, imgH, pixels, pc, pg);   // frees pixels
}

// ---- LED control builder (V1 ino:5108-5129) ----
inline void handleTtLedCtrl() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  int dur = g_srv->arg("dur").toInt();
  String mode = g_srv->arg("mode");
  bool high = g_srv->arg("power") == "high";
  bool slow = g_srv->arg("blink") == "slow";
  uint8_t m = 0;
  if (mode == "on") m = (slow ? 0x41 : 0x49) | (high ? 0x80 : 0x00);
  else if (mode == "forever") m = slow ? 0xC1 : 0xC9;
  else if (mode == "off") { m = 0x49; dur = 1; }
  if (bc.length() == 0) {
    String cmd = "tag rawsend 11 85 00 00 00 00 06 ";
    char hx[4]; snprintf(hx, sizeof(hx), "%02X", m);
    cmd += hx; cmd += " 00 00 ";
    snprintf(hx, sizeof(hx), "%02X", (dur>>8)&0xFF); cmd += hx; cmd += " ";
    snprintf(hx, sizeof(hx), "%02X", dur&0xFF); cmd += hx;
    tt::webHandleSerial("tag rawsend 11 " + cmd.substring(15));
  } else {
    tt::webHandleSerial("tag led " + bc + " " + String(dur));
  }
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"led\"}");
}

// ---- tag CRUD (V1 ino:5130-5173) ----
inline void handleTtTagAdd() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  String name = g_srv->arg("name");
  if (bc.length() != 17) { g_srv->send(400, "application/json", "{\"ok\":false,\"err\":\"bad barcode\"}"); return; }
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"tag_add\"}");
  tt::webAddTag(bc, name);
}
inline void handleTtPresets() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  g_srv->send(200, "application/json", tt::webGetPresetsJson());
}
inline void handleTtOnline() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String plugin = g_srv->arg("plugin");
  String bc = g_srv->arg("barcode");
  g_srv->send(200, "application/json", "{\"ok\":true,\"plugin\":\"" + plugin + "\"}");
  // V2 online plugins are interactive/Context-bound; launch the module so the
  // operator finishes the push on-device (see deviation note at top of file).
  kernelRequestModule("TagTinker ESL", plugin.c_str());
}
inline void handleTtSettings() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  if (g_srv->hasArg("data_rep")) tt::web_dataRep = (uint8_t)constrain(g_srv->arg("data_rep").toInt(), 1, 15);
  if (g_srv->hasArg("wake_rep")) tt::web_wakeRep = (uint16_t)constrain(g_srv->arg("wake_rep").toInt(), 10, 999);
  if (g_srv->hasArg("comp"))     tt::web_comp = (uint8_t)constrain(g_srv->arg("comp").toInt(), 0, 2);
  if (g_srv->hasArg("page"))     tt::web_page = (uint8_t)constrain(g_srv->arg("page").toInt(), 0, 7);
  g_srv->send(200, "application/json", tt::webGetSettingsJson());
}
inline void handleTtTagDelete() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  g_srv->send(200, "application/json", "{\"ok\":true}");
  tt::webDeleteTag(bc);
}
inline void handleTtTagRename() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String bc = g_srv->arg("barcode");
  String nm = g_srv->arg("name");
  g_srv->send(200, "application/json", "{\"ok\":true}");
  tt::webRenameTag(bc, nm);
}
inline void handleTtPresetAdd() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String nm = g_srv->arg("name");
  String tx = g_srv->arg("text");
  g_srv->send(200, "application/json", "{\"ok\":true}");
  tt::webAddPreset(nm, tx);
}
inline void handleTtPresetDelete() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  int idx = g_srv->arg("idx").toInt();
  g_srv->send(200, "application/json", "{\"ok\":true}");
  tt::webDeletePreset(idx);
}

// ---- WiFi icon (V1 ino:5176-5183) ----
inline void handleTtWifiIconOn() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"wifi_on\"}");
  tt::webWifiIconOn();
}
inline void handleTtWifiIconOff() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  g_srv->send(200, "application/json", "{\"ok\":true,\"cmd\":\"wifi_off\"}");
  tt::webWifiIconOffAll();
}

// ---- NFC EPC -> barcode/PLID decode (V1 ino:5184-5193) ----
inline void handleTtNfcDecode() {
    if (!guardAdmin()) return;  /* V1 admin auth gate */
  String nfc = g_srv->arg("code");
  char barcode[18] = {0};
  if (nfc.length() >= 10 && tt::webNfcToBarcode(nfc.c_str(), barcode)) {
    uint8_t plid[4]; tt::bcToPlid(barcode, plid);
    char ps[18]; snprintf(ps, sizeof(ps), "%02X:%02X:%02X:%02X", plid[0], plid[1], plid[2], plid[3]);
    g_srv->send(200, "application/json", "{\"ok\":true,\"barcode\":\"" + String(barcode) + "\",\"plid\":\"" + String(ps) + "\"}");
  } else {
    g_srv->send(400, "application/json", "{\"ok\":false,\"err\":\"invalid\"}");
  }
}

// ---- registration (V1 server.on order preserved) ----
inline void registerTtRoutes(WebServer& s) {
  s.on("/tt", HTTP_GET, handleTt);
  s.on("/tt/quagga.min.js", HTTP_GET, handleTtQuagga);
  s.on("/tt/api/blink", HTTP_GET, handleTtBlink);
  s.on("/tt/api/blink_alert", HTTP_GET, handleTtBlinkAlert);
  s.on("/tt/api/debug", HTTP_GET, handleTtDebug);
  s.on("/tt/api/page", HTTP_GET, handleTtPage);
  s.on("/tt/api/led", HTTP_GET, handleTtLed);
  s.on("/tt/api/text", HTTP_GET, handleTtText);
  s.on("/tt/api/tags", HTTP_GET, handleTtTags);
  s.on("/tt/api/rawsend", HTTP_GET, handleTtRawsend);
  s.on("/tt/api/image/upload", HTTP_POST, handleTtImageUploadDone, handleTtImageUpload);
  s.on("/tt/api/image/send", HTTP_GET, handleTtImageSend);
  s.on("/tt/api/image", HTTP_POST, handleTtImage);
  s.on("/tt/api/led_ctrl", HTTP_GET, handleTtLedCtrl);
  s.on("/tt/api/tag/add", HTTP_GET, handleTtTagAdd);
  s.on("/tt/api/presets", HTTP_GET, handleTtPresets);
  s.on("/tt/api/online", HTTP_GET, handleTtOnline);
  s.on("/tt/api/settings", HTTP_GET, handleTtSettings);
  s.on("/tt/api/tag/delete", HTTP_GET, handleTtTagDelete);
  s.on("/tt/api/tag/rename", HTTP_GET, handleTtTagRename);
  s.on("/tt/api/preset/add", HTTP_GET, handleTtPresetAdd);
  s.on("/tt/api/preset/delete", HTTP_GET, handleTtPresetDelete);
  s.on("/tt/api/wifi_icon_on", HTTP_GET, handleTtWifiIconOn);
  s.on("/tt/api/wifi_icon_off", HTTP_GET, handleTtWifiIconOff);
  s.on("/tt/api/nfc_decode", HTTP_GET, handleTtNfcDecode);
}

}  // namespace portal_run_detail
}  // namespace evil
