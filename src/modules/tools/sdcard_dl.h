#pragma once
// On-device /evil content downloader. Fetches the essential SD-Card-File tree (sdcard_manifest.h)
// from the public Evil-M5Project repo over WiFi and writes it under /evil on the active FS,
// OVERWRITING same-named files (so it doubles as an updater) but NEVER deleting the user's own
// files (only the manifest paths are touched). Reached only from Settings -> "Download /evil (WiFi)"
// (menuHidden). Device-agnostic (CAP_WIFI|CAP_SD): any board with WiFi + storage can provision /evil.
//
// Robustness: ONE persistent TLS client is kept alive (HTTP keep-alive) across all 456 files instead
// of a fresh WiFiClientSecure per file -- the per-file handshake churned ~40K of heap each time and
// fragmented it, which is what made downloads collapse to "err" en masse after the first dozen files.
// Each file also gets up to 3 attempts (fresh socket on a dropped transfer) with a heap-recovery pause.
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/radio.h"
#include "../../core/theme.h"
#include "sdcard_manifest.h"

namespace evil {

class SdCardDlModule : public Module {
 public:
  const char* name() const override { return "Download /evil Files"; }
  bool        needsNetHeap() const override { return true; }   // persistent HTTPS: free heap for the TLS handshake
  bool menuHidden() const override { return true; }   // reached only from Settings -> "Download /evil (WiFi)"
  uint32_t caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t heapBudgetK() const override { return 48; }   // persistent WiFiClientSecure TLS needs ~40K

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    ssid_ = storage().cfgStr("wifi_ssid");
    pass_ = storage().cfgStr("wifi_pass");
    idx_ = ok_ = err_ = retries_ = 0; cur_ = ""; bytes_ = 0; spin_ = 0;
    if (ssid_.isEmpty()) { st_ = FAIL; msg_ = "Set wifi_ssid / wifi_pass first (Connect)"; return true; }
    st_ = CONFIRM;   // recap first; a ~46MB pull only starts on SELECT
    return true;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    spin_ = (uint8_t)((spin_ + 1) & 7);
    if (st_ == CONFIRM) {
      if (ctx.nav == Nav::SELECT) {
        WiFi.mode(WIFI_STA);
        if (pass_.length()) WiFi.begin(ssid_.c_str(), pass_.c_str());
        else                WiFi.begin(ssid_.c_str());
        cli_.setInsecure();              // set up the ONE persistent TLS client up front
        st_ = CONNECTING; t0_ = millis();
      }
    } else if (st_ == CONNECTING) {
      if (WiFi.status() == WL_CONNECTED) { st_ = DOWNLOADING; startMs_ = millis(); }
      else if (millis() - t0_ > 20000)   { st_ = FAIL; msg_ = "WiFi connect timeout"; }
    } else if (st_ == DOWNLOADING) {
      if (idx_ < sddl::SD_FILE_COUNT) {  // one file per frame: UI stays live + BACK cancels
        cur_ = sddl::SD_FILES[idx_];
        disp_ = &ctx.display; curGot_ = 0; curTotal_ = 0;   // let downloadOne redraw the per-file bar live
        if (downloadOne(cur_)) ok_++; else err_++;
        curGot_ = 0; curTotal_ = 0;
        idx_++;
      } else { st_ = DONE; http_.end(); cli_.stop(); }
    } else if ((st_ == DONE || st_ == FAIL) && ctx.nav == Nav::SELECT) {
      return Tick::DONE;
    }
    draw(ctx.display);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx; http_.end(); cli_.stop();
    WiFi.disconnect(true, true); WiFi.mode(WIFI_OFF); radio().release();
  }

 private:
  enum St { CONFIRM, CONNECTING, DOWNLOADING, DONE, FAIL };
  St st_ = CONFIRM;
  String ssid_, pass_, msg_, cur_;
  int idx_ = 0, ok_ = 0, err_ = 0, retries_ = 0; uint32_t t0_ = 0, startMs_ = 0;
  uint64_t bytes_ = 0; uint8_t spin_ = 0;
  int  curGot_ = 0, curTotal_ = 0; uint32_t lastDraw_ = 0;   // per-file progress (second bar)
  Display* disp_ = nullptr;                                  // set in loop() so downloadOne redraws live
  WiFiClientSecure cli_;   // persistent across files: HTTP keep-alive, no per-file TLS handshake
  HTTPClient       http_;

  // Public repo raw base. Overwrites /evil/<path>; user files not in the list stay.
  static const char* base() { return "https://raw.githubusercontent.com/7h30th3r0n3/Evil-M5Project/main/SD-Card-File/"; }

  // URL-encode a repo-relative path: many SD-Card-File names contain spaces, '&', "'", etc., which
  // 404 on raw.githubusercontent unless percent-encoded. Keep '/' as the path separator + unreserved.
  static String urlEncodePath(const String& p) {
    static const char* hex = "0123456789ABCDEF";
    String o; o.reserve(p.length() + 16);
    for (size_t i = 0; i < p.length(); i++) {
      char c = p[i];
      if (isalnum((unsigned char)c) || c == '/' || c == '-' || c == '_' || c == '.' || c == '~') o += c;
      else { o += '%'; o += hex[(c >> 4) & 0xF]; o += hex[c & 0xF]; }
    }
    return o;
  }

  bool downloadOne(const String& rel) {
    String url     = String(base()) + urlEncodePath(rel);
    String outPath = "/evil/" + rel;
    String tmpPath = outPath + ".part";
    for (int attempt = 0; attempt < 3; attempt++) {
      if (attempt) { retries_++; cli_.stop(); delay(120); }   // dropped transfer -> reconnect fresh
      if (ESP.getFreeHeap() < 32000) delay(40);               // brief heap-recovery pause under pressure
      http_.setReuse(true);                                   // keep the socket for the next file
      http_.setConnectTimeout(8000); http_.setTimeout(15000);
      if (!http_.begin(cli_, url)) { http_.end(); continue; }
      int code = http_.GET();
      if (code != HTTP_CODE_OK) { http_.end(); continue; }    // 404/5xx: retry won't help much, but cheap
      // Download to a .part sidecar, then rename on full success: a dropped fetch NEVER truncates the
      // user's existing good file, and a partial transfer is reported as a failure, not a silent "ok".
      storage().ensureParent(outPath.c_str());
      fs::File f = evilFS().open(tmpPath.c_str(), FILE_WRITE);
      if (!f) { http_.end(); return false; }                  // FS error: retrying won't help
      WiFiClient* s = http_.getStreamPtr();
      int total = http_.getSize(), got = 0; uint8_t buf[512]; uint32_t last = millis();
      curTotal_ = total; curGot_ = 0;
      bool writeErr = false;
      while (http_.connected() && (total < 0 || got < total)) {
        size_t avail = s->available();
        if (avail) {
          int n = s->readBytes(buf, avail < sizeof(buf) ? avail : sizeof(buf));
          if (n > 0) {
            if ((int)f.write(buf, n) != n) { writeErr = true; break; }   // SD full / write error
            got += n; last = millis(); curGot_ = got;
            if (disp_ && millis() - lastDraw_ > 150) { lastDraw_ = millis(); draw(*disp_); }   // live per-file bar
          }
        } else {
          if (millis() - last > 8000) break;     // stall guard
          delay(1);
        }
        evilWdtFeed();
      }
      f.close();
      bool complete = !writeErr && (total < 0 ? got > 0 : got == total);
      if (complete) {
        http_.end();                             // keep-alive: socket stays open for the next file
        evilFS().remove(outPath.c_str());        // rename won't overwrite on FAT
        if (evilFS().rename(tmpPath.c_str(), outPath.c_str())) { bytes_ += (uint32_t)got; return true; }
        evilFS().remove(tmpPath.c_str());
        return false;
      }
      http_.end();
      evilFS().remove(tmpPath.c_str());          // discard partial; existing good file untouched
      if (writeErr) return false;                // SD problem -> stop retrying this file
      // transfer dropped mid-stream -> next attempt reconnects
    }
    return false;
  }

  // ---- UI (LovyanGFX): header strip, rounded progress bar, colour-coded counts, live speed. Scales
  //      with panel size so it reads well on 240x135 up to 480x222. -----------------------------------
  void draw(Display& d) {
    const int W = d.width(), H = d.height();
    const float s = (H < 150) ? 1.0f : (H < 230 ? 1.4f : 1.7f);   // font scale by panel height
    const float fine = W < 480 ? 1.0f : s;   // small print: grows only where the line still fits
    const int pad = (int)(5 * s), hb = (int)(16 * s);
    // Known-good palette (same values the menu/theme use, so they render true on every panel incl. the
    // T-Pager's 8bpp canvas): Black bg, dark-grey card/bar, theme taskbar header, Orange accent.
    const Color BG = color::Black, CARD = 0x2124, BAR = 0x4208, ACC = color::Orange, HDR = theme().taskbarBg;
    d.clear(BG);

    // Header strip
    d.fillRect(0, 0, W, hb, HDR);
    d.fillRect(0, hb, W, (int)(2 * s), ACC);
    d.setText(color::White, HDR, s);
    d.text(pad, (hb - (int)(8 * s)) / 2, "Download /evil");
    // little download glyph on the right
    { int gx = W - (int)(13 * s), gy = hb / 2; Color g = color::White;
      d.fillRect(gx - (int)(1*s), gy - (int)(5*s), (int)(3*s), (int)(5*s), g);
      d.fillTriangle(gx - (int)(4*s), gy, gx + (int)(4*s), gy, gx, gy + (int)(5*s), g); }

    char l[80];
    if (st_ == CONFIRM) {
      int cy = hb + pad * 2;
      d.fillRoundRect(pad, cy, W - pad * 2, H - cy - pad, (int)(4 * s), CARD);
      d.setText(color::White, CARD, s);
      snprintf(l, sizeof l, "%d files  ~46 MB", sddl::SD_FILE_COUNT);
      d.text(pad * 2, cy + pad, l);
      d.setText(color::DarkGray, CARD, s < 1.3f ? 1.0f : 1.2f);
      d.text(pad * 2, cy + pad + (int)(14 * s), W < 240 ? "Writes to /evil," : "Writes to /evil, overwrites");
      d.text(pad * 2, cy + pad + (int)(26 * s), W < 240 ? "keeps your files." : "updates, keeps your files.");
      d.setText(color::Green, CARD, s);  d.text(pad * 2, H - (int)(28 * s), "SELECT  start");
      d.setText(color::Red,   CARD, s);  d.text(pad * 2, H - (int)(15 * s), "BACK    cancel");
      d.flush(); return;
    }
    if (st_ == CONNECTING) {
      drawSpinner(d, W / 2, H / 2 - (int)(6 * s), (int)(10 * s), ACC);
      d.setText(color::Cyan, BG, s);
      snprintf(l, sizeof l, "Connecting  %s", ssid_.c_str());
      d.text((W - d.textWidth(l)) / 2, H / 2 + (int)(10 * s), l);
      d.flush(); return;
    }
    if (st_ == FAIL) {
      int cx = W / 2, cy = hb + (int)(24 * s);
      d.fillCircle(cx, cy, (int)(11 * s), color::Red);
      d.setText(color::White, color::Red, s * 1.1f); d.text(cx - (int)(4 * s), cy - (int)(6 * s), "!");
      d.setText(color::White, BG, s);
      d.text((W - d.textWidth(msg_.c_str())) / 2, cy + (int)(18 * s), msg_.c_str());
      d.setText(color::DarkGray, BG, fine); d.text(pad, H - (int)(13 * s), "BACK to exit");
      d.flush(); return;
    }

    // DOWNLOADING / DONE: progress bar + stats
    int total = sddl::SD_FILE_COUNT;
    int pct   = total ? (idx_ * 100 / total) : 100;
    int by    = hb + pad * 2;
    int bw    = W - pad * 2, bh = (int)(13 * s);
    d.fillRoundRect(pad, by, bw, bh, (int)(bh / 2), BAR);
    int fillw = (bw - 2) * pct / 100; if (fillw < 0) fillw = 0;
    if (fillw > 2) d.fillRoundRect(pad + 1, by + 1, fillw, bh - 2, (int)((bh - 2) / 2),
                                   (st_ == DONE) ? color::Green : ACC);
    snprintf(l, sizeof l, "%d%%", pct);
    d.setText(color::White, (fillw > bw / 2) ? ACC : BAR, s < 1.3f ? 1.0f : 1.2f);
    d.text((W - d.textWidth(l)) / 2, by + (bh - (int)(8 * s)) / 2, l);

    int ly = by + bh + pad;
    d.setText(color::White, BG, s); snprintf(l, sizeof l, "%d/%d", idx_, total);
    d.text(pad, ly, l);
    d.setText(color::Green, BG, s); snprintf(l, sizeof l, "%d ok", ok_);
    d.text(W / 2 - (int)(10 * s), ly, l);
    d.setText(err_ ? color::Red : color::DarkGray, BG, s); snprintf(l, sizeof l, "%d err", err_);
    d.text(W - d.textWidth(l) - pad, ly, l);

    // current file (truncate from the left so the filename tail stays readable)
    String cc = cur_; int maxc = (int)((W - pad * 2) / (6 * s));
    if ((int)cc.length() > maxc && maxc > 4) cc = "..." + cc.substring(cc.length() - (maxc - 3));
    d.setText(color::Cyan, BG, s < 1.3f ? 1.0f : 1.2f);
    d.text(pad, ly + (int)(13 * s), cc.c_str());

    // second bar: per-file byte progress for the file currently downloading (remaining shown in KB)
    if (st_ != DONE) {
      int fy = ly + (int)(26 * s), fbh = (int)(9 * s);
      if (curTotal_ > 0) {
        int fpct = (int)((int64_t)curGot_ * 100 / curTotal_); if (fpct > 100) fpct = 100;
        d.fillRoundRect(pad, fy, bw, fbh, fbh / 2, BAR);
        int ffw = (bw - 2) * fpct / 100;
        if (ffw > 2) d.fillRoundRect(pad + 1, fy + 1, ffw, fbh - 2, (fbh - 2) / 2, color::Cyan);
        d.setText(color::DarkGray, BG, fine);
        snprintf(l, sizeof l, W < 240 ? "%d/%d KB (%d left)" : "file %d/%d KB  (%d KB left)", curGot_ / 1024, curTotal_ / 1024, (curTotal_ - curGot_) / 1024);
        d.text(pad, fy + fbh + (int)(2 * s), l);
      } else if (curGot_ > 0) {                  // chunked / unknown length
        d.setText(color::DarkGray, BG, fine);
        snprintf(l, sizeof l, W < 240 ? "%d KB (unknown)" : "file %d KB (size unknown)", curGot_ / 1024);
        d.text(pad, fy, l);
      }
    }

    // live throughput
    uint32_t el = millis() - startMs_;
    if (st_ == DONE) {
      d.setText(color::Green, BG, s);
      snprintf(l, sizeof l, "DONE  %d ok / %d err", ok_, err_);
      d.text(pad, H - (int)(26 * s), l);
      d.setText(color::DarkGray, BG, fine); d.text(pad, H - (int)(13 * s), "SELECT / BACK to exit");
    } else {
      float kbs = el > 300 ? (bytes_ / 1024.0f) / (el / 1000.0f) : 0;
      d.setText(color::DarkGray, BG, fine);
      snprintf(l, sizeof l, "%.0f KB/s  retries:%d", kbs, retries_);
      d.text(pad, H - (int)(13 * s), l);
    }
    d.flush();
  }

  void drawSpinner(Display& d, int cx, int cy, int r, Color c) {
    for (int i = 0; i < 8; i++) {
      float a = i * 0.785398f;
      int x = cx + (int)(r * cosf(a)), y = cy + (int)(r * sinf(a));
      bool on = (i == spin_);
      d.fillCircle(x, y, on ? 3 : 2, on ? c : (Color)0x4208);
    }
  }
};

}  // namespace evil
