#pragma once
// Clean NTLMv2 duplicate - faithful port of V1 CleanNTLMHashes() /
// cleanDuplicatesUserDomain_UI(): confirm popup ('y'/'n'), a live progress
// screen with abort, low-RAM streaming de-duplication of
// /evil/NTLM/ntlm_hashes.txt keeping one entry per user::domain, and a
// total/kept/dup/invalid result screen. Device-agnostic: Display/Nav/Storage.
#include <Arduino.h>
#include <set>
#include <FS.h>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (byte-for-byte on the Cardputer)

namespace evil {

class NtlmCleanModule : public Module {
 public:
  const char* name() const override { return "Clean NTLMv2 duplicate"; }
  uint32_t    caps() const override { return CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override { phase_ = ASK; dirty_ = true; return true; }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    switch (phase_) {
      case ASK:
        // V1 confirmPopup: physical 'y' confirms, 'n' cancels. No nav, no toggle.
        if (dirty_) { drawAsk(d); dirty_ = false; }
        if (ctx.key == 'y' || ctx.nav == Nav::SELECT) {   // SELECT=yes (nav floor)
          if (!startClean()) {               // file missing -> result "File not found"
            phase_ = DONE; dirty_ = true;
          } else {
            phase_ = CLEAN; drawCleaner(d); lastUi_ = millis(); lastPct_ = 0;
          }
        } else if (ctx.key == 'n' || ctx.nav == Nav::BACK) {   // BACK=no
          msgT0_ = millis(); phase_ = CANCELMSG; drawAborted(d);
        }
        break;
      case CLEAN:
        // V1: BACKSPACE aborts mid-run (closes files, removes .tmp, "failed").
        if (ctx.nav == Nav::BACK) { abortClean(); ok_ = false; phase_ = DONE; dirty_ = true; break; }
        stepClean(d);
        break;
      case SWAP:
        stepSwap();
        if (phase_ == DONE) dirty_ = true;
        break;
      case CANCELMSG:
        if (millis() - msgT0_ >= 1500) return Tick::DONE;
        break;
      case DONE:
        if (dirty_) { drawResult(d); dirty_ = false; }
        if (ctx.nav == Nav::SELECT) return Tick::DONE;   // V1 waits ENTER
        break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; if (rf_) rf_.close(); if (wf_) wf_.close(); }

 private:
  enum Phase { ASK, CLEAN, SWAP, CANCELMSG, DONE };
  static constexpr const char* kPath = "/evil/NTLM/ntlm_hashes.txt";
  static constexpr size_t NTLM_MAX_SEEN = 60000;  // V1 cap: bound set size
  // Live heap floor for the dedup set. Each std::set<uint64_t> node is ~48B of
  // internal RAM, so the 60000 count cap alone is ~2-3MB -> on a device with
  // only a few KB free it OOMs/reboots mid-clean. Stop tracking new uniques
  // once free heap drops below this floor (house safety-valve value, see
  // mitm_proxy). Small/normal files never approach it, so happy-path dedup is
  // byte-for-byte unchanged; only pathological huge files degrade gracefully.
  static constexpr uint32_t NTLM_HEAP_FLOOR = 16 * 1024;

  static uint64_t fnv1a64_init() { return 1469598103934665603ULL; }
  static uint64_t fnv1a64_update(uint64_t h, const char* data, size_t len) {
    for (size_t i = 0; i < len; ++i) { h ^= (uint8_t)data[i]; h *= 1099511628211ULL; }
    return h;
  }

  // Open source + .tmp, reset stats. Returns false if source missing.
  bool startClean() {
    total_ = kept_ = dup_ = invalid_ = 0; ok_ = false; missing_ = false;
    seen_.clear();
    if (!storage().exists(kPath)) { missing_ = true; return false; }
    tmpPath_ = String(kPath) + ".tmp";
    bakPath_ = String(kPath) + ".bak";
    storage().remove(tmpPath_.c_str());               // V1: clear leftover .tmp
    storage().remove(bakPath_.c_str());               // V1: clear leftover .bak
    rf_ = storage().open(kPath, "r", false);
    if (!rf_) { missing_ = true; return false; }
    wf_ = storage().open(tmpPath_.c_str(), "w", true);
    if (!wf_) { rf_.close(); missing_ = true; return false; }
    fsize_ = rf_.size();
    return true;
  }

  // Process a batch of lines, throttled progress redraw (V1: ~150ms).
  void stepClean(Display& d) {
    for (int n = 0; n < 48 && rf_.available(); ++n) {
      String line = rf_.readStringUntil('\n');
      line.trim();
      total_++;                                        // V1: every read line counts
      if (line.length() < 10 || line.startsWith("-")) { invalid_++; continue; }
      int idx1 = line.indexOf("::");
      int idx2 = (idx1 >= 0) ? line.indexOf(":", idx1 + 2) : -1;
      if (idx1 < 0 || idx2 < 0) { invalid_++; continue; }
      const char* c = line.c_str();
      uint64_t h = fnv1a64_init();
      h = fnv1a64_update(h, c, (size_t)idx1);
      h = fnv1a64_update(h, "::", 2);
      h = fnv1a64_update(h, c + idx1 + 2, (size_t)(idx2 - (idx1 + 2)));
      if (seen_.find(h) == seen_.end()) {
        // Grow the dedup set only while under the count cap AND above the heap
        // floor, so insert() can never exhaust internal RAM (OOM/reboot). Past
        // either limit the line is still kept (dedup just stops tracking it),
        // exactly like V1's NTLM_MAX_SEEN behaviour.
        if (seen_.size() < NTLM_MAX_SEEN && ESP.getFreeHeap() > NTLM_HEAP_FLOOR)
          seen_.insert(h);
        wf_.println(line); kept_++;
      } else {
        dup_++;
      }
    }
    unsigned long now = millis();
    if (now - lastUi_ > 150) {
      int pct = (fsize_ > 0) ? (int)((rf_.position() * 100ULL) / fsize_) : 0;
      if (pct != lastPct_) { drawCleaner(d); lastPct_ = pct; }
      lastUi_ = now;
    }
    if (!rf_.available()) {                              // reading done -> finalize
      rf_.close(); wf_.close();
      lastPct_ = 100; drawCleaner(d);                   // show 100% like V1
      phase_ = SWAP;                                     // atomic rename swap
    }
  }

  // V1 crash-safe atomic swap (cleanDuplicatesUserDomain_UI): original -> .bak,
  // .tmp -> original, remove .bak; restore .bak on failure. Storage now has
  // rename()/remove(), so no stream-copy-back is needed.
  void stepSwap() {
    if (!storage().rename(kPath, bakPath_.c_str())) {    // original -> .bak
      storage().remove(tmpPath_.c_str());
      ok_ = false; phase_ = DONE; return;
    }
    if (!storage().rename(tmpPath_.c_str(), kPath)) {    // .tmp -> original
      storage().rename(bakPath_.c_str(), kPath);         // restore original
      storage().remove(tmpPath_.c_str());
      ok_ = false; phase_ = DONE; return;
    }
    storage().remove(bakPath_.c_str());                  // drop backup
    ok_ = true; phase_ = DONE;
  }

  void abortClean() {
    if (rf_) rf_.close();
    if (wf_) wf_.close();
    storage().remove(tmpPath_.c_str());
  }

  void drawAsk(Display& d) {
    int W = d.width(), H = d.height();
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int lineH = d.fontHeight();
    const char* l1 = "Clean NTLMv2"; const char* l2 = "Duplicates ? (y/n)";
    int x1 = (W - d.textWidth(l1)) / 2; if (x1 < 0) x1 = 0;   // center EACH line by its own measured width (old code used the full 2-line strlen -> off-screen)
    int x2 = (W - d.textWidth(l2)) / 2; if (x2 < 0) x2 = 0;
    d.text(x1, H / 2, l1);
    d.text(x2, H / 2 + lineH, l2);
    // Y/N buttons kept near the bottom edge (below the centred question on a tall screen).
    d.setText(color::Green, color::Black, lay::title(d)); d.text(W < 240 ? W / 4 : lay::px(d, 60), H - lay::px(d, 25), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(W < 240 ? W * 3 / 4 : W - lay::px(d, 60), H - lay::px(d, 25), "N");
    d.flush();
  }

  void drawAborted(Display& d) {
    int W = d.width(), H = d.height();
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text((W - 8 * lay::px(d, 9)) / 2, (H - d.fontHeight()) / 2, "Aborted.");
    d.flush();
  }

  // V1 drawCleanerUI("NTLMv2 Cleaner", "Reading + filtering...", pct, ...).
  void drawCleaner(Display& d) {
    d.clear(color::Black);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(0, lay::px(d, 2), "NTLMv2 Cleaner");
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); d.text(0, lay::px(d, 18), d.width() < 240 ? "Reading..." : "Reading + filtering...");
    const int barX = lay::px(d, 10), barY = lay::px(d, 36), barW = d.width() - lay::px(d, 20), barH = lay::px(d, 10);
    d.drawRect(barX, barY, barW, barH, color::DarkGray);
    int pct = lastPct_; if (pct < 0) pct = 0; if (pct > 100) pct = 100;
    int fillW = (barW - 2) * pct / 100;
    if (fillW > 0) d.fillRect(barX + 1, barY + 1, fillW, barH - 2, color::Green);
    char l[40];
    d.setText(theme().menuTextFocus, color::Black, lay::body(d));
    snprintf(l, sizeof l, "Progress: %d%%", pct); d.text(barX, barY + lay::px(d, 14), l);
    d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
    int lineH = d.fontHeight(), y = lay::px(d, 62);
    snprintf(l, sizeof l, "Total  : %lu", (unsigned long)total_);   d.text(0, y, l);              y += lineH;
    snprintf(l, sizeof l, "Kept   : %lu", (unsigned long)kept_);    d.text(0, y, l);              y += lineH;
    snprintf(l, sizeof l, "Dup    : %lu", (unsigned long)dup_);     d.text(0, y, l);              y += lineH;
    snprintf(l, sizeof l, "Invalid: %lu", (unsigned long)invalid_); d.text(0, y, l);
    d.setText(color::Yellow, color::Black, lay::body(d)); d.text(0, d.height() - lay::px(d, 13), "BACKSPACE: abort");
    d.flush();
  }

  void drawResult(Display& d) {
    d.clear(color::Black);
    if (missing_) {
      // V1 okPopup("File not found"): size 1.5, centered at H/2-20, blue "OK"
      // button centered at H/2+20 (CleanNTLMHashes evilFS().exists pre-check).
      int W = d.width(), H = d.height();
      const char* msg = "File not found";
      int startX = (W - (int)strlen(msg) * lay::px(d, 9)) / 2;   // V1: message.length()*9
      d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
      d.text(startX, H / 2 - lay::px(d, 20), msg);
      d.setText(color::Blue, color::Black, lay::title(d));
      d.text((W - lay::px(d, 18)) / 2, H / 2 + lay::px(d, 20), "OK");   // V1 blue OK button
      d.flush(); return;
    }
    d.setText(ok_ ? color::Green : color::Red, color::Black, lay::title(d));
    d.text(0, lay::px(d, 10), ok_ ? "Cleanup done!" : "Cleanup failed!");
    char l[40];
    d.setText(theme().menuTextUnfoc, color::Black, lay::body(d));
    int lineH = d.fontHeight(), y = lay::px(d, 40);
    snprintf(l, sizeof l, "Total  : %lu", (unsigned long)total_);   d.text(0, y, l);              y += lineH;
    snprintf(l, sizeof l, "Kept   : %lu", (unsigned long)kept_);    d.text(0, y, l);              y += lineH;
    snprintf(l, sizeof l, "Dup    : %lu", (unsigned long)dup_);     d.text(0, y, l);              y += lineH;
    snprintf(l, sizeof l, "Invalid: %lu", (unsigned long)invalid_); d.text(0, y, l);
    d.setText(color::Yellow, color::Black, lay::body(d)); d.text(0, d.height() - lay::px(d, 13), "ENTER: back");
    d.flush();
  }

  Phase phase_ = ASK;
  bool dirty_ = true, ok_ = false, missing_ = false;
  uint32_t total_ = 0, kept_ = 0, dup_ = 0, invalid_ = 0;
  std::set<uint64_t> seen_;
  fs::File rf_, wf_;
  String tmpPath_, bakPath_;
  size_t fsize_ = 0;
  unsigned long lastUi_ = 0, msgT0_ = 0;
  int lastPct_ = 0;
};

}  // namespace evil
