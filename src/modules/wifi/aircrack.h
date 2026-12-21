#pragma once
// Aircrack - faithful port of V1 evil_wpa2_passphrase_check_menu()
// (EvilCardputer-v-1-5-9.ino grep 38922). Restores the three V1 capabilities the
// earlier V2 draft dropped:
//   - dual-core IRAM SHA1 crack engine (~13 pw/s) in aircrack_engine.h,
//   - multi-AP per pcap: parse all BSSIDs, pick one or [ALL] crack all APs,
//   - "[ALL] Test all PCAPs" across /evil/handshakes.
// Pick a pcap (or [ALL]) + a wordlist from /evil, then crack. A hit is appended
// to /evil/cracked.txt as "SSID:pw" (V1 path/format). Device-agnostic: SD via
// storage(), screen via the Display facade, input via board(). The crack itself
// is intentionally blocking (FreeRTOS producer/consumer across both cores), as
// in V1; BACK aborts the running attack.
#include <Arduino.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/board.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay::px / lay::body / lay::title
#include "aircrack_engine.h"

namespace evil {

class AircrackModule : public Module {
 public:
  const char* name() const override { return "Aircrack"; }
  uint32_t    caps() const override { return CAP_SD; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override { (void)ctx; started_ = false; return true; }

  Tick loop(Context& ctx) override {
    if (!started_) { started_ = true; run(ctx.display); return Tick::DONE; }
    return Tick::DONE;
  }

 private:
  bool started_ = false;
  static constexpr const char* HS_DIR = "/evil/handshakes";
  static constexpr const char* WL_DIR = "/evil";

  // ---- input helpers (blocking, board-driven; mirrors V1 kp()) ----
  Nav waitNav() {
    Input* in = board().input;
    for (;;) { in->update(); Nav n = in->next(); if (n != Nav::NONE) return n; delay(8); }
  }

  // Blocking list selector. Returns index, or -1 on BACK.
  int menuSelect(Display& d, const char* title, const std::vector<String>& rows) {
    if (rows.empty()) return -1;
    int sel = 0; bool dirty = true;
    const int lh = lay::px(d, 14), top = lay::px(d, 16);
    Input* in = board().input;
    for (;;) {
      if (dirty) {
        d.clear(theme().menuBg);
        d.fillRect(0, 0, d.width(), lay::px(d, 14), theme().taskbarBg);
        d.setText(theme().taskbarText, theme().taskbarBg, lay::body(d)); d.text(lay::px(d, 3), lay::px(d, 3), title);
        int maxD = (d.height() - top - lay::px(d, 12)) / lh; if (maxD < 1) maxD = 1;
        int start = sel - maxD / 2; if (start < 0) start = 0;
        if (start > (int)rows.size() - maxD) start = (int)rows.size() - maxD; if (start < 0) start = 0;
        for (int i = 0; i < maxD && start + i < (int)rows.size(); ++i) {
          int idx = start + i, y = top + i * lh; bool f = (idx == sel);
          if (f) d.fillRect(0, y, d.width(), lh, theme().menuSelBg);
          d.setText(f ? theme().menuTextFocus : theme().menuTextUnfoc, f ? theme().menuSelBg : theme().menuBg, lay::title(d));
          String s = rows[idx]; int cap = lay::fit(26, d.width() / 6); if ((int)s.length() > cap) s = s.substring(0, cap);
          d.text(lay::px(d, 4), y + lay::px(d, 1), s.c_str());
        }
        d.flush(); dirty = false;
      }
      in->update(); Nav n = in->next();
      if (n == Nav::BACK)   return -1;
      if (n == Nav::SELECT) return sel;
      if (n == Nav::UP)   { sel = (sel - 1 + (int)rows.size()) % rows.size(); dirty = true; }
      if (n == Nav::DOWN) { sel = (sel + 1) % rows.size(); dirty = true; }
      delay(8);
    }
  }

  void msg(Display& d, const char* l1, const char* l2 = nullptr, Color c = color::White) {
    d.clear(theme().menuBg); d.setText(c, theme().menuBg, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 30), l1);
    if (l2) { d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 54), l2); }
    d.flush();
  }
  // V1 waitAndReturnToMenu: word-wrap, centered h+v, size1.5, menuTextUnfoc,
  // then AUTO-return after a fixed 1500ms with NO keypress.
  void waitAndReturn(Display& d, const char* message) {
    const int sw = d.width(), sh = d.height();
    const int charWidth = lay::px(d, 10);     // V1 approx char width at size1.5
    const int maxCharsPerLine = sw / charWidth;
    d.clear(theme().menuBg);
    std::vector<String> lines;
    String cur = "";
    String msgs = message;
    for (int i = 0; i < (int)msgs.length(); i++) {
      char ch = msgs.charAt(i);
      if (ch == ' ' && (int)cur.length() >= maxCharsPerLine) { lines.push_back(cur); cur = ""; }
      cur += ch;
      if ((int)cur.length() >= maxCharsPerLine) {
        int ls = cur.lastIndexOf(' ');
        if (ls != -1) { lines.push_back(cur.substring(0, ls)); cur = cur.substring(ls + 1); }
        else          { lines.push_back(cur); cur = ""; }
      }
    }
    if (cur.length() > 0) lines.push_back(cur);
    int totalH = (int)lines.size() * lay::px(d, 12);
    int startY = (sh - totalH) / 2;
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    for (int i = 0; i < (int)lines.size(); i++) {
      int lw = (int)lines[i].length() * charWidth;
      int startX = (sw - lw) / 2; if (startX < 0) startX = 0;
      d.text(startX, startY + i * lay::px(d, 12), lines[i].c_str());
    }
    d.flush();
    delay(1500);
  }

  // V1 per-AP attack header: 7-line block at cursor(5,0) size1.5 (6 lines when
  // the AP x/y line is suppressed for a single AP).
  void drawAttackHeader(Display& d, bool showAp, int apIdx, int apTotal,
                        const char* ssid, const char* apMac, const char* wlName) {
    d.clear(theme().menuBg);
    d.setText(color::White, theme().menuBg, lay::title(d));
    int y = 0; char l[48];
    if (showAp) { snprintf(l, sizeof l, "AP %d/%d", apIdx, apTotal); d.text(lay::px(d, 5), y, l); y += lay::px(d, 12); }
    d.text(lay::px(d, 5), y, "Dual-Core Attack");      y += lay::px(d, 12);
    d.text(lay::px(d, 5), y, "--------------------");  y += lay::px(d, 12);
    snprintf(l, sizeof l, "SSID: %s", ssid);   d.text(lay::px(d, 5), y, l); y += lay::px(d, 12);
    snprintf(l, sizeof l, "AP: %s", apMac);     d.text(lay::px(d, 5), y, l); y += lay::px(d, 12);
    snprintf(l, sizeof l, "WL: %s", wlName);    d.text(lay::px(d, 5), y, l); y += lay::px(d, 12);
    d.text(lay::px(d, 5), y, "Starting...");
    d.flush();
  }

  std::vector<String> listExt(const char* dir, const char* ext) {
    std::vector<String> out;
    fs::File dd = storage().open(dir, "r", false);
    if (!dd) return out;
    fs::File e;
    while ((e = dd.openNextFile())) {
      if (!e.isDirectory()) { String n = e.name(); int s = n.lastIndexOf('/'); if (s >= 0) n = n.substring(s + 1);
        if (n.endsWith(ext)) out.push_back(n); }
      e.close();
    }
    dd.close();
    return out;
  }

  // ---- result persistence (V1: /evil/cracked.txt, "SSID:pw") ----
  void saveCracked(const char* ssid, const char* pw) {
    storage().appendLine("/evil/cracked.txt", String(ssid) + ":" + pw);
    Serial.printf("[WPA2] Saved to /evil/cracked.txt: %s:%s\n", ssid, pw);
  }

  // ===== dual-core wordlist attack for one prepared handshake =====
  // Returns true + found_pw on success. BACK aborts. (V1 evil_wpa2_wordlist_attack)
  bool wordlistAttack(Display& d, const wpa2crack::evil_wpa2_hs_t& hs,
                      const String& wlPath, char* out_pw, size_t out_sz) {
    using namespace wpa2crack;
    fs::File f = storage().open(wlPath.c_str(), "r", false);
    if (!f) return false;

    EvilWordlistReader reader;
    if (!reader.init(&f)) { f.close(); return false; }

    EvilCrackShared shared; memset(&shared, 0, sizeof(shared));
    shared.hs = &hs;
    shared.queue = xQueueCreate(CRACK_QUEUE_DEPTH, sizeof(EvilPwEntry));
    shared.done_sem = xSemaphoreCreateBinary();
    if (!shared.queue || !shared.done_sem) {
      reader.deinit(); f.close();
      if (shared.queue) vQueueDelete(shared.queue);
      if (shared.done_sem) vSemaphoreDelete(shared.done_sem);
      return false;
    }

    uint32_t savedFreq = getCpuFrequencyMhz();
    setCpuFrequencyMhz(240);

    // #83: if the worker task can't be created (OOM), don't crash and don't
    // block 5s on a semaphore nobody will ever give. The producer-core overflow
    // path below already cracks every password single-core as a fallback.
    TaskHandle_t workerHandle = NULL;
    if (xTaskCreatePinnedToCore(evil_crack_worker, "wpa2crack", 8192, &shared, 1, &workerHandle, 0) != pdPASS)
      workerHandle = NULL;

    uint32_t t0 = millis(), lastUi = 0;
    char line[EVIL_WPA2_PASS_MAX];
    bool found = false;
    uint32_t prodYield = 0;   // #83: producer-core yield cadence (match the worker)
    Input* in = board().input;

    while (reader.nextLine(line, EVIL_WPA2_PASS_MAX - 1)) {
      size_t n = strlen(line);
      if (n < 8 || n > 63) continue;

      in->update();
      if (in->next() == Nav::BACK) { shared.abort = true; break; }
      if (shared.found) { found = true; break; }

      EvilPwEntry entry; memcpy(entry.pw, line, n + 1); entry.len = (uint8_t)n;
      // #83: only hand off to the worker when it actually exists; with no worker
      // the queue is never drained, so xQueueSend would succeed for the first
      // CRACK_QUEUE_DEPTH entries and those passwords would be silently dropped.
      // Short-circuit straight to the producer-core crack path in that case.
      if (!workerHandle || xQueueSend(shared.queue, &entry, 0) != pdTRUE) {
        // no worker, or queue full: crack on producer core too
        if (evil_try_password(shared, line, (uint8_t)n)) { shared.found = true; memcpy(shared.found_pw, line, n + 1); found = true; break; }
        __atomic_fetch_add(&shared.attempts, 1, __ATOMIC_RELAXED);
        if (CRACK_YIELD_MS > 0 && ++prodYield >= CRACK_YIELD_EVERY) { prodYield = 0; vTaskDelay(pdMS_TO_TICKS(CRACK_YIELD_MS)); }
      }

      uint32_t now = millis();
      if (now - lastUi >= CRACK_UI_INTERVAL_MS) {
        lastUi = now;
        uint32_t att = shared.attempts, dt = now - t0;
        float speed = dt ? att * 1000.0f / dt : 0;
        d.clear(theme().menuBg);
        d.setText(theme().menuTextFocus, theme().menuBg, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 5), "WPA2 Dual-Core Crack");
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
        char l[48];
        snprintf(l, sizeof l, "SSID: %s", hs.ssid); d.text(lay::px(d, 5), lay::px(d, 28), l);
        snprintf(l, sizeof l, "Try : %s", line); d.text(lay::px(d, 5), lay::px(d, 46), l);
        snprintf(l, sizeof l, "Cnt : %lu", (unsigned long)att); d.text(lay::px(d, 5), lay::px(d, 64), l);
        snprintf(l, sizeof l, "Speed: %.1f/s", speed); d.text(lay::px(d, 5), lay::px(d, 82), l);
        if (speed > 0) { d.setText(color::DarkGray, theme().menuBg, lay::title(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "[BACK] to abort"); }
        d.flush();
        Serial.printf("[WPA2] %lu tested (%.1f/s)\n", (unsigned long)att, speed);
        evilWdtFeed();
      }
    }

    if (workerHandle) {
      EvilPwEntry poison; memset(&poison, 0, sizeof(poison)); poison.len = 0;
      xQueueSend(shared.queue, &poison, pdMS_TO_TICKS(2000));
      xSemaphoreTake(shared.done_sem, pdMS_TO_TICKS(5000));
    }
    if (shared.found) found = true;
    setCpuFrequencyMhz(savedFreq);

    // V1 dedicated result screen: cursor(5,10) size1.5, tries + elapsed, 8s dwell.
    if (found) {
      Serial.printf("[WPA2] FOUND: %s (%lu tries)\n", shared.found_pw, (unsigned long)shared.attempts);
      uint32_t dt = millis() - t0;
      d.clear(theme().menuBg);
      d.setText(color::White, theme().menuBg, lay::title(d));
      d.text(lay::px(d, 5), lay::px(d, 10), "PASSWORD FOUND!");
      d.text(lay::px(d, 5), lay::px(d, 22), "--------------------");
      d.text(lay::px(d, 5), lay::px(d, 34), shared.found_pw);
      char l[32];
      snprintf(l, sizeof l, "%lu tries", (unsigned long)shared.attempts); d.text(lay::px(d, 5), lay::px(d, 58), l);
      snprintf(l, sizeof l, "Time: %lus", (unsigned long)(dt / 1000));     d.text(lay::px(d, 5), lay::px(d, 70), l);
      d.flush();
      delay(8000);
    }

    if (found && out_pw && out_sz) { strncpy(out_pw, shared.found_pw, out_sz - 1); out_pw[out_sz - 1] = '\0'; }

    vQueueDelete(shared.queue);
    vSemaphoreDelete(shared.done_sem);
    reader.deinit();
    f.close();
    return found;
  }

  // crack every valid AP of one pcap (used by [ALL] PCAPs mode). returns #found.
  int crackPcap(Display& d, const String& pcapPath, const String& wlPath, const String& wlName,
                int totalAps, int apOffset) {
    using namespace wpa2crack;
    PcapHsEntry entries[MAX_HS_PER_PCAP]; bool hasBeacon = false;
    int apCount = parsePcapMultiHS(pcapPath, entries, MAX_HS_PER_PCAP, hasBeacon);
    std::vector<int> valid;
    for (int i = 0; i < apCount; i++) if (entries[i].paired && entries[i].ssid[0]) valid.push_back(i);
    if (valid.empty()) return 0;

    int found = 0;
    for (int ai = 0; ai < (int)valid.size(); ai++) {
      const PcapHsEntry& e = entries[valid[ai]];
      Serial.printf("[WPA2] Cracking AP %d/%d: SSID='%s'\n", apOffset + ai + 1, totalAps, e.ssid);
      evil_wpa2_hs_t hs;
      if (!evil_wpa2_extract_by_bssid(pcapPath, e.bssid, e.ssid, hs)) { Serial.printf("[WPA2] Failed to extract HS for %s, skipping\n", e.ssid); continue; }
      char apm[18]; macToStr(hs.ap, apm);
      drawAttackHeader(d, true, apOffset + ai + 1, totalAps, hs.ssid, apm, wlName.c_str());
      delay(300);
      char pw[EVIL_WPA2_PASS_MAX]; pw[0] = '\0';
      bool ok = wordlistAttack(d, hs, wlPath, pw, sizeof pw);
      Serial.printf("[WPA2] %s -> %s\n", e.ssid, ok ? "FOUND" : "NOT FOUND");
      if (ok && pw[0]) {
        found++; saveCracked(e.ssid, pw);
        msg(d, (String("CRACKED: ") + e.ssid).c_str(), (String("PW: ") + pw).c_str(), color::Green); delay(2000);
      }
    }
    return found;
  }

  // #83 headless crack for serial repro (see the sentinel hook in run()). Picks the
  // first pcap and a wordlist, traces every step on serial so a crash can be located.
  void debugAutoCrack(Display& d, std::vector<String>& files) {
    using namespace wpa2crack;
    Serial.printf("[ACDBG] start heap=%u files=%d\n", (unsigned)ESP.getFreeHeap(), (int)files.size());
    String wlPath;
    const char* cand[] = { "/evil/wpa_wordlist.txt", "/evil/wpa_wordlist_big.txt" };
    for (auto c : cand) if (storage().exists(c)) { wlPath = c; break; }
    if (!wlPath.length()) { std::vector<String> wls = listExt(WL_DIR, ".txt"); if (!wls.empty()) wlPath = String(WL_DIR) + "/" + wls[0]; }
    if (!wlPath.length()) { Serial.println("[ACDBG] no wordlist"); waitAndReturn(d, "ACDBG: no wordlist"); return; }
    String pcapPath = String(HS_DIR) + "/" + files[0];
    Serial.printf("[ACDBG] pcap=%s wl=%s\n", pcapPath.c_str(), wlPath.c_str());
    PcapHsEntry entries[MAX_HS_PER_PCAP]; bool hb = false;
    int apCount = parsePcapMultiHS(pcapPath, entries, MAX_HS_PER_PCAP, hb);
    Serial.printf("[ACDBG] parsed apCount=%d hasBeacon=%d heap=%u\n", apCount, hb, (unsigned)ESP.getFreeHeap());
    int vi = -1; for (int i = 0; i < apCount; i++) if (entries[i].paired && entries[i].ssid[0]) { vi = i; break; }
    if (vi < 0) { Serial.println("[ACDBG] no paired HS with SSID"); waitAndReturn(d, "ACDBG: no paired HS"); return; }
    evil_wpa2_hs_t hs;
    if (!evil_wpa2_extract_by_bssid(pcapPath, entries[vi].bssid, entries[vi].ssid, hs)) { Serial.println("[ACDBG] extract failed"); waitAndReturn(d, "ACDBG: extract fail"); return; }
    char apm[18]; macToStr(hs.ap, apm);
    Serial.printf("[ACDBG] extracted ssid=%s ap=%s eapol_len=%d heap=%u -> wordlistAttack\n", hs.ssid, apm, hs.eapol_len, (unsigned)ESP.getFreeHeap());
    drawAttackHeader(d, false, 1, 1, hs.ssid, apm, "autocrack");
    delay(200);
    char pw[EVIL_WPA2_PASS_MAX]; pw[0] = '\0';
    bool ok = wordlistAttack(d, hs, wlPath, pw, sizeof pw);
    Serial.printf("[ACDBG] done result=%s pw=%s heap=%u\n", ok ? "FOUND" : "NOTFOUND", ok ? pw : "-", (unsigned)ESP.getFreeHeap());
    waitAndReturn(d, ok ? (String("ACDBG FOUND: ") + pw).c_str() : "ACDBG: not found");
  }

  // ===== main flow (V1 evil_wpa2_passphrase_check_menu) =====
  void run(Display& d) {
    using namespace wpa2crack;

    // #83: heap-floor guard. The dual-core engine needs an 8KB worker stack +
    // 4KB wordlist buffer + 2KB pcap record + the queue; bail with a clean
    // screen instead of crashing if the heap is too low to bring the crack up.
    if (ESP.getFreeHeap() < 40 * 1024) { waitAndReturn(d, "Low memory: free some RAM and retry"); return; }

    // Step 1: list pcaps + [ALL]
    std::vector<String> files = listExt(HS_DIR, ".pcap");
    if (files.empty()) { waitAndReturn(d, "No PCAP found"); return; }

    // #83 repro/regression hook: when /evil/handshakes/_autocrack exists, crack the
    // first pcap against wpa_wordlist.txt WITHOUT the blocking menuSelect, emitting a
    // serial trace at each step so the hardware "crash au lancement" can be reproduced
    // and bisected over serial (the menus otherwise stop the serial harness). Harmless
    // in production: the sentinel never exists there. Remove the file to use the menu.
    if (storage().exists("/evil/handshakes/_autocrack")) { debugAutoCrack(d, files); return; }

    std::vector<String> pcapMenu; pcapMenu.push_back("[ALL] Test all PCAPs");
    for (auto& fn : files) pcapMenu.push_back(fn);
    int pcapChoice = menuSelect(d, "Select PCAP", pcapMenu);
    if (pcapChoice < 0) { waitAndReturn(d, "Cancelled"); return; }
    bool allPcaps = (pcapChoice == 0);

    // Step 2: wordlist
    std::vector<String> wls = listExt(WL_DIR, ".txt");
    if (wls.empty()) { waitAndReturn(d, "No wordlist in /evil/"); return; }
    int wlIdx = menuSelect(d, "Select Wordlist", wls);
    if (wlIdx < 0) { waitAndReturn(d, "Cancelled"); return; }
    String wlPath = String(WL_DIR) + "/" + wls[wlIdx];
    Serial.printf("[WPA2] Wordlist: %s\n", wlPath.c_str());

    // Step 3: [ALL] PCAPs mode
    if (allPcaps) {
      int totalAps = 0;
      for (auto& fn : files) {
        PcapHsEntry tmp[MAX_HS_PER_PCAP]; bool b = false;
        int c = parsePcapMultiHS(String(HS_DIR) + "/" + fn, tmp, MAX_HS_PER_PCAP, b);
        for (int i = 0; i < c; i++) if (tmp[i].paired && tmp[i].ssid[0]) totalAps++;
      }
      if (totalAps == 0) { waitAndReturn(d, "No valid HS in any PCAP"); return; }
      char hdr[40]; snprintf(hdr, sizeof hdr, "%d PCAPs, %d APs", (int)files.size(), totalAps);
      msg(d, "ALL mode", hdr, color::Cyan); delay(1000);
      int totalFound = 0, apOffset = 0;
      for (auto& fn : files) {
        String path = String(HS_DIR) + "/" + fn;
        Serial.printf("[WPA2] Processing: %s\n", fn.c_str());
        PcapHsEntry tmp[MAX_HS_PER_PCAP]; bool b = false;
        int c = parsePcapMultiHS(path, tmp, MAX_HS_PER_PCAP, b);
        int validInThis = 0; for (int i = 0; i < c; i++) if (tmp[i].paired && tmp[i].ssid[0]) validInThis++;
        if (validInThis > 0) { totalFound += crackPcap(d, path, wlPath, wls[wlIdx], totalAps, apOffset); apOffset += validInThis; }
      }
      char done[48]; snprintf(done, sizeof done, "Done: %d/%d cracked", totalFound, totalAps);
      waitAndReturn(d, done);
      return;
    }

    // Step 3b: single pcap
    String pcapPath = String(HS_DIR) + "/" + files[pcapChoice - 1];
    Serial.printf("[WPA2] Selected: %s\n", pcapPath.c_str());
    msg(d, "Parsing PCAP...", files[pcapChoice - 1].c_str(), color::Cyan);
    PcapHsEntry entries[MAX_HS_PER_PCAP]; bool hasBeacon = false;
    int apCount = parsePcapMultiHS(pcapPath, entries, MAX_HS_PER_PCAP, hasBeacon);
    std::vector<int> valid;
    for (int i = 0; i < apCount; i++) if (entries[i].paired && entries[i].ssid[0]) valid.push_back(i);
    if (valid.empty()) { waitAndReturn(d, "No valid HS/SSID"); return; }
    Serial.printf("[WPA2] Found %d valid AP(s)\n", (int)valid.size());

    int apSel = 0; bool crackAll = false;
    if (valid.size() > 1) {
      std::vector<String> apMenu; apMenu.push_back("[ALL] Crack all APs");
      for (int vi : valid) {
        char b[18]; macToStr(entries[vi].bssid, b);
        String label = String(entries[vi].ssid) + " (" + b + ")";
        if (entries[vi].hasM3 && entries[vi].hasM4) label += " 4W";
        apMenu.push_back(label);
      }
      int apChoice = menuSelect(d, "Select AP", apMenu);
      if (apChoice < 0) { waitAndReturn(d, "Cancelled"); return; }
      if (apChoice == 0) crackAll = true; else apSel = apChoice - 1;
    }

    int startAp = crackAll ? 0 : apSel;
    int endAp   = crackAll ? (int)valid.size() : (apSel + 1);
    int found = 0;
    for (int ai = startAp; ai < endAp; ai++) {
      const PcapHsEntry& e = entries[valid[ai]];
      Serial.printf("[WPA2] Cracking AP %d/%d: SSID='%s'\n", ai - startAp + 1, endAp - startAp, e.ssid);
      evil_wpa2_hs_t hs;
      if (!evil_wpa2_extract_by_bssid(pcapPath, e.bssid, e.ssid, hs)) {
        Serial.printf("[WPA2] Failed to extract HS for %s, skipping\n", e.ssid);
        if (crackAll) continue;
        waitAndReturn(d, "HS extract failed"); return;
      }
      char apm[18]; macToStr(hs.ap, apm);
      bool showAp = (crackAll || (endAp - startAp > 1));
      drawAttackHeader(d, showAp, ai - startAp + 1, endAp - startAp, hs.ssid, apm, wls[wlIdx].c_str());
      delay(300);
      char pw[EVIL_WPA2_PASS_MAX]; pw[0] = '\0';
      bool ok = wordlistAttack(d, hs, wlPath, pw, sizeof pw);
      Serial.printf("[WPA2] %s -> %s\n", e.ssid, ok ? "FOUND" : "NOT FOUND");
      if (ok && pw[0]) {
        found++; saveCracked(e.ssid, pw);
        msg(d, (String("CRACKED: ") + e.ssid).c_str(), (String("PW: ") + pw).c_str(), color::Green);
        if (!crackAll) { delay(3000); waitAndReturn(d, "Password Found!"); return; }
        delay(2000);
      }
    }
    char done[48];
    if (crackAll) snprintf(done, sizeof done, "Done: %d/%d cracked", found, endAp - startAp);
    else          snprintf(done, sizeof done, "No match found");
    waitAndReturn(d, done);
  }
};

}  // namespace evil
