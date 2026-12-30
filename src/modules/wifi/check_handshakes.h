#pragma once
// Check Handshakes - faithful port of V1 checkHandshakes()/viewPcapDetails()/
// showPcapInfo()/analyzeAllPcaps()/parsePcapMultiHS(). Lists the .pcap captures
// under /evil/handshakes; SELECT on a file shows the per-AP 4-way/PMKID synthesis
// (with inter-file . / ; browsing and corrupt-PCAP delete), SELECT on [ALL] runs
// the full-folder summary scan. A self-contained multi-AP parser lives here (V1
// parsePcapMultiHS) so the shared single-AP pcap_hs.h (used by Aircrack) is left
// untouched. Device-agnostic (no radio; SD only).
#include <Arduino.h>
#include "../../core/sd_card.h"
#include <esp_task_wdt.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"   // responsive lay::px / lay::title

namespace evil {

class CheckHandshakesModule : public Module {
 public:
  const char* name() const override { return "Check Handshakes"; }
  uint32_t    caps() const override { return CAP_SD; }
  uint16_t    heapBudgetK() const override { return 14; }

  // ---- V1 parsePcapMultiHS: all handshakes grouped by BSSID ----
  static const int MAX_HS = 12;
  struct HsEntry {
    uint8_t  bssid[6];
    uint8_t  sta[6];
    char     ssid[33];
    bool     hasM1, hasM2, hasM3, hasM4;
    bool     paired;
    bool     hasPMKID;
    uint64_t replay_m1;
    uint8_t  anonce[32];
  };

  bool enter(Context& ctx) override {
    loadFiles();
    sel_ = 0; view_ = LIST; dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    switch (view_) {
      case LIST: {
        switch (ctx.nav) {
          case Nav::BACK:   return Tick::DONE;  // #32: exit straight to menu, no yes/no "Return to menu" popup
          case Nav::UP:     sel_ = (sel_ - 1 + (int)files_.size()) % files_.size(); dirty_ = true; break;  // ';' prev
          case Nav::DOWN:   sel_ = (sel_ + 1) % files_.size(); dirty_ = true; break;                       // '.' next
          case Nav::SELECT:
            if (files_[sel_] == "ALL") { runAll(ctx); }        // analyzeAllPcaps -> stays in list
            else { showInfo(ctx, sel_); }                       // viewPcapDetails
            break;
          default: break;
        }
        if (dirty_) { drawList(ctx); dirty_ = false; }
        return Tick::CONTINUE;
      }
      case DETAIL: {
        if (ctx.nav == Nav::BACK) { view_ = LIST; dirty_ = true; drawList(ctx); }       // bk -> list
        else if (ctx.nav == Nav::DOWN) { stepDetail(ctx, true); }                        // '.' next
        else if (ctx.nav == Nav::UP)   { stepDetail(ctx, false); }                       // ';' prev
        return Tick::CONTINUE;
      }
      case ALLSUM: {
        if (ctx.nav == Nav::BACK) { view_ = LIST; dirty_ = true; drawList(ctx); }        // waits BACKSPACE
        return Tick::CONTINUE;
      }
      case CORRUPT_CONFIRM: {
        // V1 confirmPopup: direct y/n. 'n' re-shows the same corrupt file (loops).
        if (ctx.key == 'y' || ctx.key == 'Y' || ctx.nav == Nav::SELECT) {   // SELECT = Nav alias for keyboard-less devices (StickS3/StickC/Fire)
          String path = fullPath(files_[sel_]);
          evilFS().remove(path.c_str());
          String nm = files_[sel_];
          files_.erase(files_.begin() + sel_);
          drawPopup(ctx.display, String("Deleted:\n") + nm);
          view_ = DELETED_MSG;
        } else if (ctx.key == 'n' || ctx.key == 'N' || ctx.nav == Nav::BACK) {   // BACK = Nav alias (cancel) for keyboard-less devices
          // Cancel: back to the list. (V1 re-entered showPcapInfo on the same corrupt file, which
          // just re-showed this same "Delete?" prompt forever -> the user could never answer N.)
          view_ = LIST; dirty_ = true; drawList(ctx);
        }
        return Tick::CONTINUE;
      }
      case DELETED_MSG: {
        if (ctx.key == 'y' || ctx.key == 'Y' || ctx.key == 'n' || ctx.key == 'N'
            || ctx.nav == Nav::SELECT || ctx.nav == Nav::BACK) {   // Nav alias (dismiss) for keyboard-less devices (StickS3/StickC/Fire)
          // V1 viewPcapDetails continues: no real file left -> back to list
          if (!anyRealFile()) { view_ = LIST; dirty_ = true; drawList(ctx); return Tick::CONTINUE; }
          if (sel_ >= (int)files_.size()) sel_ = (int)files_.size() - 1;
          while (sel_ >= 0 && files_[sel_] == "ALL") sel_ = (sel_ + 1) % (int)files_.size();
          showInfo(ctx, sel_);
        }
        return Tick::CONTINUE;
      }
    }
    return Tick::CONTINUE;
  }

 private:
  enum View { LIST, DETAIL, ALLSUM, CORRUPT_CONFIRM, DELETED_MSG };

  // -------- file list (V1 loadPcapFiles: ".pcap" only) --------
  void loadFiles() {
    files_.clear(); files_.push_back("ALL");
    fs::File dir = storage().open("/evil/handshakes", "r", false);
    if (dir) { fs::File e;
      while ((e = dir.openNextFile())) {
        if (!e.isDirectory()) { String n = e.name(); int s = n.lastIndexOf('/'); if (s >= 0) n = n.substring(s + 1);
          if (n.endsWith(".pcap")) files_.push_back(n); }
        e.close();
      }
      dir.close();
    }
  }
  static String fullPath(const String& n) { return n.startsWith("/") ? n : String("/evil/handshakes/") + n; }
  bool anyRealFile() const { for (auto& f : files_) if (f != "ALL") return true; return false; }

  // -------- V1 findOrAddBssid --------
  static int findOrAddBssid(HsEntry* e, int& count, const uint8_t bssid[6]) {
    for (int i = 0; i < count; i++) if (memcmp(e[i].bssid, bssid, 6) == 0) return i;
    if (count >= MAX_HS) return -1;
    int idx = count++;
    memset(&e[idx], 0, sizeof(HsEntry));
    memcpy(e[idx].bssid, bssid, 6);
    return idx;
  }

  // -------- V1 parsePcapMultiHS (2048-byte record buffer, multi-AP) --------
  static int parseMulti(const String& path, HsEntry* entries, bool& hasBeacon) {
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return 0;
    hasBeacon = false;
    int count = 0;
    uint8_t ghdr[24];
    if (f.read(ghdr, 24) != 24) { f.close(); return 0; }
    if (!(ghdr[0] == 0xD4 && ghdr[1] == 0xC3 && ghdr[2] == 0xB2 && ghdr[3] == 0xA1)) { f.close(); return 0; }

    const size_t MAX_REC = 2048;
    uint8_t* rec = (uint8_t*)malloc(MAX_REC);
    if (!rec) { f.close(); return 0; }

    while (f.available() >= 16) {
      uint8_t rh[16];
      if (f.read(rh, 16) != 16) break;
      uint32_t incl_len = (uint32_t)rh[8] | ((uint32_t)rh[9] << 8) | ((uint32_t)rh[10] << 16) | ((uint32_t)rh[11] << 24);
      if (incl_len == 0 || incl_len > MAX_REC) {
        if (incl_len > 0 && incl_len <= 65535) { f.seek(f.position() + incl_len); continue; }
        break;
      }
      if (f.read(rec, incl_len) != (int)incl_len) break;

      // ---- Beacon: SSID per BSSID ----
      if (incl_len >= 36) {
        uint16_t fc = (uint16_t)rec[0] | ((uint16_t)rec[1] << 8);
        uint8_t ftype = (fc & 0x000C) >> 2, fsub = (fc & 0x00F0) >> 4;
        if (ftype == 0x00 && fsub == 0x08) {
          hasBeacon = true;
          const uint8_t* bssid = rec + 16;
          int idx = findOrAddBssid(entries, count, bssid);
          if (idx >= 0 && entries[idx].ssid[0] == '\0') {
            uint32_t off = 24 + 12;
            while (off + 2 <= incl_len) {
              uint8_t id = rec[off], il = rec[off + 1]; off += 2;
              if (off + il > incl_len) break;
              if (id == 0x00 && il > 0 && il <= 32) { memcpy(entries[idx].ssid, rec + off, il); entries[idx].ssid[il] = '\0'; break; }
              off += il;
            }
          }
        }
      }

      // ---- SNAP + EAPOL (scan whole frame, as V1) ----
      int snapOff = -1;
      for (uint32_t i = 0; i + 8 <= incl_len; i++) {
        if (rec[i] == 0xAA && rec[i + 1] == 0xAA && rec[i + 2] == 0x03 && rec[i + 3] == 0x00 &&
            rec[i + 4] == 0x00 && rec[i + 5] == 0x00 && rec[i + 6] == 0x88 && rec[i + 7] == 0x8E) { snapOff = (int)i; break; }
      }
      if (snapOff < 0) continue;

      const uint8_t* eapol = rec + snapOff + 8;
      uint32_t eapolAvail = incl_len - (snapOff + 8);
      if (eapolAvail < 99) continue;
      if (eapol[1] != 0x03) continue;

      const uint8_t* key = eapol + 4;
      uint16_t ki = ((uint16_t)key[1] << 8) | key[2];
      bool ack = ki & 0x0080, mic = ki & 0x0100, install = ki & 0x0040, secure = ki & 0x0200;

      const uint8_t* addr1 = rec + 4;
      const uint8_t* addr2 = rec + 10;
      uint64_t replay = 0; for (int i = 0; i < 8; i++) replay = (replay << 8) | key[5 + i];

      if (ack && !mic) {                              // M1
        int idx = findOrAddBssid(entries, count, addr2);
        if (idx >= 0) {
          entries[idx].hasM1 = true; entries[idx].replay_m1 = replay;
          memcpy(entries[idx].sta, addr1, 6); memcpy(entries[idx].anonce, key + 13, 32);
          if (!entries[idx].hasPMKID && eapolAvail > 99) {
            uint16_t kdLen = ((uint16_t)key[93] << 8) | key[94];
            if (kdLen >= 20 && (snapOff + 8 + 4 + 95 + kdLen) <= (int)incl_len) {
              const uint8_t* kd = key + 95;
              for (uint32_t k = 0; k + 6 <= kdLen; k++) {
                if (kd[k] == 0xDD && kd[k + 2] == 0x00 && kd[k + 3] == 0x0F && kd[k + 4] == 0xAC && kd[k + 5] == 0x04) { entries[idx].hasPMKID = true; break; }
              }
            }
          }
        }
      }
      if (!ack && mic && !install && !secure) {       // M2
        int idx = findOrAddBssid(entries, count, addr1);
        if (idx >= 0) {
          entries[idx].hasM2 = true;
          if (entries[idx].hasM1 && replay == entries[idx].replay_m1 && memcmp(addr2, entries[idx].sta, 6) == 0) entries[idx].paired = true;
        }
      }
      if (ack && mic && install && secure) {          // M3
        int idx = findOrAddBssid(entries, count, addr2); if (idx >= 0) entries[idx].hasM3 = true;
      }
      if (!ack && mic && !install && secure) {        // M4
        int idx = findOrAddBssid(entries, count, addr1); if (idx >= 0) entries[idx].hasM4 = true;
      }
    }
    free(rec);
    f.close();
    return count;
  }

  // -------- V1 showPcapInfo --------
  void showInfo(Context& ctx, int index) {
    Display& d = ctx.display;
    String entry = files_[index];
    HsEntry entries[MAX_HS];
    bool hasBeacon = false;
    int hsCount = parseMulti(fullPath(entry), entries, hasBeacon);

    if (hsCount == 0 && !hasBeacon) {                 // corrupt -> confirm delete
      sel_ = index;
      drawPopup(d, String("Corrupt PCAP\n") + entry + "\nDelete file?");
      view_ = CORRUPT_CONFIRM;
      return;
    }

    int validCount = 0;
    for (int i = 0; i < hsCount; i++)
      if (entries[i].paired || (entries[i].hasM1 && entries[i].hasM2) || entries[i].hasPMKID) validCount++;

    // real pcap index/count (exclude "ALL")
    int realCount = 0, realIdx = 0;
    for (int i = 0; i < (int)files_.size(); i++) {
      if (files_[i] != "ALL") { realCount++; if (i < index) realIdx++; }
    }

    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    char l[64];
    snprintf(l, sizeof(l), "[%d/%d] %s", realIdx + 1, realCount, entry.c_str());
    d.text(lay::px(d, 5), 0, l);

    int y = lay::px(d, 14);
    snprintf(l, sizeof(l), "Beacon:%s  APs:%d  Valid:%d", hasBeacon ? "Y" : "N", hsCount, validCount);
    d.text(lay::px(d, 5), y, l); y += lay::px(d, 12);

    int maxShow = hsCount < 5 ? hsCount : 5;
    for (int i = 0; i < maxShow; i++) {
      char mac[18];
      snprintf(mac, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
               entries[i].bssid[0], entries[i].bssid[1], entries[i].bssid[2],
               entries[i].bssid[3], entries[i].bssid[4], entries[i].bssid[5]);
      bool valid = entries[i].paired || (entries[i].hasM1 && entries[i].hasM2) || entries[i].hasPMKID;
      const char* status = valid ? (entries[i].paired ? "OK*" : "OK") : "NO";
      snprintf(l, sizeof(l), "%s %s [%s]", status, entries[i].ssid[0] ? entries[i].ssid : mac, entries[i].hasPMKID ? "P" : "4W");
      d.text(lay::px(d, 5), y, l); y += lay::px(d, 11);
    }
    if (hsCount > maxShow) { snprintf(l, sizeof(l), "... +%d more", hsCount - maxShow); d.text(lay::px(d, 5), y, l); y += lay::px(d, 11); }
    if (hsCount == 0) { d.text(lay::px(d, 5), y, "No EAPOL found"); y += lay::px(d, 11); }

    d.drawRect(0, y, d.width(), lay::px(d, 2), (validCount > 0) ? color::Green : color::Red);

    d.setText(color::DarkGray, color::Black, lay::title(d));
    d.text(lay::px(d, 5), d.height() - lay::px(d, 10), "[;]prev [.]next [bk]back");
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.flush();
    view_ = DETAIL;
  }

  // next/prev in detail (skip the ALL entry), V1 viewPcapDetails
  void stepDetail(Context& ctx, bool next) {
    if (!anyRealFile()) { view_ = LIST; dirty_ = true; drawList(ctx); return; }
    int n = (int)files_.size();
    do { sel_ = next ? (sel_ + 1) % n : (sel_ ? sel_ - 1 : n - 1); } while (files_[sel_] == "ALL");
    showInfo(ctx, sel_);
  }

  // -------- V1 analyzeAllPcaps --------
  void runAll(Context& ctx) {
    Display& d = ctx.display;
    int totalFiles = 0, totalAPs = 0, validAPs = 0, pmkidAPs = 0, invalidAPs = 0, emptyFiles = 0;

    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 5), 0, "Analyzing ALL PCAPs...");
    d.flush();
    delay(300);

    for (size_t i = 1; i < files_.size(); ++i) {
      totalFiles++;
      HsEntry entries[MAX_HS];
      bool hasBeacon = false;
      int count = parseMulti(fullPath(files_[i]), entries, hasBeacon);
      if (count == 0) { emptyFiles++; continue; }
      for (int j = 0; j < count; j++) {
        totalAPs++;
        bool valid = entries[j].paired || (entries[j].hasM1 && entries[j].hasM2);
        if (entries[j].hasPMKID && !valid) { pmkidAPs++; validAPs++; }
        else if (valid)                    { validAPs++; }
        else                               { invalidAPs++; }
      }
      if ((i % 3) == 0) {
        char p[32]; snprintf(p, sizeof(p), "Checked: %d/%d   ", (int)i, (int)(files_.size() - 1));
        d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
        d.text(lay::px(d, 5), lay::px(d, 18), p); d.flush();
        evilWdtFeed();
      }
    }

    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(lay::px(d, 5), 0, "ALL PCAPs Summary");
    int y = lay::px(d, 18); char l[40];
    snprintf(l, sizeof(l), "Files : %d (%d empty)", totalFiles, emptyFiles); d.text(lay::px(d, 5), y, l); y += lay::px(d, 14);
    snprintf(l, sizeof(l), "APs   : %d", totalAPs);                          d.text(lay::px(d, 5), y, l); y += lay::px(d, 14);
    snprintf(l, sizeof(l), "Valid : %d (4Way+PMKID)", validAPs);            d.text(lay::px(d, 5), y, l); y += lay::px(d, 14);
    snprintf(l, sizeof(l), "PMKID : %d", pmkidAPs);                          d.text(lay::px(d, 5), y, l); y += lay::px(d, 14);
    snprintf(l, sizeof(l), "Invalid: %d", invalidAPs);                       d.text(lay::px(d, 5), y, l); y += lay::px(d, 14);
    d.drawRect(0, y, d.width(), lay::px(d, 2), (validAPs > 0) ? color::Green : color::Red);
    d.flush();
    view_ = ALLSUM;
  }

  // -------- V1 displayPcapList (size 1.5, h=18, top-anchored, cursor x=10) --------
  void drawList(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    const int h = lay::px(d, 18); int win = d.height() / h; if (win < 1) win = 1;
    int s = sel_; int maxS = (int)files_.size() - win; if (s > maxS) s = maxS; if (s < 0) s = 0;
    for (int i = s; i < (int)files_.size() && i < s + win; ++i) {
      int y = (i - s) * h; bool f = (i == sel_);
      if (f) { d.fillRect(0, y, d.width(), h, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
      else   { d.setText(theme().menuTextUnfoc, color::Black, lay::title(d)); }
      d.text(lay::px(d, 10), y, files_[i].c_str());
    }
    d.flush();
  }

  // -------- V1 confirmPopup renderer (Y green @60,110 / N red @w-60,110) --------
  void drawPopup(Display& d, const String& message) {
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int baseY = d.height() / 2;
    int fh = d.fontHeight(); if (fh < 1) fh = lay::px(d, 12);
    int start = 0, line = 0;
    for (int i = 0; i <= (int)message.length(); i++) {
      if (i == (int)message.length() || message.charAt(i) == '\n') {
        String ln = message.substring(start, i);
        int x = (d.width() - (int)ln.length() * lay::px(d, 9)) / 2; if (x < 0) x = 0;
        d.text(x, baseY + line * fh, ln.c_str());
        start = i + 1; line++;
      }
    }
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 60), d.height() - lay::px(d, 25), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(d.width() - lay::px(d, 60), d.height() - lay::px(d, 25), "N");
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.flush();
  }

  std::vector<String> files_;
  int  sel_ = 0;
  bool dirty_ = true;
  View view_ = LIST;
};

}  // namespace evil
