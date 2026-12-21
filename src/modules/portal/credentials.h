#pragma once
// Credentials viewer / wipe - faithful ports of V1 checkCredentials()/
// displayCredentials() and deleteCredentials()/confirmPopup()/
// waitAndReturnToMenu() over /evil/credentials.txt. Device-agnostic.
#include <Arduino.h>
#include <string.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive helpers (lay::px / lay::body / lay::title)

namespace evil {

// --- Check Credentials (V1 checkCredentials + displayCredentials) ----------
// A SELECTION list: one entry is highlighted by a navy bar + green text and the
// view auto-scrolls to keep it visible. ';'=up / '.'=down map to Nav::UP/DOWN;
// ENTER and BACKSPACE both leave to the menu.
class CheckCredentialsModule : public Module {
 public:
  const char* name() const override { return "Check Credentials"; }
  uint32_t    caps() const override { return CAP_SD; }
  uint16_t    heapBudgetK() const override { return 16; }
  bool enter(Context& ctx) override {
    (void)ctx;
    lines_.clear(); sel_ = 0;
    // V1 readCredentialsFromFile(): cap at 50 lines.
    storage().forEachLine("/evil/credentials.txt", [&](const String& l) {
      if (lines_.size() < 50) { lines_.push_back(l); return true; }
      return false;
    });
    dirty_ = true;
    return true;
  }
  Tick loop(Context& ctx) override {
    // V1: ENTER (SELECT) and BACKSPACE (BACK) both return to the menu.
    if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE;
    int n = (int)lines_.size();
    if (ctx.nav == Nav::UP)   { int p = sel_ - 1; sel_ = p < 0 ? 0 : p; dirty_ = true; }       // max(0, i-1)
    if (ctx.nav == Nav::DOWN) { int p = sel_ + 1; sel_ = p > n - 1 ? n - 1 : p; if (sel_ < 0) sel_ = 0; dirty_ = true; } // min(n-1, i+1)
    if (dirty_) { draw(ctx.display); dirty_ = false; }
    return Tick::CONTINUE;
  }
 private:
  // Faithful port of V1 displayCredentials(index).
  void draw(Display& d) {
    d.clear(color::Black);
    if (lines_.empty()) {   // empty-state: a message, not a blank black screen (audit found nb=0 here)
      d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
      const char* msg = "No credentials";
      d.text((d.width() - d.textWidth(msg)) / 2, (d.height() - d.fontHeight()) / 2, msg);
      d.flush();
      return;
    }
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));  // setTextSize(1.5) for the list
    const int lineHeight = d.fontHeight() + lay::px(d, 3);  // V1 15px pitch at size 1.5 (fontHeight 12 + 3)
    const int maxVisibleLines = lay::fit(9, d.height() / lineHeight);   // rows that actually fit the live height (9 on >=135px)
    const int numCredentials = (int)lines_.size();
    const int index = sel_;
    const int wrapW = d.width() - lay::px(d, 20);

    // Lines needed before the selected entry (each entry may wrap).
    int firstLineIndex = index;
    int linesBeforeIndex = 0;
    for (int i = 0; i < index; i++)
      linesBeforeIndex += 1 + d.textWidth(lines_[i].c_str()) / wrapW;

    // Scroll so the selected entry stays visible (V1 logic verbatim).
    while (linesBeforeIndex > 0 && linesBeforeIndex + maxVisibleLines - 1 < index) {
      linesBeforeIndex--;
      firstLineIndex--;
    }

    int currentLine = 0;
    for (int i = firstLineIndex; currentLine < maxVisibleLines && i < numCredentials; i++) {
      const String& credential = lines_[i];
      int neededLines = 1 + d.textWidth(credential.c_str()) / wrapW;

      if (i == index)
        d.fillRect(0, currentLine * lineHeight, d.width(), lineHeight * neededLines, theme().menuSelBg);

      int len = (int)credential.length();
      for (int line = 0; line < neededLines; line++) {
        Color fg = (i == index) ? theme().menuTextFocus : theme().menuTextUnfoc;
        d.setText(fg, color::Black, lay::title(d));
        int startChar = line * (len / neededLines);
        int endChar = len < startChar + (len / neededLines) ? len : startChar + (len / neededLines);
        d.text(lay::px(d, 10), (currentLine + line) * lineHeight,
               credential.substring(startChar, endChar).c_str());
      }
      currentLine += neededLines;
    }
    d.flush();
  }
  std::vector<String> lines_;
  int sel_ = 0; bool dirty_ = true;
};

// --- Delete All Creds (V1 deleteCredentials + confirmPopup + waitAndReturn) --
class DeleteAllCredsModule : public Module {
 public:
  const char* name() const override { return "Delete All Creds"; }
  uint32_t    caps() const override { return CAP_SD; }
  bool enter(Context& ctx) override { done_ = false; draw(ctx.display); return true; }
  Tick loop(Context& ctx) override {
    if (done_) { if (millis() - doneAt_ >= 1500) return Tick::DONE; return Tick::CONTINUE; }
    // V1 confirmPopup: direct y/n decision, no cursor, no back/escape.
    char k = ctx.key;
    if (k == 'y' || k == 'Y' || ctx.nav == Nav::SELECT || ctx.nav == Nav::LEFT) {   // SELECT/LEFT=yes (V1 Y-left), RIGHT/other=no
      bool ok = storage().writeText("/evil/credentials.txt", "");
      // V1 deleteCredentials(): serial logging around the result message.
      if (ok) {
        Serial.println(F("-------------------"));
        Serial.println(F("credentials.txt deleted"));
        Serial.println(F("-------------------"));
        result(ctx.display, "Deleted successfully");
        Serial.println(F("Credentials deleted successfully"));
      } else {
        Serial.println(F("-------------------"));
        Serial.println(F("Error deleteting credentials.txt "));
        Serial.println(F("-------------------"));
        result(ctx.display, "Error..");
        Serial.println(F("Error opening file for deletion"));
      }
      done_ = true; doneAt_ = millis();
    } else if (k == 'n' || k == 'N' || ctx.nav == Nav::BACK) {   // BACK=no
      result(ctx.display, "Deletion cancelled");
      done_ = true; doneAt_ = millis();
    }
    return Tick::CONTINUE;
  }
 private:
  // Faithful port of V1 confirmPopup("Delete credentials?").
  void draw(Display& d) {
    d.clear(color::Black);
    const char* msg = "Delete credentials?";
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    int startX = (d.width() - d.textWidth(msg)) / 2; if (startX < 0) startX = 0;   // measure at live size (== strlen*9 on >=240) so narrow panels don't go negative
    d.text(startX, d.height() / 2, msg);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(d.width() < 240 ? d.width() / 4 : lay::px(d, 60), d.height() - lay::px(d, 25), "Y");
    d.setText(color::Red, color::Black, lay::title(d));   d.text(d.width() < 240 ? d.width() * 3 / 4 : d.width() - lay::px(d, 60), d.height() - lay::px(d, 25), "N");
    d.flush();
  }
  // Faithful port of V1 waitAndReturnToMenu(message): white, word-wrapped,
  // centered horizontally and vertically, held for ~1500ms then auto-return.
  void result(Display& d, const String& message) {
    const int charWidth = lay::px(d, 10);
    const int screenW = d.width(), screenH = d.height();
    const int maxCharsPerLine = screenW / charWidth;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    std::vector<String> lines;
    String cur = "";
    for (int i = 0; i < (int)message.length(); i++) {
      char c = message.charAt(i);
      if (c == ' ' && (int)cur.length() >= maxCharsPerLine) { lines.push_back(cur); cur = ""; }
      cur += c;
      if ((int)cur.length() >= maxCharsPerLine) {
        int lastSpace = cur.lastIndexOf(' ');
        if (lastSpace != -1) { lines.push_back(cur.substring(0, lastSpace)); cur = cur.substring(lastSpace + 1); }
        else { lines.push_back(cur); cur = ""; }
      }
    }
    if (cur.length() > 0) lines.push_back(cur);
    const int lineH = lay::px(d, 12);
    int totalTextHeight = (int)lines.size() * lineH;
    int startY = (screenH - totalTextHeight) / 2;
    for (int i = 0; i < (int)lines.size(); i++) {
      int lineWidth = (int)lines[i].length() * charWidth;
      int startX = (screenW - lineWidth) / 2;
      d.text(startX, startY + i * lineH, lines[i].c_str());
    }
    d.flush();
  }
  bool done_ = false; unsigned long doneAt_ = 0;
};

}  // namespace evil
