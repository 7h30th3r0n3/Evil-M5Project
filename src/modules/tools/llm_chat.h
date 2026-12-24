#pragma once
// LLM Chat Stream - faithful mirror of V1 evilLLMChatStream(): REQUIRES an
// existing WiFi connection (never connects on its own), prompt entry, POST to the
// configured LLM endpoint (Basic auth), stream the reply token by token and render
// it wrapped (V1 word-boundary wrap) and scrollable, with stream interrupt,
// first-token timeout and the '______' end marker. Config:
// llm_host/llm_port/llm_api_path/llm_user/llm_pass/llm_model/llm_max_tokens.
// Device-agnostic: Display facade / Nav / Storage / radio.
#include <Arduino.h>
#include <WiFiClientSecure.h>
#include <mbedtls/base64.h>
#include <vector>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/board.h"   // board().input: text mode so '.' ',' are typable in a prompt
#include "../../core/layout.h"  // responsive lay:: helpers (byte-for-byte on the Cardputer)

namespace evil {

class LlmChatModule : public Module {
 public:
  const char* name() const override { return "LLM Chat Stream"; }
  bool        needsNetHeap() const override { return true; }   // blocking HTTPS stream: free heap for the TLS handshake
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 24; }

  bool enter(Context& ctx) override {
    (void)ctx;
    radio().acquire(Radio::WIFI);
    // V1's boot STA link was resident, so this always found a live connection. V2 tears WiFi
    // down at boot and acquire() restarts the STA asynchronously, so wait for the reconnect
    // before judging (otherwise the first launch after boot wrongly shows "Not connected").
    for (int i = 0; i < 160 && WiFi.status() != WL_CONNECTED; i++) delay(50);   // up to ~8s
    if (WiFi.localIP().toString() == "0.0.0.0") { phase_ = NOTCONN; return true; }
    phase_ = PROMPT; prompt_ = ""; lines_.clear(); cur_ = ""; scroll_ = 0; dirty_ = true;
    board().input->setTextMode(true);   // typing a prompt: '.' ',' '/' are chars, not nav
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    if (phase_ == NOTCONN) { waitReturn(d, "Not connected to a network."); return Tick::DONE; }
    // Text mode only while typing the prompt; the result VIEW uses ';'/'.' to scroll.
    board().input->setTextMode(phase_ == PROMPT);
    if (phase_ == PROMPT) {
      // Cancel-to-menu: V1 getUserInput had NO exit from the prompt, a dead-end on every board (you
      // could not leave without sending a query). BACK now returns to the menu.
      if (ctx.nav == Nav::BACK) return Tick::DONE;
      if (ctx.key == '\b') { if (prompt_.length()) prompt_.remove(prompt_.length() - 1), dirty_ = true; }
      else if (ctx.key == '\r' || ctx.nav == Nav::SELECT) {
        if (prompt_.length()) { runQuery(ctx); if (exitToMenu_) return Tick::DONE; dirty_ = false; return Tick::CONTINUE; }
      }
      else if (ctx.key >= ' ' && ctx.key < 127) { prompt_ += ctx.key; dirty_ = true; }
      if (dirty_) { drawPrompt(d); dirty_ = false; }
      return Tick::CONTINUE;
    }
    // VIEW (after stream). V1: BACKSPACE -> menu; ENTER -> new prompt; ';'/'.' scroll.
    if (ctx.nav == Nav::BACK) { waitReturn(d, "evilChatStream Stopped"); return Tick::DONE; }
    if (ctx.nav == Nav::SELECT) { phase_ = PROMPT; prompt_ = ""; dirty_ = true; drawPrompt(d); dirty_ = false; return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP && scroll_ > 0) { scroll_--; drawPage(d, false); }
    if (ctx.nav == Nav::DOWN) {
      if (scroll_ < (int)lines_.size()) { scroll_++; drawPage(d, false); }
      else { scroll_ = 0; drawPage(d, false); }   // StickS3 (no UP): DOWN past the bottom wraps to top
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; board().input->setTextMode(false); radio().release(); }

 private:
  enum Phase { PROMPT, VIEW, NOTCONN };

  void drawPrompt(Display& d) {
    // V1: header "Prompt >" at (5,5), the typed input echoed at (5,30) size 1.5
    // white on black (full text, no truncation, no footer).
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 5), "Prompt >");
    d.text(lay::px(d, 5), lay::px(d, 30), prompt_.c_str());
    d.flush();
  }

  // Draw one page of the reply (V1 geometry: 9 lines, lineHeight 13, x=5 y=10+i*13).
  // withCur also draws the in-progress line one row below the last stored line.
  void drawPage(Display& d, bool withCur) {
    d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
    for (int i = 0; i < 9; i++) { int idx = scroll_ + i; if (idx >= (int)lines_.size()) break;
      d.text(lay::px(d, 5), lay::px(d, 10) + i * lay::px(d, 13), lines_[idx].c_str()); }
    if (withCur && cur_.length() > 0) { int row = (int)lines_.size() - scroll_;
      if (row >= 0 && row < 9) d.text(lay::px(d, 5), lay::px(d, 10) + row * lay::px(d, 13), cur_.c_str()); }
    d.flush();
  }

  // I1 cap: bound heap on very long replies by dropping the oldest stored lines.
  void capLines() { if (lines_.size() > 300) { lines_.erase(lines_.begin()); if (scroll_ > 0) scroll_--; } }

  // V1 word-boundary wrap (charWidth 8, screenWidth 208 ~= 26 chars): break on word
  // boundaries, split a word longer than the screen char-by-char, re-insert spaces,
  // honor embedded '\n'. cur_ is the running current line, persistent across tokens.
  void pushWrapped(Display& d, const String& token) {
    // Wrap width: V1's 8px glyph / 208px line on any panel >=240 wide (byte-identical). On the 128px
    // Mini measure the real glyph at the render size and wrap to the live width so lines don't run off.
    int charWidth, screenWidth;
    if (d.width() >= 240) { charWidth = 8; screenWidth = 208; }
    else {
      d.setText(color::White, color::Black, lay::title(d));
      charWidth = d.textWidth("0"); if (charWidth < 1) charWidth = 6;
      screenWidth = d.width() - lay::px(d, 5);
    }
    String word = "";
    int tl = (int)token.length();
    for (int i = 0; i <= tl; i++) {
      char c = (i < tl) ? token[i] : 0;
      bool isEnd = (i == tl);
      bool isSpace = (c == ' ' || c == '\n' || isEnd);
      if (!isEnd && !isSpace) { word += c; continue; }
      int wordPix = (int)word.length() * charWidth;
      int linePix = (int)cur_.length() * charWidth;
      if (linePix + wordPix > screenWidth) { lines_.push_back(cur_); capLines(); cur_ = ""; linePix = 0; }
      if (wordPix > screenWidth) {
        for (int j = 0; j < (int)word.length(); j++) { cur_ += word[j];
          if ((int)cur_.length() * charWidth >= screenWidth) { lines_.push_back(cur_); capLines(); cur_ = ""; } }
      } else { cur_ += word; }
      if (!isEnd && c != '\n') cur_ += c;
      if (c == '\n') { lines_.push_back(cur_); capLines(); cur_ = ""; }
      word = "";
    }
  }

  // Centered full-screen message for ~1.5s, then return to the menu (V1
  // waitAndReturnToMenu: size 1.5, menuTextUnfoc color, word-wrapped, centered).
  void waitReturn(Display& d, const char* msg) {
    int sw = d.width(), sh = d.height();
    const int charWidth = lay::px(d, 10);
    int maxc = sw / charWidth; if (maxc < 1) maxc = 1;
    d.clear(color::Black);
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    std::vector<String> ls; String cur = ""; String m = msg;
    for (int i = 0; i < (int)m.length(); i++) {
      char c = m.charAt(i);
      if (c == ' ' && (int)cur.length() >= maxc) { ls.push_back(cur); cur = ""; }
      cur += c;
      if ((int)cur.length() >= maxc) {
        int sp = cur.lastIndexOf(' ');
        if (sp != -1) { ls.push_back(cur.substring(0, sp)); cur = cur.substring(sp + 1); }
        else { ls.push_back(cur); cur = ""; }
      }
    }
    if (cur.length() > 0) ls.push_back(cur);
    int startY = (sh - (int)ls.size() * lay::px(d, 12)) / 2; if (startY < 0) startY = 0;
    for (int i = 0; i < (int)ls.size(); i++) {
      int startX = (sw - (int)ls[i].length() * charWidth) / 2; if (startX < 0) startX = 0;
      d.text(startX, startY + i * lay::px(d, 12), ls[i].c_str());
    }
    d.flush();
    delay(1500);
  }

  // JSON-escape s and append it in place to out (no separate copy / buffer). prompt_ is
  // user-typed and model comes from config: a raw '"' or '\' would corrupt the request body
  // (and could inject JSON fields). Control chars are also escaped defensively.
  static void appendJsonEscaped(String& out, const String& s) {
    int n = (int)s.length();
    for (int i = 0; i < n; i++) {
      char c = s[i];
      switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        case '\b': out += "\\b";  break;
        case '\f': out += "\\f";  break;
        default:
          if ((unsigned char)c < 0x20) { char u[7]; snprintf(u, sizeof(u), "\\u%04x", (unsigned char)c); out += u; }
          else out += c;
      }
    }
  }

  String b64(const String& in) {
    unsigned char out[128]; size_t ol = 0;
    // On failure (input too long for out[]) mbedtls leaves out[] untouched; return empty instead of
    // scanning uninitialized stack. (A credential under ~93 chars fits; longer just yields "".)
    if (mbedtls_base64_encode(out, sizeof(out), &ol, (const unsigned char*)in.c_str(), in.length()) != 0) return String();
    return String((char*)out).substring(0, ol);
  }

  void runQuery(Context& ctx) {
    Display& d = ctx.display;
    exitToMenu_ = false;
    // Defaults mirror V1's seeded config: host 7h30th3r0n3.com, 256 max tokens.
    String host = storage().cfgStr("llm_host", "7h30th3r0n3.com"); int port = storage().cfgInt("llm_port", 443);
    String path = storage().cfgStr("llm_api_path", "/evilOllama/api/generate");
    String model = storage().cfgStr("llm_model", "tinyllama");
    int maxTok = storage().cfgInt("llm_max_tokens", 256);

    // #56 local ollama: the endpoint can be plain HTTP (e.g. a LAN ollama on :11434), not
    // only the remote HTTPS default on :443. A WiFiClientSecure can't speak plain HTTP, so
    // pick the client by port (443 = TLS, anything else = plain) via the common Client base.
    // An explicit llm_tls=1/0 overrides the port heuristic if ever needed.
    int tlsCfg = storage().cfgInt("llm_tls", -1);
    bool tls = (tlsCfg == 1) || (tlsCfg != 0 && port == 443);
    WiFiClientSecure sclient; WiFiClient pclient; Client* client;
    if (tls) { sclient.setInsecure(); sclient.setTimeout(10000); client = &sclient; }
    else     { pclient.setTimeout(10000); client = &pclient; }
    // [LLM] serial traces: make the whole query observable over the serial harness
    // (connect target, HTTP status, streamed tokens, done/error) so #56 can be tested
    // headless without the screen. Rate is trivial (one query at a time).
    Serial.printf("[LLM] connect %s:%d tls=%d path=%s model=%s\n", host.c_str(), port, (int)tls, path.c_str(), model.c_str());
    if (!client->connect(host.c_str(), port)) { Serial.println("[LLM] connect FAILED"); waitReturn(d, "Connection failed."); exitToMenu_ = true; return; }
    Serial.println("[LLM] connected");

    String body = "{\"model\":\"";
    appendJsonEscaped(body, model);
    body += "\",\"prompt\":\"";
    appendJsonEscaped(body, prompt_);
    body += "\",\"stream\":true,\"options\":{\"num_predict\":" + String(maxTok) + "}}";
    String auth = b64(storage().cfgStr("llm_user", "") + ":" + storage().cfgStr("llm_pass", ""));
    String req = "POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Basic " + auth +
                 "\r\nContent-Type: application/json\r\nContent-Length: " + String(body.length()) + "\r\nConnection: close\r\n\r\n" + body;

    // V1 pre-stream: "Send." then "Waiting answer..." at (5,5), white, size 1.5.
    d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 5), "Send."); d.text(lay::px(d, 5), lay::px(d, 5) + d.fontHeight(), "Waiting answer..."); d.flush();
    client->print(req);

    // Skip HTTP headers; backspace interrupts here too (V1 L22501).
    bool firstHdr = true;
    while (client->connected()) {
      if (pollInterrupt(d, *client)) return;
      String l = client->readStringUntil('\n');
      if (firstHdr) { Serial.println("[LLM] " + l); firstHdr = false; }   // status line (e.g. HTTP/1.1 200 OK)
      if (l == "\r") break;
    }

    lines_.clear(); cur_ = ""; scroll_ = 0;
    bool gotFirstToken = false; uint32_t streamStart = millis();
    while (client->connected()) {
      Nav nv = Nav::NONE;
      if (board().input) { board().input->update(); nv = board().input->next(); }
      if (nv == Nav::BACK) { client->stop(); waitReturn(d, "Stream interrupted by user"); exitToMenu_ = true; return; }
      // First-token timeout (V1: !gotFirstToken && elapsed > 10000).
      if (!gotFirstToken && millis() - streamStart > 10000) { Serial.println("[LLM] timeout (no first token)"); client->stop(); waitReturn(d, "LLM not responding (timeout)"); exitToMenu_ = true; return; }
      // In-stream scroll (';'/'.' -> UP/DOWN), no currentLine while scrolling.
      if (nv == Nav::UP && scroll_ > 0) { scroll_--; drawPage(d, false); delay(150); continue; }
      if (nv == Nav::DOWN && scroll_ < (int)lines_.size()) { scroll_++; drawPage(d, false); delay(150); continue; }

      String line = client->readStringUntil('\n'); line.trim();
      if (line.length() == 0) continue;
      if (line.indexOf("\"done\":true") >= 0) break;
      int r = line.indexOf("\"response\":\"");
      if (r >= 0) {
        gotFirstToken = true;
        // Extract the JSON string value, stopping at the first UNESCAPED quote and
        // decoding escapes (fixes the escaped-quote mis-cut; matches ArduinoJson).
        String tok = ""; int s = r + 12; bool ok = false;
        for (int i = s; i < (int)line.length(); i++) {
          char c = line[i];
          if (c == '\\' && i + 1 < (int)line.length()) {
            char n = line[++i];
            switch (n) {
              case 'n': tok += '\n'; break; case 't': tok += '\t'; break;
              case 'r': tok += '\r'; break; case 'b': tok += '\b'; break;
              case 'f': tok += '\f'; break; case '"': tok += '"'; break;
              case '\\': tok += '\\'; break; case '/': tok += '/'; break;
              case 'u': { if (i + 4 < (int)line.length()) { long v = strtol(line.substring(i + 1, i + 5).c_str(), nullptr, 16); i += 4; tok += (v > 0 && v < 128) ? (char)v : '?'; } break; }
              default: tok += n;
            }
          } else if (c == '"') { ok = true; break; }
          else tok += c;
        }
        if (ok) {
          Serial.print(tok);   // stream the answer to serial for headless testing
          pushWrapped(d, tok);
          // Live auto-follow freeze: V1 only redraws while the content still fits
          // the first page; once it overflows it freezes until the user scrolls.
          if ((int)lines_.size() - scroll_ < 9) drawPage(d, true);
        }
      }
    }

    Serial.printf("\n[LLM] done (%d lines, firstToken=%d)\n", (int)lines_.size(), (int)gotFirstToken);
    if (cur_.length() > 0) lines_.push_back(cur_);
    lines_.push_back("______");   // V1 end-of-answer marker
    client->stop();
    phase_ = VIEW;
    drawPage(d, false);
  }

  // Poll for a user interrupt during header skip. Returns true if interrupted.
  bool pollInterrupt(Display& d, Client& client) {
    if (!board().input) return false;
    board().input->update();
    if (board().input->next() == Nav::BACK) { client.stop(); waitReturn(d, "Stream interrupted by user"); exitToMenu_ = true; return true; }
    return false;
  }

  Phase phase_ = PROMPT;
  String prompt_, cur_;
  std::vector<String> lines_;
  int scroll_ = 0;
  bool dirty_ = true;
  bool exitToMenu_ = false;
};

}  // namespace evil
