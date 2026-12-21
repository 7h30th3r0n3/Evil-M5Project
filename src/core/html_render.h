#pragma once
// Tiny "browser-like" HTML preview for captive-portal pages. NOT a real engine:
// it strips scripts/comments, reads a handful of style hints, decodes entities,
// and lays the markup out as a scrollable block flow (headings, text, inputs,
// buttons, images, links) so you can see roughly what a .html page looks like on
// the device before choosing it. Self-contained; call renderHtmlPreview().
#include <Arduino.h>
#include <vector>
#include "display.h"
#include "input.h"
#include "storage.h"   // storage().readText()

namespace evil {

// ---------------------------------------------------------------- helpers ----
namespace htmlrender_detail {

inline uint16_t hex565(const String& s, int at) {
  auto hx = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32; if (c >= 'a' && c <= 'f') return c - 'a' + 10; return -1;
  };
  if (at + 5 >= (int)s.length()) return 0;
  int r1 = hx(s[at]), r2 = hx(s[at+1]), g1 = hx(s[at+2]), g2 = hx(s[at+3]), b1 = hx(s[at+4]), b2 = hx(s[at+5]);
  if (r1 < 0 || r2 < 0 || g1 < 0 || g2 < 0 || b1 < 0 || b2 < 0) return 0;
  int R = r1*16 + r2, G = g1*16 + g2, B = b1*16 + b2;
  return (uint16_t)(((R & 0xF8) << 8) | ((G & 0xFC) << 3) | (B >> 3));
}

inline bool isDark(uint16_t c) {
  int r = (c >> 11) & 0x1F, g = (c >> 5) & 0x3F, b = c & 0x1F;
  return (r * 3 + g * 2 + b) < 60;   // rough luminance
}

// Decode the common HTML entities in place (best effort).
inline void decodeEntities(String& s) {
  if (s.indexOf('&') < 0) return;
  String o; o.reserve(s.length());
  for (int i = 0; i < (int)s.length(); i++) {
    if (s[i] != '&') { o += s[i]; continue; }
    int sc = s.indexOf(';', i);
    if (sc < 0 || sc - i > 8) { o += '&'; continue; }
    String e = s.substring(i + 1, sc);
    String lo = e; lo.toLowerCase();
    char rep = 0; const char* mrep = nullptr;
    if (lo == "amp") rep = '&';
    else if (lo == "lt") rep = '<';
    else if (lo == "gt") rep = '>';
    else if (lo == "quot") rep = '"';
    else if (lo == "apos" || e == "#39") rep = '\'';
    else if (lo == "nbsp") rep = ' ';
    else if (e.length() > 1 && e[0] == '#') {
      long code = e.substring(1).toInt();
      if (code >= 32 && code < 127) rep = (char)code; else mrep = "?";
    }
    if (rep) { o += rep; i = sc; }
    else if (mrep) { o += mrep; i = sc; }
    else o += '&';   // unknown: leave the '&'
  }
  s = o;
}

// Read attr="value" (or 'value') from a tag; name must be lowercase; tagLow is the
// lowercased tag text, tagRaw the original (for the value's real case).
inline String getAttr(const String& tagLow, const String& tagRaw, const char* name) {
  String key = String(name) + "=";
  int p = tagLow.indexOf(key.c_str());
  if (p < 0) return "";
  p += key.length();
  if (p >= (int)tagRaw.length()) return "";
  char q = tagRaw[p];
  if (q == '"' || q == '\'') { int e = tagRaw.indexOf(q, p + 1); return (e > p) ? tagRaw.substring(p + 1, e) : ""; }
  int e = p; while (e < (int)tagRaw.length() && tagRaw[e] != ' ' && tagRaw[e] != '>') e++;
  return tagRaw.substring(p, e);
}

// A laid-out visual row.
struct Row {
  uint8_t kind;    // 0 text, 1 input, 2 button, 3 img, 4 gap, 5 link
  String  text;
  float   size;
  bool    center;
  uint16_t fg;
  uint16_t accent; // button fill
  int     h;
};

inline int lineH(float size) { return (int)(8.0f * size) + 3; }

// Word-wrap a text block into Row lines (measured with the real font).
inline void wrapText(Display& d, const String& s, float size, int cw, bool center,
                     uint16_t fg, uint8_t kind, std::vector<Row>& out) {
  int lh = lineH(size);
  d.setText(fg, color::Black, size);
  String line, word;
  int n = (int)s.length();
  auto emit = [&]() { Row r; r.kind = kind; r.text = line; r.size = size; r.center = center; r.fg = fg; r.accent = 0; r.h = lh; out.push_back(r); line = ""; };
  for (int i = 0; i <= n && out.size() < 600; i++) {
    char c = (i < n) ? s[i] : ' ';
    if (c == '\r') continue;
    if (c == ' ' || c == '\n' || i == n) {
      if (word.length()) {
        String cand = line.length() ? line + " " + word : word;
        if (line.length() == 0 || d.textWidth(cand.c_str()) <= cw) line = cand;
        else { emit(); line = word; }
        word = "";
      }
      if (c == '\n') emit();
    } else if (word.length() < 120) {
      word += c;
    }
  }
  if (line.length()) emit();
}

// Parse + lay out the page. Returns total content height; fills rows, bg, title.
inline int buildLayout(Display& d, String html, std::vector<Row>& rows,
                       uint16_t& bg, String& title) {
  const int W = d.width();
  const bool tall = d.height() >= 200;
  const float body = tall ? 1.4f : 1.2f;
  const int margin = 4;
  const int cw = W - 2 * margin - 4;   // content width (room for scrollbar)

  String low = html; low.toLowerCase();

  // title
  title = "";
  { int t = low.indexOf("<title>"); if (t >= 0) { int e = low.indexOf("</title>", t); if (e > t) { title = html.substring(t + 7, e); title.trim(); decodeEntities(title); } } }

  // strip comments / script / style, but read a couple of style hints first
  bg = 0x0000;
  bool bodyCenter = false;
  uint16_t btnBg = tall ? 0x3B9F : 0x3B9F;   // default button accent (azure)
  {
    // body background from a <body ... style="..."> or a style block
    int bgp = low.indexOf("background");
    if (bgp >= 0) { int h = low.indexOf('#', bgp); if (h >= 0 && h < bgp + 80) { uint16_t c = hex565(html, h + 1); if (c) bg = c; } }
    if (low.indexOf("text-align:center") >= 0 || low.indexOf("text-align: center") >= 0 || low.indexOf("<center") >= 0) bodyCenter = true;
    // a button background colour, best effort
    int bb = low.indexOf("button");
    if (bb >= 0) { int bgp2 = low.indexOf("background", bb); if (bgp2 >= 0 && bgp2 < bb + 160) { int h = low.indexOf('#', bgp2); if (h >= 0 && h < bgp2 + 40) { uint16_t c = hex565(html, h + 1); if (c) btnBg = c; } } }
  }
  auto stripBetween = [&](const char* openTag, const char* closeTag) {
    for (;;) {
      int a = low.indexOf(openTag); if (a < 0) break;
      int b = low.indexOf(closeTag, a);
      int end = (b < 0) ? low.length() : b + (int)strlen(closeTag);
      html.remove(a, end - a); low.remove(a, end - a);
    }
  };
  stripBetween("<!--", "-->");
  stripBetween("<script", "</script>");
  stripBetween("<style", "</style>");
  stripBetween("<head", "</head>");

  uint16_t fg = isDark(bg) ? color::White : color::Black;
  uint16_t linkFg = isDark(bg) ? 0x5D9F : 0x001F;
  uint16_t inputFg = color::Gray;

  // Walk the markup.
  String inln;           // inline text accumulator
  bool center = bodyCenter;
  float curSize = body;
  uint16_t curFg = fg;
  bool inButton = false; String btnBuf;
  int inputH = (int)(8 * body) + 8;
  int imgH = tall ? 40 : 28;

  auto collapse = [](String& s) {
    String o; bool sp = false;
    for (int i = 0; i < (int)s.length(); i++) {
      char c = s[i]; if (c == '\t' || c == '\r') c = ' ';
      if (c == ' ') { if (!sp && o.length()) o += ' '; sp = true; }
      else { o += c; sp = false; }
    }
    o.trim(); s = o;
  };
  auto flushText = [&]() {
    String t = inln; inln = "";
    decodeEntities(t); collapse(t);
    if (t.length()) wrapText(d, t, curSize, cw, center, curFg, 0, rows);
  };
  auto gap = [&]() { Row r; r.kind = 4; r.size = body; r.center = false; r.fg = fg; r.accent = 0; r.h = (int)(4 * body) + 2; rows.push_back(r); };

  int i = 0, n = (int)html.length();
  while (i < n && rows.size() < 600) {
    char c = html[i];
    if (c != '<') {
      if (inButton) btnBuf += c; else inln += c;
      i++; continue;
    }
    int gt = html.indexOf('>', i);
    if (gt < 0) break;
    String tagRaw = html.substring(i + 1, gt);
    i = gt + 1;
    String tl = tagRaw; tl.trim(); tl.toLowerCase();
    bool closing = tl.length() && tl[0] == '/';
    // tag name
    int ns = closing ? 1 : 0; int ne = ns;
    while (ne < (int)tl.length() && tl[ne] != ' ' && tl[ne] != '/' && tl[ne] != '>') ne++;
    String tag = tl.substring(ns, ne);

    if (tag == "button") {
      if (!closing) { flushText(); inButton = true; btnBuf = ""; }
      else {
        String b = btnBuf; decodeEntities(b); collapse(b); inButton = false;
        if (!b.length()) b = "Submit";
        Row r; r.kind = 2; r.text = b; r.size = body; r.center = true; r.fg = color::White; r.accent = btnBg; r.h = (int)(8 * body) + 8; rows.push_back(r);
      }
      continue;
    }
    if (inButton) continue;   // ignore nested tags inside a button label

    if (tag == "br") { flushText(); continue; }
    if (tag == "h1" || tag == "h2" || tag == "h3") {
      flushText();
      if (!closing) { curSize = (tag == "h1") ? body * 1.5f : (tag == "h2") ? body * 1.3f : body * 1.15f; curFg = fg; }
      else { curSize = body; gap(); }
      continue;
    }
    if (tag == "p" || tag == "div" || tag == "form" || tag == "ul" || tag == "li" || tag == "section" || tag == "label" || tag == "body" || tag == "html") {
      flushText();
      if (closing && (tag == "p" || tag == "div" || tag == "section" || tag == "li")) gap();
      continue;
    }
    if (tag == "center") { flushText(); center = !closing ? true : bodyCenter; continue; }
    if (tag == "a") {
      flushText();
      curFg = closing ? fg : linkFg;   // colour the link text
      continue;
    }
    if (tag == "input" && !closing) {
      flushText();
      String ty = getAttr(tl, tagRaw, "type"); ty.toLowerCase();
      if (ty == "submit" || ty == "button") {
        String v = getAttr(tl, tagRaw, "value"); decodeEntities(v); v.trim(); if (!v.length()) v = "Submit";
        Row r; r.kind = 2; r.text = v; r.size = body; r.center = true; r.fg = color::White; r.accent = btnBg; r.h = (int)(8 * body) + 8; rows.push_back(r);
      } else if (ty == "hidden") {
        // skip
      } else {
        String ph = getAttr(tl, tagRaw, "placeholder"); decodeEntities(ph); ph.trim();
        if (!ph.length()) ph = ty.length() ? ty : String("text");
        Row r; r.kind = 1; r.text = ph; r.size = body * 0.9f; r.center = false; r.fg = inputFg; r.accent = 0; r.h = inputH; rows.push_back(r);
      }
      continue;
    }
    if (tag == "img" && !closing) {
      flushText();
      String alt = getAttr(tl, tagRaw, "alt"); decodeEntities(alt); alt.trim();
      Row r; r.kind = 3; r.text = alt.length() ? alt : String("[img]"); r.size = body * 0.9f; r.center = false; r.fg = inputFg; r.accent = 0; r.h = imgH; rows.push_back(r);
      continue;
    }
    // any other tag (span, b, strong, em, small, u, i, title-leftovers...) -> inline, ignore
  }
  flushText();

  int total = 0; for (auto& r : rows) total += r.h;
  return total;
}

inline void drawRow(Display& d, const Row& r, int W, int sy, uint16_t bg) {
  const int margin = 4;
  const int cw = W - 2 * margin - 4;
  switch (r.kind) {
    case 0: case 5: {   // text / link
      d.setText(r.fg, bg, r.size);
      int tw = d.textWidth(r.text.c_str());
      int x = r.center ? (W - tw) / 2 : margin; if (x < margin) x = margin;
      d.text(x, sy, r.text.c_str());
      if (r.kind == 5) d.drawFastHLine(x, sy + lineH(r.size) - 2, tw, r.fg);
      break;
    }
    case 1: {   // input box
      d.drawRoundRect(margin, sy + 1, cw, r.h - 3, 3, color::Gray);
      d.setText(color::Gray, bg, r.size);
      d.text(margin + 4, sy + (r.h - (int)(8 * r.size)) / 2, r.text.c_str());
      break;
    }
    case 2: {   // button
      d.fillRoundRect(margin, sy + 1, cw, r.h - 3, 3, r.accent);
      d.setText(r.fg, r.accent, r.size);
      int tw = d.textWidth(r.text.c_str());
      d.text(margin + (cw - tw) / 2, sy + (r.h - (int)(8 * r.size)) / 2, r.text.c_str());
      break;
    }
    case 3: {   // image placeholder
      int bw = (cw < 60) ? cw : 60;
      d.drawRect(margin, sy + 1, bw, r.h - 3, color::Gray);
      d.setText(color::Gray, bg, r.size);
      d.text(margin + 4, sy + (r.h - (int)(8 * r.size)) / 2, r.text.c_str());
      break;
    }
    default: break;   // gap
  }
}

}  // namespace htmlrender_detail

// ------------------------------------------------------------- public API ----
// Modal, scrollable preview of a .html file. Exits on BACK or 'p'/'P'.
inline void renderHtmlPreview(Display& d, Input& in, const char* path) {
  using namespace htmlrender_detail;
  const int W = d.width(), H = d.height();
  const bool tall = H >= 200;
  const int topBar = tall ? 16 : 12;
  const int footH  = tall ? 16 : 12;
  const int viewY  = topBar;
  const int viewH  = H - topBar - footH;
  const float uiSz = tall ? 1.3f : 1.0f;

  String html;
  storage().readText(path, html, 8192);

  std::vector<Row> rows;
  uint16_t bg = 0x0000; String title;
  int totalH = buildLayout(d, html, rows, bg, title);
  uint16_t fg = isDark(bg) ? color::White : color::Black;

  // name for the top bar
  String nm = path ? String(path) : String("");
  { int sl = nm.lastIndexOf('/'); if (sl >= 0) nm = nm.substring(sl + 1); }

  int maxScroll = (totalH > viewH) ? totalH - viewH : 0;
  int scrollY = 0;
  int step = tall ? 18 : 14;
  bool redraw = true;

  for (;;) {
    if (redraw) {
      // page background behind the content area
      d.fillRect(0, viewY, W, viewH, bg);
      // content rows (partial rows at the edges get covered by the bars below)
      int y = 0;
      for (const auto& r : rows) {
        int sy = viewY + y - scrollY;
        if (sy + r.h > viewY - 2 && sy < viewY + viewH + 2) drawRow(d, r, W, sy, bg);
        y += r.h;
        if (sy > viewY + viewH) break;
      }
      // top bar
      d.fillRect(0, 0, W, topBar, 0x10A2);
      d.fillRect(0, topBar - 2, W, 2, 0x780F);
      d.setText(color::White, 0x10A2, uiSz);
      d.text(4, 1, (title.length() ? title : nm).c_str());
      // footer + scrollbar
      d.fillRect(0, H - footH, W, footH, 0x10A2);
      d.setText(color::Gray, 0x10A2, tall ? 1.2f : 0.9f);
      d.text(4, H - footH + 1, maxScroll ? "^v scroll  back:close" : "back:close");
      if (maxScroll) {
        int trkY = viewY, trkH = viewH;
        d.fillRect(W - 3, trkY, 2, trkH, 0x4208);
        int thH = trkH * viewH / totalH; if (thH < 8) thH = 8;
        int thY = trkY + (trkH - thH) * scrollY / maxScroll;
        d.fillRect(W - 3, thY, 2, thH, 0xE71C);
      }
      d.flush();
      redraw = false;
    }
    in.update();                       // MUST poll each frame or the keyboard freezes
    Nav n = in.next();
    char c = in.nextChar();
    if (n == Nav::BACK || c == 'p' || c == 'P') break;
    else if (n == Nav::DOWN  && scrollY < maxScroll) { scrollY += step;  if (scrollY > maxScroll) scrollY = maxScroll; redraw = true; }
    else if (n == Nav::UP    && scrollY > 0)         { scrollY -= step;  if (scrollY < 0) scrollY = 0;                 redraw = true; }
    else if (n == Nav::RIGHT && scrollY < maxScroll) { scrollY += viewH; if (scrollY > maxScroll) scrollY = maxScroll; redraw = true; }
    else if (n == Nav::LEFT  && scrollY > 0)         { scrollY -= viewH; if (scrollY < 0) scrollY = 0;                 redraw = true; }
    else if (n == Nav::SELECT) { if (scrollY < maxScroll) { scrollY += viewH; if (scrollY > maxScroll) scrollY = maxScroll; redraw = true; } else break; }
    delay(15);
  }
}

}  // namespace evil
