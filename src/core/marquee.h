#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// Reusable horizontal marquee for the FOCUSED row of a selection list, so a long
// name that doesn't fit scrolls (seamless label+gap rotation) — the same effect the
// categorized main menu uses, factored out so every AP/SSID picker (Select Network,
// Karma, Select Probe, Deauther, Evil Twin, ...) scrolls the same way.
//
// Drives the scroll through the module's NORMAL redraw (not a partial flush) so it is
// safe with the kernel's per-frame d.present(): advance() returns true when the window
// moved, the module sets its dirty flag, and the next full redraw draws the scrolled
// window via visible(). Usage in a list module:
//   draw (focused row): mq_.setFocus(key, name);
//                       char b[64]; mq_.visible(d, b, sizeof b, availW, size);
//                       d.setText(fg,bg,size); d.text(x, y, b);
//                       focW_ = availW; focSz_ = size;              // remember for advance()
//   loop(): if (!dirty) { if (mq_.advance(d, focW_, focSz_)) dirty = true; }
//   `key` is unique to the current selection; the scroll restarts from the left when it changes.
// ─────────────────────────────────────────────────────────────────────────────
#include <Arduino.h>
#include "display.h"

namespace evil {

class Marquee {
 public:
  void setFocus(uint32_t key, const char* text) {
    strncpy(label_, text ? text : "", sizeof(label_) - 1);
    label_[sizeof(label_) - 1] = 0;
    if (key != key_) { key_ = key; off_ = 0; hold_ = kStart; last_ = millis(); }
  }
  void clear() { label_[0] = 0; key_ = 0xFFFFFFFFu; off_ = 0; hold_ = 0; }

  // Fill `buf` with the current visible window: the plain label if it fits, else the
  // scrolled label+gap ring starting at the current offset. Does not draw.
  void visible(Display& d, char* buf, int bufSz, int availW, float size) {
    int len = (int)strlen(label_);
    if (len == 0 || bufSz < 2) { if (bufSz) buf[0] = 0; return; }
    d.setText(color::White, color::Black, size);     // for textWidth only
    bool ov = d.textWidth(label_) > availW + 2;
    if (!ov) { int k = 0; for (; k < len && k < bufSz - 1; k++) buf[k] = label_[k]; buf[k] = 0; return; }
    int charW = (int)(6 * size); if (charW < 1) charW = 1;
    int maxCh = availW / charW; if (maxCh < 1) maxCh = 1; if (maxCh > bufSz - 1) maxCh = bufSz - 1;
    int total = len + kGap, k = 0;
    for (; k < maxCh; k++) { int j = (off_ + k) % total; buf[k] = (j < len) ? label_[j] : ' '; }
    buf[k] = 0;
  }

  // Advance the scroll (paced by millis). Returns true when the visible window changed,
  // so the caller redraws. No-op (false) when the label fits.
  bool advance(Display& d, int availW, float size) {
    int len = (int)strlen(label_);
    if (len == 0) return false;
    d.setText(color::White, color::Black, size);
    if (d.textWidth(label_) <= availW + 2) { if (off_) { off_ = 0; return true; } return false; }
    uint32_t now = millis();
    if (now - last_ < kStepMs) return false;
    last_ = now;
    if (hold_ > 0) { hold_--; return false; }
    int total = len + kGap, prev = off_;
    off_ = (off_ + 1) % total;
    if (off_ == 0) hold_ = kLoop;
    return off_ != prev;
  }

 private:
  static const int      kGap = 3;
  static const uint32_t kStepMs = 110;   // ~9 chars/sec
  static const int      kStart = 7;      // ~0.8s before a fresh label starts scrolling
  static const int      kLoop  = 13;     // ~1.4s pause each full rotation
  char     label_[64] = {0};
  int      off_ = 0, hold_ = 0;
  uint32_t key_ = 0xFFFFFFFFu, last_ = 0;
};

}  // namespace evil
