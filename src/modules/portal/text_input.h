#pragma once
// Shared on-device text entry (the V2 equivalent of V1 getUserInput()). A module
// holds a TextInput, feeds it ctx.key each frame, and reads value() on SELECT.
// Device-agnostic: draws only through the Display facade. BACK/SELECT are handled
// by the owning module via ctx.nav; this helper only accumulates printable chars
// and backspace.
#include <Arduino.h>
#include "../../core/display.h"
#include "../../core/board.h"   // board().input, for the Cardputer text-entry mode
#include "../../core/layout.h"  // responsive lay:: helpers (byte-for-byte on the Cardputer)

namespace evil {
namespace portal_detail {

class TextInput {
 public:
  // reset() marks the start of an edit: it clears the buffer AND puts the board
  // input into text mode, so the Cardputer arrow-cluster punctuation (';' '.'
  // ',' '/') is delivered as characters (needed for '.' in IPs/coordinates)
  // instead of nav. endEdit() (or the destructor) restores nav; the owning
  // module calls endEdit() when it leaves the field so that lists it navigates
  // afterwards keep their nav keys. Idempotent and no-op on boards without the
  // alias, so every TextInput call site benefits with no per-board branch.
  void reset() { buf_ = ""; if (board().input) board().input->setTextMode(true); }
  void endEdit() { if (board().input) board().input->setTextMode(false); }
  ~TextInput() { endEdit(); }   // RAII safety net: a stack TextInput restores nav on scope exit
  const String& value() const { return buf_; }

  // Feed one raw char (ctx.key). '\b' deletes, printable appends (capped).
  void feed(char k) {
    if (!k) return;
    if (k == '\b' || k == 0x7F) { if (buf_.length()) buf_.remove(buf_.length() - 1); }
    else if (k >= ' ' && k < 127 && buf_.length() < 64) buf_ += k;
  }

  // Faithful V1 entry screen: prompt top-left (size 1.5), typed text below,
  // optional small hint on the bottom line, blinking caret.
  void draw(Display& d, const char* prompt, const char* hint = nullptr) {
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 10), prompt);
    String shown = buf_ + ((millis() / 500) % 2 ? "_" : " ");
    d.text(lay::px(d, 5), lay::px(d, 30), shown.c_str());
    if (hint && *hint) {
      d.setText(color::Gray, color::Black, lay::body(d));
      d.text(lay::px(d, 5), d.height() - lay::px(d, 12), hint);
    }
    d.flush();
  }

 private:
  String buf_;
};

// Faithful V1 waitAndReturnToMenu(): centered-ish message, hold, then done.
inline void resultScreen(Display& d, const String& msg) {
  d.clear(color::Black);
  d.setText(color::Green, color::Black, lay::title(d));
  // S2: word-wrap so a long result ("Set MAC Address : aa:bb:cc:dd:ee:ff", a cloned SSID, ...) is
  // shown whole instead of clipping at the edge (board text-wrap is off). A short msg draws as one
  // line at the same spot, so the common case is unchanged.
  const int mx = lay::px(d, 5);
  const int lh = d.fontHeight() + lay::px(d, 2);
  lay::wrapped(d, mx, d.height() / 2 - lay::px(d, 8), d.width() - mx * 2, msg.c_str(), lh);
  d.flush();
}

}  // namespace portal_detail
}  // namespace evil
