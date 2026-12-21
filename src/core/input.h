#pragma once
// Logical navigation input, device-agnostic.
// Every physical input (keyboard, IMU tilt, touch, encoder, buttons, virtual
// keyboard) is mapped by its Board to the same Nav actions. Modules read Nav,
// never raw keys/touch. This is what lets a feature be written once and run on
// every device. Generalized from the Cardputer NavAction/kp() pattern.
#include <cstdint>

namespace evil {

enum class Nav : uint8_t {
  NONE = 0,
  UP,
  DOWN,
  LEFT,
  RIGHT,
  SELECT,   // enter / confirm
  BACK,     // escape / return
};

// A text entry request (abstract): boards with a keyboard fill it directly,
// boards without one raise an on-screen virtual keyboard. Not used in M1.
class Input {
 public:
  virtual ~Input() = default;
  // Poll the hardware once per frame. Must be cheap.
  virtual void update() = 0;
  // Dequeue one logical action, or Nav::NONE if nothing pending.
  // Held nav keys auto-repeat (initial delay then steady rate).
  virtual Nav next() = 0;
  // Dequeue one typed character for text entry / menu search (0 if none).
  // Returns '\b' for backspace. Boards without a keyboard return 0.
  virtual char nextChar() { return 0; }

  // Text-entry mode. While enabled, a board routes its navigation-punctuation
  // keys to nextChar() as literal characters instead of Nav actions, so a text
  // field can accept them. On the Cardputer the arrow cluster ';' '.' ',' '/'
  // doubles as UP/DOWN/LEFT/RIGHT; without this mode a decimal point, an IP, or
  // a GPS coordinate could never be typed. The BACK/ESC key still cancels and
  // ENTER still confirms, so a text helper keeps its confirm/cancel path. A text
  // helper enables this on entry and MUST disable it on leaving the field, or
  // menu and list navigation would keep seeing those keys as characters. No-op
  // on boards whose keys never alias to Nav (they already return the char).
  virtual void setTextMode(bool on) { (void)on; }
  virtual bool textMode() const { return false; }

  // Yes/No confirm mode. While enabled, a touch board splits a screen TAP into a
  // directional answer instead of SELECT: left half -> Nav::LEFT (= Yes), right half
  // -> Nav::RIGHT (= No), so a keyboard-less touch device (Tab5/Core2) can answer BOTH
  // sides of a confirm by tapping, not only Yes. No-op on non-touch boards (their
  // buttons already reach Yes via SELECT and No via BACK). A confirm helper enables it
  // around its loop and MUST disable it on leaving, or menu taps would page left/right.
  virtual void setConfirmMode(bool on) { (void)on; }

  // Held modifier state for this frame (Fn / Ctrl), surfaced so keyboard-rich
  // modules can mirror V1 Fn+key / Ctrl+key combos. Default false on boards
  // without these modifiers; the Tab key is delivered through nextChar() as '\t'.
  virtual bool modFn() const { return false; }
  virtual bool modCtrl() const { return false; }
};

}  // namespace evil
