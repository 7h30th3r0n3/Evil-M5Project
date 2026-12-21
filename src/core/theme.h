#pragma once
// Runtime menu/taskbar theme (V1 parity). V1 reads 7 colors from /evil/theme.ini
// (selectedTheme) and the menu/taskbar draw with them instead of hard-coded
// constants. Defaults match V1 (Navy/Green/Purple/Black/White).
#include "display.h"

namespace evil {

struct Theme {
  Color taskbarBg      = color::Navy;
  Color taskbarText    = color::Green;
  Color taskbarDivider = color::Purple;
  Color menuBg         = color::Black;
  Color menuSelBg      = color::Navy;
  Color menuTextFocus  = color::Green;
  Color menuTextUnfoc  = color::White;
};

Theme& theme();

// Parse an .ini (key=TFT_COLOR lines) from SD into theme(). Path defaults to the
// stored selectedTheme or /evil/theme.ini. No-op (defaults kept) if unreadable.
void loadTheme(const char* path);

}  // namespace evil
