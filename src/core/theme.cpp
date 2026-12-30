#include "theme.h"
#include "storage.h"
#include <Arduino.h>

namespace evil {

static Theme s_theme;
Theme& theme() { return s_theme; }

// Map the pre-defined M5 TFT_* color names V1 allows in theme.ini to RGB565.
static bool colorFromName(const String& nameIn, Color& out) {
  String n = nameIn; n.trim(); n.toUpperCase();
  struct { const char* k; uint16_t v; } tbl[] = {
    {"TFT_BLACK", 0x0000}, {"TFT_NAVY", 0x000F}, {"TFT_DARKGREEN", 0x03E0},
    {"TFT_DARKCYAN", 0x03EF}, {"TFT_MAROON", 0x7800}, {"TFT_PURPLE", 0x780F},
    {"TFT_OLIVE", 0x7BE0}, {"TFT_LIGHTGREY", 0xC618}, {"TFT_DARKGREY", 0x7BEF},
    {"TFT_BLUE", 0x001F}, {"TFT_GREEN", 0x07E0}, {"TFT_CYAN", 0x07FF},
    {"TFT_RED", 0xF800}, {"TFT_MAGENTA", 0xF81F}, {"TFT_YELLOW", 0xFFE0},
    {"TFT_WHITE", 0xFFFF}, {"TFT_ORANGE", 0xFDA0}, {"TFT_PINK", 0xFE19},
    {"TFT_GREENYELLOW", 0xB7E0}, {"TFT_SILVER", 0xC618},
  };
  for (auto& e : tbl) if (n == e.k) { out = e.v; return true; }
  if (n.startsWith("0X")) { out = (Color)strtol(n.c_str(), nullptr, 16); return true; }
  return false;
}

void loadTheme(const char* path) {
#if defined(BOARD_PAPERMONO)
  return;   // 1-bit e-paper: a colour theme would hide the selected line, keep the inverted defaults
#endif
  if (!path || !storage().sdOk()) return;
  String ini;
  if (!storage().readText(path, ini)) return;
  int start = 0, n = (int)ini.length();
  while (start < n) {
    int nl = ini.indexOf('\n', start);
    if (nl < 0) nl = n;
    String line = ini.substring(start, nl); start = nl + 1;
    line.trim();
    if (line.length() == 0 || line.startsWith(";") || line.startsWith("[")) continue;
    int eq = line.indexOf('=');
    if (eq <= 0) continue;
    String key = line.substring(0, eq); key.trim();
    Color c;
    if (!colorFromName(line.substring(eq + 1), c)) continue;
    if      (key == "taskbarBackgroundColor")      s_theme.taskbarBg = c;
    else if (key == "taskbarTextColor")            s_theme.taskbarText = c;
    else if (key == "taskbarDividerColor")         s_theme.taskbarDivider = c;
    else if (key == "menuBackgroundColor")         s_theme.menuBg = c;
    else if (key == "menuSelectedBackgroundColor") s_theme.menuSelBg = c;
    else if (key == "menuTextFocusedColor")        s_theme.menuTextFocus = c;
    else if (key == "menuTextUnFocusedColor")      s_theme.menuTextUnfoc = c;
  }
}

}  // namespace evil
