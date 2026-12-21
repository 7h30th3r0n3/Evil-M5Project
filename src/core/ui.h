#pragma once
// Responsive UI widgets. Sizes are computed from the Display geometry, never
// hardcoded, so the same menu lays out on 128x128, 240x135, 320x240 or a round
// screen. Matches the V1 look (taskbar + palette) and interaction (auto-repeat,
// LEFT/RIGHT page jump, type-to-search).
#include "display.h"
#include "input.h"

namespace evil {

// Top status bar (navy + purple divider + green status + battery). V1 parity.
void drawTaskbar(Display& d);
bool drawTaskbarIfChanged(Display& d);   // repaint the strip only when a shown value changed (flicker-free live bar)
int  taskbarH(const Display& d);   // bar height (12 on 135px screens, 18 on >=200px)

// Common interface so the kernel can hold either the flat Menu (V1) or the
// categorized CatMenu (V2.0) behind one pointer, swapped by a Settings toggle.
struct IMenu {
  virtual ~IMenu() = default;
  virtual void draw() = 0;
  // >=0 = REAL item index selected (index into the items[] passed in), -1 = back,
  // -2 = handled / nothing to launch.
  virtual int  handle(Nav n) = 0;
  virtual void handleChar(char c) = 0;
  virtual int  index() const = 0;
  virtual void setSearch(const char* q) = 0;
  virtual void clearSearch() = 0;
  virtual bool searching() const = 0;   // true while a filter query is open (so 'I' isn't eaten as a keystroke)
  virtual bool tick() { return false; }  // periodic animation hook (marquee); returns true if it redrew
};

// Vertical scrolling menu with type-to-search filtering.
class Menu : public IMenu {
 public:
  Menu(Display& d, const char* title, const char* const* items, int count);

  void draw() override;
  // Feed a Nav action. Returns: >=0 = REAL item index selected, -1 = back,
  // -2 = handled, nothing to launch. UP/DOWN move one, LEFT/RIGHT jump a page.
  int  handle(Nav n) override;
  // Feed a typed character for search ('\b' = backspace).
  void handleChar(char c) override;
  int  index() const override;   // current real item index
  // V1 serial 'search <q>' / 'search_clear': drive the on-screen filter headlessly.
  void setSearch(const char* q) override;
  void clearSearch() override;

 private:
  bool searching() const;            // true while a search query is active (V1: 's' opens it)
  int  activeCount() const;          // filtered count if searching, else count_
  int  realIndex(int viewPos) const; // map a visible position to the real index
  void rebuildFilter();
  int  visibleRows() const;
  // V1 menu text zoom (z/Z cycles 0/1/2): sizes 1.5/2.0/2.5, line heights 13/18/22.
  float textSize() const { return zoom_ == 0 ? 1.5f : zoom_ == 1 ? 2.0f : 2.5f; }
  int   lineH()    const { return zoom_ == 0 ? 13   : zoom_ == 1 ? 18   : 22;   }

  Display& d_;
  const char* title_;
  const char* const* items_;
  int count_;
  int sel_ = 0;   // index into the active (filtered) view
  int top_ = 0;

  // search state
  char query_[24] = {0};
  int  qlen_ = 0;
  bool search_ = false;
  int  zoom_ = 0;   // V1 menu text zoom level (z/Z)
  int  filtered_[192];
  int  fcount_ = 0;
};

// One-shot centered status screen (title + optional lines).
void drawStatus(Display& d, const char* title, const char* line1 = nullptr,
                const char* line2 = nullptr, Color accent = color::Green);

}  // namespace evil
