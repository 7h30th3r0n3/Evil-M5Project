#pragma once
// Draws on another Display, k times bigger. The card screens of Cap NFC are laid out in fixed Cardputer pixels
// with the 8 px font, unreadable on a large panel. Drawn through this they keep their coordinates and grow.
// JPEG calls are not forwarded (the base class answers "not drawn").
#include <cmath>
#include "display.h"
#include "layout.h"

namespace evil {

class ScaledDisplay final : public Display {
 public:
  // The magnified display, or `d` itself on a Cardputer-sized screen, where nothing changes.
  Display& over(Display& d) {
    float k = lay::scale(d);
    if (d.width() / 240.0f < k) k = d.width() / 240.0f;   // these screens need the Cardputer's 240 pixels of width
    if (k < 1.05f) return d;
    d_ = &d; k_ = k;
    return *this;
  }

  int16_t width() const override { return (int16_t)lroundf(d_->width() / k_); }
  int16_t height() const override { return (int16_t)lroundf(d_->height() / k_); }

  void clear(Color c) override { d_->clear(c); }
  void fillRect(int x, int y, int w, int h, Color c) override { d_->fillRect(p(x), p(y), p(x + w) - p(x), p(y + h) - p(y), c); }
  void drawRect(int x, int y, int w, int h, Color c) override { d_->drawRect(p(x), p(y), p(x + w) - p(x), p(y + h) - p(y), c); }
  void drawLine(int x0, int y0, int x1, int y1, Color c) override { d_->drawLine(p(x0), p(y0), p(x1), p(y1), c); }
  void drawPixel(int x, int y, Color c) override { fillRect(x, y, 1, 1, c); }
  void drawFastHLine(int x, int y, int w, Color c) override { fillRect(x, y, w, 1, c); }
  void drawFastVLine(int x, int y, int h, Color c) override { fillRect(x, y, 1, h, c); }
  void drawRoundRect(int x, int y, int w, int h, int r, Color c) override { d_->drawRoundRect(p(x), p(y), p(x + w) - p(x), p(y + h) - p(y), p(r), c); }
  void fillRoundRect(int x, int y, int w, int h, int r, Color c) override { d_->fillRoundRect(p(x), p(y), p(x + w) - p(x), p(y + h) - p(y), p(r), c); }
  void drawCircle(int x, int y, int r, Color c) override { d_->drawCircle(p(x), p(y), p(r), c); }
  void fillCircle(int x, int y, int r, Color c) override { d_->fillCircle(p(x), p(y), p(r), c); }
  void drawTriangle(int x0, int y0, int x1, int y1, int x2, int y2, Color c) override { d_->drawTriangle(p(x0), p(y0), p(x1), p(y1), p(x2), p(y2), c); }
  void fillTriangle(int x0, int y0, int x1, int y1, int x2, int y2, Color c) override { d_->fillTriangle(p(x0), p(y0), p(x1), p(y1), p(x2), p(y2), c); }

  void setText(Color fg, Color bg, float size) override { d_->setText(fg, bg, size * k_); }
  void text(int x, int y, const char* s) override { d_->text(p(x), p(y), s); }
  int  textWidth(const char* s) override { return (int)lroundf(d_->textWidth(s) / k_); }
  int  fontHeight() override { return (int)lroundf(d_->fontHeight() / k_); }

  void scroll(int dx, int dy) override { d_->scroll(p(dx), p(dy)); }
  void setClip(int x, int y, int w, int h) override { d_->setClip(p(x), p(y), p(x + w) - p(x), p(y + h) - p(y)); }
  void clearClip() override { d_->clearClip(); }

  void flush() override { d_->flush(); }
  void present() override { d_->present(); }
  void flushLazy() override { d_->flushLazy(); }
  void newScreen() override { d_->newScreen(); }
  void maybeNewScreen(bool on) override { d_->maybeNewScreen(on); }
  bool beginBuffer(int depthBpp) override { return d_->beginBuffer(depthBpp); }
  void endBuffer() override { d_->endBuffer(); }
  bool isBuffered() const override { return d_->isBuffered(); }
  void setTransientBuffer(bool on) override { d_->setTransientBuffer(on); }
  void setAutoBuffer(bool on) override { d_->setAutoBuffer(on); }

 private:
  int p(int v) const { return (int)floorf(v * k_ + 0.5f); }
  Display* d_ = nullptr;
  float    k_ = 1.0f;
};

}  // namespace evil
