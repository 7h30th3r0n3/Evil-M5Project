#pragma once
// Trivial module proving the lifecycle: allocates a small buffer in enter(),
// frees it in exit(), shows heap/uptime, returns DONE on BACK. Device-agnostic:
// it only touches ctx.display and ctx.nav.
#include <Arduino.h>
#include <cstdio>
#include "../../core/module.h"
#include "../../core/ui.h"

namespace evil {

class SysInfoModule : public Module {
 public:
  const char* name() const override { return "System Info"; }
  uint16_t    heapBudgetK() const override { return 4; }

  bool enter(Context& ctx) override {
    (void)ctx;
    scratch_ = (uint8_t*)malloc(kScratch);   // prove alloc/free symmetry
    return scratch_ != nullptr;
  }

  Tick loop(Context& ctx) override {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    uint32_t now = millis();
    if (now - lastDraw_ >= 200) {
      lastDraw_ = now;
      char l1[40], l2[40];
      snprintf(l1, sizeof(l1), "Heap: %u B", (unsigned)ESP.getFreeHeap());
      snprintf(l2, sizeof(l2), "Up: %lus  BACK=exit", (unsigned long)(now / 1000));
      drawStatus(ctx.display, "SYS", l1, l2, color::Cyan);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    (void)ctx;
    free(scratch_);
    scratch_ = nullptr;
  }

 private:
  static constexpr size_t kScratch = 2048;
  uint8_t* scratch_ = nullptr;
  uint32_t lastDraw_ = 0;
};

}  // namespace evil
