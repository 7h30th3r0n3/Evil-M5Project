#pragma once
// RadioArbiter: guarantees a single resident radio stack. Acquiring one brings
// the other down (BLE deinit(false) / WiFi off) to reclaim its heap. This is
// the structural fix for the V1 "WiFi + BLE both resident, BLE sticky" crash
// class, done once in the kernel instead of per module. Modules call
// radio().acquire(...) in enter() and radio().release() in exit().
#include <cstdint>

namespace evil {

enum class Radio : uint8_t { NONE, WIFI, BLE };

class RadioArbiter {
 public:
  bool  acquire(Radio r);   // brings the other stack down, inits requested
  void  release();          // brings the current stack down
  Radio current() const { return cur_; }
  // V1 behaviour: a network the user is joined to (at boot or via Connect/Select Network) is
  // restored when a module that had to take the radio (sniffer, BLE...) exits, so the menu comes
  // back C:On. Set when a live STA link is seen, cleared by an explicit disconnect.
  void  setLinkWanted(bool w) { linkWanted_ = w; }
  bool  linkWanted() const { return linkWanted_; }

  // ---- NARROW WiFi+BLE coexistence (reserved for Totem mode 7 ONLY) ----
  // The default policy above is WIFI-XOR-BLE: acquire() deinits the other stack
  // to reclaim its heap (the structural fix for the V1 "both resident" crash).
  // These two methods are the ONE documented exception. The ESP32-S3 core is
  // built with software WiFi/BLE coexistence (CONFIG_ESP_COEX_SW_COEXIST_ENABLE=y,
  // NimBLE), so running both at once is a heap question, not a hardware one.
  // bleCoexistUp() brings NimBLE up ALONGSIDE the live WiFi/ESP-NOW stack WITHOUT
  // powering WiFi down; bleCoexistDown() tears only BLE back down, leaving WiFi up.
  // cur_ stays WIFI throughout, so every other module's XOR view is unchanged and
  // acquire()/release() are not modified. Contract: only call bleCoexistUp() while
  // current()==WIFI, and call bleCoexistDown() before release(). A caller that
  // forgets is still cleaned up by the next module's acquire() (which deinits any
  // resident BLE / fully deinits WiFi), so a leak degrades heap but cannot run two
  // stacks behind another module's back.
  bool  bleCoexistUp(const char* name = "");  // init NimBLE next to the WiFi stack (WIFI only)
  void  bleCoexistDown();   // deinit BLE, keep WiFi resident

 private:
  Radio cur_ = Radio::NONE;
  bool  linkWanted_ = false;
};

RadioArbiter& radio();

// Join a STA network safely. No-op when already connected to that SSID (keeps the boot link).
// Otherwise drops the current association or in-progress attempt first: calling WiFi.begin()
// while the driver is still connecting fails with "sta is connecting, cannot set config" and the
// old attempt keeps running. ssid==nullptr/"" = rejoin the saved wifi_ssid/wifi_pass.
void wifiJoin(const char* ssid = nullptr, const char* pass = nullptr);

}  // namespace evil
