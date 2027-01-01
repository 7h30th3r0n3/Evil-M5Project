#pragma once
// Module contract. Every feature is a Module. The Kernel owns shared resources
// and drives the lifecycle: because exit() is called by the Kernel, not by the
// module, teardown is mandatory and the V1 class of "forgot to free on exit"
// leaks cannot happen by construction.
#include <cstdint>
#include "display.h"
#include "input.h"
#include <esp_task_wdt.h>

// Feed the task watchdog ONLY if the calling task is subscribed. arduino-esp32 3.x no longer
// subscribes loopTask, so a bare esp_task_wdt_reset() there fails and logs
// "task_wdt: esp_task_wdt_reset(707): task not found" on every call (hundreds/s from a module
// tick: serial spam that steals CPU/UART time). Worker tasks that did subscribe still get fed.
static inline void evilWdtFeed() { if (esp_task_wdt_status(NULL) == ESP_OK) esp_task_wdt_reset(); }

namespace evil {

// Capabilities a module needs; matched against the active Board's caps and the
// RadioArbiter before enter(). The Kernel refuses cleanly if unmet (no crash).
enum Cap : uint32_t {
  CAP_NONE     = 0,
  CAP_WIFI     = 1u << 0,
  CAP_BLE      = 1u << 1,
  CAP_SD       = 1u << 2,
  CAP_KEYBOARD = 1u << 3,
  CAP_IMU      = 1u << 4,
  CAP_TOUCH    = 1u << 5,
  CAP_HAT_BUS  = 1u << 6,
  CAP_IR       = 1u << 7,
  CAP_USB_HOST = 1u << 8,
  CAP_PSRAM    = 1u << 9,
  CAP_SPEAKER  = 1u << 10,
  CAP_LORA     = 1u << 11,   // SX1262 LoRa radio present (HAT LoRa-1262 cap, or onboard e.g. T-Deck).
                             // Distinct from CAP_HAT_BUS so LoRa shows on the T-Deck without unhiding CC1101/NFC.
  CAP_ETHERNET = 1u << 12,  // Wired Ethernet PHY (IP101GRI on CoreP4X).
  CAP_EXTERNAL_DISPLAY = 1u << 13,  // ILI9488 external display on the Cardputer-Adv EXT header (EXT 2.54-14P)
};

// Per-frame context handed to a module by the Kernel.
struct Context {
  Display& display;    // draw here, never M5.Display directly
  Nav      nav;         // the logical action this frame (Nav::NONE if idle)
  uint32_t boardCaps;   // the active board's capabilities
  char     key;         // raw typed char this frame, 0 if none (keyboard-rich
                        // modules read this for V1 letter commands; boards
                        // without a keyboard always leave it 0). Nav still
                        // carries the logical nav action in parallel.
  bool     fn = false;  // Fn modifier held this frame (Cardputer Fn+key combos:
                        // UART shell toggles, etc.). False on boards without it.
  bool     ctrl = false; // Ctrl modifier held this frame (SSH terminal CTRL+C...).
                        // key still carries TAB as '\t' when the Tab key is pressed.
};

enum class Tick : uint8_t { CONTINUE, DONE };

class Module {
 public:
  virtual ~Module() = default;

  // Metadata (cheap; queried before enter()).
  virtual const char* name() const = 0;
  virtual uint32_t    caps() const { return CAP_NONE; }
  virtual uint16_t    heapBudgetK() const { return 8; }  // peak KB estimate
  // Blocking TLS modules: the mbedTLS handshake needs a big contiguous block (~two 16K
  // record buffers). The full-screen 8bpp render canvas (~32K on Cardputer) grabs exactly
  // that block, so on a PSRAM-less board the handshake OOMs (https GET returns -1). Modules
  // that do blocking HTTPS return true so the kernel renders them direct and leaves the heap
  // for TLS. No effect on PSRAM boards (canvas lives in PSRAM).
  virtual bool        needsNetHeap() const { return false; }
  // Runnable but NOT listed in the main menu: reachable only by name-launch (e.g. a Settings action).
  // The kernel appends such modules after the visible menu count so launches still find them.
  virtual bool        menuHidden() const { return false; }

  // Lifecycle, all driven by the Kernel:
  //   enter(): acquire buffers/radios. false aborts cleanly; exit() NOT called.
  //   loop():  one frame; read ctx.nav. Return Tick::DONE to finish.
  //   exit():  release EVERYTHING acquired in enter(). Always called after a
  //            successful enter(), on any exit path.
  virtual bool enter(Context& ctx) { (void)ctx; return true; }
  virtual Tick loop(Context& ctx) = 0;
  virtual void exit(Context& ctx) { (void)ctx; }

  // Serial console hook: while this module is running, the Kernel routes any serial
  // line it does not recognise as a global command to here. Return true if handled.
  // Mirrors V1's per-feature serial twins (IR Remote ir nec/..., WPA3 'sae check/
  // flood', WiFi/BLE Radar extcap 'S'/'X'/'Q'). Default: ignore.
  virtual bool onSerial(const char* line) { (void)line; return false; }
};

}  // namespace evil