#pragma once
// The Kernel owns the board, the menu and the module lifecycle. It is the only
// thing that calls enter()/loop()/exit(), and it does the caps + heap pre-check
// before entering and a heap post-check after exiting (leak detection). This is
// where the V1 crash classes are prevented centrally instead of per-module.
#include "board.h"
#include "module.h"

namespace evil {

class Kernel {
 public:
  void begin();
  void loop();

 private:
  void drawMenu();
  void runModule(int index, const char* launchArg = "");

  int  sel_ = 0;
};

extern Kernel kernel;

// Inter-module launch (V1 runByName): a running module can ask the Kernel to run
// another registered module by its menu name once the current one returns, with an
// optional string argument (e.g. a target host/IP). The launched module reads the
// argument via kernelLaunchArg() in enter(); it is "" for normal menu launches.
// Chaining is sequential: the requested module runs, then control returns to the menu.
void        kernelRequestModule(const char* name, const char* arg = "");
const char* kernelLaunchArg();

// Visible menu introspection, so Settings can let the user pick the "Auto at boot"
// module by NAME instead of a bare index (the index shifts when modules are added).
// kernelMenuLabel returns the label for a visible menu index, or nullptr if out of range;
// kernelMenuCount is the number of visible items (= the valid range for casetostartatboot).
const char* kernelMenuLabel(int index);
int         kernelMenuCount();

// Background service hook (V1 global captive portal). A module (the captive portal)
// registers a pump callback + an "is it still active?" predicate; the Kernel then
// services it every frame of BOTH the menu loop AND any running module, so the portal
// keeps answering clients and serving /evil-menu after you leave the Start screen - the
// V1 "isCaptivePortalOn" global behavior. The predicate also drives the taskbar P:On/Off
// and lets a WIFI teardown (e.g. acquiring BLE) report the service as gone. Passing
// nullptr pump clears it. kernelBackgroundActive() is false when nothing is registered.
void kernelSetBackgroundService(void (*pump)(), bool (*active)());
bool kernelBackgroundActive();
void kernelPumpBackground();   // pump once if a service is registered and active

// Remote input injection (V1 /nav-input): the captive portal's /nav-input route calls
// these from inside the bg pump to drive the device from the browser. The injected Nav /
// char is consumed by the very next menu-loop or module-loop frame, exactly like a serial
// 'up'/'down' or a typed key. Nav::NONE / '\0' mean nothing pending.
void kernelInjectNav(Nav n);
void kernelInjectKey(char c);

// Rebuild the main menu from the current "menu_categorized" config (flat vs
// categorized) and redraw it. Called by Settings when the user flips the toggle.
void kernelRebuildMenu();

}  // namespace evil
