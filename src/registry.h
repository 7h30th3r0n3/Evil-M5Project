#pragma once
// The module registry: the list the main menu is built from. Adding a feature
// is adding a Module here; it then works on every board (it only uses the
// abstract Display/Input/Caps). One place, every device.
//
// Modules are created LAZILY: the registry exposes a factory per menu entry, and
// the kernel builds the running module on demand (new on launch, delete on exit)
// so only one module object is ever resident. This keeps the idle heap high (V1
// kept each feature's buffers on the stack for the feature's lifetime only); a
// table of always-live instances would pin every module's worst-case buffers in
// RAM at once and starve the heap.
#include "core/module.h"

namespace evil {

typedef Module* (*ModuleFactory)();

// The ordered factory table (menu order). count is set to the number of entries.
ModuleFactory* registryFactories(int& count);

// --- Categories (optional grouped menu, V2.0 "categorized" view) ---------------
// Placement is by actual FUNCTION, not by source folder or name (e.g. TagTinker is
// IR not BLE; Chameleon is NFC though it lives in ble/; IMSI Catcher is WiFi).
enum Cat : uint8_t {
  CAT_WIFI, CAT_PORTAL, CAT_BLE, CAT_NFC, CAT_SUBGHZ, CAT_NET,
  CAT_HID, CAT_GPS, CAT_IR, CAT_MESH, CAT_UART, CAT_SYS, CAT_N
};
// Category of each factory, aligned 1:1 with registryFactories() (same count/order).
uint8_t*    registryCategories(int& count);
const char* categoryName(uint8_t c);   // short display name

}  // namespace evil
