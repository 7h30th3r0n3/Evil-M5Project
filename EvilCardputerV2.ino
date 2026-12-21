// Evil-M5Project V2 - entry point. All logic lives in the kernel + modules.
// The board (selected by the build) provides display/input/caps.
#include "src/core/kernel.h"

void setup() { evil::kernel.begin(); }
void loop()  { evil::kernel.loop(); }
