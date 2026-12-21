# Classic-ESP32 NimBLE swap (reproducible)

Core2 / Core-Fire / StickC-Plus2 are classic ESP32 (xtensa, ~128K IRAM). The stock m5stack core
ships Bluedroid, which does not expose the NimBLE-only host APIs the gated BLE modules
(BLENameFlood / FindMyEvil / BitchatPoison / Chameleon) use, and Bluedroid's IRAM footprint is
tight. Swapping the host library to **NimBLE** (keeping the same radio controller blob) fixes both.

This is normally a fragile hand-patch of the installed core. It is made reproducible here by
vendoring the two artifacts the swap needs:

- `libbt.a` — the NimBLE host library (built with esp32-libbuilder for classic ESP32, 3.3.10-matched).
- `sdkconfig.nimble.h` — the sdkconfig the `libbt.a` was built against (its BT/NIMBLE lines are
  spliced into the core's `sdkconfig.h`).

The NimBLE **headers** are not vendored: they are copied from the installed `esp32s3-libs/3.3.10`
tree (arch-independent), so you only need the m5stack core installed.

## Use
```bash
tools/nimble/swap_nimble.sh      # Bluedroid -> NimBLE (idempotent; backs up originals)
EVIL_BLE_NIMBLE=1 tools/build.sh core2        --out out_core2
EVIL_BLE_NIMBLE=1 tools/build.sh corefire     --out out_fire
EVIL_BLE_NIMBLE=1 tools/build.sh stickc_plus2 --out out_stick2
tools/nimble/revert_nimble.sh    # restore stock Bluedroid
```
Re-run `swap_nimble.sh` after any core reinstall/update (it patches the installed core, which an
update overwrites). The swap is per-core, not per-build.
