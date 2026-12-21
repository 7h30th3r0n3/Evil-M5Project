#!/usr/bin/env bash
# Revert the NimBLE swap (swap_nimble.sh): restore the original Bluedroid BLE-only files.
set -euo pipefail
C="$HOME/.arduino15/packages/m5stack/tools/esp32-libs/3.3.10"
BK="$C/.nimble-swap-backup"
[ -d "$BK" ] || { echo "No NimBLE backup found ($BK) -- nothing to revert."; exit 0; }
cp -a "$BK/libbt.a"         "$C/lib/libbt.a"
cp -a "$BK/includes"        "$C/flags/includes"
cp -a "$BK/sdkconfig.dio.h" "$C/dio_qspi/include/sdkconfig.h"
cp -a "$BK/sdkconfig.qio.h" "$C/qio_qspi/include/sdkconfig.h"
rm -rf "$C/include/bt/host/nimble"
rm -rf "$BK"
echo "[revert] DONE -> Bluedroid restored."
