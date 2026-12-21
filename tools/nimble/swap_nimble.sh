#!/usr/bin/env bash
# Swap the classic-ESP32 m5stack BLE host Bluedroid(BLE-only) -> NimBLE, so the NimBLE-gated modules
# (BLENameFlood / FindMyEvil / BitchatPoison / Chameleon) compile real on Core2 / Core-Fire /
# StickC-Plus2. Fully reversible (revert_nimble.sh). Reproducible: the NimBLE libbt.a + the config
# it was built against are vendored here (tools/nimble/), so a fresh clone needs only the installed
# m5stack core (esp32 + esp32s3 libs 3.3.10) -- no local esp32-libbuilder build.
#
# Run ONCE after installing/updating the m5stack core, before building Core2/Fire/StickC+2 with
# EVIL_BLE_NIMBLE=1. Idempotent (a backup marker guards re-runs; revert first to redo).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HOME/.arduino15/packages/m5stack/tools/esp32-libs/3.3.10"
S3="$HOME/.arduino15/packages/m5stack/tools/esp32s3-libs/3.3.10"
# NimBLE artifacts: repo-vendored first, else a local esp32-libbuilder build.
NIMBLE_LIB="$HERE/libbt.a";            [ -f "$NIMBLE_LIB" ] || NIMBLE_LIB="$HOME/esp32-libbuilder/build/esp-idf/bt/libbt.a"
NIMBLE_CFG="$HERE/sdkconfig.nimble.h"; [ -f "$NIMBLE_CFG" ] || NIMBLE_CFG="$HOME/esp32-libbuilder/build/config/sdkconfig.h"
BK="$C/.nimble-swap-backup"

[ -f "$NIMBLE_LIB" ] || { echo "FATAL: NimBLE libbt.a missing: $NIMBLE_LIB"; exit 1; }
[ -f "$NIMBLE_CFG" ] || { echo "FATAL: NimBLE sdkconfig missing: $NIMBLE_CFG"; exit 1; }
[ -d "$S3/include/bt/host/nimble" ] || { echo "FATAL: S3 nimble headers missing (install esp32s3 core 3.3.10): $S3"; exit 1; }
[ -d "$C" ] || { echo "FATAL: classic esp32 libs 3.3.10 missing: $C"; exit 1; }

if [ -f "$BK/.done" ]; then echo "Already swapped to NimBLE (backup exists). Run revert_nimble.sh first to redo."; exit 0; fi
mkdir -p "$BK"

echo "[swap] backing up originals -> $BK"
cp -a "$C/lib/libbt.a"                  "$BK/libbt.a"
cp -a "$C/flags/includes"               "$BK/includes"
cp -a "$C/dio_qspi/include/sdkconfig.h" "$BK/sdkconfig.dio.h"
cp -a "$C/qio_qspi/include/sdkconfig.h" "$BK/sdkconfig.qio.h"

echo "[swap] libbt.a -> NimBLE ($(du -h "$NIMBLE_LIB" | cut -f1)); controller (ld/libbtdm_app.a) unchanged"
cp -a "$NIMBLE_LIB" "$C/lib/libbt.a"

echo "[swap] NimBLE host headers (arch-independent) from the S3 tree"
rm -rf "$C/include/bt/host/nimble"
cp -a "$S3/include/bt/host/nimble" "$C/include/bt/host/nimble"

echo "[swap] flags/includes: Bluedroid BT token -> NimBLE token list"
NIMTOKENS=$(tr ' ' '\n' < "$S3/flags/includes" | grep "bt/host/nimble" | sed 's/^/-iwithprefixbefore /' | tr '\n' ' ')
python3 - "$C/flags/includes" "$NIMTOKENS" <<'PY'
import sys
path, nimtokens = sys.argv[1], sys.argv[2].strip()
s = open(path).read()
old = "-iwithprefixbefore bt/host/bluedroid/api/include/api"
assert old in s, "bluedroid BT include token not found!"
open(path, "w").write(s.replace(old, nimtokens))
print("  includes patched:", nimtokens.count("bt/host/nimble"), "nimble paths")
PY

echo "[swap] sdkconfig.h (dio_qspi + qio_qspi): BT/NIMBLE/BLE_MESH/BLUEDROID -> builder NimBLE set"
python3 - "$NIMBLE_CFG" "$C/dio_qspi/include/sdkconfig.h" "$C/qio_qspi/include/sdkconfig.h" <<'PY'
import re, sys
builder = sys.argv[1]; targets = sys.argv[2:]
pat = re.compile(r'CONFIG_(BT|NIMBLE|BLE_MESH|BLUEDROID)')
blines = [l for l in open(builder) if l.startswith('#define') and pat.search(l)]
print("  builder BT config lines:", len(blines))
for t in targets:
    lines = open(t).readlines()
    kept = [l for l in lines if not (pat.search(l) and (l.startswith('#define') or l.lstrip().startswith('/*')))]
    out = []; inserted = False
    for l in kept:
        if not inserted and l.strip().startswith('#endif'): out.extend(blines); inserted = True
        out.append(l)
    if not inserted: out.extend(blines)
    open(t, "w").writelines(out)
    print("  patched", t.split('/')[-3]+"/sdkconfig.h", "->", sum(1 for l in out if pat.search(l)), "BT lines")
PY

touch "$BK/.done"
echo "[swap] DONE -> NimBLE."
grep -E "CONFIG_BT_NIMBLE_ENABLED|CONFIG_BT_BLUEDROID_ENABLED" "$C/dio_qspi/include/sdkconfig.h" || true
