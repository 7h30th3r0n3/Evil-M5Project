#!/usr/bin/env bash
# Build every shipped device target from the current tree and emit the release
# images as binaries/evil-<name>-v<VERSION>-full.bin (full merged flash image @0x0).
#
# Usage: tools/build-release.sh [VERSION]   (default 2.0.0)
# One target at a time (shared arduino-cli cache); per-target build logs under the
# staging dir. Prints a PASS/FAIL summary at the end and never half-writes a binary.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="${1:-2.0.0}"
OUT="$ROOT/binaries"
STAGE="$HOME/.cache/evil-release-$VER"
# Keep arduino-cli's scratch off /tmp (it fills on this box and breaks C5 builds).
export TMPDIR="$HOME/.cache/evil-tmp"; mkdir -p "$TMPDIR" "$STAGE" "$OUT"

# target : output-name  (output-name -> binaries/evil-<output-name>-v<VER>-full.bin)
MATRIX="
cardputer:cardputer
core2:core2
cores3:cores3
stickc_plus:stickcplus1
stickc_plus2:stickcplus2
sticks3:sticks3
corefire:corefire
generic-cyd-auto:cyd
generic-tdeck:tdeck
generic-tpager:tpager
generic-awok-mini:awok-mini
generic-awok-touch:awok-touch
generic-awok-c5-mini:awok-c5-mini
generic-awok-c5-touch:awok-c5-touch
tab5:tab5
papermono:papermono
corep4x:corep4x
"

ok=""; fail=""
for line in $MATRIX; do
  [ -z "$line" ] && continue
  tgt="${line%%:*}"; name="${line#*:}"
  d="$STAGE/$tgt"; rm -rf "$d"; mkdir -p "$d"
  echo "=== [$tgt] -> evil-$name-v$VER-full.bin ==="
  if EVIL_SKETCH_DIR="$d/sk" bash "$ROOT/tools/build.sh" "$tgt" --out "$d" >"$d/log.txt" 2>&1 \
     && [ -f "$d/EvilV2.ino.merged.bin" ]; then
    cp "$d/EvilV2.ino.merged.bin" "$OUT/evil-$name-v$VER-full.bin"
    echo "    OK  $(du -h "$OUT/evil-$name-v$VER-full.bin" | cut -f1)"
    ok="$ok $name"
  else
    echo "    FAIL (see $d/log.txt)"; tail -4 "$d/log.txt" 2>/dev/null | sed 's/^/      /'
    fail="$fail $tgt"
  fi
done
echo "========================================================"
echo "RELEASE BUILD v$VER DONE"
echo "  built:${ok:- none}"
echo "  failed:${fail:- none}"
echo "========================================================"
[ -z "$fail" ]
