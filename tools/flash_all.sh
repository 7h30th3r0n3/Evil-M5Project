#!/usr/bin/env bash
# Flash every connected Evil-V2 device to the correct binary, resolving each board by its STABLE
# USB id (ttyACM*/ttyUSB* numbers shift when you plug/unplug, so never hard-code them). Skips any
# board that is not currently present. Build the binaries first (tools/build.sh <target> --out ...).
#
# Usage: tools/flash_all.sh [OUTROOT]   (OUTROOT = dir holding out_<name>/ build dirs; default ./out)
#
# NOTE: the by-id / MAC patterns below map the MAINTAINER's own device fleet. Adjust them to your
# own boards' USB ids (`ls /dev/serial/by-id`) before using this convenience script.
set -u
OUT="${1:-out}"
ESPTOOL="$(ls "$HOME"/.arduino15/packages/esp32/tools/esptool_py/*/esptool 2>/dev/null | head -1)"
BYID=/dev/serial/by-id

# Resolve a port from a by-id substring (returns the /dev/tty* path, or empty).
port_of() { local pat="$1"; local l; l=$(ls "$BYID" 2>/dev/null | grep -i -- "$pat" | head -1); [ -n "$l" ] && readlink -f "$BYID/$l"; }

# flash_merged <chip> <merged.bin> <port>   (port LAST so flash_one can append it)
flash_merged() { local c="$1" f="$2" p="$3"; echo "  -> $c merged @0x0 on $p"; "$ESPTOOL" --chip "$c" -p "$p" -b 460800 --before default_reset --after hard_reset write_flash 0x0 "$f" 2>&1 | grep -iE 'Hash of data verified|Hard reset|fatal|will not fit|error' | sed 's/^/     /'; }
# flash_merged_slow <chip> <merged.bin> <port>  — 115200 for the StickC-Plus v1.1 FT232 ("Hades"):
# its FT232 does NOT sync the ROM bootloader at 460800 ("Unable to verify flash chip connection").
flash_merged_slow() { local c="$1" f="$2" p="$3"; echo "  -> $c merged @0x0 on $p (115200, FT232)"; "$ESPTOOL" --chip "$c" -p "$p" -b 115200 --before default_reset --after hard_reset write_flash 0x0 "$f" 2>&1 | grep -iE 'Hash of data verified|Hard reset|fatal|will not fit|error' | sed 's/^/     /'; }
# flash_parts <dir> <port>  (S3 8MB component flash)
flash_parts() { local d="$1" p="$2"; echo "  -> esp32s3 components (8MB) on $p"; "$ESPTOOL" --chip esp32s3 -p "$p" -b 460800 --before default_reset --after hard_reset write_flash --flash_size 8MB 0x0 "$d/EvilV2.ino.bootloader.bin" 0x8000 "$d/EvilV2.ino.partitions.bin" 0x10000 "$d/EvilV2.ino.bin" 2>&1 | grep -iE 'Hash of data verified|Hard reset|fatal|error' | sed 's/^/     /'; }

# flash_one <name> <by-id pattern> <method> [method-args...]   (port is resolved and appended last)
flash_one() {
  local name="$1" pat="$2"; shift 2
  local p; p=$(port_of "$pat"); [ -z "$p" ] && { echo "[skip] $name (not connected)"; return; }
  echo "[flash] $name on $p"; "$@" "$p"
}

flash_one "CYD"            "1a86_USB_Serial-if00-port0"  flash_merged esp32   "$OUT/out_cyd/EvilV2.ino.merged.bin"
flash_one "Core2"          "54FC018119"                  flash_merged esp32   "$OUT/out_core2/EvilV2.ino.merged.bin"
flash_one "Cardputer-orig" "AC:A7:04:00:87:3C"           flash_merged esp32s3 "$OUT/out_card/EvilV2.ino.merged.bin"
# 48:27:E2:78:FD:90 = CoreS3 (S3 USB-JTAG, 320x240, board_core2 backend -DBOARD_CORES3): boardinfo
# reports id=core2 disp=320x240 (a Cardputer reports id=cardputer disp=240x135), so this is NOT a
# Cardputer-ADV. It needs the cores3 build, not out_card. (Was mislabeled before CoreS3 joined the fleet.)
flash_one "CoreS3"         "48:27:E2:78:FD:90"           flash_merged esp32s3 "$OUT/out_cores3/EvilV2.ino.merged.bin"
flash_one "StickS3"        "7C:E8:B1:E2:D2:A0"           flash_parts  "$OUT/out_sticks3"
flash_one "StickC-Plus2"   "5A6D004459"                  flash_merged esp32   "$OUT/out_stick2/EvilV2.ino.merged.bin"
flash_one "Core-Fire"      "5424041025"                  flash_merged esp32   "$OUT/out_fire/EvilV2.ino.merged.bin"
# StickC-Plus 1.1 (Hades2001): reduced EVIL_LITE build (no sub-ghz/NFC HAT modules) to fit its 4MB flash.
flash_one "StickC-Plus1.1" "Hades2001"                   flash_merged_slow esp32 "$OUT/out_stick1/EvilV2.ino.merged.bin"
echo "Done. Re-run after a replug; absent boards are skipped automatically."
