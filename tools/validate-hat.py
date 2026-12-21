#!/usr/bin/env python3
# Turnkey HAT validation for Evil-Cardputer V2.
#
# When a Cardputer is reconnected, this flashes the current build and probes the
# three HAT-backed Cap modules in a SINGLE serial session (reopening the port
# toggles DTR and resets the S3, so everything runs on one open handle), then
# reports which radio/NFC chip actually answers on this device.
#
#   python3 tools/validate-hat.py [--port /dev/ttyACM0] [--merged path/to.bin] [--no-flash]
#
# Needs pyserial + esptool on PATH. The module enter() prints:
#   [CAPSUBGHZ] CC1101 ver=0x.. OK|absent     (Cap Sub-GHz, menu idx 89)
#   [CAPNFC]    ST25R3916 ic=0x.. OK|absent    (Cap NFC,      menu idx 90)
#   [LWSNIFF]   no SX1262 (id=....)            (Cap LoRaWAN,  menu idx 97; prints only when absent)
import argparse, glob, subprocess, sys, time

def find_port():
    for p in sorted(glob.glob("/dev/ttyACM*")) + sorted(glob.glob("/dev/ttyUSB*")):
        return p
    return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port")
    ap.add_argument("--merged", help="merged .bin to flash (skip to use --no-flash)")
    ap.add_argument("--no-flash", action="store_true")
    a = ap.parse_args()

    port = a.port or find_port()
    if not port:
        print("No /dev/ttyACM* or /dev/ttyUSB* found. Plug a Cardputer in first.")
        return 1
    print("Device:", port)

    if not a.no_flash and a.merged:
        print("Flashing", a.merged, "...")
        r = subprocess.run(["esptool.py", "--chip", "esp32s3", "--port", port,
                            "--before", "default_reset", "--after", "hard_reset",
                            "write_flash", "0x0", a.merged])
        if r.returncode != 0:
            print("Flash failed."); return 1
        time.sleep(8)

    try:
        import serial
    except ImportError:
        print("pyserial missing: pip install pyserial"); return 1

    s = serial.Serial(port, 115200, timeout=0.3)
    s.setDTR(True); s.setRTS(False); time.sleep(0.5)   # open once, never reopen (no reset)

    def run_module(idx, wait=2.5):
        s.reset_input_buffer(); s.write(("run %d\n" % idx).encode()); s.flush()
        t = time.time(); buf = b""
        while time.time() - t < wait:
            buf += s.read(1024)
        s.write(b"back\n"); s.flush(); time.sleep(0.6); s.read(2048)
        return buf.decode(errors="replace")

    probes = [(89, "Cap Sub-GHz (CC1101)", "CAPSUBGHZ"),
              (90, "Cap NFC (ST25R3916)", "CAPNFC"),
              (97, "Cap LoRaWAN (SX1262)", "LWSNIFF")]
    print("\n--- HAT chip probe ---")
    for idx, name, tag in probes:
        out = run_module(idx)
        line = next((l.strip() for l in out.splitlines() if tag in l), None)
        if tag == "LWSNIFF":
            # SX1262: only prints a line when ABSENT; no line => chip answered.
            print("%-24s %s" % (name, (line or "OK (SX1262 present, RX started)")))
        else:
            print("%-24s %s" % (name, (line or "no response (module may have blocked)")))
    s.close()
    print("\nOK = chip detected on this board. Now place a tag / point a remote and\n"
          "re-run the matching Cap module from the menu to validate a live signal.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
