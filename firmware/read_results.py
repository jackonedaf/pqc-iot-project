"""Reset the ESP32, start the experiment, collect its CSV lines from serial and save them.

Closing the port resets the board again; firmware that prints READY then waits for "S" and
stays idle, so the experiment never repeats on its own.

Usage: python read_results.py --port COM6 --output ../results/esp32-kem.csv
"""

import argparse
import csv
import sys
import time
from pathlib import Path

import serial

PANIC_MARKERS = ("Guru Meditation", "stack overflow", "abort()", "ERROR,", "Backtrace:")


def reset(port):
    # CP210x boards: EN is wired to RTS; pulse it with IO0 (DTR) released to boot the app.
    port.dtr = False
    port.rts = True
    time.sleep(0.2)
    port.rts = False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", default="COM6")
    parser.add_argument("--output", default="../results/esp32.csv")
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args()

    rows, panic = [], []
    with serial.Serial(args.port, 115200, timeout=1) as port:
        reset(port)
        deadline = time.monotonic() + args.timeout
        started = False
        while time.monotonic() < deadline:
            line = port.readline().decode("utf-8", errors="replace").strip()
            if not line:
                continue
            print(line, flush=True)
            if line == "READY":  # client firmware waits for an explicit start command
                port.write(b"S")
                continue
            if line == "BEGIN":
                started, rows = True, []
                continue
            if any(marker in line for marker in PANIC_MARKERS):
                panic.append(line)
            if panic and len(panic) > 6:
                break
            if started and line == "DONE":
                break
            if started and line.split(",")[0] in ("INFO", "SIZE", "STACK", "CHECK", "TIME", "NET", "MEM", "HS", "HSFAIL", "RTT", "RTTFAIL"):
                rows.append(line.split(","))
        else:
            sys.exit("timeout waiting for DONE")

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as stream:
        csv.writer(stream).writerows(rows)
    print(f"saved {len(rows)} rows to {out}")
    if panic:
        sys.exit("device reported a failure: " + " | ".join(panic[:3]))


if __name__ == "__main__":
    main()
