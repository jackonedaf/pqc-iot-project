"""Record the whole live-demo scenario into one timestamped log (also a hands-free plan B).

Runs the ESP32 in demo mode and, in order: ML-KEM-768 session and readings, a broker-side
sniff, switch to HQC-128, X25519 and back to ML-KEM-768, a tamper and a replay attack, and
finally appends the gateway log of the run. Requires the Compose stack to be up and COM port free.

Usage: python firmware/demo_capture.py --port COM6 --out results/demo/demo-log.txt
"""

import argparse
import queue
import re
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

import serial

SHOW = ("DEMO,", "NET,", "MEM,", "ERROR", "Guru", "Backtrace", "abort")


class Recorder:
    def __init__(self, path):
        self.file = open(path, "w", encoding="utf-8")
        self.lines = queue.Queue()

    def log(self, source, text):
        line = f"{datetime.now():%H:%M:%S.%f}"[:-3] + f" [{source}] {text}"
        print(line, flush=True)
        self.file.write(line + "\n")
        self.file.flush()

    def section(self, title):
        self.log("demo", f"===== {title} =====")


def reader(port, rec, stop):
    while not stop.is_set():
        line = port.readline().decode("utf-8", errors="replace").strip()
        if not line:
            continue
        if line == "READY":
            port.write(b"D")
            rec.log("esp32", "READY -> start trybu demo")
        elif line.startswith(SHOW):
            text = line.split(",", 1)[1] if line.startswith(("DEMO,", "NET,", "MEM,")) else line
            if line.startswith("MEM,"):
                p = line.split(",")
                text = (f"pamiec po {p[1]}: wolna sterta {int(p[2]) // 1024} KB, minimum "
                        f"{int(p[3]) // 1024} KB, szczyt stosu {int(p[5]) // 1024} KB")
            rec.log("esp32", text)
            rec.lines.put(line)


def wait_for(rec, pattern, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = rec.lines.get(timeout=0.5)
        except queue.Empty:
            continue
        if re.search(pattern, line):
            return line
    raise SystemExit(f"Timeout waiting for: {pattern}")


def readings(rec, n, timeout=60):
    for _ in range(n):
        wait_for(rec, r"odczyt #\d+:", timeout)


def compose(rec, source, *args):
    result = subprocess.run(["docker", "compose", *args], capture_output=True, text=True,
                            encoding="utf-8", errors="replace")
    for line in (result.stdout + result.stderr).splitlines():
        if line.strip() and not line.lstrip().startswith(("Container ", "#")):
            rec.log(source, line.rstrip())


def attack(rec, *args):
    compose(rec, "atak", "run", "--rm", "attacks", "python", "-m", "pqc_iot.attacks", *args)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", default="COM6")
    parser.add_argument("--out", default="results/demo/demo-log.txt", type=Path)
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    rec = Recorder(args.out)
    started = datetime.now().astimezone().isoformat(timespec="seconds")
    stop = threading.Event()
    with serial.Serial(args.port, 115200, timeout=0.5) as port:
        port.dtr = False
        port.rts = True  # EN low: reset
        time.sleep(0.2)
        port.rts = False
        threading.Thread(target=reader, args=(port, rec, stop), daemon=True).start()
        try:
            rec.section("1. Start: Wi-Fi, NTP, MQTT/TLS i pierwsza sesja ML-KEM-768")
            wait_for(rec, r"sesja ml-kem-768 zestawiona", 120)
            readings(rec, 3)

            rec.section("2. Co widzi broker (konto podsluchujace)")
            attack(rec, "--mode", "sniff", "--count", "4", "--timeout", "30")

            for key, name in (("3", "hqc-128"), ("1", "x25519"), ("2", "ml-kem-768")):
                rec.section(f"3. Zmiana algorytmu: klawisz {key} -> {name}")
                port.write(key.encode())
                wait_for(rec, rf"sesja {name} zestawiona", 90)
                readings(rec, 2)

            rec.section("4. Atak: zmiana 1 bitu szyfrogramu (tamper)")
            attack(rec, "--mode", "tamper")
            readings(rec, 2)

            rec.section("5. Atak: powtorzenie starszego pakietu (replay)")
            attack(rec, "--mode", "replay")
            readings(rec, 2)
        finally:
            stop.set()
            time.sleep(0.6)
            port.rts = True  # leave the board idle in READY, not sending
            time.sleep(0.2)
            port.rts = False
    rec.section("6. Log bramy z tego przebiegu")
    compose(rec, "brama", "logs", "--no-log-prefix", "--since", started, "gateway")
    rec.log("demo", f"zapisano {args.out}")


if __name__ == "__main__":
    main()
