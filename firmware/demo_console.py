"""Live demonstration console for the ESP32 client (firmware/esp32-pqc-client).

Resets the board, starts demo mode and shows its messages. Keys: 1 = X25519, 2 = ML-KEM-768,
3 = HQC-128 (new handshake), q = quit. Quitting resets the board into its idle READY state.

Usage: python demo_console.py --port COM6
"""

import argparse
import sys
import threading
import time

import serial

SHOW = ("DEMO,", "NET,", "MEM,", "ERROR", "Guru", "Backtrace", "abort")


def keys(port, stop):
    if not sys.stdin or not sys.stdin.isatty():
        return  # no interactive console (e.g. output redirected): demo runs, keys unavailable
    if sys.platform == "win32":
        import msvcrt

        while not stop.is_set():
            if msvcrt.kbhit():
                key = msvcrt.getwch()
                if key.lower() == "q":
                    stop.set()
                elif key in "123":
                    port.write(key.encode())
            time.sleep(0.05)
    else:  # line-buffered fallback: type 1/2/3/q and press Enter
        for line in sys.stdin:
            key = line.strip()[:1]
            if key.lower() == "q":
                stop.set()
                return
            if key in ("1", "2", "3"):
                port.write(key.encode())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", default="COM6")
    args = parser.parse_args()
    stop = threading.Event()
    with serial.Serial(args.port, 115200, timeout=0.5) as port:
        port.dtr = False
        port.rts = True  # EN low: reset
        time.sleep(0.2)
        port.rts = False
        print("Klawisze: 1 = X25519, 2 = ML-KEM-768, 3 = HQC-128, q = koniec\n", flush=True)
        threading.Thread(target=keys, args=(port, stop), daemon=True).start()
        while not stop.is_set():
            line = port.readline().decode("utf-8", errors="replace").strip()
            if line == "READY":
                port.write(b"D")
                print("ESP32 uruchomiony, laczenie z Wi-Fi i brokerem...", flush=True)
            elif line.startswith(SHOW):
                text = line.split(",", 1)[1] if line.startswith(("DEMO,", "NET,", "MEM,")) else line
                prefix = {"NET": "[siec] ", "MEM": "[pamiec] "}.get(line.split(",")[0], "")
                if line.startswith("MEM,"):
                    parts = line.split(",")
                    text = (f"po {parts[1]}: wolna sterta {int(parts[2]) // 1024} KB, minimum "
                            f"{int(parts[3]) // 1024} KB, szczyt stosu {int(parts[5]) // 1024} KB")
                print(time.strftime("%H:%M:%S ") + prefix + text, flush=True)


if __name__ == "__main__":
    main()
