"""Reset an ESP32 KEM benchmark, collect its serial records, and save normalized CSV.

Usage:
    python read_results.py --port /dev/ttyUSB0 --board esp32-a --variant pqclean \
        --output ../results/esp32-a-pqclean.csv
"""

import argparse
import csv
from datetime import datetime, timezone
import sys
import time
import uuid
from pathlib import Path

import serial

CSV_FIELDS = (
    "run_id", "captured_at", "board", "variant", "record_type", "idf_version",
    "chip_model", "chip_revision", "cores", "cpu_mhz", "algorithm", "operation",
    "iteration", "elapsed_us", "sample_count", "median_us", "mean_us", "min_us",
    "max_us", "failure_count", "rc", "shared_secret_match", "stack_bytes",
    "stack_capacity_bytes", "public_key_bytes", "secret_key_bytes",
    "ciphertext_bytes", "shared_secret_bytes", "metric", "value",
)

INFO_COLUMNS = {
    "idf": "idf_version",
    "chip_model": "chip_model",
    "chip_revision": "chip_revision",
    "cores": "cores",
    "cpu_mhz": "cpu_mhz",
}
PANIC_MARKERS = (
    "Guru Meditation", "stack overflow", "Stack canary", "Stack smashing",
    "abort()", "ERROR,", "Backtrace:", "Brownout detector",
)


def reset(port):
    # CP210x boards: EN is wired to RTS; pulse it with IO0 (DTR) released to boot the app.
    port.dtr = False
    port.rts = True
    time.sleep(0.2)
    port.rts = False


def parse_record(line, metadata, info):
    parts = line.split(",")
    kind = parts[0]
    if kind not in {"INFO", "SIZE", "STACK", "TIME", "SAMPLE", "CHECK", "SKIP"}:
        return None

    row = dict.fromkeys(CSV_FIELDS, "")
    row.update(metadata)
    row.update({column: info.get(column, "") for column in INFO_COLUMNS.values()})
    row["record_type"] = kind.lower()

    if kind == "INFO" and len(parts) >= 3:
        metric, value = parts[1], ",".join(parts[2:])
        column = INFO_COLUMNS.get(metric)
        if column:
            info[column] = value
            row[column] = value
        row.update(metric=metric, value=value)
    elif kind == "SIZE" and len(parts) == 6:
        _, row["algorithm"], row["public_key_bytes"], row["secret_key_bytes"], \
            row["ciphertext_bytes"], row["shared_secret_bytes"] = parts
    elif kind == "STACK" and len(parts) == 6:
        _, row["algorithm"], row["operation"], row["stack_bytes"], \
            row["stack_capacity_bytes"], row["rc"] = parts
    elif kind == "TIME" and len(parts) == 9:
        (_, row["algorithm"], row["operation"], row["sample_count"], row["median_us"],
         row["mean_us"], row["min_us"], row["max_us"], row["failure_count"]) = parts
    elif kind == "SAMPLE" and len(parts) == 7:
        (_, row["algorithm"], row["operation"], row["iteration"], row["elapsed_us"],
         row["rc"], row["shared_secret_match"]) = parts
    elif kind == "CHECK" and len(parts) == 3:
        _, row["algorithm"], row["value"] = parts
    elif kind == "SKIP" and len(parts) == 3:
        _, row["algorithm"], row["value"] = parts
        row["metric"] = "skip_reason"
    else:
        return None
    return row


def collect(args):
    output = Path(args.output)
    if output.exists() and not args.overwrite:
        raise FileExistsError(f"{output} already exists; choose a new path or pass --overwrite")

    run_id = str(uuid.uuid4())
    metadata = {
        "run_id": run_id,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "board": args.board,
        "variant": args.variant,
    }
    info, rows, panic = {}, [], []
    started = False
    completion = "timeout"
    deadline = time.monotonic() + args.timeout

    with serial.Serial(args.port, 115200, timeout=1) as port:
        reset(port)
        while time.monotonic() < deadline:
            line = port.readline().decode("utf-8", errors="replace").strip()
            if not line:
                continue
            print(line, flush=True)
            if line == "READY" and args.start_ready_client:
                port.write(b"S")
                continue
            if line == "BEGIN":
                if started:
                    panic.append("firmware restarted before DONE")
                    completion = "restarted"
                    break
                started = True
                continue
            if any(marker in line for marker in PANIC_MARKERS):
                panic.append(line)
            if started and line == "DONE":
                completion = "done"
                break
            if started:
                row = parse_record(line, metadata, info)
                if row is not None:
                    rows.append(row)
        else:
            completion = "timeout"

    if not started:
        raise TimeoutError(f"timeout waiting for BEGIN on {args.port}; no CSV saved")
    output.parent.mkdir(parents=True, exist_ok=True)
    status_row = dict.fromkeys(CSV_FIELDS, "")
    status_row.update(metadata, record_type="run", metric="completion", value=completion)
    rows.append(status_row)
    with output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    samples = sum(row["record_type"] == "sample" for row in rows)
    print(f"saved {len(rows)} records ({samples} operation samples, {completion}) to {output}")
    if panic:
        raise RuntimeError(
            f"device reported a failure; partial data saved to {output}: " + " | ".join(panic[:3])
        )
    if completion != "done":
        raise TimeoutError(f"timeout waiting for DONE; partial data saved to {output}")
    if samples == 0:
        raise RuntimeError(f"firmware finished without raw SAMPLE records; data saved to {output}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", required=True, help="serial device, e.g. /dev/ttyUSB0")
    parser.add_argument("--board", required=True, help="stable label for this physical board")
    parser.add_argument("--variant", required=True, help="firmware build variant")
    parser.add_argument("--output", required=True, help="CSV output path; existing files are preserved")
    parser.add_argument(
        "--overwrite", action="store_true",
        help="replace an existing output file after collection",
    )
    parser.add_argument("--timeout", type=float, default=3600)
    parser.add_argument(
        "--start-ready-client", action="store_true",
        help="send S to READY firmware (for the network client, not the KEM benchmark)",
    )
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    try:
        collect(args)
    except (OSError, serial.SerialException, TimeoutError, RuntimeError) as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
