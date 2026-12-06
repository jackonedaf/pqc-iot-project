#!/usr/bin/env bash
# Final measurement series for a Raspberry Pi sensor, mirroring the ESP32 client experiment:
#   1. 30 rounds of one fresh handshake per KEM (order rotated each round);
#   2. per payload size (0, 1024, 4096 B) and KEM: one session with 40 telemetry round trips.
# Requires the device identity (MQTT_* / AUTH_KEY_FILE variables) and a reachable broker.
set -euo pipefail
OUT=${1:-results/pi-final}
ALGS=(x25519 ml-kem-768 hqc-128)
rm -rf "$OUT"
mkdir -p "$OUT/hs" "$OUT/rtt"
for round in $(seq 30); do
  for k in 0 1 2; do
    alg=${ALGS[$(((round + k) % 3))]}
    RESULTS_DIR="$OUT/hs" python -m pqc_iot.device --algorithm "$alg" --count 1 --interval 0 \
      >/dev/null 2>&1 || echo "HSFAIL $alg $round"
    sleep 1.2
  done
done
p=0
for padding in 0 1024 4096; do
  for k in 0 1 2; do
    alg=${ALGS[$(((p + k) % 3))]}
    RESULTS_DIR="$OUT/rtt" python -m pqc_iot.device --algorithm "$alg" --count 40 --interval 0.2 \
      --padding "$padding" >/dev/null 2>&1 || echo "RTTFAIL $alg $padding"
    sleep 1.2
  done
  p=$((p + 1))
done
echo "done: $(ls "$OUT/hs" | wc -l) handshake runs, $(ls "$OUT/rtt" | wc -l) telemetry runs"
