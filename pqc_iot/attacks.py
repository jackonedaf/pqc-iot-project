"""Bounded injections on the lab's own encrypted topics, using a separate account."""

import argparse
import copy
import json
import queue
import time

from .protocol import canonical, decode, encode, parse
from .transport import DOWN, UP, Transport


def sniff(incoming, deadline, count):
    """Show what any broker-side observer gets: metadata in clear, readings only as ciphertext."""
    shown = 0
    while shown < count and time.monotonic() < deadline:
        try:
            topic, raw = incoming.get(timeout=1)
        except queue.Empty:
            continue
        message = parse(raw)
        fields = {k: message[k] for k in ("kind", "sid", "seq", "algorithm") if k in message}
        if "sid" in fields:
            fields["sid"] = fields["sid"][:12] + "..."
        if "ciphertext" in message:
            fields["ciphertext"] = message["ciphertext"][:40] + "..."
        print(f"{topic} ({len(raw)} B): {json.dumps(fields, ensure_ascii=False)}", flush=True)
        shown += 1
    if not shown:
        raise SystemExit("No traffic observed; keep the sensor running.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["replay", "tamper", "kem-tamper", "sniff"],
                        default="replay")
    parser.add_argument("--timeout", type=float, default=45)
    parser.add_argument("--count", type=int, default=6, help="sniff: messages to show")
    args = parser.parse_args()
    incoming = queue.Queue(maxsize=200)

    def receive(msg):
        try:
            incoming.put_nowait((msg.topic, msg.payload))
        except queue.Full:
            pass
    transport = Transport("pqc-lab-attacker", [UP, DOWN], receive)
    try:
        transport.start()
        deadline = time.monotonic() + args.timeout
        if args.mode == "sniff":
            sniff(incoming, deadline, args.count)
            return
        target_kind = "exchange" if args.mode == "kem-tamper" else "data"
        packet = None
        while time.monotonic() < deadline:
            try:
                topic, raw = incoming.get(timeout=1)
            except queue.Empty:
                continue
            candidate = parse(raw)
            if topic == UP and candidate.get("kind") == target_kind:
                packet = candidate
                break
        if packet is None:
            raise SystemExit("No matching traffic. Run sensor; kem-tamper requires a new handshake.")
        if args.mode == "replay":
            # Replay an older record once a newer one was sent, in the same session or a later one.
            # (A byte-identical copy of the newest record is treated as an MQTT redelivery and only
            # re-acknowledged, so replaying it would prove nothing.)
            newer = None
            while newer is None and time.monotonic() < deadline:
                try:
                    topic, raw = incoming.get(timeout=1)
                except queue.Empty:
                    continue
                candidate = parse(raw)
                if topic == UP and candidate.get("kind") == "data" and (
                        candidate.get("sid") != packet["sid"]
                        or candidate.get("seq", -1) > packet["seq"]):
                    newer = candidate
            if newer is None:
                raise SystemExit("No newer record observed; keep the sensor running.")
        # Let the genuine record arrive first, then inject a single bounded adversarial packet.
        time.sleep(.5)
        while not incoming.empty():
            incoming.get_nowait()
        forged = copy.deepcopy(packet)
        if args.mode != "replay":
            ciphertext = bytearray(decode(forged["ciphertext"]))
            ciphertext[0] ^= 1
            forged["ciphertext"] = encode(bytes(ciphertext))
            if args.mode == "tamper":
                forged["seq"] += 100000  # AEAD must reject before accepting this sequence.
        transport.publish(UP, canonical(forged)).wait_for_publish(5)
        accepted = False
        until = time.monotonic() + 2
        while time.monotonic() < until:
            try:
                topic, raw = incoming.get(timeout=.2)
            except queue.Empty:
                continue
            message = parse(raw)
            if (topic == DOWN and message.get("sid") == forged["sid"]
                    and message.get("kind") in ("ack", "ready")
                    and message.get("seq") == forged.get("seq", 0)):
                accepted = True
        print(json.dumps({"attack": args.mode, "matching_ack_observed": accepted,
                          "note": "Confirm rejection counter/log in gateway; ACK absence alone is not proof."}))
        if accepted:
            raise SystemExit(1)
    finally:
        transport.close()


if __name__ == "__main__":
    main()
