"""Slide-ready figures from the hardware measurements in results/ -> docs/figures/*.png.

Colour follows the algorithm in every figure (X25519 blue, ML-KEM-768 orange, HQC-128 aqua);
values are labelled directly so identity never depends on colour alone.
Usage: python scripts/plot_hardware.py [--results results] [--out docs/figures]
"""

import argparse
import csv
import glob
import statistics as st
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ALGS = ("x25519", "ml-kem-768", "hqc-128")
NAMES = {"x25519": "X25519", "ml-kem-768": "ML-KEM-768", "hqc-128": "HQC-128"}
COLORS = {"x25519": "#257de0", "ml-kem-768": "#f47230", "hqc-128": "#00b894"}
INK, MUTED, GRID, LIGHT = "#191919", "#666666", "#e6e6e6", "#c4c4c4"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 11, "axes.edgecolor": LIGHT,
    "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED, "axes.titleweight": "bold",
    "axes.titlesize": 13, "axes.spines.top": False, "axes.spines.right": False,
    "figure.facecolor": "white", "axes.facecolor": "white",
})


def fmt(v):
    return f"{v:.0f}" if v >= 100 else f"{v:.1f}" if v >= 1 else f"{v:.2f}"


def bars(ax, groups, series, values, colors, unit="", hatch=None, log=False):
    """Grouped bars: values[s][g]; thin bars, surface gaps, direct value labels."""
    n = len(series)
    width = 0.8 / n
    for i, s in enumerate(series):
        xs = [g + (i - (n - 1) / 2) * width for g in range(len(groups))]
        rects = ax.bar(xs, values[i], width * 0.92, color=colors[i], edgecolor="white",
                       linewidth=1.5, hatch=(hatch or {}).get(s), label=s, zorder=3)
        for rect, v in zip(rects, values[i]):
            if v is None or v != v:
                continue
            y = rect.get_height()
            ax.annotate(fmt(v) + unit, (rect.get_x() + rect.get_width() / 2, y),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom",
                        fontsize=9, color=INK)
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels(groups)
    top = max(v for row in values for v in row if v == v)
    if log:  # headroom keeps value labels clear of the legend
        ax.set_yscale("log")
        ax.set_ylim(top=top * 4)
    else:
        ax.set_ylim(0, top * 1.28)
    ax.grid(axis="y", color=GRID, zorder=0)
    ax.tick_params(axis="x", length=0)


def legend(ax, **kw):
    ax.legend(frameon=False, ncol=4, loc="upper left", bbox_to_anchor=(0, 1.02), **kw)


def read_csv(path):
    with open(path, encoding="utf-8") as stream:
        return list(csv.reader(stream))


def python_bench(path, alg, op):
    rows = [r for r in csv.DictReader(open(path, encoding="utf-8"))
            if r["algorithm"] == alg and r["payload_bytes"] == "256"]
    return st.median(float(r[f"{op}_ms"]) for r in rows)


def esp_bench(rows, alg, op):
    return next(int(r[4]) / 1000 for r in rows if r[0] == "TIME" and r[1] == alg and r[2] == op)


def esp_stack(rows, alg, op):
    return next(int(r[3]) / 1024 for r in rows if r[0] == "STACK" and r[1] == alg and r[2] == op)


def device_rows(pattern):
    rows = []
    for f in glob.glob(pattern):
        rows += list(csv.DictReader(open(f, encoding="utf-8")))
    return rows


def save(fig, out, name, note):
    fig.text(0.01, 0.01, note, fontsize=8, color=MUTED, ha="left", va="bottom")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(out / name, dpi=200)
    plt.close(fig)
    print("wrote", out / name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="results", type=Path)
    parser.add_argument("--out", default="docs/figures", type=Path)
    args = parser.parse_args()
    r, out = args.results, args.out
    out.mkdir(parents=True, exist_ok=True)
    esp = read_csv(r / "esp32-kem-v2.csv")
    esp_static = read_csv(r / "esp32-kem-hqc-static.csv")
    esp_name = {"x25519": "x25519-monocypher"}

    # 1. Encapsulation (the sensor's operation) on three platforms, log scale.
    platforms = ["Laptop\n(Python, Docker)", "Raspberry Pi 4B\n(Python)", "ESP32 240 MHz\n(C)"]
    values = [[python_bench(r / "crypto-pc.csv", a, "encaps"),
               python_bench(r / "crypto-pi.csv", a, "encaps"),
               esp_bench(esp, esp_name.get(a, a), "encaps")] for a in ALGS]
    fig, ax = plt.subplots(figsize=(10, 5.2))
    bars(ax, platforms, [NAMES[a] for a in ALGS], values, [COLORS[a] for a in ALGS], " ms",
         log=True)
    ax.set_ylabel("czas enkapsulacji [ms], skala log.")
    ax.set_title("Enkapsulacja KEM (operacja czujnika) na trzech platformach", loc="left", pad=28)
    legend(ax)
    save(fig, out, "1-encaps-platforms.png",
         "Mediany. PQClean rew. 2cc6471; X25519: OpenSSL (laptop, Pi), Monocypher (ESP32). "
         "Czasy z Pythona obejmują narzut wywołania C.")

    # 2. All three operations on the ESP32.
    ops = [("keygen", "generacja kluczy"), ("encaps", "enkapsulacja"), ("decaps", "dekapsulacja")]
    values = [[esp_bench(esp, esp_name.get(a, a), op) for op, _ in ops] for a in ALGS]
    fig, ax = plt.subplots(figsize=(10, 5.2))
    bars(ax, [label for _, label in ops], [NAMES[a] for a in ALGS], values,
         [COLORS[a] for a in ALGS], " ms", log=True)
    ax.set_ylabel("czas [ms], skala log.")
    ax.set_title("Operacje KEM na ESP32 (240 MHz)", loc="left", pad=28)
    legend(ax)
    save(fig, out, "2-esp32-operations.png",
         "Mediany ze 100 (ML-KEM, X25519) i 20 (HQC) powtórzeń; ESP-IDF 5.3.1, -O2. "
         "W protokole czujnik wykonuje tylko enkapsulację.")

    # 3. Peak stack per operation on the ESP32, with HQC's static-scratch variant.
    series = [NAMES[a] for a in ALGS] + ["HQC-128, bufor statyczny"]
    values = [[esp_stack(esp, esp_name.get(a, a), op) for op, _ in ops] for a in ALGS]
    values.append([esp_stack(esp_static, "hqc-128", op) for op, _ in ops])
    colors = [COLORS[a] for a in ALGS] + ["#ffffff"]
    fig, ax = plt.subplots(figsize=(10, 5.2))
    bars(ax, [label for _, label in ops], series, values, colors, " KB")
    for rect in ax.containers[-1]:  # static variant: same hue as HQC, hatched
        rect.set_edgecolor(COLORS["hqc-128"])
        rect.set_hatch("///")
        rect.set_linewidth(1.2)
    ax.axhline(8, color=MUTED, linestyle="--", linewidth=1, zorder=2,
               label="typowy stos zadania ESP32 (8 KB)")
    ax.set_ylim(0, 80)
    ax.set_ylabel("szczyt stosu [KB]")
    ax.set_title("Pamięć: szczyt stosu operacji KEM na ESP32", loc="left", pad=28)
    ax.legend(frameon=False, ncol=3, loc="upper left", bbox_to_anchor=(0, 1.02))
    save(fig, out, "3-esp32-stack.png",
         "PQClean nie alokuje sterty - cała pamięć robocza leży na stosie. "
         "Wariant statyczny przenosi 22 KB bufora Karatsuby HQC do pamięci statycznej.")

    # 4. Handshake on the ESP32: computation vs network + gateway.
    final = read_csv(r / "esp32-final.csv")
    fig, ax = plt.subplots(figsize=(10, 4.2))
    for i, a in enumerate(ALGS):
        hs = [x for x in final if x[0] == "HS" and x[1] == a and x[2] != "0"]
        total = st.median(float(x[3]) for x in hs)
        compute = st.median(float(x[4]) for x in hs)
        ax.barh(i, compute, color=COLORS[a], edgecolor="white", linewidth=1.5, height=0.55,
                zorder=3)
        ax.barh(i, total - compute, left=compute, color=LIGHT, edgecolor="white", linewidth=1.5,
                height=0.55, zorder=3)
        ax.annotate(f"{total:.0f} ms  (obliczenia {compute:.0f} ms)", (total, i), xytext=(6, 0),
                    textcoords="offset points", va="center", fontsize=10, color=INK)
    ax.set_yticks(range(len(ALGS)))
    ax.set_yticklabels([NAMES[a] for a in ALGS])
    ax.invert_yaxis()
    ax.set_xlim(0, 1000)
    ax.set_xlabel("czas handshake [ms]")
    ax.grid(axis="x", color=GRID, zorder=0)
    ax.tick_params(axis="y", length=0)
    ax.set_title("Handshake na ESP32: obliczenia na urządzeniu (kolor) i sieć + brama (szary)",
                 loc="left")
    save(fig, out, "4-esp32-handshake.png",
         "Mediany z 30 handshake'ów na algorytm, kolejność rotowana; Wi-Fi -77 dBm, "
         "brama na laptopie. Sesja odnawiana co 3 min.")

    # 5. Telemetry RTT vs payload: the KEM does not matter after the handshake.
    pi = device_rows(str(r / "pi-final/rtt/device-*.csv"))
    paddings = ["0", "1024", "4096"]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8), sharey=True)
    peak = 0
    for ax, title, source in ((axes[0], "ESP32", "esp"), (axes[1], "Raspberry Pi 4B", "pi")):
        values = []
        for a in ALGS:
            row = []
            for p in paddings:
                if source == "esp":
                    v = [float(x[4]) for x in final
                         if x[0] == "RTT" and x[1] == a and x[2] == p and x[3] != "1"]
                else:
                    v = [float(x["rtt_ms"]) for x in pi if x["algorithm"] == a
                         and x["padding_bytes"] == p and x["status"] == "ok" and x["sequence"] != "1"]
                row.append(st.median(v))
            values.append(row)
        bars(ax, ["0 B", "1 KB", "4 KB"], [NAMES[a] for a in ALGS], values,
             [COLORS[a] for a in ALGS])
        peak = max(peak, max(max(row) for row in values))
        ax.set_title(title, loc="left")
        ax.set_xlabel("dopełnienie danych w odczycie")
    axes[0].set_ylim(0, peak * 1.3)  # shared axis: one range for both devices
    axes[0].set_ylabel("RTT odczytu [ms]")
    legend(axes[0])
    fig.suptitle("Po zestawieniu sesji algorytm KEM nie wpływa na odczyty", x=0.01, ha="left",
                 fontweight="bold", fontsize=13)
    save(fig, out, "5-rtt-payload.png",
         "Mediany z 38–39 odczytów na komórkę (AES-256-GCM, MQTT QoS 1, TLS); RTT do zaszyfrowanego "
         "potwierdzenia bramy.")

    # 6. Effect of disabling Nagle (TCP_NODELAY) on the Pi.
    before_hs, before_rtt = device_rows(str(r / "pi-hs/device-*.csv")), device_rows(str(r / "pi-rtt/device-*.csv"))
    after_hs, after_rtt = device_rows(str(r / "pi-hs-nd2/device-*.csv")), device_rows(str(r / "pi-rtt-nd2/device-*.csv"))

    def med(rows, a, col):
        return st.median(float(x[col]) for x in rows
                         if x["algorithm"] == a and x["status"] == "ok" and x["sequence"] != "")

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.6))
    for ax, title, b_rows, a_rows, col in (
            (axes[0], "Handshake", before_hs, after_hs, "handshake_ms"),
            (axes[1], "RTT odczytu", before_rtt, after_rtt, "rtt_ms")):
        values = [[med(b_rows, a, col) for a in ALGS], [med(a_rows, a, col) for a in ALGS]]
        bars(ax, [NAMES[a] for a in ALGS], ["przed", "po"], values, [LIGHT, "#4d4d4d"], " ms")
        ax.set_title(title, loc="left")
    axes[0].set_ylabel("mediana [ms]")
    legend(axes[0])
    fig.suptitle("Optymalizacja: wyłączenie algorytmu Nagle'a (TCP_NODELAY), Raspberry Pi przez Wi-Fi",
                 x=0.01, ha="left", fontweight="bold", fontsize=13)
    save(fig, out, "6-tcp-nodelay.png",
         "Opóźniony ACK + Nagle dodawały ok. 40 ms do każdej małej wiadomości MQTT; "
         "najmniejsze wiadomości (X25519) traciły najwięcej.")


if __name__ == "__main__":
    main()
