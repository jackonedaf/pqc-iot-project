"""16:9 graphics for the 10-minute presentation of preliminary results -> docs/slides/*.png.

Large type, one message per image, no in-image title (the slide title carries the message).
Colour follows the algorithm as in scripts/plot_hardware.py; every mark is labelled directly.
Usage: python scripts/plot_slides.py [--results results] [--out docs/slides]
"""

import argparse
import csv
import glob
import statistics as st
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ALGS = ("x25519", "ml-kem-768", "hqc-128")
NAMES = {"x25519": "X25519\n(klasyczny)", "ml-kem-768": "ML-KEM-768\n(PQC, kraty)",
         "hqc-128": "HQC-128\n(PQC, kody)"}
SHORT = {"x25519": "X25519", "ml-kem-768": "ML-KEM-768", "hqc-128": "HQC-128"}
COLORS = {"x25519": "#257de0", "ml-kem-768": "#f47230", "hqc-128": "#00b894"}
INK, MUTED, GRID, LIGHT = "#191919", "#5f5f5f", "#e6e6e6", "#c4c4c4"
GREEN, GREEN_BG, BLUE = "#1b6e55", "#e3f2ec", "#2456a6"
SIZE = (13.33, 7.5)

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 18, "axes.edgecolor": LIGHT,
    "axes.labelcolor": INK, "xtick.color": INK, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False, "axes.titleweight": "bold",
    "axes.titlesize": 20, "axes.titlelocation": "left",
    "figure.facecolor": "white", "axes.facecolor": "white",
})


def device_rows(pattern):
    rows = []
    for f in glob.glob(pattern):
        rows += list(csv.DictReader(open(f, encoding="utf-8")))
    return rows


def read_csv(path):
    with open(path, encoding="utf-8") as stream:
        return list(csv.reader(stream))


def save(fig, out, name, note=None):
    if note:
        fig.text(0.012, 0.015, note, fontsize=12, color=MUTED, ha="left", va="bottom")
    fig.savefig(out / name, dpi=150)
    plt.close(fig)
    print("wrote", out / name)


def hbars(ax, labels, values, colors, fmt, xmax):
    ys = range(len(labels))
    ax.barh(ys, values, color=colors, height=0.6, edgecolor="white", linewidth=2, zorder=3)
    for y, v in zip(ys, values):
        ax.annotate(fmt(v), (v, y), xytext=(8, 0), textcoords="offset points", va="center",
                    fontsize=18, color=INK, fontweight="bold")
    ax.set_yticks(list(ys))
    ax.set_yticklabels(labels, fontsize=16, color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, xmax)
    ax.grid(axis="x", color=GRID, zorder=0)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", labelsize=14, colors=MUTED)


# --- 1. Architecture of the live setup --------------------------------------------------------

def box(ax, x, y, w, h, title, sub, edge=INK, face="#f5f7fa", style="-"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.12",
                                linewidth=2.5, edgecolor=edge, facecolor=face, linestyle=style,
                                zorder=3))
    ax.text(x + w / 2, y + h * 0.74, title, ha="center", va="center", fontsize=20,
            fontweight="bold", color=INK, zorder=4)
    ax.text(x + w / 2, y + h * 0.36, sub, ha="center", va="center", fontsize=14, color=MUTED,
            zorder=4, linespacing=1.3)


def arrow(ax, a, b, color=INK, style="-", both=False, lw=2.5):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="<|-|>" if both else "-|>", mutation_scale=22,
                                 color=color, linewidth=lw, linestyle=style, zorder=2,
                                 shrinkA=0, shrinkB=0))


def architecture(out):
    fig = plt.figure(figsize=SIZE)
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(0, 13.33)
    ax.set_ylim(0, 7.5)
    ax.axis("off")

    # Laptop group
    ax.add_patch(FancyBboxPatch((4.85, 0.75), 8.2, 4.35, boxstyle="round,pad=0,rounding_size=0.2",
                                linewidth=1.8, edgecolor=LIGHT, facecolor="white", linestyle="--"))
    ax.text(5.05, 4.87, "Laptop: Docker Compose + hotspot Wi-Fi", fontsize=14, color=MUTED,
            va="center")

    box(ax, 0.3, 2.9, 3.6, 1.8, "ESP32", "czujnik, 240 MHz, 520 KB RAM\nfirmware w C: PQClean,\n"
        "Monocypher, mbedTLS")
    box(ax, 0.3, 0.75, 3.6, 1.5, "Raspberry Pi 4B", "pomiary referencyjne\n(ten sam protokół)",
        edge=MUTED, face="white", style="--")
    box(ax, 5.1, 2.9, 3.4, 1.8, "Mosquitto", "broker MQTT\nTLS 8883 + ACL")
    box(ax, 9.2, 2.9, 3.6, 1.8, "Brama PQC", "handshake KEM, HKDF,\nAES-256-GCM, anty-replay")
    box(ax, 9.2, 1.0, 3.6, 1.45, "Home Assistant", "zweryfikowane dane\n(MQTT Discovery)")

    arrow(ax, (3.9, 3.8), (5.1, 3.8), both=True)
    ax.text(4.42, 3.62, "Wi-Fi\nMQTT/TLS", ha="center", va="top", fontsize=11, color=MUTED)
    arrow(ax, (8.5, 3.8), (9.2, 3.8), both=True)
    arrow(ax, (11.0, 2.9), (11.0, 2.45), color=BLUE)

    # End-to-end PQC layer spanning sensor <-> gateway, above the broker
    ax.add_patch(FancyBboxPatch((0.3, 5.45), 12.5, 1.55, boxstyle="round,pad=0,rounding_size=0.15",
                                linewidth=2.2, edgecolor=GREEN, facecolor=GREEN_BG, linestyle="--"))
    ax.text(6.55, 6.55, "Warstwa post-kwantowa end-to-end: ESP32 ↔ brama", ha="center",
            va="center", fontsize=20, fontweight="bold", color=GREEN)
    ax.text(6.55, 5.85, "KEM: ML-KEM-768 / HQC-128 / X25519  •  HMAC-SHA256 (PSK)  •  "
            "HKDF-SHA256  •  AES-256-GCM", ha="center", va="center", fontsize=14, color=GREEN)
    arrow(ax, (2.1, 4.7), (2.1, 5.45), color=GREEN, style="--", both=True)
    arrow(ax, (11.0, 4.7), (11.0, 5.45), color=GREEN, style="--", both=True)
    save(fig, out, "1-architektura.png",
         "Broker przekazuje pakiety, ale nie zna kluczy sesji: nawet przejęty Mosquitto widzi tylko "
         "szyfrogramy.")


# --- 2. Handshake: Raspberry Pi vs ESP32 ------------------------------------------------------

def handshake(out, r):
    final = read_csv(r / "esp32-final.csv")
    pi = device_rows(str(r / "pi-final/hs/device-*.csv"))
    fig, axes = plt.subplots(1, 2, figsize=SIZE, gridspec_kw={"width_ratios": [1, 1.5]})
    pi_v = [st.median(float(x["handshake_ms"]) for x in pi
                      if x["algorithm"] == a and x["status"] == "ok" and x["handshake_ms"])
            for a in ALGS]
    hbars(axes[0], [NAMES[a] for a in ALGS], pi_v, [COLORS[a] for a in ALGS],
          lambda v: f"{v:.0f} ms", 120)
    axes[0].set_title("Raspberry Pi 4B (Python)", pad=16)
    axes[0].set_xlabel("ms", fontsize=14, color=MUTED)

    ax = axes[1]
    for i, a in enumerate(ALGS):
        hs = [x for x in final if x[0] == "HS" and x[1] == a and x[2] != "0"]
        total = st.median(float(x[3]) for x in hs)
        compute = st.median(float(x[4]) for x in hs)
        ax.barh(i, compute, color=COLORS[a], edgecolor="white", linewidth=2, height=0.6, zorder=3)
        ax.barh(i, total - compute, left=compute, color=LIGHT, edgecolor="white", linewidth=2,
                height=0.6, zorder=3)
        ax.annotate(f"{total:.0f} ms", (total, i), xytext=(8, 0), textcoords="offset points",
                    va="center", fontsize=18, fontweight="bold", color=INK)
    ax.set_yticks(range(3))
    ax.set_yticklabels([])
    ax.invert_yaxis()
    ax.set_xlim(0, 900)
    ax.grid(axis="x", color=GRID, zorder=0)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", labelsize=14, colors=MUTED)
    ax.set_xlabel("ms", fontsize=14, color=MUTED)
    ax.set_title("ESP32 (C, 240 MHz)", pad=16)
    ax.annotate("obliczenia\nna ESP32", (330, 2), ha="center", va="center", fontsize=14,
                color="white", fontweight="bold")
    ax.annotate("sieć +\nbrama", (697, 2), ha="center", va="center", fontsize=13, color=INK)
    fig.tight_layout(rect=(0, 0.06, 1, 1), w_pad=3)
    save(fig, out, "2-handshake.png",
         "Mediany z 30 handshake'ów na algorytm, kolejność rotowana; Wi-Fi przez hotspot laptopa. "
         "Handshake raz na sesję (co 3 min).")


# --- 3. Device cost: message size, stack, encapsulation time (small multiples) ----------------

def cost(out, r):
    esp = read_csv(r / "esp32-kem-v2.csv")
    name = {"x25519": "x25519-monocypher"}
    size = {a: next(int(x[2]) + int(x[4]) for x in esp if x[0] == "SIZE" and x[1] == name.get(a, a))
            for a in ALGS}
    stack = {a: next(int(x[3]) / 1024 for x in esp if x[0] == "STACK" and x[1] == name.get(a, a)
                     and x[2] == "encaps") for a in ALGS}
    enc = {a: next(int(x[4]) / 1000 for x in esp if x[0] == "TIME" and x[1] == name.get(a, a)
                   and x[2] == "encaps") for a in ALGS}
    fig, axes = plt.subplots(1, 3, figsize=SIZE)
    panels = (
        ("Dane KEM w handshake'u", size, lambda v: f"{v / 1024:.1f} KB" if v >= 1024 else f"{v:.0f} B",
         max(size.values()) * 1.45, "klucz publiczny + szyfrogram"),
        ("Szczyt stosu (ESP32)", stack, lambda v: f"{v:.1f} KB", max(stack.values()) * 1.45,
         "enkapsulacja, KB"),
        ("Enkapsulacja (ESP32)", enc, lambda v: f"{v:.0f} ms" if v >= 10 else f"{v:.1f} ms",
         max(enc.values()) * 1.45, "ms"),
    )
    for i, (ax, (title, data, fmt, xmax, xlabel)) in enumerate(zip(axes, panels)):
        hbars(ax, [SHORT[a] for a in ALGS], [data[a] for a in ALGS], [COLORS[a] for a in ALGS],
              fmt, xmax)
        ax.set_title(title, fontsize=17, pad=14)
        ax.set_xlabel(xlabel, fontsize=13, color=MUTED)
        ax.set_xticklabels([])
        ax.tick_params(axis="x", length=0)
        if i:
            ax.set_yticklabels([])
    fig.tight_layout(rect=(0, 0.07, 1, 1), w_pad=2)
    save(fig, out, "3-koszt-urzadzenia.png",
         "ESP32 ma 520 KB RAM; HQC mieści się (szczyt stosu procesu protokołu 53 KB, min. wolna sterta "
         "35 KB).\nPQClean nie używa sterty. Mediany ze 100 (ML-KEM, X25519) i 20 (HQC) powtórzeń.")


# --- 4. Telemetry RTT after the handshake ------------------------------------------------------

def rtt(out, r):
    final = read_csv(r / "esp32-final.csv")
    paddings = [("0", "0 B"), ("1024", "1 KB"), ("4096", "4 KB")]
    fig, ax = plt.subplots(figsize=SIZE)
    width = 0.26
    for i, a in enumerate(ALGS):
        vals = [st.median(float(x[4]) for x in final
                          if x[0] == "RTT" and x[1] == a and x[2] == p and x[3] != "1")
                for p, _ in paddings]
        xs = [g + (i - 1) * width for g in range(len(paddings))]
        rects = ax.bar(xs, vals, width * 0.92, color=COLORS[a], edgecolor="white", linewidth=2,
                       label=SHORT[a], zorder=3)
        for rect, v in zip(rects, vals):
            ax.annotate(f"{v:.0f}", (rect.get_x() + rect.get_width() / 2, v), xytext=(0, 4),
                        textcoords="offset points", ha="center", va="bottom", fontsize=16,
                        color=INK)
    ax.set_xticks(range(len(paddings)))
    ax.set_xticklabels([f"dane w odczycie: +{label}" for _, label in paddings], fontsize=16)
    ax.set_ylim(0, 60)
    ax.set_ylabel("czas odczytu tam i z powrotem [ms]", fontsize=15)
    ax.grid(axis="y", color=GRID, zorder=0)
    ax.tick_params(axis="x", length=0)
    ax.legend(frameon=False, ncol=3, loc="upper left", fontsize=16)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    save(fig, out, "4-odczyt-rtt.png",
         "ESP32, mediany z 38–39 odczytów na słupek; AES-256-GCM + MQTT QoS 1 + TLS, do zaszyfrowanego "
         "potwierdzenia bramy.")


# --- 5. Security checks ---------------------------------------------------------------------------

def security(out):
    rows = [
        ("Podsłuch na brokerze", "broker widzi tylko szyfrogram", "chronione", "ESP32, na żywo"),
        ("Zmiana 1 bitu w pakiecie", "tag AES-GCM się nie zgadza", "odrzucone", "ESP32, na żywo"),
        ("Powtórzenie starego pakietu", "numer sekwencji już użyty", "odrzucone", "ESP32, na żywo"),
        ("Podmiana klucza (MITM)", "podpis HMAC (PSK) niezgodny", "odrzucone", "testy automat."),
        ("Duplikat MQTT QoS 1", "ponowne ACK, bez 2. zapisu", "obsłużone", "ESP32, na żywo"),
    ]
    fig = plt.figure(figsize=SIZE)
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(0, 13.33)
    ax.set_ylim(0, 7.5)
    ax.axis("off")
    cols = (0.4, 5.0, 9.05, 11.05)
    heads = ("Atak / sytuacja", "Co go zatrzymuje", "Wynik", "Sprawdzone")
    for x, h in zip(cols, heads):
        ax.text(x, 6.95, h, fontsize=15, color=MUTED, fontweight="bold", va="center")
    ax.plot([0.3, 13.0], [6.6, 6.6], color=LIGHT, linewidth=1.5)
    y = 5.95
    for attack, why, result, where in rows:
        ax.text(cols[0], y, attack, fontsize=18, color=INK, fontweight="bold", va="center")
        ax.text(cols[1], y, why, fontsize=16, color=INK, va="center")
        ax.add_patch(FancyBboxPatch((cols[2], y - 0.28), 1.75, 0.56,
                                    boxstyle="round,pad=0,rounding_size=0.12", facecolor=GREEN_BG,
                                    edgecolor=GREEN, linewidth=1.5))
        ax.text(cols[2] + 0.875, y, "\u2713 " + result, fontsize=15, color=GREEN,
                fontweight="bold", ha="center", va="center")
        ax.text(cols[3], y, where, fontsize=15, color=MUTED, va="center")
        ax.plot([0.3, 13.0], [y - 0.6, y - 0.6], color=GRID, linewidth=1)
        y -= 1.2
    save(fig, out, "5-bezpieczenstwo.png",
         "Ataki wykonywane osobnym kontem MQTT na własnych tematach laboratorium; odrzucenia widoczne "
         "w liczniku w Home Assistant.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="results", type=Path)
    parser.add_argument("--out", default="docs/slides", type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    architecture(args.out)
    handshake(args.out, args.results)
    cost(args.out, args.results)
    rtt(args.out, args.results)
    security(args.out)


if __name__ == "__main__":
    main()
