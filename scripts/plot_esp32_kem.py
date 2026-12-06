"""Summarize ESP32 KEM samples and create presentation-ready timing/memory plots.

Usage:
    python scripts/plot_esp32_kem.py --input results/esp32-kem.csv
"""

import argparse
import csv
from collections import defaultdict
from pathlib import Path
import statistics

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ALGORITHMS = (
    "ml-kem-512", "ml-kem-768", "ml-kem-1024",
    "hqc-128", "hqc-192", "hqc-256",
)
OPERATIONS = ("keygen", "encaps", "decaps")
COLORS = {
    "ml-kem-512": "#fdba74",
    "ml-kem-768": "#f47230",
    "ml-kem-1024": "#c2410c",
    "hqc-128": "#80d9c2",
    "hqc-192": "#00a887",
    "hqc-256": "#087f68",
}
OPERATION_COLORS = {"keygen": "#2563eb", "encaps": "#f59e0b", "decaps": "#16a34a"}
INK, GRID = "#191919", "#e6e6e6"


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def read_data(paths):
    rows = []
    for path in paths:
        with path.open(newline="", encoding="utf-8") as stream:
            rows.extend(csv.DictReader(stream))
    samples = [row for row in rows if row.get("record_type") == "sample"]
    if not samples:
        raise SystemExit(f"{path} has no raw sample rows; collect data with firmware/read_results.py")

    times, counts = defaultdict(list), defaultdict(lambda: {"measured": 0, "failed": 0})
    for row in samples:
        algorithm, operation = row["algorithm"], row["operation"]
        if algorithm not in ALGORITHMS or operation not in OPERATIONS:
            continue
        key = (row["run_id"], row["board"], row["variant"], algorithm, operation)
        counts[key]["measured"] += 1
        successful = row["rc"] == "0" and row["shared_secret_match"] == "1"
        if successful:
            times[key].append(float(row["elapsed_us"]))
        else:
            counts[key]["failed"] += 1

    stack = {}
    sizes = {}
    heap = {}
    completion = {}
    skipped = {}
    for row in rows:
        algorithm = row.get("algorithm", "")
        run = (row.get("run_id", ""), row.get("board", ""), row.get("variant", ""))
        if row.get("record_type") == "run" and row.get("metric") == "completion":
            completion[run] = row.get("value", "")
        elif row.get("record_type") == "skip":
            skipped[(*run, algorithm)] = row.get("value", "")
        elif row.get("record_type") == "stack" and algorithm in ALGORITHMS:
            if row.get("operation") in OPERATIONS and row.get("stack_bytes"):
                stack[(*run, algorithm, row["operation"])] = int(row["stack_bytes"])
        elif row.get("record_type") == "size" and algorithm in ALGORITHMS:
            sizes[(*run, algorithm)] = {
                "public_key_bytes": int(row["public_key_bytes"]),
                "secret_key_bytes": int(row["secret_key_bytes"]),
                "ciphertext_bytes": int(row["ciphertext_bytes"]),
                "shared_secret_bytes": int(row["shared_secret_bytes"]),
            }
        elif row.get("record_type") == "info" and row.get("metric") == "min_free_heap_ever":
            heap[run] = int(row["value"])

    return rows, times, counts, stack, sizes, heap, completion, skipped


def write_summary(path, times, counts, stack, heap, completion, skipped):
    fields = (
        "run_id", "board", "variant", "completion_status", "algorithm", "operation",
        "skip_reason", "measured_samples", "successful_samples", "failed_samples",
        "median_us", "mean_us", "stddev_us", "p95_us", "min_us", "max_us",
        "peak_stack_bytes", "min_free_heap_bytes",
    )
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for key in sorted(counts):
            run_id, board, variant, algorithm, operation = key
            values = times[key]
            row = {
                "run_id": run_id,
                "board": board,
                "variant": variant,
                "completion_status": completion.get(key[:3], ""),
                "algorithm": algorithm,
                "operation": operation,
                "measured_samples": counts[key]["measured"],
                "successful_samples": len(values),
                "failed_samples": counts[key]["failed"],
                "peak_stack_bytes": stack.get((*key[:3], algorithm, operation), ""),
                "min_free_heap_bytes": heap.get(key[:3], ""),
            }
            if values:
                row.update(
                    median_us=statistics.median(values),
                    mean_us=statistics.mean(values),
                    stddev_us=statistics.stdev(values) if len(values) > 1 else 0,
                    p95_us=percentile(values, 0.95),
                    min_us=min(values),
                    max_us=max(values),
                )
            writer.writerow(row)
        for key, reason in sorted(skipped.items()):
            run_id, board, variant, algorithm = key
            writer.writerow({
                "run_id": run_id,
                "board": board,
                "variant": variant,
                "completion_status": completion.get(key[:3], ""),
                "algorithm": algorithm,
                "skip_reason": reason,
                "measured_samples": 0,
                "successful_samples": 0,
                "failed_samples": 0,
            })


def plot_timings(path, times, completion):
    groups = sorted(times)
    fig, axes = plt.subplots(1, 3, figsize=(15, 6), sharey=False)
    for ax, operation in zip(axes, OPERATIONS):
        selected = sorted(
            (key for key in groups if key[4] == operation and times[key]),
            key=lambda key: (key[1], key[2], ALGORITHMS.index(key[3]), key[0]),
        )
        if not selected:
            ax.text(0.5, 0.5, "Brak udanych próbek", ha="center", va="center",
                    transform=ax.transAxes)
            ax.set_axis_off()
            continue
        labels = [
            f"{key[3]}\n{key[1]}/{key[2]}"
            f"{' [' + completion[key[:3]] + ']' if completion.get(key[:3]) not in (None, '', 'done') else ''}"
            f" [{key[0][:6]}]"
            for key in selected
        ]
        data = [[sample / 1000 for sample in times[key]] for key in selected]
        positions = list(range(1, len(selected) + 1))
        boxes = ax.boxplot(data, positions=positions, widths=0.52, showfliers=True, whis=1.5,
                           patch_artist=True, medianprops={"color": INK, "linewidth": 1.5},
                           flierprops={"marker": "x", "markersize": 3, "alpha": 0.6})
        for box, key in zip(boxes["boxes"], selected):
            box.set_facecolor(COLORS[key[3]])
            if "static" in key[2].lower():
                box.set_hatch("///")
        for position, key, values in zip(positions, selected, data):
            jitter = [((index % 11) - 5) * 0.018 for index in range(len(values))]
            x = [position + offset for offset in jitter]
            marker = "^" if "static" in key[2].lower() else "o"
            ax.scatter(x, values, s=12, alpha=0.45, color=COLORS[key[3]], marker=marker,
                       edgecolors="none", zorder=3)
            median = statistics.median(values)
            ax.annotate(f"{median:.2f}", (position, median), xytext=(0, 5),
                        textcoords="offset points", ha="center", fontsize=8)
        ax.set_title(operation)
        ax.set_ylabel("Czas [ms, skala logarytmiczna]")
        ax.set_yscale("log")
        ax.set_xticks(positions, labels, rotation=45, ha="right", fontsize=8)
        ax.grid(axis="y", color=GRID, zorder=0)
        ax.set_axisbelow(True)

    legend = [
        Patch(facecolor=COLORS[algorithm], label=algorithm.upper())
        for algorithm in ALGORITHMS
    ]
    legend.extend((
        plt.Line2D([], [], marker="o", linestyle="", color=INK, label="PQClean"),
        plt.Line2D([], [], marker="^", linestyle="", color=INK, label="bufor HQC static"),
    ))
    fig.legend(handles=legend, loc="upper center", bbox_to_anchor=(0.5, 0.94),
               ncol=4, frameon=False)
    fig.suptitle("Czasy operacji KEM na ESP32 — rozkład surowych próbek", x=0.01,
                 y=0.99, ha="left", fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.86))
    fig.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_stack(path, stack, sizes):
    parameter_sets = sorted(
        sizes,
        key=lambda key: (key[1], key[2], ALGORITHMS.index(key[3]), key[0]),
    )
    selected = [
        ((*key, operation), stack.get((*key, operation)))
        for key in parameter_sets
        for operation in OPERATIONS
    ]
    fig, axes = plt.subplots(1, 3, figsize=(15, 5), sharey=True)
    for ax, operation in zip(axes, OPERATIONS):
        items = [(key, value) for key, value in selected if key[4] == operation]
        labels = [f"{key[1]}\n{key[2]}\n{key[3]}" for key, _ in items]
        bars = ax.bar(range(len(items)), [(value or 0) / 1024 for _, value in items],
                      color=[COLORS[key[3]] for key, _ in items], edgecolor="white")
        for bar, (key, _) in zip(bars, items):
            if "static" in key[2].lower():
                bar.set_hatch("///")
            value = stack.get(key)
            label = f"{value / 1024:.1f}" if value else "brak"
            ax.annotate(label, (bar.get_x() + bar.get_width() / 2,
                        bar.get_height()), xytext=(0, 3), textcoords="offset points",
                        ha="center", fontsize=8)
        ax.set_title(operation)
        ax.set_xticks(range(len(labels)), labels, rotation=45, ha="right", fontsize=8)
        ax.grid(axis="y", color=GRID, zorder=0)
        ax.set_axisbelow(True)
    axes[0].set_ylabel("Szczyt stosu operacji [KiB]")
    fig.suptitle("Zużycie stosu KEM na ESP32 — pomiar high-water mark", x=0.01,
                 ha="left", fontweight="bold")
    fig.tight_layout()
    fig.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_sizes(path, sizes):
    groups = sorted(sizes, key=lambda key: (key[1], key[2], ALGORITHMS.index(key[3]), key[0]))
    labels = [f"{board}\n{variant}\n{algorithm}" for _, board, variant, algorithm in groups]
    metrics = (
        ("public_key_bytes", "Klucz publiczny"),
        ("secret_key_bytes", "Klucz prywatny"),
        ("ciphertext_bytes", "Szyfrogram KEM"),
        ("shared_secret_bytes", "Sekret"),
    )
    fig, ax = plt.subplots(figsize=(11, 5))
    width = 0.8 / len(metrics)
    for index, (field, label) in enumerate(metrics):
        values = [sizes[key][field] for key in groups]
        positions = [group + (index - (len(metrics) - 1) / 2) * width
                     for group in range(len(groups))]
        ax.bar(positions, values, width=width * 0.9, label=label)
    ax.set_xticks(range(len(labels)), labels, rotation=35, ha="right")
    ax.set_ylabel("Rozmiar [B]")
    ax.set_title("Rozmiary artefaktów KEM")
    ax.grid(axis="y", color=GRID, zorder=0)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, ncol=4)
    fig.tight_layout()
    fig.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_heap(path, heap):
    if not heap:
        return
    groups = sorted(heap, key=lambda key: (key[1], key[2], key[0]))
    labels = [f"{board}\n{variant}" for _, board, variant in groups]
    values = [heap[key] / 1024 for key in groups]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    bars = ax.bar(range(len(labels)), values, color="#64748b")
    for bar in bars:
        ax.annotate(f"{bar.get_height():.1f}", (bar.get_x() + bar.get_width() / 2,
                    bar.get_height()), xytext=(0, 3), textcoords="offset points",
                    ha="center", fontsize=9)
    ax.set_xticks(range(len(labels)), labels)
    ax.set_ylabel("Wolna sterta [KiB]")
    ax.set_title("Minimalna wolna sterta podczas benchmarku")
    ax.grid(axis="y", color=GRID, zorder=0)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_total_operation_time(path, times):
    groups = defaultdict(dict)
    for key, values in times.items():
        if values:
            run_id, board, variant, algorithm, operation = key
            groups[(run_id, board, variant, algorithm)][operation] = statistics.median(values) / 1000

    entries = [
        (key, values) for key, values in groups.items()
        if all(operation in values for operation in OPERATIONS)
    ]
    if not entries:
        return
    entries.sort(key=lambda item: (
        item[0][1], item[0][2], ALGORITHMS.index(item[0][3]), item[0][0],
    ))

    fig, ax = plt.subplots(figsize=(11, max(4.5, len(entries) * 0.42)))
    positions = list(range(len(entries)))
    left = [0.0] * len(entries)
    for operation in OPERATIONS:
        values = [measurements[operation] for _, measurements in entries]
        bars = ax.barh(
            positions, values, left=left, label=operation,
            color=OPERATION_COLORS[operation], edgecolor="white",
        )
        for bar, (key, _) in zip(bars, entries):
            if "static" in key[2].lower():
                bar.set_hatch("///")
        left = [total + value for total, value in zip(left, values)]

    labels = [f"{key[3]}  ({key[1]}/{key[2]})" for key, _ in entries]
    for position, total in zip(positions, left):
        ax.annotate(f"{total:.2f} ms", (total, position), xytext=(5, 0),
                    textcoords="offset points", va="center", fontsize=8)
    ax.set_yticks(positions, labels)
    ax.invert_yaxis()
    ax.set_xlabel("Suma median czasów operacji [ms]")
    ax.set_title("Suma median keygen + encaps + decaps\n"
                 "(nie jest to czas handshake'u; kreskowanie = HQC static)")
    ax.grid(axis="x", color=GRID, zorder=0)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, ncol=3)
    fig.tight_layout()
    fig.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_static_impact(path, times):
    grouped = defaultdict(list)
    for key, values in times.items():
        if values:
            _, board, variant, algorithm, operation = key
            grouped[(board, algorithm, operation, variant)].extend(values)

    comparisons = defaultdict(dict)
    for (board, algorithm, operation, variant), values in grouped.items():
        comparisons[(board, algorithm, operation)]["static" if "static" in variant.lower()
                                                   else "stack"] = statistics.median(values)

    available = [
        (key, values) for key, values in comparisons.items()
        if "static" in values and "stack" in values
    ]
    if not available:
        return
    boards = sorted({key[0] for key, _ in available})
    for board in boards:
        selected = [(key, values) for key, values in available if key[0] == board]
        algorithms = sorted({key[1] for key, _ in selected}, key=ALGORITHMS.index)
        fig, axes = plt.subplots(1, len(OPERATIONS), figsize=(13, 5), sharey=True)
        for ax, operation in zip(axes, OPERATIONS):
            values = {
                key[1]: (measurements["static"] / measurements["stack"] - 1) * 100
                for key, measurements in selected if key[2] == operation
            }
            positions = list(range(len(algorithms)))
            bars = ax.bar(
                positions, [values.get(algorithm, 0) for algorithm in algorithms],
                color=[COLORS[algorithm] for algorithm in algorithms],
            )
            for bar, algorithm in zip(bars, algorithms):
                if algorithm not in values:
                    bar.set_alpha(0.15)
                    continue
                height = bar.get_height()
                ax.annotate(f"{height:+.1f}%", (bar.get_x() + bar.get_width() / 2, height),
                            xytext=(0, 4 if height >= 0 else -12),
                            textcoords="offset points", ha="center", fontsize=8)
            ax.axhline(0, color=INK, linewidth=0.8)
            ax.set_title(operation)
            ax.set_xticks(positions, algorithms, rotation=35, ha="right", fontsize=8)
            ax.grid(axis="y", color=GRID, zorder=0)
            ax.set_axisbelow(True)
        axes[0].set_ylabel("Zmiana mediany czasu: static względem wariantu stosowego [%]")
        fig.suptitle(
            f"Wpływ wariantu HQC-static na czas operacji — {board}\n"
            "Wartości ujemne oznaczają krótszy czas; porównanie opisowe przebiegów",
            x=0.01, ha="left", fontweight="bold",
        )
        fig.tight_layout()
        fig.savefig(path.with_name(f"{path.stem}-{board}{path.suffix}"),
                    dpi=220, bbox_inches="tight")
        plt.close(fig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, nargs="+",
                        default=[Path("results/esp32-kem.csv")])
    parser.add_argument("--out", type=Path, default=Path("results/esp32-figures"))
    args = parser.parse_args()

    rows, times, counts, stack, sizes, heap, completion, skipped = read_data(args.input)
    args.out.mkdir(parents=True, exist_ok=True)
    write_summary(args.out / "esp32-kem-summary.csv", times, counts, stack, heap,
                  completion, skipped)
    plot_timings(args.out / "esp32-kem-times.png", times, completion)
    if stack:
        plot_stack(args.out / "esp32-kem-stack.png", stack, sizes)
    if sizes:
        plot_sizes(args.out / "esp32-kem-sizes.png", sizes)
    plot_heap(args.out / "esp32-kem-heap.png", heap)
    plot_total_operation_time(args.out / "esp32-kem-total-time.png", times)
    plot_static_impact(args.out / "esp32-kem-static-impact.png", times)
    print(f"summarized {len(rows)} serial records into {args.out}")
    print(f"successful timed groups: {sum(bool(values) for values in times.values())}; "
          f"stack probes: {len(stack)}; heap readings: {len(heap)}")


if __name__ == "__main__":
    main()
