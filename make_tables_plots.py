"""Turn results/<run>/raw.csv into the report's tables and plots.

Usage:  python make_tables_plots.py results/run-1 "Usual machine"
Writes  kem_table.md, signature_table.md, aead_table.md (+ .csv) and
        kem_plot.png, signature_plot.png, aead_plot.png into the same directory.
Statistics: median and IQR (Q3 - Q1, statistics.quantiles n=4) of runs 1..N, warm-up run 0 excluded.
"""

import csv
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

KEM = ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384", "ECDH-P-521",
       "X25519", "ML-KEM-768", "ML-KEM-1024"]
SIG = ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384", "ECDSA-P-521",
       "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
AEAD = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"]
LENGTHS = [64, 1024, 16384, 1048576]


def sig3(x):
    """Milliseconds to three significant figures, plain decimal notation."""
    if x == 0:
        return "0"
    digits = 2 - math.floor(math.log10(abs(x)))
    if digits <= 0:
        return str(int(round(x, digits)))
    return f"{x:.{digits}f}"


def load(path):
    data = defaultdict(list)
    with open(path) as f:
        for row in csv.DictReader(f):
            if int(row["run"]) == 0:          # warm-up: recorded, not used
                continue
            key = (row["algorithm"], row["operation"], int(row["message_bytes"]))
            data[key].append(int(row["nanoseconds"]) / 1e6)   # ns -> ms
    stats = {}
    for key, xs in data.items():
        q1, _, q3 = statistics.quantiles(xs, n=4)
        stats[key] = (statistics.median(xs), q3 - q1, len(xs))
    return stats


def table(stats, algorithms, ops, out, name, lengths=(0,)):
    header = ["Algorithm"] + (["Message (B)"] if lengths != (0,) else [])
    for op in ops:
        header += [f"{op} median (ms)", f"{op} IQR (ms)"]
    rows = []
    for alg in algorithms:
        for n in lengths:
            row = [alg] + ([str(n)] if lengths != (0,) else [])
            for op in ops:
                med, iqr, _ = stats[(alg, op, n)]
                row += [sig3(med), sig3(iqr)]
            rows.append(row)
    with open(out / f"{name}_table.csv", "w", newline="") as f:
        csv.writer(f).writerows([header] + rows)
    with open(out / f"{name}_table.md", "w") as f:
        f.write("| " + " | ".join(header) + " |\n")
        f.write("|" + "---|" * len(header) + "\n")
        for row in rows:
            f.write("| " + " | ".join(row) + " |\n")


def bar_plot(stats, algorithms, ops, title, path):
    fig, ax = plt.subplots(figsize=(11, 5))
    width = 0.8 / len(ops)
    for i, op in enumerate(ops):
        xs = [j + (i - (len(ops) - 1) / 2) * width for j in range(len(algorithms))]
        ax.bar(xs, [stats[(a, op, 0)][0] for a in algorithms], width, label=op)
    ax.set_xticks(range(len(algorithms)), algorithms, rotation=30, ha="right")
    ax.set_yscale("log")
    ax.set_ylabel("Median time (ms)")
    ax.set_xlabel("Algorithm")
    ax.set_title(title)
    ax.legend()
    ax.grid(axis="y", which="both", alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def line_plot(stats, title, path):
    fig, ax = plt.subplots(figsize=(8, 5))
    for alg in AEAD:
        ax.plot(LENGTHS, [stats[(alg, "encrypt", n)][0] for n in LENGTHS], marker="o", label=alg)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Message length (bytes)")
    ax.set_ylabel("Median encrypt time (ms)")
    ax.set_title(title)
    ax.legend()
    ax.grid(which="both", alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def main():
    out = Path(sys.argv[1])
    label = sys.argv[2] if len(sys.argv) > 2 else out.name
    stats = load(out / "raw.csv")
    table(stats, KEM, ["keygen", "encapsulate", "decapsulate"], out, "kem")
    table(stats, SIG, ["keygen", "sign", "verify"], out, "signature")
    table(stats, AEAD, ["encrypt", "decrypt"], out, "aead", lengths=tuple(LENGTHS))
    bar_plot(stats, KEM, ["keygen", "encapsulate", "decapsulate"],
             f"Key establishment: median times ({label})", out / "kem_plot.png")
    bar_plot(stats, SIG, ["keygen", "sign", "verify"],
             f"Digital signatures: median times ({label})", out / "signature_plot.png")
    line_plot(stats, f"Authenticated encryption: median encrypt time ({label})", out / "aead_plot.png")
    counts = {n for _, _, n in stats.values()}
    print(f"Done. Runs per measurement (excluding warm-up): {sorted(counts)}")


if __name__ == "__main__":
    main()
