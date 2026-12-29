"""QuantumChat Phase 8 (Day 31): Benchmark Data Analysis & Visualization.

Discovers available benchmark datasets in ``results/`` (including per-repeat
raw observations in ``results/raw/run_*/``), validates required columns,
prints a dataset inventory and statistical summary, and generates publication-
quality PNG (300 DPI) and PDF figures in ``results/figures/``.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "results"
RAW_DIR = RESULTS_DIR / "raw"
FIGURES_DIR = RESULTS_DIR / "figures"

SUITE_ORDER: tuple[str, ...] = (
    "ML-KEM-512+ML-DSA-65",
    "ML-KEM-768+ML-DSA-65",
    "ML-KEM-1024+ML-DSA-65",
    "ML-KEM-768+Ed25519",
    "X25519+Ed25519",
    "P-256+Ed25519",
    "RSA-2048+Ed25519",
    "RSA-3072+Ed25519",
)

SUITE_COLORS: dict[str, str] = {
    "ML-KEM-512+ML-DSA-65": "#1b9e77",
    "ML-KEM-768+ML-DSA-65": "#0b5394",
    "ML-KEM-1024+ML-DSA-65": "#54278f",
    "ML-KEM-768+Ed25519": "#2b8cbe",
    "X25519+Ed25519": "#e66101",
    "P-256+Ed25519": "#fdb863",
    "RSA-2048+Ed25519": "#b2182b",
    "RSA-3072+Ed25519": "#67001f",
}

MLKEM_ORDER = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
RSA_ORDER = ("RSA-2048", "RSA-3072")
ECDH_ORDER = ("X25519", "P-256")
SIG_ORDER = ("ML-DSA-65", "Ed25519")
PAYLOAD_ORDER = ("1KB", "10KB", "1MB")


@dataclass(frozen=True)
class DatasetSpec:
    """Expected dataset path and required columns for validation."""

    key: str
    path: Path
    required_columns: tuple[str, ...]
    description: str


def configure_style() -> None:
    """Apply clean, readable matplotlib styling for all generated figures."""
    plt.rcParams.update(
        {
            "figure.dpi": 150,
            "savefig.dpi": 300,
            "font.size": 10,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "legend.fontsize": 8.5,
            "axes.grid": True,
            "grid.alpha": 0.3,
            "grid.linestyle": "--",
            "axes.spines.top": False,
            "axes.spines.right": False,
        }
    )


def load_csv_validated(path: Path, required_columns: Sequence[str]) -> pd.DataFrame:
    """Load a CSV file and strictly validate required columns and non-emptiness."""
    df = pd.read_csv(path)
    missing = [col for col in required_columns if col not in df.columns]
    if missing:
        raise ValueError(f"{path} is missing required columns: {missing}")
    if df.empty:
        raise ValueError(f"{path} contains zero rows.")
    return df


def load_raw_runs(filename: str, required_columns: Sequence[str]) -> pd.DataFrame | None:
    """Concatenate per-repeat raw CSVs from ``results/raw/run_*/<filename>``."""
    if not RAW_DIR.exists():
        return None
    run_dirs = sorted(p for p in RAW_DIR.iterdir() if p.is_dir() and p.name.startswith("run_"))
    frames: list[pd.DataFrame] = []
    for run_dir in run_dirs:
        candidate = run_dir / filename
        if candidate.exists():
            df = load_csv_validated(candidate, required_columns)
            df = df.copy()
            df["run_dir"] = run_dir.name
            frames.append(df)
    if not frames:
        return None
    return pd.concat(frames, ignore_index=True)


def save_figure(fig: plt.Figure, stem: str, generated: list[Path]) -> None:
    """Save figure as both 300-DPI PNG and vector PDF inside ``results/figures/``."""
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    png_path = FIGURES_DIR / f"{stem}.png"
    pdf_path = FIGURES_DIR / f"{stem}.pdf"
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    fig.savefig(pdf_path, bbox_inches="tight")
    plt.close(fig)
    generated.extend([png_path, pdf_path])


def annotate_bars(ax: plt.Axes, fmt: str = "{:.1f}", fontsize: int = 8) -> None:
    """Annotate vertical bar heights above each bar."""
    for patch in ax.patches:
        height = patch.get_height()
        if np.isfinite(height) and height > 0:
            ax.annotate(
                fmt.format(height),
                xy=(patch.get_x() + patch.get_width() / 2.0, height),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=fontsize,
            )


def plot_grouped_micro_bars(
    df_a: pd.DataFrame,
    algorithms: Sequence[str],
    operations: Sequence[str],
    title: str,
    ylabel: str,
    stem: str,
    generated: list[Path],
    *,
    logy: bool = False,
    fmt: str = "{:.1f}",
) -> None:
    """Plot grouped bar chart of Experiment A median latency (µs) for selected algorithms."""
    sub = df_a[df_a["algorithm"].isin(algorithms) & df_a["operation"].isin(operations)].copy()
    if sub.empty:
        return
    pivot = sub.pivot(index="algorithm", columns="operation", values="median_us").reindex(
        index=list(algorithms), columns=list(operations)
    )
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    x = np.arange(len(algorithms))
    width = 0.72 / max(len(operations), 1)
    palette = ["#1b9e77", "#0b5394", "#d95f02", "#7570b3"]

    for idx, op in enumerate(operations):
        vals = pivot[op].to_numpy(dtype=float)
        offset = (idx - (len(operations) - 1) / 2.0) * width
        ax.bar(x + offset, vals, width=width * 0.92, label=op.capitalize(), color=palette[idx % len(palette)])

    ax.set_xticks(x)
    ax.set_xticklabels(algorithms)
    ax.set_xlabel("Algorithm")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend(title="Operation")
    if logy:
        ax.set_yscale("log")
    else:
        annotate_bars(ax, fmt=fmt)
    fig.tight_layout()
    save_figure(fig, stem, generated)


def plot_experiment_a(df_a: pd.DataFrame, generated: list[Path]) -> None:
    """Generate Experiment A microbenchmark bar charts and KEM/RSA scaling curves."""
    plot_grouped_micro_bars(
        df_a,
        MLKEM_ORDER,
        ("keygen", "encaps", "decaps"),
        "ML-KEM Microbenchmark Latency (Median, Experiment A)",
        "Median Latency (µs)",
        "kem_performance",
        generated,
        fmt="{:.1f}",
    )
    plot_grouped_micro_bars(
        df_a,
        RSA_ORDER,
        ("keygen", "encaps", "decaps"),
        "RSA-OAEP Microbenchmark Latency (Median, Log Scale, Experiment A)",
        "Median Latency (µs, log scale)",
        "rsa_performance",
        generated,
        logy=True,
    )
    plot_grouped_micro_bars(
        df_a,
        ECDH_ORDER,
        ("keygen", "encaps", "decaps"),
        "ECDH Microbenchmark Latency (Median, Experiment A)",
        "Median Latency (µs)",
        "ecdh_performance",
        generated,
        fmt="{:.1f}",
    )
    plot_grouped_micro_bars(
        df_a,
        SIG_ORDER,
        ("keygen", "sign", "verify"),
        "Signature Microbenchmark Latency: ML-DSA-65 vs Ed25519 (Median, Exp A)",
        "Median Latency (µs)",
        "signature_performance",
        generated,
        fmt="{:.1f}",
    )

    # RSA key-size scaling (2048 -> 3072)
    rsa_sub = df_a[df_a["algorithm"].isin(RSA_ORDER) & df_a["operation"].isin(("keygen", "encaps", "decaps"))].copy()
    if not rsa_sub.empty:
        piv = rsa_sub.pivot(index="algorithm", columns="operation", values="median_us").reindex(RSA_ORDER)
        fig, ax = plt.subplots(figsize=(7.2, 4.6))
        key_sizes = [2048, 3072]
        for op, color, marker in (("keygen", "#b2182b", "o"), ("decaps", "#2166ac", "s"), ("encaps", "#1b9e77", "^")):
            ax.plot(key_sizes, piv[op].to_numpy(dtype=float), marker=marker, linewidth=2, color=color, label=op.capitalize())
        ax.set_xticks(key_sizes)
        ax.set_xticklabels(["RSA-2048", "RSA-3072"])
        ax.set_yscale("log")
        ax.set_xlabel("RSA Key Size (bits)")
        ax.set_ylabel("Median Latency (µs, log scale)")
        ax.set_title("RSA Operation Latency Scaling with Key Size (Experiment A)")
        ax.legend(title="Operation")
        fig.tight_layout()
        save_figure(fig, "rsa_keysize_scaling", generated)


def plot_experiment_b_sizes(df_b: pd.DataFrame, df_c: pd.DataFrame | None, generated: list[Path]) -> None:
    """Plot Experiment B static key/ciphertext/signature sizes and Exp C wire bytes."""
    alg_order = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "RSA-2048", "RSA-3072", "X25519", "P-256"]
    sub = df_b[df_b["algorithm"].isin(alg_order)].copy()
    pk_vals = []
    ct_vals = []
    for alg in alg_order:
        alg_rows = sub[sub["algorithm"] == alg]
        pk = alg_rows.loc[alg_rows["component"] == "public_key", "size_bytes"].iloc[0]
        ct = alg_rows.loc[alg_rows["component"].isin(("ciphertext", "ciphertext_ephemeral_pk")), "size_bytes"].iloc[0]
        pk_vals.append(float(pk))
        ct_vals.append(float(ct))

    ncols = 2 if df_c is not None else 1
    fig, axes = plt.subplots(1, ncols, figsize=(13.5 if ncols == 2 else 7.8, 5.0))
    if ncols == 1:
        axes = [axes]

    ax0 = axes[0]
    x = np.arange(len(alg_order))
    w = 0.38
    ax0.bar(x - w / 2, pk_vals, width=w, label="Public Key", color="#0b5394")
    ax0.bar(x + w / 2, ct_vals, width=w, label="Ciphertext / Ephemeral PK", color="#1b9e77")
    ax0.set_xticks(x)
    ax0.set_xticklabels(alg_order, rotation=25, ha="right")
    ax0.set_xlabel("KEM Algorithm")
    ax0.set_ylabel("Size (bytes)")
    ax0.set_title("KEM Public Key & Ciphertext Sizes (Experiment B)")
    ax0.legend()
    annotate_bars(ax0, fmt="{:.0f}", fontsize=7.5)

    if df_c is not None:
        ax1 = axes[1]
        wire_summary = (
            df_c.groupby("suite", as_index=False)["handshake_wire_bytes"]
            .mean()
            .set_index("suite")
            .reindex(SUITE_ORDER)
        )
        suites = list(wire_summary.index)
        vals = wire_summary["handshake_wire_bytes"].to_numpy(dtype=float)
        colors = [SUITE_COLORS[s] for s in suites]
        ax1.bar(np.arange(len(suites)), vals, color=colors, width=0.62)
        ax1.set_xticks(np.arange(len(suites)))
        ax1.set_xticklabels(suites, rotation=28, ha="right")
        ax1.set_xlabel("Cryptographic Suite")
        ax1.set_ylabel("Total Handshake Wire Size (bytes)")
        ax1.set_title("Measured CBOR Handshake Wire Bytes (Experiment C)")
        annotate_bars(ax1, fmt="{:.0f}", fontsize=7.5)

    fig.tight_layout()
    save_figure(fig, "size_overhead", generated)


def plot_experiment_c(df_c: pd.DataFrame, df_c_raw: pd.DataFrame | None, generated: list[Path]) -> None:
    """Plot Experiment C handshake latency bar chart, KEM security scaling, and ECDF."""
    summary = (
        df_c.groupby("suite", as_index=False)
        .agg(
            mean_ms=("handshake_to_decrypt_ms_mean", "mean"),
            std_ms=("handshake_to_decrypt_ms_mean", "std"),
            p95_ms=("handshake_to_decrypt_ms_p95", "mean"),
            wire_bytes=("handshake_wire_bytes", "mean"),
            prekey_ms=("prekey_keygen_ms_mean", "mean"),
        )
        .set_index("suite")
        .reindex(SUITE_ORDER)
    )

    # Bar chart: Handshake latency across all 8 suites
    fig, ax = plt.subplots(figsize=(10.0, 5.2))
    suites = list(summary.index)
    x = np.arange(len(suites))
    means = summary["mean_ms"].to_numpy(dtype=float)
    stds = summary["std_ms"].fillna(0.0).to_numpy(dtype=float)
    colors = [SUITE_COLORS[s] for s in suites]

    bars = ax.bar(x, means, yerr=stds, capsize=4, color=colors, width=0.62, error_kw={"elinewidth": 1.2})
    ax.scatter(x, summary["p95_ms"].to_numpy(dtype=float), color="#111111", marker="D", s=28, zorder=5, label="Mean p95 across 5 runs")
    ax.set_xticks(x)
    ax.set_xticklabels(suites, rotation=25, ha="right")
    ax.set_xlabel("Cryptographic Suite")
    ax.set_ylabel("Handshake-to-Decrypt Latency (ms)")
    ax.set_title("End-to-End Handshake Latency Across Suites (5-Run Mean ± SD, Exp C)")
    ax.legend()
    for bar, m in zip(bars, means):
        ax.annotate(
            f"{m:.1f}",
            xy=(bar.get_x() + bar.get_width() / 2.0, m * 0.5),
            ha="center",
            va="center",
            fontsize=8,
            fontweight="bold",
            color="white",
        )
    fig.tight_layout()
    save_figure(fig, "handshake_latency", generated)

    # Scaling curve: ML-KEM security level (512 -> 768 -> 1024)
    mlkem_suites = ["ML-KEM-512+ML-DSA-65", "ML-KEM-768+ML-DSA-65", "ML-KEM-1024+ML-DSA-65"]
    ml_sub = summary.reindex(mlkem_suites)
    levels = ["ML-KEM-512\n(Cat 1)", "ML-KEM-768\n(Cat 3)", "ML-KEM-1024\n(Cat 5)"]
    lx = np.arange(len(levels))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6))
    ax1.errorbar(
        lx,
        ml_sub["mean_ms"].to_numpy(dtype=float),
        yerr=ml_sub["std_ms"].fillna(0.0).to_numpy(dtype=float),
        marker="o",
        linewidth=2,
        capsize=4,
        color="#0b5394",
        label="Mean ± SD (5 runs)",
    )
    ax1.plot(lx, ml_sub["p95_ms"].to_numpy(dtype=float), marker="s", linestyle="--", color="#e66101", label="Mean p95")
    ax1.set_xticks(lx)
    ax1.set_xticklabels(levels)
    ax1.set_xlabel("ML-KEM Security Level (with ML-DSA-65)")
    ax1.set_ylabel("Handshake-to-Decrypt Latency (ms)")
    ax1.set_title("Handshake Latency vs ML-KEM Security Level")
    ax1.legend()

    ax2.plot(lx, ml_sub["wire_bytes"].to_numpy(dtype=float) / 1024.0, marker="o", linewidth=2, color="#1b9e77")
    ax2.set_xticks(lx)
    ax2.set_xticklabels(levels)
    ax2.set_xlabel("ML-KEM Security Level (with ML-DSA-65)")
    ax2.set_ylabel("Handshake Wire Size (KiB)")
    ax2.set_title("Handshake Wire Overhead vs ML-KEM Security Level")
    for xi, wb in zip(lx, ml_sub["wire_bytes"].to_numpy(dtype=float)):
        ax2.annotate(f"{wb:,.0f} B", xy=(xi, wb / 1024.0), xytext=(0, 6), textcoords="offset points", ha="center", fontsize=8.5)
    fig.tight_layout()
    save_figure(fig, "kem_security_scaling", generated)

    # CDF plot from raw per-handshake latencies (1,000 observations per suite across 5 runs)
    if df_c_raw is not None:
        fig, (ax_main, ax_zoom) = plt.subplots(1, 2, figsize=(13.2, 5.0))
        for suite in SUITE_ORDER:
            vals = np.sort(df_c_raw.loc[df_c_raw["suite"] == suite, "handshake_to_decrypt_ms"].to_numpy(dtype=float))
            if vals.size == 0:
                continue
            y = np.arange(1, vals.size + 1) / vals.size
            color = SUITE_COLORS[suite]
            ax_main.step(vals, y, where="post", label=f"{suite} (n={vals.size})", color=color, linewidth=1.6)
            ax_zoom.step(vals, y, where="post", label=suite, color=color, linewidth=1.6)

        ax_main.set_xlabel("Handshake-to-Decrypt Latency (ms)")
        ax_main.set_ylabel("Cumulative Probability (CDF)")
        ax_main.set_title("Handshake Latency CDF — All 8 Suites (Log X-Scale)")
        ax_main.set_xscale("log")
        ax_main.set_ylim(0, 1.02)
        ax_main.legend(loc="lower right", fontsize=7.5)

        ax_zoom.set_xlabel("Handshake-to-Decrypt Latency (ms)")
        ax_zoom.set_ylabel("Cumulative Probability (CDF)")
        ax_zoom.set_title("Handshake Latency CDF — Sub-35 ms Region (Linear)")
        ax_zoom.set_xlim(8, 35)
        ax_zoom.set_ylim(0, 1.02)
        fig.tight_layout()
        save_figure(fig, "latency_cdf", generated)


def plot_experiment_d(df_d: pd.DataFrame, df_d_raw: pd.DataFrame | None, generated: list[Path]) -> None:
    """Plot Experiment D AES-256-GCM throughput bar chart, payload scaling, and ECDF."""
    agg = (
        df_d.groupby(["operation", "payload_label"], as_index=False)
        .agg(
            tp_mean=("throughput_mb_s", "mean"),
            tp_std=("throughput_mb_s", "std"),
            lat_mean=("mean_us", "mean"),
            lat_std=("mean_us", "std"),
            msgs_mean=("msgs_per_sec", "mean"),
        )
    )

    # Bar chart: Encrypt vs Decrypt throughput (MB/s)
    fig, ax = plt.subplots(figsize=(8.4, 4.8))
    x = np.arange(len(PAYLOAD_ORDER))
    w = 0.35
    for idx, (op, color) in enumerate((("encrypt", "#0b5394"), ("decrypt", "#1b9e77"))):
        sub = agg[agg["operation"] == op].set_index("payload_label").reindex(PAYLOAD_ORDER)
        vals = sub["tp_mean"].to_numpy(dtype=float)
        stds = sub["tp_std"].fillna(0.0).to_numpy(dtype=float)
        offset = (idx - 0.5) * w
        bars = ax.bar(x + offset, vals, yerr=stds, capsize=4, width=w * 0.92, label=op.capitalize(), color=color)
        for bar, v in zip(bars, vals):
            ax.annotate(f"{v:.0f}", xy=(bar.get_x() + bar.get_width() / 2.0, v), xytext=(0, 4), textcoords="offset points", ha="center", fontsize=8)

    ax.set_xticks(x)
    ax.set_xticklabels(PAYLOAD_ORDER)
    ax.set_xlabel("Payload Size")
    ax.set_ylabel("Throughput (MB/s)")
    ax.set_title("AES-256-GCM Encryption & Decryption Throughput (5-Run Mean ± SD, Exp D)")
    ax.legend(title="Operation")
    fig.tight_layout()
    save_figure(fig, "encryption_decryption", generated)

    # Payload scaling curve: Throughput (MB/s) & Latency (µs) vs payload size
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6))
    for op, color, marker in (("encrypt", "#0b5394", "o"), ("decrypt", "#1b9e77", "s")):
        sub = agg[agg["operation"] == op].set_index("payload_label").reindex(PAYLOAD_ORDER)
        ax1.errorbar(x, sub["tp_mean"].to_numpy(dtype=float), yerr=sub["tp_std"].fillna(0.0).to_numpy(dtype=float), marker=marker, capsize=4, linewidth=2, color=color, label=op.capitalize())
        ax2.errorbar(x, sub["lat_mean"].to_numpy(dtype=float), yerr=sub["lat_std"].fillna(0.0).to_numpy(dtype=float), marker=marker, capsize=4, linewidth=2, color=color, label=op.capitalize())

    ax1.set_xticks(x)
    ax1.set_xticklabels(PAYLOAD_ORDER)
    ax1.set_xlabel("Payload Size")
    ax1.set_ylabel("Throughput (MB/s)")
    ax1.set_title("AES-256-GCM Throughput Scaling by Payload Size")
    ax1.legend()

    ax2.set_xticks(x)
    ax2.set_xticklabels(PAYLOAD_ORDER)
    ax2.set_yscale("log")
    ax2.set_xlabel("Payload Size")
    ax2.set_ylabel("Mean Latency (µs, log scale)")
    ax2.set_title("AES-256-GCM Latency Scaling by Payload Size")
    ax2.legend()
    fig.tight_layout()
    save_figure(fig, "payload_scaling", generated)

    # CDF of raw AES-256-GCM latency by payload size
    if df_d_raw is not None:
        fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.2))
        for ax, payload in zip(axes, PAYLOAD_ORDER):
            for op, color in (("encrypt", "#0b5394"), ("decrypt", "#1b9e77")):
                vals = np.sort(
                    df_d_raw.loc[
                        (df_d_raw["payload_label"] == payload) & (df_d_raw["operation"] == op),
                        "latency_us",
                    ].to_numpy(dtype=float)
                )
                if vals.size == 0:
                    continue
                y = np.arange(1, vals.size + 1) / vals.size
                ax.step(vals, y, where="post", label=f"{op.capitalize()} (n={vals.size})", color=color, linewidth=1.6)
            ax.set_xlabel("Operation Latency (µs)")
            ax.set_ylabel("Cumulative Probability (CDF)")
            ax.set_title(f"AES-256-GCM Latency CDF ({payload})")
            ax.set_ylim(0, 1.02)
            ax.legend(loc="lower right", fontsize=8)
        fig.tight_layout()
        save_figure(fig, "aead_latency_cdf", generated)


def plot_experiment_e(
    df_e: pd.DataFrame,
    df_e_raw: pd.DataFrame | None,
    df_group: pd.DataFrame | None,
    generated: list[Path],
) -> None:
    """Plot Experiment E scalability curves, CDFs, and group fan-out scaling."""
    agg = (
        df_e.groupby(["mode", "simulated_users"], as_index=False)
        .agg(
            hps_mean=("handshakes_per_sec", "mean"),
            hps_std=("handshakes_per_sec", "std"),
            lat_mean=("latency_mean_ms", "mean"),
            lat_std=("latency_mean_ms", "std"),
            p95_mean=("latency_p95_ms", "mean"),
            p95_std=("latency_p95_ms", "std"),
        )
        .sort_values("simulated_users")
    )

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.6))
    for mode, color, marker in (("sequential", "#e66101", "o"), ("concurrent", "#0b5394", "s")):
        sub = agg[agg["mode"] == mode]
        users = sub["simulated_users"].to_numpy(dtype=float)
        ax1.errorbar(users, sub["hps_mean"], yerr=sub["hps_std"].fillna(0.0), marker=marker, capsize=4, linewidth=2, color=color, label=mode.capitalize())
        ax2.errorbar(users, sub["lat_mean"], yerr=sub["lat_std"].fillna(0.0), marker=marker, capsize=4, linewidth=2, color=color, label=f"{mode.capitalize()} Mean")
        ax2.plot(users, sub["p95_mean"], marker=marker, linestyle="--", linewidth=1.3, color=color, alpha=0.8, label=f"{mode.capitalize()} p95")

    user_ticks = sorted(df_e["simulated_users"].unique())
    for ax in (ax1, ax2):
        ax.set_xticks(user_ticks)
        ax.set_xlabel("Simulated Users")
    ax1.set_ylabel("Throughput (handshakes/s)")
    ax1.set_title("Handshake Throughput vs Users (5-Run Mean ± SD)")
    ax1.legend()

    ax2.set_yscale("log")
    ax2.set_ylabel("Handshake Latency (ms, log scale)")
    ax2.set_title("Handshake Latency vs Users (5-Run Mean & p95)")
    ax2.legend(fontsize=8)
    fig.tight_layout(w_pad=2.5)
    save_figure(fig, "scalability_users", generated)

    if df_e_raw is not None:
        fig, (ax_seq, ax_conc) = plt.subplots(1, 2, figsize=(12.2, 4.6))
        colors = {10: "#1b9e77", 100: "#2b8cbe", 500: "#e66101", 1000: "#b2182b"}
        for ax, mode in ((ax_seq, "sequential"), (ax_conc, "concurrent")):
            for u in user_ticks:
                vals = np.sort(
                    df_e_raw.loc[(df_e_raw["mode"] == mode) & (df_e_raw["simulated_users"] == u), "latency_ms"].to_numpy(dtype=float)
                )
                if vals.size == 0:
                    continue
                y = np.arange(1, vals.size + 1) / vals.size
                ax.step(vals, y, where="post", label=f"{u} users (n={vals.size})", color=colors.get(int(u), None), linewidth=1.6)
            ax.set_xlabel("Handshake Latency (ms)")
            ax.set_ylabel("Cumulative Probability (CDF)")
            ax.set_title(f"Scalability Latency CDF ({mode.capitalize()} Mode)")
            ax.set_ylim(0, 1.02)
            ax.legend(loc="lower right", fontsize=8)
        ax_conc.set_xscale("log")
        ax_conc.set_xlabel("Handshake Latency (ms, log scale)")
        fig.tight_layout()
        save_figure(fig, "scalability_latency_cdf", generated)

    if df_group is not None:
        g_agg = (
            df_group.groupby("group_size", as_index=False)
            .agg(
                wire_mean=("wire_bytes_per_message", "mean"),
                e2e_mean=("e2e_all_decrypted_ms_mean", "mean"),
                e2e_std=("e2e_all_decrypted_ms_mean", "std"),
                e2e_p95=("e2e_all_decrypted_ms_p95", "mean"),
            )
            .sort_values("group_size")
        )
        sizes = g_agg["group_size"].to_numpy(dtype=float)
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.5))
        ax1.plot(sizes, g_agg["wire_mean"], marker="o", linewidth=2, color="#1b9e77")
        ax1.set_xticks(sizes)
        ax1.set_xlabel("Group Size (members)")
        ax1.set_ylabel("Wire Bytes per Group Message (B)")
        ax1.set_title("Group Pairwise Fan-Out Wire Overhead")
        for sx, wb in zip(sizes, g_agg["wire_mean"]):
            ax1.annotate(f"{wb:.0f} B", xy=(sx, wb), xytext=(0, 6), textcoords="offset points", ha="center", fontsize=8.5)

        ax2.errorbar(sizes, g_agg["e2e_mean"], yerr=g_agg["e2e_std"].fillna(0.0), marker="o", capsize=4, linewidth=2, color="#0b5394", label="Mean ± SD (5 runs)")
        ax2.plot(sizes, g_agg["e2e_p95"], marker="s", linestyle="--", color="#e66101", label="Mean p95")
        ax2.set_xticks(sizes)
        ax2.set_xlabel("Group Size (members)")
        ax2.set_ylabel("All-Recipients Decrypted Latency (ms)")
        ax2.set_title("Group Pairwise Fan-Out End-to-End Latency")
        ax2.legend()
        fig.tight_layout()
        save_figure(fig, "group_fanout_scaling", generated)


def plot_experiment_f(df_f: pd.DataFrame, generated: list[Path]) -> None:
    """Plot Experiment F server & client CPU and RAM scaling across user counts."""
    agg = (
        df_f.groupby("simulated_users", as_index=False)
        .agg(
            srv_cpu_mean=("server_cpu_pct_mean", "mean"),
            srv_cpu_peak=("server_cpu_pct_peak", "max"),
            cli_cpu_mean=("client_cpu_pct_total_mean", "mean"),
            cli_cpu_peak=("client_cpu_pct_total_peak", "max"),
            srv_ram_mean=("server_ram_mb_mean", "mean"),
            srv_ram_peak=("server_ram_mb_peak", "max"),
            cli_ram_mean=("client_ram_mb_total_mean", "mean"),
            cli_ram_peak=("client_ram_mb_total_peak", "max"),
        )
        .sort_values("simulated_users")
    )
    users = agg["simulated_users"].to_numpy(dtype=float)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.6))
    ax1.plot(users, agg["srv_cpu_mean"], marker="o", linewidth=2, color="#0b5394", label="Server Mean CPU %")
    ax1.plot(users, agg["srv_cpu_peak"], marker="o", linestyle="--", linewidth=1.4, color="#0b5394", alpha=0.75, label="Server Peak CPU %")
    ax1.plot(users, agg["cli_cpu_mean"], marker="s", linewidth=2, color="#e66101", label="Client Workers Mean CPU %")
    ax1.plot(users, agg["cli_cpu_peak"], marker="s", linestyle="--", linewidth=1.4, color="#e66101", alpha=0.75, label="Client Workers Peak CPU %")
    ax1.set_xticks(users)
    ax1.set_xlabel("Simulated Concurrent Users")
    ax1.set_ylabel("CPU Usage (% of 1 core; 1200% max)")
    ax1.set_title("Process CPU Usage vs Concurrent Users (Exp F)")
    ax1.legend(fontsize=8)

    ax2.plot(users, agg["srv_ram_mean"], marker="o", linewidth=2, color="#1b9e77", label="Server Mean RSS (MB)")
    ax2.plot(users, agg["srv_ram_peak"], marker="o", linestyle="--", linewidth=1.4, color="#1b9e77", alpha=0.75, label="Server Peak RSS (MB)")
    ax2.plot(users, agg["cli_ram_mean"], marker="s", linewidth=2, color="#b2182b", label="Client Workers Mean RSS (MB)")
    ax2.plot(users, agg["cli_ram_peak"], marker="s", linestyle="--", linewidth=1.4, color="#b2182b", alpha=0.75, label="Client Workers Peak RSS (MB)")
    ax2.set_xticks(users)
    ax2.set_xlabel("Simulated Concurrent Users")
    ax2.set_ylabel("Resident Set Size RAM (MB)")
    ax2.set_title("Process RAM Usage vs Concurrent Users (Exp F)")
    ax2.legend(fontsize=8)
    fig.tight_layout()
    save_figure(fig, "resource_usage_scaling", generated)


def main() -> int:
    configure_style()

    specs = (
        DatasetSpec("exp_a", RESULTS_DIR / "exp_a.csv", ("algorithm", "operation", "mean_us", "median_us", "p95_us"), "Experiment A microbenchmarks"),
        DatasetSpec("exp_b", RESULTS_DIR / "exp_b.csv", ("algorithm", "component", "size_bytes"), "Experiment B key/ciphertext sizes"),
        DatasetSpec("exp_c", RESULTS_DIR / "exp_c.csv", ("repeat", "suite", "handshake_to_decrypt_ms_mean", "handshake_to_decrypt_ms_p95", "handshake_wire_bytes"), "Experiment C handshake latency"),
        DatasetSpec("exp_d", RESULTS_DIR / "exp_d.csv", ("repeat", "operation", "payload_label", "mean_us", "throughput_mb_s", "msgs_per_sec"), "Experiment D AES-GCM throughput"),
        DatasetSpec("exp_e", RESULTS_DIR / "exp_e.csv", ("repeat", "mode", "simulated_users", "handshakes_per_sec", "latency_mean_ms", "latency_p95_ms"), "Experiment E scalability"),
        DatasetSpec("exp_e_group", RESULTS_DIR / "exp_e_group.csv", ("repeat", "group_size", "wire_bytes_per_message", "e2e_all_decrypted_ms_mean", "e2e_all_decrypted_ms_p95"), "Experiment E group fan-out"),
        DatasetSpec("exp_f", RESULTS_DIR / "exp_f.csv", ("repeat", "simulated_users", "server_cpu_pct_mean", "server_ram_mb_mean", "client_cpu_pct_total_mean", "client_ram_mb_total_mean"), "Experiment F CPU/RAM"),
        DatasetSpec("exp_f_netem", RESULTS_DIR / "exp_f_netem.csv", ("delay_ms", "loss_pct"), "Experiment F Linux tc netem (optional)"),
        DatasetSpec("exp_g", RESULTS_DIR / "experiment_g" / "attack_results.csv", ("id", "attack", "result"), "Experiment G attack matrix"),
    )

    loaded: dict[str, pd.DataFrame] = {}
    missing: list[DatasetSpec] = []

    print("=== QuantumChat Phase 8 Day 31: Dataset Inventory ===")
    for spec in specs:
        if spec.path.exists():
            df = load_csv_validated(spec.path, spec.required_columns)
            loaded[spec.key] = df
            print(f"[FOUND]   {spec.path.relative_to(REPO_ROOT)} ({len(df)} rows) - {spec.description}")
        else:
            missing.append(spec)
            print(f"[MISSING] {spec.path.relative_to(REPO_ROOT)} - {spec.description}")

    df_c_raw = load_raw_runs("exp_c_raw.csv", ("suite", "handshake_to_decrypt_ms"))
    df_d_raw = load_raw_runs("exp_d_raw.csv", ("operation", "payload_label", "latency_us"))
    df_e_raw = load_raw_runs("exp_e_raw.csv", ("mode", "simulated_users", "latency_ms"))
    for name, raw_df in (("exp_c_raw", df_c_raw), ("exp_d_raw", df_d_raw), ("exp_e_raw", df_e_raw)):
        if raw_df is not None:
            print(f"[FOUND]   results/raw/run_*/{name}.csv ({len(raw_df)} raw observations)")
        else:
            print(f"[MISSING] results/raw/run_*/{name}.csv")

    generated: list[Path] = []
    if "exp_a" in loaded:
        plot_experiment_a(loaded["exp_a"], generated)
    if "exp_b" in loaded:
        plot_experiment_b_sizes(loaded["exp_b"], loaded.get("exp_c"), generated)
    if "exp_c" in loaded:
        plot_experiment_c(loaded["exp_c"], df_c_raw, generated)
    if "exp_d" in loaded:
        plot_experiment_d(loaded["exp_d"], df_d_raw, generated)
    if "exp_e" in loaded:
        plot_experiment_e(loaded["exp_e"], df_e_raw, loaded.get("exp_e_group"), generated)
    if "exp_f" in loaded:
        plot_experiment_f(loaded["exp_f"], generated)

    print(f"\n=== Generated {len(generated)} figure files ({len(generated) // 2} charts x PNG+PDF) ===")
    for path in generated:
        print(f"  - {path.relative_to(REPO_ROOT)}")

    if "exp_c" in loaded:
        print("\n=== Experiment C Summary (5-Run Mean of Per-Run Means, ms) ===")
        c_sum = loaded["exp_c"].groupby("suite").agg(
            mean_ms=("handshake_to_decrypt_ms_mean", "mean"),
            std_ms=("handshake_to_decrypt_ms_mean", "std"),
            p95_ms=("handshake_to_decrypt_ms_p95", "mean"),
            wire_bytes=("handshake_wire_bytes", "mean"),
        ).reindex(SUITE_ORDER)
        print(c_sum.round(2).to_string())

    if missing:
        print("\n=== Unavailable Datasets ===")
        for spec in missing:
            print(f"  - {spec.path.relative_to(REPO_ROOT)} ({spec.description})")

    return 0


if __name__ == "__main__":
    sys.exit(main())
