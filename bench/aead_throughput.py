"""Experiment D: AES-256-GCM AEAD Throughput Benchmark (Day 27).

Measures encrypt and decrypt latency and throughput (messages/sec and MB/sec)
for AES-256-GCM at 1 KB, 10 KB, and 1 MB payload sizes using ``time.perf_counter_ns()``.

Outputs:
    results/exp_d.csv (and results/exp_d_metadata.json)
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.common import collect_environment_metadata, compute_stats, write_benchmark_csv  # noqa: E402
from crypto.aead import aead_decrypt, aead_encrypt  # noqa: E402

PAYLOAD_SIZES: tuple[tuple[str, int], ...] = (
    ("1KB", 1024),
    ("10KB", 10 * 1024),
    ("1MB", 1024 * 1024),
)

EXP_D_FIELDNAMES: tuple[str, ...] = (
    "algorithm",
    "operation",
    "payload_label",
    "payload_bytes",
    "iterations",
    "warmup_iterations",
    "mean_us",
    "stddev_us",
    "p50_us",
    "p95_us",
    "p99_us",
    "min_us",
    "max_us",
    "msgs_per_sec",
    "throughput_mb_s",
)

RAW_D_FIELDNAMES: tuple[str, ...] = (
    "operation",
    "payload_label",
    "payload_bytes",
    "run_index",
    "latency_us",
)


def _measure_samples_us(
    fn: Callable[[], object],
    iterations: int,
    warmup: int,
) -> list[float]:
    for _ in range(warmup):
        fn()

    samples_us: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples_us.append((t1 - t0) / 1_000.0)
    return samples_us


def run_experiment_d(
    *,
    iterations: int = 1000,
    iterations_1mb: int = 200,
    warmup: int = 50,
    payloads: tuple[tuple[str, int], ...] = PAYLOAD_SIZES,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run AES-256-GCM encrypt/decrypt benchmarks and return ``(summary_rows, raw_rows)``."""
    if iterations < 1 or iterations_1mb < 1 or warmup < 0:
        raise ValueError("Invalid iteration or warmup counts.")

    key = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"QuantumChat-Experiment-D-AAD"

    summary_rows: list[dict[str, Any]] = []
    raw_rows: list[dict[str, Any]] = []

    for label, size_bytes in payloads:
        iters = iterations_1mb if size_bytes >= 1024 * 1024 else iterations
        warm = min(warmup, max(5, iters // 10)) if size_bytes >= 1024 * 1024 else warmup
        pt = os.urandom(size_bytes)
        ct = aead_encrypt(key, nonce, pt, aad)

        for op_name, fn in (
            ("encrypt", lambda p=pt: aead_encrypt(key, nonce, p, aad)),
            ("decrypt", lambda c=ct: aead_decrypt(key, nonce, c, aad)),
        ):
            samples_us = _measure_samples_us(fn, iters, warm)
            stats = compute_stats(samples_us)
            mean_sec = max(stats.mean / 1_000_000.0, 1e-12)
            msgs_per_sec = 1.0 / mean_sec
            mb_per_sec = (size_bytes / (1024.0 * 1024.0)) * msgs_per_sec

            summary_rows.append(
                {
                    "algorithm": "AES-256-GCM",
                    "operation": op_name,
                    "payload_label": label,
                    "payload_bytes": size_bytes,
                    "iterations": iters,
                    "warmup_iterations": warm,
                    "mean_us": round(stats.mean, 3),
                    "stddev_us": round(stats.stddev, 3),
                    "p50_us": round(stats.p50, 3),
                    "p95_us": round(stats.p95, 3),
                    "p99_us": round(stats.p99, 3),
                    "min_us": round(stats.min, 3),
                    "max_us": round(stats.max, 3),
                    "msgs_per_sec": round(msgs_per_sec, 2),
                    "throughput_mb_s": round(mb_per_sec, 2),
                }
            )
            for idx, val_us in enumerate(samples_us):
                raw_rows.append(
                    {
                        "operation": op_name,
                        "payload_label": label,
                        "payload_bytes": size_bytes,
                        "run_index": idx,
                        "latency_us": round(val_us, 4),
                    }
                )

    return summary_rows, raw_rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Experiment D: AES-256-GCM Throughput")
    parser.add_argument("--iterations", type=int, default=1000, help="Measured runs for 1KB/10KB (default: 1000)")
    parser.add_argument("--iterations-1mb", type=int, default=200, help="Measured runs for 1MB (default: 200)")
    parser.add_argument("--warmup", type=int, default=50, help="Warm-up runs (default: 50)")
    parser.add_argument("--output", type=Path, default=Path("results/exp_d.csv"), help="Output CSV path")
    parser.add_argument("--raw-output", type=Path, default=None, help="Optional per-run raw CSV path")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    metadata = collect_environment_metadata()
    summary_rows, raw_rows = run_experiment_d(
        iterations=args.iterations,
        iterations_1mb=args.iterations_1mb,
        warmup=args.warmup,
    )

    out_path = write_benchmark_csv(
        args.output,
        EXP_D_FIELDNAMES,
        summary_rows,
        metadata=metadata,
        overwrite=args.overwrite,
    )
    print(f"Saved Experiment D CSV -> {out_path}")

    if args.raw_output is not None:
        raw_path = write_benchmark_csv(
            args.raw_output,
            RAW_D_FIELDNAMES,
            raw_rows,
            metadata=metadata,
            overwrite=args.overwrite,
            write_metadata_json=False,
        )
        print(f"Saved Experiment D Raw CSV -> {raw_path}")

    print()
    print(f"{'Op':<9} {'Size':<6} {'Mean(us)':>10} {'p95(us)':>10} {'p99(us)':>10} {'Msgs/s':>12} {'MB/s':>10}")
    for r in summary_rows:
        print(
            f"{r['operation']:<9} {r['payload_label']:<6} "
            f"{r['mean_us']:>10.2f} {r['p95_us']:>10.2f} {r['p99_us']:>10.2f} "
            f"{r['msgs_per_sec']:>12.1f} {r['throughput_mb_s']:>10.2f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
