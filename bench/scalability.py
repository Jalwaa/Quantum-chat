"""Experiment E: Scalability Benchmark (10, 100, 500, and 1,000 simulated users) (Day 28).

Runs sequential and concurrent handshakes across multiple load-generator processes,
checks available RAM and OS open-file/socket limits before 500+ users, and records
handshakes/sec, mean/p50/p95/p99 latency, failure rate, and core count.

Outputs:
    results/exp_e.csv (and results/exp_e_metadata.json)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import psutil

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.common import collect_environment_metadata, write_benchmark_csv  # noqa: E402
from bench.load_generator import LoadRunResult, run_load_experiment  # noqa: E402

DEFAULT_USER_LEVELS: tuple[int, ...] = (10, 100, 500, 1000)

EXP_E_FIELDNAMES: tuple[str, ...] = (
    "suite",
    "mode",
    "simulated_users",
    "handshake_pairs",
    "worker_processes",
    "success_count",
    "failure_count",
    "failure_rate",
    "wall_seconds",
    "handshakes_per_sec",
    "setup_seconds",
    "latency_min_ms",
    "latency_mean_ms",
    "latency_stddev_ms",
    "latency_p50_ms",
    "latency_p95_ms",
    "latency_p99_ms",
    "latency_max_ms",
)

RAW_E_FIELDNAMES: tuple[str, ...] = (
    "suite",
    "mode",
    "simulated_users",
    "pair_index",
    "latency_ms",
)


def check_system_limits(target_users: int) -> dict[str, Any]:
    """Check available RAM and OS file-descriptor limits before high-scale runs."""
    vm = psutil.virtual_memory()
    avail_gb = round(vm.available / (1024**3), 2)
    total_gb = round(vm.total / (1024**3), 2)

    nofile_soft: int | str
    nofile_hard: int | str
    try:
        import resource  # POSIX only

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        nofile_soft, nofile_hard = int(soft), int(hard)
    except ImportError:
        # Windows uses ProactorEventLoop (IOCP) and does not enforce POSIX RLIMIT_NOFILE.
        nofile_soft = "Windows IOCP (no 512-FD select cap)"
        nofile_hard = "Windows IOCP"

    # Experiment F (5 repeats, 8 GB laptop) measured a combined server + client peak RSS of
    # ~0.47 GB at 10 users and ~1.1 GB at 1,000 users: ~470 MB of fixed worker overhead plus
    # ~0.65 MB per user. 512 MB + 1.0 MB per user (1.48 GB at 1,000) keeps a ~35% margin
    # without refusing runs on 8 GB laptops that have enough headroom.
    estimated_needed_gb = round((512 + target_users * 1.0) / 1024.0, 2)
    ram_ok = avail_gb >= max(1.0, estimated_needed_gb)
    fd_ok = True if isinstance(nofile_soft, str) else (nofile_soft >= target_users * 3)

    return {
        "target_users": target_users,
        "available_ram_gb": avail_gb,
        "total_ram_gb": total_gb,
        "estimated_needed_gb": estimated_needed_gb,
        "ram_ok": ram_ok,
        "nofile_soft": nofile_soft,
        "nofile_hard": nofile_hard,
        "fd_ok": fd_ok,
    }


def _result_to_row(res: LoadRunResult) -> dict[str, Any]:
    return {
        "suite": res.suite,
        "mode": res.mode,
        "simulated_users": res.total_users,
        "handshake_pairs": res.total_pairs,
        "worker_processes": res.worker_processes,
        "success_count": res.success_count,
        "failure_count": res.failure_count,
        "failure_rate": res.failure_rate,
        "wall_seconds": res.wall_seconds,
        "handshakes_per_sec": res.handshakes_per_sec,
        "setup_seconds": res.setup_seconds,
        "latency_min_ms": res.latency_min_ms,
        "latency_mean_ms": res.latency_mean_ms,
        "latency_stddev_ms": res.latency_stddev_ms,
        "latency_p50_ms": res.latency_p50_ms,
        "latency_p95_ms": res.latency_p95_ms,
        "latency_p99_ms": res.latency_p99_ms,
        "latency_max_ms": res.latency_max_ms,
    }


def run_experiment_e(
    *,
    user_levels: tuple[int, ...] = DEFAULT_USER_LEVELS,
    modes: tuple[str, ...] = ("sequential", "concurrent"),
    suite_label: str = "ML-KEM-768+ML-DSA-65",
    workers: int = 4,
    handshake_timeout: float = 30.0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run Experiment E across ``user_levels`` and ``modes``."""
    summary_rows: list[dict[str, Any]] = []
    raw_rows: list[dict[str, Any]] = []

    for users in user_levels:
        if users >= 500:
            limits = check_system_limits(users)
            if not limits["ram_ok"] or not limits["fd_ok"]:
                raise RuntimeError(f"Insufficient system resources for {users} users: {limits}")

        for mode in modes:
            res = run_load_experiment(
                num_users=users,
                mode=mode,
                suite_label=suite_label,
                workers=workers,
                handshake_timeout=handshake_timeout,
            )
            summary_rows.append(_result_to_row(res))
            for idx, lat_ms in enumerate(res.latencies_ms):
                raw_rows.append(
                    {
                        "suite": res.suite,
                        "mode": res.mode,
                        "simulated_users": res.total_users,
                        "pair_index": idx,
                        "latency_ms": round(lat_ms, 4),
                    }
                )

    return summary_rows, raw_rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Experiment E: Scalability")
    parser.add_argument(
        "--users",
        type=int,
        nargs="+",
        default=list(DEFAULT_USER_LEVELS),
        help="User counts to evaluate (default: 10 100 500 1000)",
    )
    parser.add_argument(
        "--modes",
        nargs="+",
        default=["sequential", "concurrent"],
        choices=("sequential", "concurrent"),
        help="Handshake execution modes (default: sequential concurrent)",
    )
    parser.add_argument("--suite", default="ML-KEM-768+ML-DSA-65", help="Crypto suite label")
    parser.add_argument("--workers", type=int, default=4, help="Load-generator worker processes (default: 4)")
    parser.add_argument("--timeout", type=float, default=30.0, help="Per-handshake timeout seconds (default: 30)")
    parser.add_argument("--check-limits", action="store_true", help="Print RAM/FD limit check and exit")
    parser.add_argument("--output", type=Path, default=Path("results/exp_e.csv"), help="Output CSV path")
    parser.add_argument("--raw-output", type=Path, default=None, help="Optional per-handshake raw CSV path")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    if args.check_limits:
        for u in args.users:
            print(check_system_limits(u))
        return 0

    metadata = collect_environment_metadata()
    summary_rows, raw_rows = run_experiment_e(
        user_levels=tuple(args.users),
        modes=tuple(args.modes),
        suite_label=args.suite,
        workers=args.workers,
        handshake_timeout=args.timeout,
    )

    out_path = write_benchmark_csv(
        args.output,
        EXP_E_FIELDNAMES,
        summary_rows,
        metadata=metadata,
        overwrite=args.overwrite,
    )
    print(f"Saved Experiment E CSV -> {out_path}")

    if args.raw_output is not None:
        raw_path = write_benchmark_csv(
            args.raw_output,
            RAW_E_FIELDNAMES,
            raw_rows,
            metadata=metadata,
            overwrite=args.overwrite,
            write_metadata_json=False,
        )
        print(f"Saved Experiment E Raw CSV -> {raw_path}")

    print()
    print(
        f"{'Users':>6} {'Mode':<11} {'W':>3} {'OK/Tot':>9} {'Fail%':>7} "
        f"{'HS/s':>8} {'Mean(ms)':>9} {'p95(ms)':>9} {'p99(ms)':>9}"
    )
    for r in summary_rows:
        tot = int(r["success_count"]) + int(r["failure_count"])
        print(
            f"{int(r['simulated_users']):>6} {r['mode']:<11} {int(r['worker_processes']):>3} "
            f"{int(r['success_count']):>4}/{tot:<4} "
            f"{float(r['failure_rate']) * 100.0:>6.2f}% "
            f"{float(r['handshakes_per_sec']):>8.2f} "
            f"{float(r['latency_mean_ms']):>9.3f} "
            f"{float(r['latency_p95_ms']):>9.3f} "
            f"{float(r['latency_p99_ms']):>9.3f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
