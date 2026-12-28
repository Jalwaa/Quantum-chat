"""Day 30 Unified Benchmark Suite Runner & Security Evidence Re-Check.

Runs Experiments A through F ``repeats`` times (default: 5), stores each
individual run's raw CSVs under ``results/raw/run_<k>/``, produces aggregated
multi-run summaries in ``results/``, and re-runs Experiment G security tests.

Also provides a ``--checklist`` mode (with runtime estimate) so the operator
can prepare an idle machine before the final 5x code-freeze execution.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

import psutil

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.aead_throughput import EXP_D_FIELDNAMES, RAW_D_FIELDNAMES, run_experiment_d  # noqa: E402
from bench.common import collect_environment_metadata, write_benchmark_csv  # noqa: E402
from bench.group_bench import EXP_E_GROUP_FIELDNAMES, run_group_benchmark  # noqa: E402
from bench.handshake_latency import EXP_C_FIELDNAMES, RAW_C_FIELDNAMES, run_experiment_c  # noqa: E402
from bench.micro import CSV_FIELDNAMES as EXP_A_FIELDNAMES, run_benchmarks as run_experiment_a  # noqa: E402
from bench.providers import BENCHMARK_SUITES  # noqa: E402
from bench.resource_bench import EXP_F_FIELDNAMES, RAW_F_FIELDNAMES, run_experiment_f  # noqa: E402
from bench.scalability import DEFAULT_USER_LEVELS, EXP_E_FIELDNAMES, RAW_E_FIELDNAMES, run_experiment_e  # noqa: E402
from bench.sizes import CSV_FIELDNAMES as EXP_B_FIELDNAMES, collect_sizes  # noqa: E402


def inspect_power_and_governor() -> dict[str, Any]:
    """Inspect battery/charger status and Linux CPU frequency governor if available."""
    battery = psutil.sensors_battery()
    plugged = battery.power_plugged if battery is not None else None
    pct = battery.percent if battery is not None else None

    governor = "N/A (Windows OS power plan)"
    if platform.system() == "Linux":
        gov_path = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        if gov_path.is_file():
            governor = gov_path.read_text(encoding="utf-8").strip()
        else:
            governor = "unavailable (virtualized or cpufreq not exposed)"

    return {
        "os": platform.platform(),
        "power_plugged": plugged,
        "battery_percent": pct,
        "cpu_governor": governor,
        "available_ram_gb": round(psutil.virtual_memory().available / (1024**3), 2),
        "total_ram_gb": round(psutil.virtual_memory().total / (1024**3), 2),
    }


def estimate_runtime_minutes(*, repeats: int, quick: bool) -> float:
    """Estimate total runtime based on observed trial timings on this machine."""
    if quick:
        return round(repeats * 0.6, 1)
    # Observed per-iteration durations on 10-core i7 Windows:
    # Exp A (~15s) + Exp B (<1s) + Exp C 200x8 (~110s) + Exp D (<5s)
    # + Exp E 10..1000 (~150s) + Group (~15s) + Exp F (~60s) ≈ 355s (~5.9 min) per repeat + Exp G (~30s).
    per_repeat_min = 6.0
    return round((repeats * per_repeat_min) + 0.5, 1)


def print_preflight_checklist(*, repeats: int, quick: bool) -> None:
    """Print the Day 30 clean-machine checklist and runtime estimate."""
    status = inspect_power_and_governor()
    est_min = estimate_runtime_minutes(repeats=repeats, quick=quick)
    print("=== Day 30 Final Benchmark Checklist ===")
    print(f"1. Plug in laptop charger      : power_plugged={status['power_plugged']} (battery={status['battery_percent']}%)")
    print(f"2. CPU governor / power mode   : {status['cpu_governor']}")
    if platform.system() == "Windows":
        print("   (Windows tip: set High Performance / Best Performance power mode)")
    else:
        print("   (Linux tip: sudo cpupower frequency-set -g performance)")
    print(f"3. Close background apps       : RAM available = {status['available_ram_gb']} / {status['total_ram_gb']} GB")
    print(f"4. Planned repeats             : {repeats}x ({'quick smoke profile' if quick else 'full Phase 7 profile'})")
    print(f"5. Estimated runtime           : ~{est_min:.1f} minutes")


def run_all_benchmarks(
    *,
    repeats: int = 5,
    output_dir: Path = ROOT / "results",
    quick: bool = False,
    run_security_g: bool = True,
) -> dict[str, Any]:
    """Execute Experiments A–F ``repeats`` times (keeping raw per-run CSVs) + Experiment G."""
    if repeats < 1:
        raise ValueError("repeats must be >= 1.")

    output_dir.mkdir(parents=True, exist_ok=True)
    raw_root = output_dir / "raw"
    raw_root.mkdir(parents=True, exist_ok=True)
    metadata = collect_environment_metadata()

    # Parameters (full Day 30 vs quick smoke verification)
    exp_a_iters = 50 if quick else 1000
    exp_a_warmup = 5 if quick else 100
    exp_a_rsa = 5 if quick else 50
    exp_c_runs = 2 if quick else 200
    exp_c_warmup = 1 if quick else 5
    exp_c_suites = BENCHMARK_SUITES[:2] if quick else BENCHMARK_SUITES
    exp_d_iters = 20 if quick else 1000
    exp_d_1mb = 5 if quick else 200
    exp_d_warmup = 2 if quick else 50
    exp_e_users: tuple[int, ...] = (6,) if quick else DEFAULT_USER_LEVELS
    exp_e_modes: tuple[str, ...] = ("concurrent",) if quick else ("sequential", "concurrent")
    exp_group_sizes: tuple[int, ...] = (3, 5) if quick else (3, 5, 10)
    exp_group_runs = 3 if quick else 50
    exp_f_users: tuple[int, ...] = (6,) if quick else DEFAULT_USER_LEVELS

    last_summary: dict[str, list[dict[str, Any]]] = {}
    all_runs_c: list[dict[str, Any]] = []
    all_runs_d: list[dict[str, Any]] = []
    all_runs_e: list[dict[str, Any]] = []
    all_runs_f: list[dict[str, Any]] = []
    all_runs_group: list[dict[str, Any]] = []

    for run_idx in range(1, repeats + 1):
        run_dir = raw_root / f"run_{run_idx}"
        run_dir.mkdir(parents=True, exist_ok=True)
        print(f"\n--- Benchmark Repeat {run_idx}/{repeats} -> {run_dir} ---")

        # Experiment A
        rows_a = run_experiment_a(exp_a_iters, exp_a_warmup, exp_a_rsa)
        write_benchmark_csv(
            run_dir / "exp_a.csv",
            EXP_A_FIELDNAMES,
            rows_a,
            metadata=metadata,
            overwrite=True,
            write_metadata_json=False,
        )
        last_summary["exp_a"] = rows_a

        # Experiment B (deterministic static sizes; record once per run directory)
        rows_b = collect_sizes()
        write_benchmark_csv(
            run_dir / "exp_b.csv",
            EXP_B_FIELDNAMES,
            rows_b,
            metadata=metadata,
            overwrite=True,
            write_metadata_json=False,
        )
        last_summary["exp_b"] = rows_b

        # Experiment C
        sum_c, raw_c = run_experiment_c(
            runs=exp_c_runs,
            warmup=exp_c_warmup,
            suites=exp_c_suites,
        )
        write_benchmark_csv(run_dir / "exp_c.csv", EXP_C_FIELDNAMES, sum_c, metadata=metadata, overwrite=True, write_metadata_json=False)
        write_benchmark_csv(run_dir / "exp_c_raw.csv", RAW_C_FIELDNAMES, raw_c, metadata=metadata, overwrite=True, write_metadata_json=False)
        for r in sum_c:
            all_runs_c.append({"repeat": run_idx, **r})
        last_summary["exp_c"] = sum_c

        # Experiment D
        sum_d, raw_d = run_experiment_d(iterations=exp_d_iters, iterations_1mb=exp_d_1mb, warmup=exp_d_warmup)
        write_benchmark_csv(run_dir / "exp_d.csv", EXP_D_FIELDNAMES, sum_d, metadata=metadata, overwrite=True, write_metadata_json=False)
        write_benchmark_csv(run_dir / "exp_d_raw.csv", RAW_D_FIELDNAMES, raw_d, metadata=metadata, overwrite=True, write_metadata_json=False)
        for r in sum_d:
            all_runs_d.append({"repeat": run_idx, **r})
        last_summary["exp_d"] = sum_d

        # Experiment E
        sum_e, raw_e = run_experiment_e(user_levels=exp_e_users, modes=exp_e_modes, workers=2 if quick else 4)
        write_benchmark_csv(run_dir / "exp_e.csv", EXP_E_FIELDNAMES, sum_e, metadata=metadata, overwrite=True, write_metadata_json=False)
        write_benchmark_csv(run_dir / "exp_e_raw.csv", RAW_E_FIELDNAMES, raw_e, metadata=metadata, overwrite=True, write_metadata_json=False)
        for r in sum_e:
            all_runs_e.append({"repeat": run_idx, **r})
        last_summary["exp_e"] = sum_e

        # Experiment E (Group fan-out)
        sum_grp = run_group_benchmark(group_sizes=exp_group_sizes, runs=exp_group_runs, warmup=1 if quick else 5)
        write_benchmark_csv(run_dir / "exp_e_group.csv", EXP_E_GROUP_FIELDNAMES, sum_grp, metadata=metadata, overwrite=True, write_metadata_json=False)
        for r in sum_grp:
            all_runs_group.append({"repeat": run_idx, **r})
        last_summary["exp_e_group"] = sum_grp

        # Experiment F (psutil CPU & RAM)
        sum_f, raw_f = run_experiment_f(
            user_levels=exp_f_users,
            modes=("concurrent",),
            workers=2 if quick else 4,
        )
        write_benchmark_csv(run_dir / "exp_f.csv", EXP_F_FIELDNAMES, sum_f, metadata=metadata, overwrite=True, write_metadata_json=False)
        write_benchmark_csv(run_dir / "exp_f_raw.csv", RAW_F_FIELDNAMES, raw_f, metadata=metadata, overwrite=True, write_metadata_json=False)
        for r in sum_f:
            all_runs_f.append({"repeat": run_idx, **r})
        last_summary["exp_f"] = sum_f

    # Write combined multi-repeat CSVs in results/ (with repeat column) as well as latest run summaries.
    write_benchmark_csv(output_dir / "exp_a.csv", EXP_A_FIELDNAMES, last_summary["exp_a"], metadata=metadata, overwrite=True)
    write_benchmark_csv(output_dir / "exp_b.csv", EXP_B_FIELDNAMES, last_summary["exp_b"], metadata=metadata, overwrite=True)
    write_benchmark_csv(output_dir / "exp_c.csv", ("repeat", *EXP_C_FIELDNAMES), all_runs_c, metadata=metadata, overwrite=True)
    write_benchmark_csv(output_dir / "exp_d.csv", ("repeat", *EXP_D_FIELDNAMES), all_runs_d, metadata=metadata, overwrite=True)
    write_benchmark_csv(output_dir / "exp_e.csv", ("repeat", *EXP_E_FIELDNAMES), all_runs_e, metadata=metadata, overwrite=True)
    write_benchmark_csv(output_dir / "exp_e_group.csv", ("repeat", *EXP_E_GROUP_FIELDNAMES), all_runs_group, metadata=metadata, overwrite=True)
    write_benchmark_csv(output_dir / "exp_f.csv", ("repeat", *EXP_F_FIELDNAMES), all_runs_f, metadata=metadata, overwrite=True)

    sec_status: dict[str, int] = {}
    if run_security_g:
        g_dir = output_dir / "experiment_g"
        p1 = subprocess.run([sys.executable, "-m", "bench.security_validation", "--out", str(g_dir)], cwd=str(ROOT), check=False)
        p2 = subprocess.run([sys.executable, "-m", "bench.security_evidence", "--out", str(g_dir)], cwd=str(ROOT), check=False)
        sec_status = {
            "security_validation_rc": p1.returncode,
            "security_evidence_rc": p2.returncode,
        }
        if p1.returncode != 0 or p2.returncode != 0:
            raise RuntimeError(f"Experiment G verification failed: {sec_status}")

    return {
        "completed_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "repeats": repeats,
        "output_dir": str(output_dir),
        "security_g": sec_status,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Phase 7 Unified Benchmark Runner (Day 30)")
    parser.add_argument("--repeats", type=int, default=5, help="Number of full repetitions (default: 5)")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results", help="Output directory (default: results)")
    parser.add_argument("--quick", action="store_true", help="Run minimal smoke profile for verification")
    parser.add_argument("--skip-security", action="store_true", help="Skip Experiment G rerun")
    parser.add_argument("--checklist", action="store_true", help="Print Day 30 pre-run checklist and exit")
    args = parser.parse_args(argv)

    if args.checklist:
        print_preflight_checklist(repeats=args.repeats, quick=args.quick)
        return 0

    summary = run_all_benchmarks(
        repeats=args.repeats,
        output_dir=args.output_dir,
        quick=args.quick,
        run_security_g=not args.skip_security,
    )
    print(f"\nAll benchmark runs completed: {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
