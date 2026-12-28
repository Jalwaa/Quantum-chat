"""Experiment F: Server & Client CPU / RAM Resource Usage Benchmark (Day 29).

Samples the isolated relay server process and client load-generator worker
processes separately with ``psutil`` during Experiment E scalability runs.

Outputs:
    results/exp_f.csv (and results/exp_f_metadata.json)
"""

from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path
from typing import Any

import psutil

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.common import collect_environment_metadata, compute_stats, write_benchmark_csv  # noqa: E402
from bench.load_generator import run_load_experiment  # noqa: E402
from bench.scalability import DEFAULT_USER_LEVELS, check_system_limits  # noqa: E402

EXP_F_FIELDNAMES: tuple[str, ...] = (
    "suite",
    "mode",
    "simulated_users",
    "worker_processes",
    "sample_count",
    "sample_interval_ms",
    "success_count",
    "failure_count",
    "failure_rate",
    "handshakes_per_sec",
    "latency_mean_ms",
    "latency_p95_ms",
    "server_cpu_pct_mean",
    "server_cpu_pct_peak",
    "server_ram_mb_mean",
    "server_ram_mb_peak",
    "client_cpu_pct_total_mean",
    "client_cpu_pct_total_peak",
    "client_ram_mb_total_mean",
    "client_ram_mb_total_peak",
)

RAW_F_FIELDNAMES: tuple[str, ...] = (
    "suite",
    "mode",
    "simulated_users",
    "sample_index",
    "elapsed_s",
    "server_cpu_pct",
    "server_ram_mb",
    "client_cpu_pct_total",
    "client_ram_mb_total",
)


class ProcessResourceSampler:
    """Polls server and client worker process trees separately on a daemon thread."""

    def __init__(
        self,
        relay_pid: int,
        worker_pids: list[int],
        *,
        sample_interval_s: float = 0.05,
    ) -> None:
        self.relay_pid = relay_pid
        self.worker_pids = list(worker_pids)
        self.sample_interval_s = sample_interval_s

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._server_proc: psutil.Process | None = None
        self._worker_procs: dict[int, psutil.Process] = {}
        self.samples: list[dict[str, float]] = []

    def _refresh_handles(self) -> None:
        if self._server_proc is None:
            try:
                p = psutil.Process(self.relay_pid)
                p.cpu_percent(interval=None)
                self._server_proc = p
            except psutil.Error:
                self._server_proc = None

        for pid in self.worker_pids:
            if pid not in self._worker_procs:
                try:
                    p = psutil.Process(pid)
                    p.cpu_percent(interval=None)
                    self._worker_procs[pid] = p
                except psutil.Error:
                    pass

    def _sample_once(self, t0: float) -> None:
        srv_cpu = 0.0
        srv_ram_mb = 0.0
        if self._server_proc is not None:
            try:
                with self._server_proc.oneshot():
                    srv_cpu = float(self._server_proc.cpu_percent(interval=None))
                    srv_ram_mb = float(self._server_proc.memory_info().rss) / (1024.0 * 1024.0)
            except psutil.Error:
                pass

        cli_cpu = 0.0
        cli_ram_mb = 0.0
        for proc in list(self._worker_procs.values()):
            try:
                with proc.oneshot():
                    cli_cpu += float(proc.cpu_percent(interval=None))
                    cli_ram_mb += float(proc.memory_info().rss) / (1024.0 * 1024.0)
            except psutil.Error:
                pass

        self.samples.append(
            {
                "elapsed_s": time.perf_counter() - t0,
                "server_cpu_pct": srv_cpu,
                "server_ram_mb": srv_ram_mb,
                "client_cpu_pct_total": cli_cpu,
                "client_ram_mb_total": cli_ram_mb,
            }
        )

    def _loop(self) -> None:
        t0 = time.perf_counter()
        self._refresh_handles()
        # Capture baseline RAM immediately; CPU % stabilizes from the second sample onward.
        self._sample_once(t0)
        while not self._stop_event.wait(self.sample_interval_s):
            self._refresh_handles()
            self._sample_once(t0)

    def start(self) -> ProcessResourceSampler:
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


def run_experiment_f(
    *,
    user_levels: tuple[int, ...] = DEFAULT_USER_LEVELS,
    modes: tuple[str, ...] = ("concurrent",),
    suite_label: str = "ML-KEM-768+ML-DSA-65",
    workers: int = 4,
    sample_interval_ms: int = 50,
    handshake_timeout: float = 60.0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run Experiment F (CPU/RAM sampling during Experiment E) and return summary & raw rows."""
    summary_rows: list[dict[str, Any]] = []
    raw_rows: list[dict[str, Any]] = []
    interval_s = max(0.01, sample_interval_ms / 1000.0)

    for users in user_levels:
        if users >= 500:
            limits = check_system_limits(users)
            if not limits["ram_ok"] or not limits["fd_ok"]:
                raise RuntimeError(f"Insufficient resources for {users} users: {limits}")

        for mode in modes:
            holder: dict[str, ProcessResourceSampler] = {}

            def _start(srv_pid: int, cli_pids: list[int], _h=holder) -> ProcessResourceSampler:
                s = ProcessResourceSampler(srv_pid, cli_pids, sample_interval_s=interval_s).start()
                _h["sampler"] = s
                return s

            res = run_load_experiment(
                num_users=users,
                mode=mode,
                suite_label=suite_label,
                workers=workers,
                handshake_timeout=handshake_timeout,
                on_processes_ready=_start,
                on_processes_done=lambda sampler: sampler.stop(),
            )
            sampler = holder["sampler"]
            samples = sampler.samples
            if not samples:
                raise RuntimeError(f"No psutil samples collected for users={users} mode={mode}.")

            srv_cpu_vals = [s["server_cpu_pct"] for s in samples[1:]] if len(samples) > 1 else [samples[0]["server_cpu_pct"]]
            srv_ram_vals = [s["server_ram_mb"] for s in samples]
            cli_cpu_vals = [s["client_cpu_pct_total"] for s in samples[1:]] if len(samples) > 1 else [samples[0]["client_cpu_pct_total"]]
            cli_ram_vals = [s["client_ram_mb_total"] for s in samples]

            srv_cpu_stats = compute_stats(srv_cpu_vals)
            srv_ram_stats = compute_stats(srv_ram_vals)
            cli_cpu_stats = compute_stats(cli_cpu_vals)
            cli_ram_stats = compute_stats(cli_ram_vals)

            summary_rows.append(
                {
                    "suite": res.suite,
                    "mode": res.mode,
                    "simulated_users": res.total_users,
                    "worker_processes": res.worker_processes,
                    "sample_count": len(samples),
                    "sample_interval_ms": sample_interval_ms,
                    "success_count": res.success_count,
                    "failure_count": res.failure_count,
                    "failure_rate": res.failure_rate,
                    "handshakes_per_sec": res.handshakes_per_sec,
                    "latency_mean_ms": res.latency_mean_ms,
                    "latency_p95_ms": res.latency_p95_ms,
                    "server_cpu_pct_mean": round(srv_cpu_stats.mean, 2),
                    "server_cpu_pct_peak": round(srv_cpu_stats.max, 2),
                    "server_ram_mb_mean": round(srv_ram_stats.mean, 2),
                    "server_ram_mb_peak": round(srv_ram_stats.max, 2),
                    "client_cpu_pct_total_mean": round(cli_cpu_stats.mean, 2),
                    "client_cpu_pct_total_peak": round(cli_cpu_stats.max, 2),
                    "client_ram_mb_total_mean": round(cli_ram_stats.mean, 2),
                    "client_ram_mb_total_peak": round(cli_ram_stats.max, 2),
                }
            )
            for idx, s in enumerate(samples):
                raw_rows.append(
                    {
                        "suite": res.suite,
                        "mode": res.mode,
                        "simulated_users": res.total_users,
                        "sample_index": idx,
                        "elapsed_s": round(s["elapsed_s"], 4),
                        "server_cpu_pct": round(s["server_cpu_pct"], 2),
                        "server_ram_mb": round(s["server_ram_mb"], 2),
                        "client_cpu_pct_total": round(s["client_cpu_pct_total"], 2),
                        "client_ram_mb_total": round(s["client_ram_mb_total"], 2),
                    }
                )

    return summary_rows, raw_rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Experiment F: CPU & RAM Usage")
    parser.add_argument(
        "--users",
        type=int,
        nargs="+",
        default=list(DEFAULT_USER_LEVELS),
        help="User counts to sample (default: 10 100 500 1000)",
    )
    parser.add_argument(
        "--modes",
        nargs="+",
        default=["concurrent"],
        choices=("sequential", "concurrent"),
        help="Modes to sample (default: concurrent)",
    )
    parser.add_argument("--suite", default="ML-KEM-768+ML-DSA-65", help="Crypto suite label")
    parser.add_argument("--workers", type=int, default=4, help="Load-generator worker processes")
    parser.add_argument("--sample-interval-ms", type=int, default=50, help="psutil sampling interval (ms)")
    parser.add_argument("--timeout", type=float, default=60.0, help="Per-handshake timeout (s)")
    parser.add_argument("--output", type=Path, default=Path("results/exp_f.csv"), help="Output CSV path")
    parser.add_argument("--raw-output", type=Path, default=None, help="Optional time-series raw CSV path")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    metadata = collect_environment_metadata()
    summary_rows, raw_rows = run_experiment_f(
        user_levels=tuple(args.users),
        modes=tuple(args.modes),
        suite_label=args.suite,
        workers=args.workers,
        sample_interval_ms=args.sample_interval_ms,
        handshake_timeout=args.timeout,
    )

    out_path = write_benchmark_csv(
        args.output,
        EXP_F_FIELDNAMES,
        summary_rows,
        metadata=metadata,
        overwrite=args.overwrite,
    )
    print(f"Saved Experiment F CSV -> {out_path}")

    if args.raw_output is not None:
        raw_path = write_benchmark_csv(
            args.raw_output,
            RAW_F_FIELDNAMES,
            raw_rows,
            metadata=metadata,
            overwrite=args.overwrite,
            write_metadata_json=False,
        )
        print(f"Saved Experiment F Raw CSV -> {raw_path}")

    print()
    print(
        f"{'Users':>6} {'Mode':<11} {'SrvCPU%':>8} {'SrvRAM(MB)':>11} "
        f"{'CliCPU%':>8} {'CliRAM(MB)':>11} {'HS/s':>8}"
    )
    for r in summary_rows:
        print(
            f"{int(r['simulated_users']):>6} {r['mode']:<11} "
            f"{float(r['server_cpu_pct_peak']):>8.1f} {float(r['server_ram_mb_peak']):>11.1f} "
            f"{float(r['client_cpu_pct_total_peak']):>8.1f} {float(r['client_ram_mb_total_peak']):>11.1f} "
            f"{float(r['handshakes_per_sec']):>8.2f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
