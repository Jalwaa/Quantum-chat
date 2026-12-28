"""Optional Network Emulation Benchmark using Linux ``tc netem`` (Day 29).

Simulates mobile/WAN delay, jitter, and packet loss via ``tc qdisc`` on Linux
(e.g. inside Docker/WSL2 Ubuntu) and repeats key handshake latency runs across
post-quantum and classical suites. Always guarantees cleanup of ``tc`` rules in
a ``finally`` block even if the benchmark fails.

Outputs:
    results/exp_f_netem.csv (when executed on Linux with netem support)
"""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.common import collect_environment_metadata, write_benchmark_csv  # noqa: E402
from bench.handshake_latency import run_experiment_c  # noqa: E402
from bench.providers import get_suite  # noqa: E402


@dataclass(frozen=True, slots=True)
class NetemProfile:
    """Network impairment profile for Linux ``tc netem``."""

    name: str
    delay_ms: int
    jitter_ms: int
    loss_pct: float
    description: str


DEFAULT_NETEM_PROFILES: tuple[NetemProfile, ...] = (
    NetemProfile("baseline_0ms", 0, 0, 0.0, "No artificial delay or loss (loopback baseline)"),
    NetemProfile("wifi_good", 10, 2, 0.0, "Fast broadband / Wi-Fi (10 ms +-2 ms, 0% loss)"),
    NetemProfile("mobile_4g", 50, 10, 0.5, "Typical 4G mobile link (50 ms +-10 ms, 0.5% loss)"),
    NetemProfile("mobile_3g_poor", 150, 30, 2.0, "Congested 3G / poor mobile (150 ms +-30 ms, 2% loss)"),
)

EXP_F_NETEM_FIELDNAMES: tuple[str, ...] = (
    "profile",
    "delay_ms",
    "jitter_ms",
    "loss_pct",
    "interface",
    "suite",
    "runs",
    "handshake_to_decrypt_ms_mean",
    "handshake_to_decrypt_ms_p50",
    "handshake_to_decrypt_ms_p95",
    "handshake_to_decrypt_ms_p99",
    "handshake_wire_bytes",
)


def check_netem_support() -> dict[str, Any]:
    """Check whether the host OS supports Linux ``tc netem``."""
    system = platform.system()
    tc_path = shutil.which("tc")
    if system != "Linux":
        return {
            "supported": False,
            "os": system,
            "tc_path": tc_path,
            "reason": (
                f"Linux tc netem is not available natively on {system}. "
                "Run inside the Docker Compose Linux container or WSL2 Ubuntu with iproute2."
            ),
        }
    if tc_path is None:
        return {
            "supported": False,
            "os": system,
            "tc_path": None,
            "reason": "'tc' command not found. Install iproute2 (sudo apt install iproute2).",
        }
    return {"supported": True, "os": system, "tc_path": tc_path, "reason": "ok"}


def build_tc_apply_command(interface: str, profile: NetemProfile, *, use_sudo: bool = True) -> list[str]:
    """Build the ``tc qdisc replace ... netem`` command for ``profile``."""
    prefix = ["sudo"] if use_sudo else []
    cmd = [
        *prefix,
        "tc",
        "qdisc",
        "replace",
        "dev",
        interface,
        "root",
        "netem",
        "delay",
        f"{profile.delay_ms}ms",
    ]
    if profile.jitter_ms > 0:
        cmd.append(f"{profile.jitter_ms}ms")
    if profile.loss_pct > 0.0:
        cmd.extend(["loss", f"{profile.loss_pct}%"])
    return cmd


def build_tc_cleanup_command(interface: str, *, use_sudo: bool = True) -> list[str]:
    """Build the ``tc qdisc del`` cleanup command that removes all netem rules."""
    prefix = ["sudo"] if use_sudo else []
    return [*prefix, "tc", "qdisc", "del", "dev", interface, "root"]


def run_netem_benchmark(
    *,
    interface: str = "lo",
    profiles: tuple[NetemProfile, ...] = DEFAULT_NETEM_PROFILES,
    suite_labels: tuple[str, ...] = ("ML-KEM-768+ML-DSA-65", "ML-KEM-768+Ed25519", "X25519+Ed25519"),
    runs: int = 30,
    warmup: int = 3,
    use_sudo: bool = True,
) -> list[dict[str, Any]]:
    """Apply each ``tc netem`` profile safely (with ``finally`` cleanup) and measure Experiment C."""
    support = check_netem_support()
    if not support["supported"]:
        raise RuntimeError(str(support["reason"]))

    suites = tuple(get_suite(label) for label in suite_labels)
    rows: list[dict[str, Any]] = []

    for prof in profiles:
        apply_cmd = build_tc_apply_command(interface, prof, use_sudo=use_sudo)
        cleanup_cmd = build_tc_cleanup_command(interface, use_sudo=use_sudo)

        try:
            if prof.delay_ms > 0 or prof.loss_pct > 0.0:
                subprocess.run(apply_cmd, check=True)
            else:
                subprocess.run(cleanup_cmd, check=False, stderr=subprocess.DEVNULL)

            summary_rows, _ = run_experiment_c(runs=runs, warmup=warmup, suites=suites)
            for r in summary_rows:
                rows.append(
                    {
                        "profile": prof.name,
                        "delay_ms": prof.delay_ms,
                        "jitter_ms": prof.jitter_ms,
                        "loss_pct": prof.loss_pct,
                        "interface": interface,
                        "suite": r["suite"],
                        "runs": runs,
                        "handshake_to_decrypt_ms_mean": r["handshake_to_decrypt_ms_mean"],
                        "handshake_to_decrypt_ms_p50": r["handshake_to_decrypt_ms_p50"],
                        "handshake_to_decrypt_ms_p95": r["handshake_to_decrypt_ms_p95"],
                        "handshake_to_decrypt_ms_p99": r["handshake_to_decrypt_ms_p99"],
                        "handshake_wire_bytes": r["handshake_wire_bytes"],
                    }
                )
        finally:
            # Always clean up tc rules even if the benchmark run fails.
            subprocess.run(cleanup_cmd, check=False, stderr=subprocess.DEVNULL)

    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Optional Network Emulation (tc netem)")
    parser.add_argument("--check", action="store_true", help="Check OS/tc support and print planned commands")
    parser.add_argument("--apply", action="store_true", help="Execute tc netem runs (Linux only)")
    parser.add_argument("--interface", default="lo", help="Network interface (default: lo)")
    parser.add_argument("--no-sudo", action="store_true", help="Run tc directly without sudo (e.g. root container)")
    parser.add_argument("--runs", type=int, default=30, help="Handshakes per suite per profile (default: 30)")
    parser.add_argument("--output", type=Path, default=Path("results/exp_f_netem.csv"), help="Output CSV path")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    support = check_netem_support()
    use_sudo = not args.no_sudo

    if args.check or not args.apply:
        print(f"tc netem support check: {support}")
        print("\nPlanned tc netem commands:")
        for prof in DEFAULT_NETEM_PROFILES:
            if prof.delay_ms > 0 or prof.loss_pct > 0.0:
                print(f"  [{prof.name}] {' '.join(build_tc_apply_command(args.interface, prof, use_sudo=use_sudo))}")
        print(f"  [cleanup] {' '.join(build_tc_cleanup_command(args.interface, use_sudo=use_sudo))}")
        if not support["supported"]:
            return 1 if args.apply else 0
        return 0

    rows = run_netem_benchmark(
        interface=args.interface,
        runs=args.runs,
        use_sudo=use_sudo,
    )
    out_path = write_benchmark_csv(
        args.output,
        EXP_F_NETEM_FIELDNAMES,
        rows,
        metadata=collect_environment_metadata(),
        overwrite=args.overwrite,
    )
    print(f"Saved Experiment F netem CSV -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
