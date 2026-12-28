"""Experiment E (Group Fan-Out): Pairwise Group Chat Bytes & Latency (Day 28).

Measures pairwise fan-out (N-1 encrypted DATA frames per message, group_id bound
in AAD) for group sizes of 3, 5, and 10 members over a live relay subprocess.
(Day 23 sender-key mode was not implemented in Phase 5, so pairwise fan-out is
measured as the required baseline.)

Outputs:
    results/exp_e_group.csv (and results/exp_e_group_metadata.json)
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.common import collect_environment_metadata, compute_stats, write_benchmark_csv  # noqa: E402
from bench.load_generator import ManagedRelayProcess  # noqa: E402
from bench.providers import build_providers  # noqa: E402
from client import ClientConfig, QuantumChatClient  # noqa: E402
from protocol.keystore import ClientKeyStore  # noqa: E402

DEFAULT_GROUP_SIZES: tuple[int, ...] = (3, 5, 10)

EXP_E_GROUP_FIELDNAMES: tuple[str, ...] = (
    "suite",
    "group_mode",
    "group_size",
    "fanout_recipients",
    "runs",
    "warmup_runs",
    "payload_bytes",
    "wire_bytes_per_message",
    "wire_bytes_per_recipient",
    "send_fanout_ms_mean",
    "send_fanout_ms_p50",
    "send_fanout_ms_p95",
    "send_fanout_ms_p99",
    "e2e_all_decrypted_ms_mean",
    "e2e_all_decrypted_ms_p50",
    "e2e_all_decrypted_ms_p95",
    "e2e_all_decrypted_ms_p99",
)


async def _benchmark_group_size(
    ws_url: str,
    suite_label: str,
    group_size: int,
    runs: int,
    warmup: int,
    payload: bytes,
) -> dict[str, Any]:
    if group_size < 3:
        raise ValueError("group_size must be >= 3.")

    kem, sig = build_providers(suite_label)
    cfg = ClientConfig(url=ws_url, connect_timeout=15.0, auth_timeout=15.0, io_timeout=15.0)

    clients: list[QuantumChatClient] = []
    for idx in range(group_size):
        uid = f"g{group_size}_u{idx}"
        dsa_pk, dsa_sk = sig.keygen()
        store = ClientKeyStore(
            user_id=uid,
            display_name=uid,
            sig_name=sig.name,
            dsa_pk=dsa_pk,
            dsa_sk=dsa_sk,
            path=None,
        )
        c = QuantumChatClient(
            cfg,
            store,
            kem=kem,
            sig=sig,
            initial_prekeys=6,
            replenish_threshold=0,
            rekey_message_threshold=10_000_000,
        )
        clients.append(c)

    try:
        await asyncio.gather(*(c.connect(register=True, prekey_count=6) for c in clients))
        admin = clients[0]
        peers = clients[1:]

        # Pre-establish pairwise sessions and create the group BEFORE timing starts.
        for peer in peers:
            await admin.initiate_handshake(peer.user_id)

        group_id = f"bench_grp_{group_size}"
        await admin.create_group(group_id, [p.user_id for p in peers])
        # Ensure all peers have processed GROUP_CREATE before sending group DATA.
        for peer in peers:
            deadline = time.monotonic() + 10.0
            while group_id not in peer.groups:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Peer {peer.user_id} did not receive GROUP_CREATE.")
                await asyncio.sleep(0.01)

        send_latencies_ms: list[float] = []
        e2e_latencies_ms: list[float] = []
        wire_bytes_samples: list[int] = []

        for idx in range(warmup + runs):
            t0 = time.perf_counter_ns()
            report = await admin.send_group_message(group_id, payload)
            t_send_done = time.perf_counter_ns()

            # Wait until every recipient has decrypted its pairwise copy.
            received = await asyncio.gather(*(peer.receive_message(timeout=15.0) for peer in peers))
            t_all_decrypted = time.perf_counter_ns()

            if len(report.sent_now) != len(peers) or report.failed:
                raise RuntimeError(
                    f"Group fan-out incomplete for size={group_size}: "
                    f"sent_now={len(report.sent_now)}, queued={len(report.queued)}, failed={report.failed}"
                )
            for sender, pt, gid in received:
                if sender != admin.user_id or pt != payload or gid != group_id:
                    raise RuntimeError("Group message verification mismatch.")

            if idx >= warmup:
                send_latencies_ms.append((t_send_done - t0) / 1_000_000.0)
                e2e_latencies_ms.append((t_all_decrypted - t0) / 1_000_000.0)
                wire_bytes_samples.append(report.wire_bytes)

        send_stats = compute_stats(send_latencies_ms)
        e2e_stats = compute_stats(e2e_latencies_ms)
        mean_wire_bytes = compute_stats(wire_bytes_samples).mean
        recipients_count = group_size - 1

        return {
            "suite": suite_label,
            "group_mode": "pairwise_fanout",
            "group_size": group_size,
            "fanout_recipients": recipients_count,
            "runs": runs,
            "warmup_runs": warmup,
            "payload_bytes": len(payload),
            "wire_bytes_per_message": round(mean_wire_bytes, 1),
            "wire_bytes_per_recipient": round(mean_wire_bytes / recipients_count, 2),
            "send_fanout_ms_mean": round(send_stats.mean, 4),
            "send_fanout_ms_p50": round(send_stats.p50, 4),
            "send_fanout_ms_p95": round(send_stats.p95, 4),
            "send_fanout_ms_p99": round(send_stats.p99, 4),
            "e2e_all_decrypted_ms_mean": round(e2e_stats.mean, 4),
            "e2e_all_decrypted_ms_p50": round(e2e_stats.p50, 4),
            "e2e_all_decrypted_ms_p95": round(e2e_stats.p95, 4),
            "e2e_all_decrypted_ms_p99": round(e2e_stats.p99, 4),
        }
    finally:
        for c in clients:
            await c.close()
            c.keystore.close()


def run_group_benchmark(
    *,
    group_sizes: tuple[int, ...] = DEFAULT_GROUP_SIZES,
    runs: int = 50,
    warmup: int = 5,
    payload_bytes: int = 64,
    suite_label: str = "ML-KEM-768+ML-DSA-65",
) -> list[dict[str, Any]]:
    """Run pairwise fan-out benchmarks across ``group_sizes`` and return summary rows."""
    payload = os.urandom(payload_bytes)
    rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="qc_exp_e_group_") as tmp_str:
        db_path = Path(tmp_str) / "group_relay.db"
        with ManagedRelayProcess(
            db_path,
            allow_benchmark_algorithms=(suite_label != "ML-KEM-768+ML-DSA-65"),
            disable_rate_limit=True,
        ) as relay:
            for n in group_sizes:
                row = asyncio.run(
                    _benchmark_group_size(
                        relay.ws_url,
                        suite_label,
                        n,
                        runs,
                        warmup,
                        payload,
                    )
                )
                rows.append(row)

    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Experiment E: Group Fan-Out")
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="+",
        default=list(DEFAULT_GROUP_SIZES),
        help="Group member counts (default: 3 5 10)",
    )
    parser.add_argument("--runs", type=int, default=50, help="Measured messages per group size (default: 50)")
    parser.add_argument("--warmup", type=int, default=5, help="Warm-up messages per group size (default: 5)")
    parser.add_argument("--payload-bytes", type=int, default=64, help="Plaintext payload bytes (default: 64)")
    parser.add_argument("--suite", default="ML-KEM-768+ML-DSA-65", help="Crypto suite label")
    parser.add_argument("--output", type=Path, default=Path("results/exp_e_group.csv"), help="Output CSV path")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    metadata = collect_environment_metadata()
    rows = run_group_benchmark(
        group_sizes=tuple(args.sizes),
        runs=args.runs,
        warmup=args.warmup,
        payload_bytes=args.payload_bytes,
        suite_label=args.suite,
    )

    out_path = write_benchmark_csv(
        args.output,
        EXP_E_GROUP_FIELDNAMES,
        rows,
        metadata=metadata,
        overwrite=args.overwrite,
    )
    print(f"Saved Experiment E Group CSV -> {out_path}")
    print()
    print(
        f"{'Members':>7} {'Copies':>7} {'Bytes/Msg':>10} {'SendMean(ms)':>13} "
        f"{'E2EMean(ms)':>12} {'E2Ep95(ms)':>11}"
    )
    for r in rows:
        print(
            f"{int(r['group_size']):>7} {int(r['fanout_recipients']):>7} "
            f"{float(r['wire_bytes_per_message']):>10.1f} "
            f"{float(r['send_fanout_ms_mean']):>13.3f} "
            f"{float(r['e2e_all_decrypted_ms_mean']):>12.3f} "
            f"{float(r['e2e_all_decrypted_ms_p95']):>11.3f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
