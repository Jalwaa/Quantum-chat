"""Experiment C: End-to-End Handshake Latency & Wire-Byte Benchmark (Day 26).

Measures the real elapsed time from "start chat" (initiating a handshake) to
"first message decrypted" by the recipient through a live FastAPI WebSocket relay
across all 8 pluggable KEM + Signature suites, alongside key-generation time and
actual CBOR wire bytes captured by transport and Day 17 client counters.

Outputs:
    results/exp_c.csv (and results/exp_c_metadata.json)
"""

from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import uvicorn

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.common import collect_environment_metadata, compute_stats, write_benchmark_csv  # noqa: E402
from bench.providers import BENCHMARK_SUITES, CryptoSuiteConfig, build_providers  # noqa: E402
from client import ClientConfig, QuantumChatClient  # noqa: E402
from protocol.keystore import ClientKeyStore  # noqa: E402
from server.config import ServerConfig  # noqa: E402
from server.main import create_app  # noqa: E402

EXP_C_FIELDNAMES: tuple[str, ...] = (
    "suite",
    "kem_name",
    "sig_name",
    "is_post_quantum_kem",
    "is_post_quantum_sig",
    "runs",
    "warmup_runs",
    "id_keygen_ms_mean",
    "prekey_keygen_runs",
    "prekey_keygen_ms_mean",
    "prekey_keygen_ms_p50",
    "prekey_keygen_ms_p95",
    "prekey_keygen_ms_p99",
    "handshake_to_decrypt_ms_min",
    "handshake_to_decrypt_ms_mean",
    "handshake_to_decrypt_ms_stddev",
    "handshake_to_decrypt_ms_p50",
    "handshake_to_decrypt_ms_p95",
    "handshake_to_decrypt_ms_p99",
    "handshake_to_decrypt_ms_max",
    "handshake_wire_bytes",
    "first_data_wire_bytes",
    "alice_total_wire_bytes",
    "bob_total_wire_bytes",
    "payload_bytes",
)

RAW_C_FIELDNAMES: tuple[str, ...] = (
    "suite",
    "run_index",
    "handshake_to_decrypt_ms",
    "handshake_wire_bytes",
    "first_data_wire_bytes",
    "alice_total_wire_bytes",
    "bob_total_wire_bytes",
)

# Prekeys are generated synchronously on the event loop that also serves both clients'
# WebSockets. RSA-3072 keygen is ~120-200 ms per key, so generating ~200 keys without
# yielding blocks the loop for 25-40 s, past the relay's 20 s keepalive, and the relay drops
# the idle client. Small batches with a yield after each keep every pause to a few seconds.
# Uploads finish before timing starts, so measurements are unaffected.
PREKEY_UPLOAD_BATCH = 20

HANDSHAKE_FRAME_TYPES: tuple[str, ...] = (
    "FETCH_BUNDLE",
    "BUNDLE",
    "FETCH_IDENTITY",
    "IDENTITY",
    "HANDSHAKE_INIT",
    "HANDSHAKE_ACK",
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_until(predicate, timeout: float = 10.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Relay server did not start within {timeout}s.")
        time.sleep(interval)


@contextmanager
def _running_benchmark_relay(db_path: Path) -> Iterator[str]:
    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{db_path}",
        fetch_rate_limit_max=1_000_000,
        fetch_rate_limit_window_seconds=60.0,
        low_key_threshold=1,
        allow_benchmark_algorithms=True,
    )
    app = create_app(cfg)
    uvi_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(uvi_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        _wait_until(lambda: server.started, timeout=10.0)
        yield f"ws://127.0.0.1:{port}/ws"
    finally:
        server.should_exit = True
        thread.join(timeout=10.0)
        app.state.engine.dispose()


def _measure_keygen(
    suite: CryptoSuiteConfig,
    runs: int,
    warmup: int,
) -> tuple[float, int, list[float]]:
    """Measure identity keygen and one-time prekey bundle generation separately."""
    kem = suite.make_kem()
    sig = suite.make_sig()

    # Identity keygen (amortized once per client setup)
    id_iters = min(max(runs, 5), 25)
    for _ in range(min(warmup, 3)):
        sig.keygen()
    id_samples_ms: list[float] = []
    for _ in range(id_iters):
        t0 = time.perf_counter_ns()
        sig.keygen()
        t1 = time.perf_counter_ns()
        id_samples_ms.append((t1 - t0) / 1_000_000.0)

    _, sk = sig.keygen()

    # One-time prekey generation + signature (RSA keygen is slow, so cap samples for RSA)
    prekey_iters = min(runs, 20) if suite.kem_name.startswith("RSA-") else min(runs, 100)
    prekey_warmup = min(warmup, 5)
    for _ in range(prekey_warmup):
        pk, _ = kem.keygen()
        sig.sign(sk, pk)

    prekey_samples_ms: list[float] = []
    for _ in range(prekey_iters):
        t0 = time.perf_counter_ns()
        pk, _ = kem.keygen()
        sig.sign(sk, pk)
        t1 = time.perf_counter_ns()
        prekey_samples_ms.append((t1 - t0) / 1_000_000.0)

    return compute_stats(id_samples_ms).mean, prekey_iters, prekey_samples_ms


def _extract_handshake_wire_bytes(
    alice_snap: dict[str, Any],
    bob_snap: dict[str, Any],
) -> int:
    """Compute unique handshake CBOR wire bytes transferred for one handshake."""
    a_sent = alice_snap["bytes_sent_by_type"]
    a_recv = alice_snap["bytes_received_by_type"]
    b_sent = bob_snap["bytes_sent_by_type"]
    b_recv = bob_snap["bytes_received_by_type"]

    return (
        int(a_sent.get("FETCH_BUNDLE", 0))
        + int(a_recv.get("BUNDLE", 0))
        + int(b_sent.get("FETCH_IDENTITY", 0))
        + int(b_recv.get("IDENTITY", 0))
        + int(a_sent.get("HANDSHAKE_INIT", 0))
        + int(b_sent.get("HANDSHAKE_ACK", 0))
    )


async def _benchmark_suite(
    ws_url: str,
    work_dir: Path,
    suite: CryptoSuiteConfig,
    runs: int,
    warmup: int,
    payload: bytes,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    id_keygen_ms_mean, prekey_runs, prekey_samples_ms = _measure_keygen(suite, runs, warmup)
    prekey_stats = compute_stats(prekey_samples_ms)

    kem, sig = build_providers(suite.label)
    tag = suite.label.replace("+", "_")

    # Pre-generate identity keystores and one-time keys BEFORE starting handshake timing.
    alice_store = ClientKeyStore.create(
        work_dir / f"alice_{tag}.qcks",
        "bench-pass-a",
        user_id=f"alice_{tag}",
        display_name="Alice",
        sig=sig,
        scrypt_n=2**10,
    )
    bob_store = ClientKeyStore.create(
        work_dir / f"bob_{tag}.qcks",
        "bench-pass-b",
        user_id=f"bob_{tag}",
        display_name="Bob",
        sig=sig,
        scrypt_n=2**10,
    )

    total_prekeys = warmup + runs + 5
    cfg = ClientConfig(url=ws_url, connect_timeout=15.0, auth_timeout=15.0, io_timeout=15.0)
    latencies_ms: list[float] = []
    handshake_bytes_list: list[int] = []
    first_data_bytes_list: list[int] = []
    alice_total_bytes_list: list[int] = []
    bob_total_bytes_list: list[int] = []
    raw_rows: list[dict[str, Any]] = []

    try:
        async with (
            QuantumChatClient(
                cfg,
                alice_store,
                kem=kem,
                sig=sig,
                initial_prekeys=total_prekeys,
                replenish_threshold=0,
                rekey_message_threshold=10_000_000,
                old_session_grace_seconds=0.0,
            ) as alice,
            QuantumChatClient(
                cfg,
                bob_store,
                kem=kem,
                sig=sig,
                initial_prekeys=total_prekeys,
                replenish_threshold=0,
                rekey_message_threshold=10_000_000,
                old_session_grace_seconds=0.0,
            ) as bob,
        ):
            initial_alice = 1
            initial_bob = min(total_prekeys, PREKEY_UPLOAD_BATCH)
            await alice.connect(register=True, prekey_count=initial_alice)
            await bob.connect(register=True, prekey_count=initial_bob)

            # Upload any remaining prekeys in small batches before timing starts
            # (respecting MAX_PREKEYS_PER_REGISTER = 200 and 1 MiB frame cap).
            remaining_bob = total_prekeys - initial_bob
            while remaining_bob > 0:
                chunk = min(remaining_bob, PREKEY_UPLOAD_BATCH)
                await bob.replenish_prekeys(chunk)
                remaining_bob -= chunk
                # Yield so both clients answer keepalive pings and the upload flushes;
                # without this the batches run back to back and the loop never yields.
                await asyncio.sleep(0.2)

            total_iters = warmup + runs
            for idx in range(total_iters):
                # Reset per-handshake session state so each run performs a full handshake.
                old_a = alice.sessions.pop(bob.user_id, None)
                if old_a is not None:
                    old_a.close()
                old_b = bob.sessions.pop(alice.user_id, None)
                if old_b is not None:
                    old_b.close()
                alice._old_sessions.clear()
                bob._old_sessions.clear()
                while not bob.incoming_messages.empty():
                    bob.incoming_messages.get_nowait()

                alice.transport.reset_wire_counters()
                bob.transport.reset_wire_counters()
                metrics_before = len(alice.message_metrics)

                t0 = time.perf_counter_ns()
                await alice.initiate_handshake(bob.user_id)
                await alice.send_message(bob.user_id, payload)
                sender, plaintext, _ = await bob.receive_message(timeout=15.0)
                t1 = time.perf_counter_ns()

                if sender != alice.user_id or plaintext != payload:
                    raise RuntimeError(f"Unexpected decrypted message during {suite.label} run {idx}.")

                if idx >= warmup:
                    elapsed_ms = (t1 - t0) / 1_000_000.0
                    a_snap = alice.transport.wire_snapshot()
                    b_snap = bob.transport.wire_snapshot()
                    hs_bytes = _extract_handshake_wire_bytes(a_snap, b_snap)
                    data_bytes = alice.message_metrics[metrics_before].wire_bytes
                    a_total = int(a_snap["bytes_sent"]) + int(a_snap["bytes_received"])
                    b_total = int(b_snap["bytes_sent"]) + int(b_snap["bytes_received"])

                    latencies_ms.append(elapsed_ms)
                    handshake_bytes_list.append(hs_bytes)
                    first_data_bytes_list.append(data_bytes)
                    alice_total_bytes_list.append(a_total)
                    bob_total_bytes_list.append(b_total)

                    raw_rows.append(
                        {
                            "suite": suite.label,
                            "run_index": idx - warmup,
                            "handshake_to_decrypt_ms": round(elapsed_ms, 4),
                            "handshake_wire_bytes": hs_bytes,
                            "first_data_wire_bytes": data_bytes,
                            "alice_total_wire_bytes": a_total,
                            "bob_total_wire_bytes": b_total,
                        }
                    )
    finally:
        alice_store.close()
        bob_store.close()

    hs_stats = compute_stats(latencies_ms)
    summary_row = {
        "suite": suite.label,
        "kem_name": suite.kem_name,
        "sig_name": suite.sig_name,
        "is_post_quantum_kem": suite.is_post_quantum_kem,
        "is_post_quantum_sig": suite.is_post_quantum_sig,
        "runs": runs,
        "warmup_runs": warmup,
        "id_keygen_ms_mean": round(id_keygen_ms_mean, 4),
        "prekey_keygen_runs": prekey_runs,
        "prekey_keygen_ms_mean": round(prekey_stats.mean, 4),
        "prekey_keygen_ms_p50": round(prekey_stats.p50, 4),
        "prekey_keygen_ms_p95": round(prekey_stats.p95, 4),
        "prekey_keygen_ms_p99": round(prekey_stats.p99, 4),
        "handshake_to_decrypt_ms_min": round(hs_stats.min, 4),
        "handshake_to_decrypt_ms_mean": round(hs_stats.mean, 4),
        "handshake_to_decrypt_ms_stddev": round(hs_stats.stddev, 4),
        "handshake_to_decrypt_ms_p50": round(hs_stats.p50, 4),
        "handshake_to_decrypt_ms_p95": round(hs_stats.p95, 4),
        "handshake_to_decrypt_ms_p99": round(hs_stats.p99, 4),
        "handshake_to_decrypt_ms_max": round(hs_stats.max, 4),
        "handshake_wire_bytes": round(compute_stats(handshake_bytes_list).mean, 1),
        "first_data_wire_bytes": round(compute_stats(first_data_bytes_list).mean, 1),
        "alice_total_wire_bytes": round(compute_stats(alice_total_bytes_list).mean, 1),
        "bob_total_wire_bytes": round(compute_stats(bob_total_bytes_list).mean, 1),
        "payload_bytes": len(payload),
    }
    return summary_row, raw_rows


def run_experiment_c(
    *,
    runs: int = 200,
    warmup: int = 5,
    payload_bytes: int = 64,
    suites: tuple[CryptoSuiteConfig, ...] = BENCHMARK_SUITES,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run Experiment C across ``suites`` and return ``(summary_rows, raw_rows)``."""
    if runs < 1:
        raise ValueError("runs must be >= 1.")
    if warmup < 0:
        raise ValueError("warmup must be >= 0.")

    payload = os.urandom(payload_bytes)
    summary_rows: list[dict[str, Any]] = []
    raw_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="qc_exp_c_") as tmp_str:
        work_dir = Path(tmp_str)
        with _running_benchmark_relay(work_dir / "exp_c_relay.db") as ws_url:
            for suite in suites:
                row, suite_raw = asyncio.run(
                    _benchmark_suite(ws_url, work_dir, suite, runs, warmup, payload)
                )
                summary_rows.append(row)
                raw_rows.extend(suite_raw)

    return summary_rows, raw_rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Experiment C: Handshake Latency")
    parser.add_argument("--runs", type=int, default=200, help="Measured handshakes per suite (default: 200)")
    parser.add_argument("--warmup", type=int, default=5, help="Warm-up handshakes per suite (default: 5)")
    parser.add_argument("--payload-bytes", type=int, default=64, help="First message plaintext size in bytes (default: 64)")
    parser.add_argument("--output", type=Path, default=Path("results/exp_c.csv"), help="Output CSV path")
    parser.add_argument("--raw-output", type=Path, default=None, help="Optional per-run raw CSV path")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    metadata = collect_environment_metadata()
    summary_rows, raw_rows = run_experiment_c(
        runs=args.runs,
        warmup=args.warmup,
        payload_bytes=args.payload_bytes,
    )

    out_path = write_benchmark_csv(
        args.output,
        EXP_C_FIELDNAMES,
        summary_rows,
        metadata=metadata,
        overwrite=args.overwrite,
    )
    print(f"Saved Experiment C CSV -> {out_path}")

    if args.raw_output is not None:
        raw_path = write_benchmark_csv(
            args.raw_output,
            RAW_C_FIELDNAMES,
            raw_rows,
            metadata=metadata,
            overwrite=args.overwrite,
            write_metadata_json=False,
        )
        print(f"Saved Experiment C Raw CSV -> {raw_path}")

    print()
    print(
        f"{'Suite':<24} {'Mean(ms)':>9} {'p50(ms)':>9} {'p95(ms)':>9} "
        f"{'p99(ms)':>9} {'HS Bytes':>9} {'Data(B)':>8}"
    )
    for r in summary_rows:
        print(
            f"{r['suite']:<24} "
            f"{r['handshake_to_decrypt_ms_mean']:>9.3f} "
            f"{r['handshake_to_decrypt_ms_p50']:>9.3f} "
            f"{r['handshake_to_decrypt_ms_p95']:>9.3f} "
            f"{r['handshake_to_decrypt_ms_p99']:>9.3f} "
            f"{int(r['handshake_wire_bytes']):>9d} "
            f"{int(r['first_data_wire_bytes']):>8d}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
