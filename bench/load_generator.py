"""Multi-process asyncio + websockets load generator for QuantumChat (Day 27).

Starts the relay server in its own isolated OS process (eliminating GIL sharing
with clients and enabling separate server/client psutil sampling in Experiment F),
pre-generates all simulated users' identity and one-time keys before timing starts,
connects all users over real WebSockets, and measures sequential or concurrent
handshakes across multiple worker processes.
"""

from __future__ import annotations

import asyncio
import multiprocessing as mp
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import psutil

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.common import compute_stats  # noqa: E402
from bench.providers import build_providers  # noqa: E402
from client import ClientConfig, QuantumChatClient  # noqa: E402
from protocol.keystore import ClientKeyStore  # noqa: E402
from protocol.messages import build_register  # noqa: E402


def find_free_port() -> int:
    """Bind an ephemeral localhost TCP port and return its port number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ManagedRelayProcess:
    """Runs ``uvicorn server.main:app`` in a separate OS subprocess for load testing."""

    def __init__(
        self,
        db_path: Path,
        *,
        host: str = "127.0.0.1",
        port: int | None = None,
        allow_benchmark_algorithms: bool = True,
        disable_rate_limit: bool = True,
    ) -> None:
        self.db_path = db_path
        self.host = host
        self.port = port or find_free_port()
        self.allow_benchmark_algorithms = allow_benchmark_algorithms
        self.disable_rate_limit = disable_rate_limit
        self._proc: subprocess.Popen[bytes] | None = None

    @property
    def ws_url(self) -> str:
        return f"ws://{self.host}:{self.port}/ws"

    @property
    def health_url(self) -> str:
        return f"http://{self.host}:{self.port}/health"

    @property
    def pid(self) -> int | None:
        """Return the active relay server process PID (resolving Windows venv shim child if any)."""
        if self._proc is None:
            return None
        try:
            proc = psutil.Process(self._proc.pid)
            children = proc.children(recursive=True)
            if children:
                return children[-1].pid
        except psutil.Error:
            pass
        return self._proc.pid

    def __enter__(self) -> ManagedRelayProcess:
        env = os.environ.copy()
        env["QUANTUMCHAT_DB_URL"] = f"sqlite:///{self.db_path.as_posix()}"
        env["QUANTUMCHAT_BENCH_ALGORITHMS"] = "1" if self.allow_benchmark_algorithms else "0"
        env["QUANTUMCHAT_BENCH_DISABLE_RATE_LIMIT"] = "1" if self.disable_rate_limit else "0"
        env["PYTHONUNBUFFERED"] = "1"

        cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "server.main:app",
            "--host",
            self.host,
            "--port",
            str(self.port),
            "--log-level",
            "warning",
            "--backlog",
            "2048",
        ]
        self._proc = subprocess.Popen(
            cmd,
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                stderr_text = ""
                if self._proc.stderr is not None:
                    stderr_text = self._proc.stderr.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"Relay subprocess exited prematurely: {stderr_text}")
            try:
                with urllib.request.urlopen(self.health_url, timeout=0.5) as resp:
                    if resp.status == 200:
                        return self
            except Exception:
                time.sleep(0.05)

        self.__exit__(None, None, None)
        raise TimeoutError(f"Relay subprocess did not become healthy on {self.health_url} within 20s.")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._proc is None:
            return
        try:
            parent = psutil.Process(self._proc.pid)
            procs = parent.children(recursive=True) + [parent]
        except psutil.NoSuchProcess:
            procs = []

        for p in procs:
            try:
                p.terminate()
            except psutil.Error:
                pass
        _, alive = psutil.wait_procs(procs, timeout=5.0)
        for p in alive:
            try:
                p.kill()
            except psutil.Error:
                pass
        if alive:
            psutil.wait_procs(alive, timeout=5.0)

        try:
            self._proc.wait(timeout=1.0)
        except Exception:
            pass
        if self._proc.stderr is not None:
            self._proc.stderr.close()
        self._proc = None


@dataclass(frozen=True, slots=True)
class LoadRunResult:
    """Aggregated metrics from one multi-process load generator run."""

    total_users: int
    total_pairs: int
    mode: str
    suite: str
    worker_processes: int
    success_count: int
    failure_count: int
    failure_rate: float
    wall_seconds: float
    handshakes_per_sec: float
    setup_seconds: float
    latencies_ms: list[float]
    latency_min_ms: float
    latency_mean_ms: float
    latency_stddev_ms: float
    latency_p50_ms: float
    latency_p95_ms: float
    latency_p99_ms: float
    latency_max_ms: float


async def _connect_pregenerated_client(
    client: QuantumChatClient,
    prekeys: list[dict[str, Any]],
) -> None:
    """Connect and upload pre-generated identity & one-time keys (without re-keygen)."""
    reg_msg = build_register(
        user_id=client.keystore.user_id,
        display_name=client.keystore.display_name,
        dsa_pk=client.keystore.dsa_pk,
        prekeys=prekeys,
    )
    await client.transport.connect_and_auth(
        client.keystore.user_id,
        bytes(client.keystore.dsa_sk),
        sig=client.sig,
        initial_register=reg_msg,
    )
    client._dispatch_task = asyncio.create_task(
        client._dispatch_loop(),
        name=f"qc-dispatch-{client.user_id}",
    )


async def _run_pair_handshake(
    alice: QuantumChatClient,
    bob: QuantumChatClient,
    payload: bytes,
    timeout: float,
) -> tuple[bool, float]:
    """Perform one full handshake + first decrypted DATA exchange; return (ok, elapsed_ms)."""
    t0 = time.perf_counter_ns()
    try:
        await alice.initiate_handshake(bob.user_id, timeout=timeout)
        await alice.send_message(bob.user_id, payload)
        sender, plaintext, _ = await bob.receive_message(timeout=timeout)
        t1 = time.perf_counter_ns()
        if sender != alice.user_id or plaintext != payload:
            return False, (t1 - t0) / 1_000_000.0
        return True, (t1 - t0) / 1_000_000.0
    except Exception:
        t1 = time.perf_counter_ns()
        return False, (t1 - t0) / 1_000_000.0


async def _worker_async_main(
    worker_id: int,
    pair_indices: list[int],
    ws_url: str,
    suite_label: str,
    mode: str,
    prekeys_per_user: int,
    connect_batch_size: int,
    handshake_timeout: float,
    ready_barrier: Any | None,
) -> dict[str, Any]:
    setup_t0 = time.perf_counter()
    kem, sig = build_providers(suite_label)
    cfg = ClientConfig(
        url=ws_url,
        connect_timeout=max(20.0, handshake_timeout),
        auth_timeout=max(20.0, handshake_timeout),
        io_timeout=max(20.0, handshake_timeout),
    )

    # 1. Pre-generate all simulated users' identities and one-time keys BEFORE timing starts.
    pairs: list[tuple[QuantumChatClient, QuantumChatClient, list[dict[str, Any]], list[dict[str, Any]]]] = []
    for pair_idx in pair_indices:
        for role_prefix in ("a", "b"):
            uid = f"u_{role_prefix}_{pair_idx}"
            dsa_pk, dsa_sk = sig.keygen()
            store = ClientKeyStore(
                user_id=uid,
                display_name=uid,
                sig_name=sig.name,
                dsa_pk=dsa_pk,
                dsa_sk=dsa_sk,
                path=None,
            )
            prekeys = store.generate_one_time_keys(prekeys_per_user, kem, sig, save=False)
            client = QuantumChatClient(
                cfg,
                store,
                kem=kem,
                sig=sig,
                handshake_timeout=handshake_timeout,
                initial_prekeys=prekeys_per_user,
                replenish_threshold=0,
                rekey_message_threshold=10_000_000,
                old_session_grace_seconds=0.0,
            )
            if role_prefix == "a":
                alice_client, alice_prekeys = client, prekeys
            else:
                bob_client, bob_prekeys = client, prekeys
        pairs.append((alice_client, bob_client, alice_prekeys, bob_prekeys))

    try:
        # 2. Connect & authenticate all simulated users in batches so accept backlog isn't overrun.
        all_connect_items: list[tuple[QuantumChatClient, list[dict[str, Any]]]] = []
        for a, b, a_pk, b_pk in pairs:
            all_connect_items.append((a, a_pk))
            all_connect_items.append((b, b_pk))

        connect_failures = 0
        for start in range(0, len(all_connect_items), connect_batch_size):
            batch = all_connect_items[start : start + connect_batch_size]
            results = await asyncio.gather(
                *(_connect_pregenerated_client(c, pk) for c, pk in batch),
                return_exceptions=True,
            )
            for res in results:
                if isinstance(res, BaseException):
                    connect_failures += 1

        setup_elapsed = time.perf_counter() - setup_t0

        # Wait until all worker processes have connected their simulated users.
        if ready_barrier is not None:
            await asyncio.to_thread(ready_barrier.wait, 120.0)

        # 3. Measured handshake phase.
        payload = b"QuantumChat-load-test-payload"
        latencies_ms: list[float] = []
        successes = 0
        failures = 0

        phase_t0 = time.perf_counter_ns()
        if mode == "sequential":
            for a, b, _, _ in pairs:
                if not (a.transport.authenticated and b.transport.authenticated):
                    failures += 1
                    continue
                ok, elapsed_ms = await _run_pair_handshake(a, b, payload, handshake_timeout)
                if ok:
                    successes += 1
                    latencies_ms.append(elapsed_ms)
                else:
                    failures += 1
        elif mode == "concurrent":
            tasks = []
            for a, b, _, _ in pairs:
                if not (a.transport.authenticated and b.transport.authenticated):
                    failures += 1
                    continue
                tasks.append(_run_pair_handshake(a, b, payload, handshake_timeout))
            if tasks:
                outcomes = await asyncio.gather(*tasks, return_exceptions=True)
                for item in outcomes:
                    if isinstance(item, BaseException):
                        failures += 1
                        continue
                    ok, elapsed_ms = item
                    if ok:
                        successes += 1
                        latencies_ms.append(elapsed_ms)
                    else:
                        failures += 1
        else:
            raise ValueError(f"Unsupported load mode {mode!r}; expected 'sequential' or 'concurrent'.")
        phase_t1 = time.perf_counter_ns()

        return {
            "worker_id": worker_id,
            "pid": os.getpid(),
            "setup_seconds": setup_elapsed,
            "connect_failures": connect_failures,
            "phase_start_ns": phase_t0,
            "phase_end_ns": phase_t1,
            "successes": successes,
            "failures": failures,
            "latencies_ms": latencies_ms,
        }
    finally:
        for a, b, _, _ in pairs:
            await a.close()
            await b.close()
            a.keystore.close()
            b.keystore.close()


def _worker_process_entry(
    worker_id: int,
    pair_indices: list[int],
    ws_url: str,
    suite_label: str,
    mode: str,
    prekeys_per_user: int,
    connect_batch_size: int,
    handshake_timeout: float,
    ready_barrier: Any | None,
    result_queue: Any,
) -> None:
    try:
        res = asyncio.run(
            _worker_async_main(
                worker_id=worker_id,
                pair_indices=pair_indices,
                ws_url=ws_url,
                suite_label=suite_label,
                mode=mode,
                prekeys_per_user=prekeys_per_user,
                connect_batch_size=connect_batch_size,
                handshake_timeout=handshake_timeout,
                ready_barrier=ready_barrier,
            )
        )
        result_queue.put({"ok": True, "data": res})
    except Exception as exc:
        result_queue.put({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def run_load_experiment(
    *,
    num_users: int,
    mode: str = "concurrent",
    suite_label: str = "ML-KEM-768+ML-DSA-65",
    workers: int = 4,
    prekeys_per_user: int = 6,
    connect_batch_size: int = 25,
    handshake_timeout: float = 30.0,
    on_processes_ready: Callable[[int, list[int]], Any] | None = None,
    on_processes_done: Callable[[Any], None] | None = None,
) -> LoadRunResult:
    """Run one multi-process load test against a fresh isolated relay subprocess.

    ``num_users`` must be an even integer >= 2 (each simulated pair has 2 users).
    ``on_processes_ready(relay_pid, worker_pids)`` is an optional hook used by
    Experiment F to start sampling server and client processes separately.
    """
    if num_users < 2 or num_users % 2 != 0:
        raise ValueError("num_users must be an even integer >= 2.")
    if mode not in ("sequential", "concurrent"):
        raise ValueError("mode must be 'sequential' or 'concurrent'.")

    total_pairs = num_users // 2
    effective_workers = 1 if mode == "sequential" else max(1, min(workers, total_pairs))

    # Partition pairs evenly across worker processes.
    buckets: list[list[int]] = [[] for _ in range(effective_workers)]
    for idx in range(total_pairs):
        buckets[idx % effective_workers].append(idx)

    ctx = mp.get_context("spawn")
    with tempfile.TemporaryDirectory(prefix="qc_load_") as tmp_str:
        db_path = Path(tmp_str) / "load_relay.db"
        with ManagedRelayProcess(
            db_path,
            allow_benchmark_algorithms=(suite_label != "ML-KEM-768+ML-DSA-65"),
            disable_rate_limit=True,
        ) as relay:
            assert relay.pid is not None
            result_queue = ctx.Queue()
            barrier = ctx.Barrier(effective_workers) if effective_workers > 1 else None
            procs: list[mp.Process] = []

            for w_id, pair_indices in enumerate(buckets):
                p = ctx.Process(
                    target=_worker_process_entry,
                    args=(
                        w_id,
                        pair_indices,
                        relay.ws_url,
                        suite_label,
                        mode,
                        prekeys_per_user,
                        connect_batch_size,
                        handshake_timeout,
                        barrier,
                        result_queue,
                    ),
                )
                p.start()
                procs.append(p)

            monitor_handle = None
            if on_processes_ready is not None:
                worker_pids = [p.pid for p in procs if p.pid is not None]
                monitor_handle = on_processes_ready(relay.pid, worker_pids)

            worker_results: list[dict[str, Any]] = []
            errors: list[str] = []
            try:
                for _ in range(effective_workers):
                    msg = result_queue.get(timeout=max(120.0, num_users * 1.0))
                    if msg["ok"]:
                        worker_results.append(msg["data"])
                    else:
                        errors.append(msg["error"])
                for p in procs:
                    p.join(timeout=30.0)
                    if p.is_alive():
                        p.terminate()
                        p.join(timeout=5.0)
            finally:
                if on_processes_done is not None and monitor_handle is not None:
                    on_processes_done(monitor_handle)

            if errors:
                raise RuntimeError(f"Load worker error(s): {'; '.join(errors)}")

    successes = sum(int(r["successes"]) for r in worker_results)
    failures = sum(int(r["failures"]) for r in worker_results)
    total_attempts = successes + failures
    failure_rate = (failures / total_attempts) if total_attempts > 0 else 1.0

    start_ns = min(int(r["phase_start_ns"]) for r in worker_results)
    end_ns = max(int(r["phase_end_ns"]) for r in worker_results)
    wall_seconds = max((end_ns - start_ns) / 1_000_000_000.0, 1e-9)
    handshakes_per_sec = successes / wall_seconds
    setup_seconds = max(float(r["setup_seconds"]) for r in worker_results)

    all_latencies: list[float] = []
    for r in worker_results:
        all_latencies.extend(float(x) for x in r["latencies_ms"])

    if all_latencies:
        stats = compute_stats(all_latencies)
        l_min, l_mean, l_std, l_p50, l_p95, l_p99, l_max = (
            stats.min,
            stats.mean,
            stats.stddev,
            stats.p50,
            stats.p95,
            stats.p99,
            stats.max,
        )
    else:
        l_min = l_mean = l_std = l_p50 = l_p95 = l_p99 = l_max = 0.0

    return LoadRunResult(
        total_users=num_users,
        total_pairs=total_pairs,
        mode=mode,
        suite=suite_label,
        worker_processes=effective_workers,
        success_count=successes,
        failure_count=failures,
        failure_rate=round(failure_rate, 6),
        wall_seconds=round(wall_seconds, 4),
        handshakes_per_sec=round(handshakes_per_sec, 3),
        setup_seconds=round(setup_seconds, 3),
        latencies_ms=all_latencies,
        latency_min_ms=round(l_min, 4),
        latency_mean_ms=round(l_mean, 4),
        latency_stddev_ms=round(l_std, 4),
        latency_p50_ms=round(l_p50, 4),
        latency_p95_ms=round(l_p95, 4),
        latency_p99_ms=round(l_p99, 4),
        latency_max_ms=round(l_max, 4),
    )
