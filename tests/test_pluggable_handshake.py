"""Tests for Phase 7 Step 2: pluggable KEM + Signature handshake across all 8 configs."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from bench.providers import BENCHMARK_SUITES, CryptoSuiteConfig, build_providers
from client import ClientConfig, ClientError, QuantumChatClient
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.keystore import ClientKeyStore
from server.config import ServerConfig
from server.main import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_until(predicate, timeout: float = 5.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(f"Condition not met within {timeout}s.")
        time.sleep(interval)


def _start_relay(tmp_path: Path, db_name: str, *, allow_benchmark_algorithms: bool):
    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / db_name}",
        fetch_rate_limit_max=100,
        low_key_threshold=1,
        allow_benchmark_algorithms=allow_benchmark_algorithms,
    )
    app = create_app(cfg)
    uvi_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(uvi_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_until(lambda: server.started, timeout=5.0)
    return app, server, thread, f"ws://127.0.0.1:{port}/ws"


def _stop_relay(app, server, thread) -> None:
    server.should_exit = True
    thread.join(timeout=5.0)
    app.state.engine.dispose()


@pytest.fixture()
def benchmark_relay(tmp_path: Path):
    app, server, thread, ws_url = _start_relay(
        tmp_path,
        "bench_pluggable.db",
        allow_benchmark_algorithms=True,
    )
    try:
        yield ws_url
    finally:
        _stop_relay(app, server, thread)


@pytest.mark.parametrize("suite", BENCHMARK_SUITES, ids=lambda s: s.label)
def test_all_8_pluggable_suites_complete_relay_handshake(
    benchmark_relay: str,
    tmp_path: Path,
    suite: CryptoSuiteConfig,
) -> None:
    kem, sig = build_providers(suite.label)
    tag = suite.label.replace("+", "_")
    alice_store = ClientKeyStore.create(
        tmp_path / f"alice_{tag}.ks", "pass-a", f"alice_{tag}", "Alice", sig, scrypt_n=2**10
    )
    bob_store = ClientKeyStore.create(
        tmp_path / f"bob_{tag}.ks", "pass-b", f"bob_{tag}", "Bob", sig, scrypt_n=2**10
    )

    async def scenario() -> None:
        cfg = ClientConfig(url=benchmark_relay, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
        ):
            await alice.connect(register=True, prekey_count=3)
            await bob.connect(register=True, prekey_count=3)

            session = await alice.initiate_handshake(bob.user_id)
            assert session.session_id == bob.sessions[alice.user_id].session_id

            await alice.send_message(bob.user_id, b"ping-pluggable")
            sender, plaintext, group_id = await bob.receive_message(timeout=5.0)
            assert sender == alice.user_id
            assert plaintext == b"ping-pluggable"
            assert group_id is None

    try:
        asyncio.run(scenario())
    finally:
        alice_store.close()
        bob_store.close()


def test_default_server_stays_locked_to_post_quantum_defaults(tmp_path: Path) -> None:
    assert ServerConfig().allow_benchmark_algorithms is False

    app, server, thread, ws_url = _start_relay(
        tmp_path,
        "default_strict.db",
        allow_benchmark_algorithms=False,
    )
    try:
        # Normal client defaults remain ML-KEM-768 + ML-DSA-65
        default_sig = MLDSA65()
        default_store = ClientKeyStore.create(
            tmp_path / "default_alice.ks", "pass", "alice_pq", "Alice", default_sig, scrypt_n=2**10
        )
        classical_kem, classical_sig = build_providers("X25519+Ed25519")
        classical_store = ClientKeyStore.create(
            tmp_path / "classical_alice.ks", "pass", "alice_cl", "AliceCl", classical_sig, scrypt_n=2**10
        )

        async def scenario() -> None:
            cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
            async with QuantumChatClient(cfg, default_store) as pq_client:
                assert isinstance(pq_client.kem, MLKEMProvider)
                assert pq_client.kem.name == "ML-KEM-768"
                assert isinstance(pq_client.sig, MLDSA65)
                await pq_client.connect(register=True, prekey_count=2)

            async with QuantumChatClient(
                cfg, classical_store, kem=classical_kem, sig=classical_sig
            ) as cl_client:
                with pytest.raises(ClientError):
                    await cl_client.connect(register=True, prekey_count=2)

        try:
            asyncio.run(scenario())
        finally:
            default_store.close()
            classical_store.close()
    finally:
        _stop_relay(app, server, thread)
