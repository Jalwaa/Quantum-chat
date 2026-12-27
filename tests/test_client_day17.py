"""Day 17 tests: DATA send/receive, auto-rekey, queueing, old-session grace, replay, and metrics."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from client import ClientConfig, QuantumChatClient
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_AEAD_TAG_FAILED, ERR_REPLAY_DETECTED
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


@pytest.fixture()
def live_relay(tmp_path: Path):
    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / 'day17_client.db'}",
        fetch_rate_limit_max=100,
        fetch_rate_limit_window_seconds=60.0,
        low_key_threshold=1,
    )
    app = create_app(cfg)
    uvi_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(uvi_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_until(lambda: server.started, timeout=5.0)
    try:
        yield app, f"ws://127.0.0.1:{port}/ws"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        app.state.engine.dispose()


def _make_store(tmp_path: Path, user_id: str, display_name: str, sig: MLDSA65) -> ClientKeyStore:
    return ClientKeyStore.create(
        path=tmp_path / f"{user_id}.keystore",
        passphrase=f"pass-{user_id}",
        user_id=user_id,
        display_name=display_name,
        sig=sig,
        scrypt_n=2**10,
    )


def test_bidirectional_auto_rekey_low_limit_no_message_loss(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    expected_a2b = [f"A2B-SECRET-MSG-{i}".encode() for i in range(12)]
    expected_b2a = [f"B2A-SECRET-MSG-{i}".encode() for i in range(12)]

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(
                cfg,
                alice_store,
                kem=kem,
                sig=sig,
                rekey_message_threshold=4,
                old_session_grace_seconds=10.0,
            ) as alice,
            QuantumChatClient(
                cfg,
                bob_store,
                kem=kem,
                sig=sig,
                rekey_message_threshold=4,
                old_session_grace_seconds=10.0,
            ) as bob,
        ):
            await alice.connect(register=True, prekey_count=15)
            await bob.connect(register=True, prekey_count=15)
            await alice.initiate_handshake("bob")

            recv_a2b: list[bytes] = []
            recv_b2a: list[bytes] = []

            for i in range(12):
                await alice.send_message("bob", expected_a2b[i])
                await bob.send_message("alice", expected_b2a[i])
                await asyncio.sleep(0.05)

            for _ in range(12):
                sender, pt, _ = await bob.receive_message(timeout=5.0)
                assert sender == "alice"
                recv_a2b.append(pt)
            for _ in range(12):
                sender, pt, _ = await alice.receive_message(timeout=5.0)
                assert sender == "bob"
                recv_b2a.append(pt)

            assert set(recv_a2b) == set(expected_a2b)
            assert set(recv_b2a) == set(expected_b2a)
            assert len(recv_a2b) == 12
            assert len(recv_b2a) == 12

            # Multiple fresh sessions were used across the 24 bidirectional messages.
            alice_sids = {m.session_id_hex for m in alice.message_metrics}
            assert len(alice_sids) >= 2

            # Metrics record wire sizes and timestamps with zero plaintext content.
            assert all(m.wire_bytes > 0 and m.timestamp > 0 for m in alice.message_metrics)
            metrics_repr = repr(alice.message_metrics)
            assert "A2B-SECRET-MSG" not in metrics_repr
            assert "B2A-SECRET-MSG" not in metrics_repr

    asyncio.run(scenario())


def test_messages_queued_during_handshake_flushed_in_order(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
        ):
            await alice.connect(register=True, prekey_count=4)
            await bob.connect(register=True, prekey_count=4)

            sent_now = [
                await alice.send_message("bob", b"queued-1"),
                await alice.send_message("bob", b"queued-2"),
                await alice.send_message("bob", b"queued-3"),
            ]
            assert sent_now == [False, False, False]

            received = [
                (await bob.receive_message(timeout=5.0))[1],
                (await bob.receive_message(timeout=5.0))[1],
                (await bob.receive_message(timeout=5.0))[1],
            ]
            assert received == [b"queued-1", b"queued-2", b"queued-3"]

    asyncio.run(scenario())


def test_old_session_decrypt_only_grace_window_and_expiry(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    now = [1000.0]

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(
                cfg,
                alice_store,
                kem=kem,
                sig=sig,
                old_session_grace_seconds=5.0,
                clock=lambda: now[0],
            ) as alice,
            QuantumChatClient(
                cfg,
                bob_store,
                kem=kem,
                sig=sig,
                old_session_grace_seconds=5.0,
                clock=lambda: now[0],
            ) as bob,
        ):
            await alice.connect(register=True, prekey_count=4)
            await bob.connect(register=True, prekey_count=4)

            s1 = await alice.initiate_handshake("bob")
            _wait_until(lambda: "alice" in bob.sessions, timeout=5.0)

            # Encrypt an in-flight message on session 1 BEFORE rekeying to session 2.
            delayed_frame = s1.encrypt(b"late-on-session-1")

            # Rekey to session 2; Bob retains session 1 in _old_sessions.
            s2 = await alice.initiate_handshake("bob")
            assert s2.session_id != s1.session_id
            assert s1.session_id in bob._old_sessions

            # Delayed frame on old session still decrypts cleanly.
            await alice.transport.send(delayed_frame)
            sender, pt, _ = await bob.receive_message(timeout=5.0)
            assert sender == "alice"
            assert pt == b"late-on-session-1"

            # After grace window expires, old session is closed and purged.
            now[0] += 6.0
            bob._prune_old_sessions()
            assert s1.session_id not in bob._old_sessions

    asyncio.run(scenario())


def test_replay_rejected_and_subsequent_message_accepted(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
        ):
            await alice.connect(register=True, prekey_count=4)
            await bob.connect(register=True, prekey_count=4)
            await alice.initiate_handshake("bob")

            await alice.send_message("bob", b"msg-1")
            sender, pt1, _ = await bob.receive_message(timeout=5.0)
            assert (sender, pt1) == ("alice", b"msg-1")
            captured = await bob.incoming_data.get()

            # Replay exact captured DATA frame; Bob must reject it.
            await alice.transport.send(captured)
            await alice.send_message("bob", b"msg-2")

            sender2, pt2, _ = await bob.receive_message(timeout=5.0)
            assert (sender2, pt2) == ("alice", b"msg-2")
            assert any(
                peer == "alice" and code == ERR_REPLAY_DETECTED
                for peer, _, code in bob.rejected_messages
            )

    asyncio.run(scenario())


def test_time_based_rekey_with_mock_clock(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    now = [1000.0]

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(
                cfg,
                alice_store,
                kem=kem,
                sig=sig,
                rekey_age_seconds=3300.0,
                clock=lambda: now[0],
            ) as alice,
            QuantumChatClient(
                cfg,
                bob_store,
                kem=kem,
                sig=sig,
                rekey_age_seconds=3300.0,
                clock=lambda: now[0],
            ) as bob,
        ):
            await alice.connect(register=True, prekey_count=6)
            await bob.connect(register=True, prekey_count=6)
            s1 = await alice.initiate_handshake("bob")

            await alice.send_message("bob", b"before-1h")
            assert (await bob.receive_message(timeout=5.0))[1] == b"before-1h"

            # Advance mock clock by 1 hour (3600s >= 3300s soft / 3600s hard).
            now[0] += 3600.0
            sent_now = await alice.send_message("bob", b"after-1h")
            assert sent_now is False

            sender, pt, _ = await bob.receive_message(timeout=5.0)
            assert (sender, pt) == ("alice", b"after-1h")
            assert alice.sessions["bob"].session_id != s1.session_id
            assert bob.sessions["alice"].session_id == alice.sessions["bob"].session_id

    asyncio.run(scenario())


def test_tampered_data_ciphertext_and_header_rejected(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
        ):
            await alice.connect(register=True, prekey_count=4)
            await bob.connect(register=True, prekey_count=4)
            await alice.initiate_handshake("bob")

            await alice.send_message("bob", b"legit-1")
            assert (await bob.receive_message(timeout=5.0))[1] == b"legit-1"
            captured = await bob.incoming_data.get()

            # 1. Tamper ciphertext_tag bytes
            bad_ct = bytearray(captured["ciphertext_tag"])
            bad_ct[0] ^= 0xFF
            tampered_ct_msg = dict(captured, counter=2, ciphertext_tag=bytes(bad_ct))
            await alice.transport.send(tampered_ct_msg)

            # 2. Tamper header (counter / AAD mismatch)
            tampered_hdr_msg = dict(captured, counter=3)
            await alice.transport.send(tampered_hdr_msg)

            # 3. Valid subsequent message still succeeds (tampered frames did not advance counter)
            await alice.send_message("bob", b"legit-2")
            sender, pt, _ = await bob.receive_message(timeout=5.0)
            assert (sender, pt) == ("alice", b"legit-2")

            rejected_codes = [code for peer, _, code in bob.rejected_messages if peer == "alice"]
            assert rejected_codes.count(ERR_AEAD_TAG_FAILED) >= 2

    asyncio.run(scenario())
