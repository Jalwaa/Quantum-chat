"""Day 16 tests: registration, handshake over real server, TOFU pinning, ACK timeout, and glare."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from client import ClientConfig, ClientError, QuantumChatClient, RelayClient
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_KEY_PINNING_VIOLATION, ERR_SESSION_CLOSED, KeyStoreError
from protocol.keystore import ClientKeyStore
from protocol.messages import build_register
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
    """Run the real FastAPI relay server via uvicorn on an ephemeral localhost port."""
    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / 'day16_client.db'}",
        fetch_rate_limit_max=50,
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
    # Lower scrypt N in unit tests only to keep test suite fast while exercising real scrypt+GCM.
    return ClientKeyStore.create(
        path=tmp_path / f"{user_id}.keystore",
        passphrase=f"pass-{user_id}",
        user_id=user_id,
        display_name=display_name,
        sig=sig,
        scrypt_n=2**10,
    )


def test_register_saves_keys_before_upload_and_derives_session(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    save_order: list[str] = []
    orig_save = alice_store.save

    def tracked_save(*args, **kwargs):
        save_order.append("save")
        return orig_save(*args, **kwargs)

    alice_store.save = tracked_save  # type: ignore[method-assign]

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig, handshake_timeout=5.0) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig, handshake_timeout=5.0) as bob,
        ):
            orig_connect_and_auth = alice.transport.connect_and_auth

            async def tracked_connect_and_auth(*args, **kwargs):
                save_order.append("upload")
                return await orig_connect_and_auth(*args, **kwargs)

            alice.transport.connect_and_auth = tracked_connect_and_auth  # type: ignore[method-assign]

            await alice.connect(register=True, prekey_count=3)
            await bob.connect(register=True, prekey_count=3)

            assert save_order.index("save") < save_order.index("upload")
            assert len(alice_store.one_time_keys) == 3
            assert len(bob_store.one_time_keys) == 3

            alice_session = await alice.initiate_handshake("bob")
            _wait_until(lambda: "alice" in bob.sessions, timeout=5.0)
            bob_session = bob.sessions["alice"]

            assert alice_session.session_id == bob_session.session_id
            assert bytes(alice_session._send_key) == bytes(bob_session._recv_key)
            assert bytes(bob_session._send_key) == bytes(alice_session._recv_key)

            # Both pinned each other's identity keys via TOFU.
            assert alice_store.pinned_contacts["bob"] == bob_store.dsa_pk
            assert bob_store.pinned_contacts["alice"] == alice_store.dsa_pk

            # Bob used FETCH_IDENTITY for Alice, so Alice's 3 prekeys remain untouched;
            # Bob consumed 1 prekey and persisted the deletion.
            assert len(alice_store.one_time_keys) == 3
            assert len(bob_store.one_time_keys) == 2
            reloaded_bob = ClientKeyStore.load(tmp_path / "bob.keystore", "pass-bob")
            assert len(reloaded_bob.one_time_keys) == 2

    asyncio.run(scenario())


def test_changed_contact_key_rejected_outgoing_and_incoming(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    fake_vk, _ = sig.keygen()

    # Case 1: Alice has a different key pinned for Bob -> outgoing handshake rejected.
    alice_store.pin_or_verify_contact("bob", fake_vk)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig, handshake_timeout=0.5) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig, handshake_timeout=0.5) as bob,
        ):
            await alice.connect(register=True, prekey_count=2)
            await bob.connect(register=True, prekey_count=2)

            with pytest.raises(KeyStoreError) as exc_info:
                await alice.initiate_handshake("bob")
            assert exc_info.value.code == ERR_KEY_PINNING_VIOLATION
            assert "bob" not in alice.sessions

            # Case 2: Bob has a different key pinned for Alice -> incoming handshake rejected.
            alice_store.pinned_contacts["bob"] = bob_store.dsa_pk
            bob_store.pin_or_verify_contact("alice", fake_vk)

            with pytest.raises(ClientError) as timeout_exc:
                await alice.initiate_handshake("bob", timeout=0.6)
            assert timeout_exc.value.code == ERR_SESSION_CLOSED
            assert isinstance(bob.last_incoming_error, KeyStoreError)
            assert bob.last_incoming_error.code == ERR_KEY_PINNING_VIOLATION
            assert "alice" not in bob.sessions

    asyncio.run(scenario())


def test_missing_ack_times_out_and_cleans_pending_state(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    bob_prekeys = bob_store.generate_one_time_keys(2, kem, sig, save=True)
    bob_register = build_register("bob", "Bob", bob_store.dsa_pk, bob_prekeys)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        # Bob uses raw RelayClient and never sends HANDSHAKE_ACK.
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig, handshake_timeout=0.3) as alice,
            RelayClient(cfg) as raw_bob,
        ):
            await alice.connect(register=True, prekey_count=2)
            await raw_bob.connect_and_auth(
                "bob",
                bytes(bob_store.dsa_sk),
                sig=sig,
                initial_register=bob_register,
            )

            with pytest.raises(ClientError) as exc_info:
                await alice.initiate_handshake("bob", timeout=0.3)
            assert exc_info.value.code == ERR_SESSION_CLOSED
            assert "bob" not in alice._pending_inits
            assert "bob" not in alice.sessions

    asyncio.run(scenario())


def test_simultaneous_handshake_smaller_user_id_wins(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig, handshake_timeout=5.0) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig, handshake_timeout=5.0) as bob,
        ):
            await alice.connect(register=True, prekey_count=3)
            await bob.connect(register=True, prekey_count=3)

            alice_session, bob_session = await asyncio.gather(
                alice.initiate_handshake("bob"),
                bob.initiate_handshake("alice"),
            )

            # Smaller user_id ("alice") wins; both converge on the exact same session.
            assert alice_session.session_id == bob_session.session_id
            assert alice_session.role == "initiator"
            assert bob_session.role == "responder"
            assert bytes(alice_session._send_key) == bytes(bob_session._recv_key)
            assert bytes(bob_session._send_key) == bytes(alice_session._recv_key)

    asyncio.run(scenario())
