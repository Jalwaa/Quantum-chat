"""Day 19 tests: peer offline, key exhaustion, auto-replenish, unknown-session re-handshake, server restart, bad input, wrong passphrase."""

from __future__ import annotations

import asyncio
import base64
import logging
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from client import ClientConfig, QuantumChatCLI, QuantumChatClient
from client.cli import _async_main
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


def _start_relay(db_path: Path, port: int, *, low_key_threshold: int = 5):
    cfg = ServerConfig(
        database_url=f"sqlite:///{db_path}",
        fetch_rate_limit_max=100,
        fetch_rate_limit_window_seconds=60.0,
        low_key_threshold=low_key_threshold,
    )
    app = create_app(cfg)
    uvi_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(uvi_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_until(lambda: server.started, timeout=5.0)
    return app, server, thread


def _stop_relay(app, server, thread) -> None:
    server.should_exit = True
    thread.join(timeout=5.0)
    app.state.engine.dispose()


@pytest.fixture()
def live_relay(tmp_path: Path):
    port = _find_free_port()
    app, server, thread = _start_relay(tmp_path / "day19.db", port, low_key_threshold=2)
    try:
        yield app, f"ws://127.0.0.1:{port}/ws", tmp_path / "day19.db", port
    finally:
        _stop_relay(app, server, thread)


def _make_store(tmp_path: Path, user_id: str, display_name: str, sig: MLDSA65) -> ClientKeyStore:
    return ClientKeyStore.create(
        path=tmp_path / f"{user_id}.keystore",
        passphrase=f"pass-{user_id}",
        user_id=user_id,
        display_name=display_name,
        sig=sig,
        scrypt_n=2**10,
    )


def test_peer_offline_and_key_exhaustion_handled_cleanly(live_relay, tmp_path: Path) -> None:
    _, ws_url, _, _ = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    alice_lines: list[str] = []

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with QuantumChatClient(cfg, alice_store, kem=kem, sig=sig, handshake_timeout=2.0) as alice:
            cli_a = QuantumChatCLI(alice, output_fn=alice_lines.append)
            await cli_a.handle_line("/register")

            # Register bob with 1 key, then disconnect bob (bob is offline).
            async with QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob:
                await bob.connect(register=True, prekey_count=1)

            # Bob is offline -> /chat bob reports offline cleanly (consumes Bob's 1st key).
            await cli_a.handle_line("/chat bob")
            assert cli_a.active_peer is None
            assert any("offline" in line.lower() for line in alice_lines)

            # Bob's 1 key is now exhausted -> /chat bob reports key exhaustion cleanly.
            await cli_a.handle_line("/chat bob")
            assert any("no available one-time keys" in line.lower() for line in alice_lines)

    asyncio.run(scenario())


def test_auto_replenish_keys_on_low_pool(live_relay, tmp_path: Path) -> None:
    _, ws_url, _, _ = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(
                cfg,
                bob_store,
                kem=kem,
                sig=sig,
                initial_prekeys=4,
                replenish_threshold=3,
            ) as bob,
        ):
            await alice.connect(register=True, prekey_count=4)
            await bob.connect(register=True, prekey_count=2)
            assert len(bob_store.one_time_keys) == 2

            # Alice initiates handshake -> Bob consumes 1 key (drops to 1 < threshold 3)
            # and automatically replenishes 4 fresh keys.
            await alice.initiate_handshake("bob")
            for _ in range(50):
                if len(bob_store.one_time_keys) >= 4:
                    break
                await asyncio.sleep(0.02)
            assert len(bob_store.one_time_keys) >= 4

    asyncio.run(scenario())


def test_unknown_session_triggers_rate_limited_rehandshake_after_restart(
    live_relay, tmp_path: Path
) -> None:
    _, ws_url, _, _ = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store_path = tmp_path / "bob.keystore"
    bob_store = ClientKeyStore.create(
        path=bob_store_path,
        passphrase="pass-bob",
        user_id="bob",
        display_name="Bob",
        sig=sig,
        scrypt_n=2**10,
    )

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice:
            await alice.connect(register=True, prekey_count=5)

            # Bob connects, establishes session S1 with Alice, then restarts.
            async with QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob1:
                await bob1.connect(register=True, prekey_count=5)
                s1 = await alice.initiate_handshake("bob")
                assert s1.session_id in {s.session_id for s in bob1.sessions.values()}

            # Bob restarts from disk (in-memory session S1 is gone).
            bob_store_reloaded = ClientKeyStore.load(bob_store_path, "pass-bob")
            async with QuantumChatClient(
                cfg,
                bob_store_reloaded,
                kem=kem,
                sig=sig,
                unknown_session_cooldown_seconds=5.0,
            ) as bob2:
                await bob2.connect(register=False)

                # Alice still has S1 and sends a burst of 3 DATA frames.
                await alice.send_message("bob", b"stale-1")
                await alice.send_message("bob", b"stale-2")
                await alice.send_message("bob", b"stale-3")

                # Bob starts a new handshake (rate-limited to 1 attempt for the burst).
                for _ in range(100):
                    if "alice" in bob2.sessions and alice.sessions["bob"].session_id == bob2.sessions["alice"].session_id:
                        break
                    await asyncio.sleep(0.02)

                assert "alice" in bob2.sessions
                assert bob2.sessions["alice"].session_id == alice.sessions["bob"].session_id
                assert len(bob2._unknown_session_rehandshake_at) == 1

                # Subsequent messages on the new session succeed in both directions.
                await alice.send_message("bob", b"after-rehandshake")
                sender, pt, _ = await bob2.receive_message(timeout=5.0)
                assert (sender, pt) == ("alice", b"after-rehandshake")

    asyncio.run(scenario())


def test_server_restart_client_reconnects_cleanly(tmp_path: Path) -> None:
    port = _find_free_port()
    db_path = tmp_path / "restart.db"
    app1, srv1, th1 = _start_relay(db_path, port)
    ws_url = f"ws://127.0.0.1:{port}/ws"
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    app2 = srv2 = th2 = None
    try:
        async def scenario() -> None:
            nonlocal app2, srv2, th2
            cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
            alice = QuantumChatClient(cfg, alice_store, kem=kem, sig=sig)
            bob = QuantumChatClient(cfg, bob_store, kem=kem, sig=sig)
            try:
                await alice.connect(register=True, prekey_count=4)
                await bob.connect(register=True, prekey_count=4)

                # Kill server 1 and restart server 2 on the same DB and port.
                _stop_relay(app1, srv1, th1)
                app2, srv2, th2 = _start_relay(db_path, port)

                await alice.reconnect(retries=5, base_delay=0.1)
                await bob.reconnect(retries=5, base_delay=0.1)

                await alice.initiate_handshake("bob")
                await alice.send_message("bob", b"post-server-restart")
                sender, pt, _ = await bob.receive_message(timeout=5.0)
                assert (sender, pt) == ("alice", b"post-server-restart")
            finally:
                await alice.close()
                await bob.close()

        asyncio.run(scenario())
    finally:
        if app2 is not None and srv2 is not None and th2 is not None:
            _stop_relay(app2, srv2, th2)
        elif th1.is_alive():
            _stop_relay(app1, srv1, th1)


def test_bad_cli_input_and_wrong_passphrase_handled_cleanly(tmp_path: Path, capsys) -> None:
    sig = MLDSA65()
    ks_path = tmp_path / "alice.keystore"
    store = ClientKeyStore.create(
        path=ks_path,
        passphrase="correct-passphrase",
        user_id="alice",
        display_name="Alice",
        sig=sig,
        scrypt_n=2**10,
    )

    # Wrong passphrase exits cleanly with SystemExit(1) and user-friendly message.
    with pytest.raises(SystemExit) as exit_info:
        asyncio.run(
            _async_main(
                [
                    "--user",
                    "alice",
                    "--keystore",
                    str(ks_path),
                    "--passphrase",
                    "wrong-passphrase",
                ]
            )
        )
    assert exit_info.value.code == 1
    captured = capsys.readouterr()
    assert "Keystore error:" in captured.out

    # Bad CLI commands/inputs never crash the CLI loop.
    lines: list[str] = []
    client = QuantumChatClient(ClientConfig(url="ws://127.0.0.1:1/ws"), store, sig=sig)
    cli = QuantumChatCLI(client, output_fn=lines.append)

    async def bad_inputs() -> None:
        assert await cli.handle_line("") is True
        assert await cli.handle_line("   ") is True
        assert await cli.handle_line("/chat") is True
        assert await cli.handle_line("/fingerprint") is True
        assert await cli.handle_line("/unknowncmd") is True
        assert await cli.handle_line("hello without chat") is True
        assert await cli.handle_line("/chat alice") is True

    asyncio.run(bad_inputs())
    assert any("Usage: /chat <user>" in l for l in lines)
    assert any("Usage: /fingerprint <user>" in l for l in lines)
    assert any("Unknown command" in l for l in lines)
    assert any("No active chat" in l for l in lines)
    assert any("Cannot start a chat with yourself" in l for l in lines)


def test_client_logs_contain_no_secrets_or_plaintext_and_incoming_data_bounded(
    live_relay, tmp_path: Path
) -> None:
    _, ws_url, _, _ = live_relay
    log_path = tmp_path / "client.log"
    client_logger = logging.getLogger("client")
    prev_level = client_logger.level
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setLevel(logging.DEBUG)
    client_logger.setLevel(logging.DEBUG)
    client_logger.addHandler(handler)

    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    pt1 = b"CLIENT_SECRET_PLAINTEXT_ALPHA_999"
    pt2 = b"CLIENT_SECRET_PLAINTEXT_BETA_888"

    tracked_secrets: list[bytes] = [
        bytes(alice_store.dsa_sk),
        bytes(bob_store.dsa_sk),
        pt1,
        pt2,
    ]

    try:
        async def scenario() -> None:
            cfg = ClientConfig(
                url=ws_url,
                connect_timeout=5.0,
                auth_timeout=5.0,
                io_timeout=5.0,
                queue_maxsize=3,
            )
            async with (
                QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
                QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
            ):
                await alice.connect(register=True, prekey_count=6)
                await bob.connect(register=True, prekey_count=6)
                tracked_secrets.extend(bytes(pk.kem_sk) for pk in bob_store.one_time_keys.values())

                s_a = await alice.initiate_handshake("bob")
                tracked_secrets.extend([bytes(s_a._send_key), bytes(s_a._recv_key)])

                for _ in range(5):
                    await alice.send_message("bob", pt1)
                    assert (await bob.receive_message(timeout=5.0))[1] == pt1
                await bob.send_message("alice", pt2)
                assert (await alice.receive_message(timeout=5.0))[1] == pt2

                # incoming_data stays bounded at queue_maxsize=3
                assert bob.incoming_data.qsize() == 3

        asyncio.run(scenario())
    finally:
        handler.flush()
        handler.close()
        client_logger.removeHandler(handler)
        client_logger.setLevel(prev_level)

    log_bytes = log_path.read_bytes()
    for secret in tracked_secrets:
        for enc_bytes in (secret, secret.hex().encode("ascii"), base64.b64encode(secret)):
            assert enc_bytes not in log_bytes
