"""Day 15 tests for async RelayClient transport against the real FastAPI/uvicorn server."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from client import ClientConfig, ClientError, RelayClient
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_AUTH_FAILED, ERR_SESSION_CLOSED
from protocol.messages import build_fetch_identity
from server.config import ServerConfig
from server.main import create_app
from server.models import User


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
        database_url=f"sqlite:///{tmp_path / 'day15_client.db'}",
        fetch_rate_limit_max=30,
        fetch_rate_limit_window_seconds=60.0,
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


def _seed_user(app, user_id: str, display_name: str, sig: MLDSA65) -> tuple[bytes, bytes]:
    vk, sk = sig.keygen()
    with app.state.session_factory() as db:
        db.add(User(user_id=user_id, display_name=display_name, dsa_pk=vk))
        db.commit()
    return vk, sk


def test_client_connect_auth_queue_roundtrip_and_clean_disconnect(live_relay) -> None:
    app, ws_url = live_relay
    sig = MLDSA65()
    alice_vk, alice_sk = _seed_user(app, "alice", "Alice", sig)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with RelayClient(cfg) as client:
            await client.connect_and_auth("alice", alice_sk, sig=sig)
            assert client.authenticated is True
            assert app.state.connection_manager.is_online("alice")

            # Verify queued binary CBOR send/recv against real server.
            await client.send(build_fetch_identity("alice"))
            reply = await client.recv()
            assert reply == {
                "type": "IDENTITY",
                "user_id": "alice",
                "display_name": "Alice",
                "dsa_pk": alice_vk,
            }

        assert client.authenticated is False
        assert not client.is_connected

    asyncio.run(scenario())
    _wait_until(lambda: not app.state.connection_manager.is_online("alice"), timeout=5.0)


def test_client_wrong_signature_rejected_and_not_online(live_relay) -> None:
    app, ws_url = live_relay
    sig = MLDSA65()
    _seed_user(app, "alice", "Alice", sig)
    _, attacker_sk = sig.keygen()

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0)
        client = RelayClient(cfg)
        with pytest.raises(ClientError) as exc_info:
            await client.connect_and_auth("alice", attacker_sk, sig=sig)
        assert exc_info.value.code == ERR_AUTH_FAILED
        assert not client.authenticated
        assert not client.is_connected

    asyncio.run(scenario())
    assert not app.state.connection_manager.is_online("alice")


def test_client_unknown_user_rejected(live_relay) -> None:
    app, ws_url = live_relay
    sig = MLDSA65()
    _, unknown_sk = sig.keygen()

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0)
        client = RelayClient(cfg)
        with pytest.raises(ClientError) as exc_info:
            await client.connect_and_auth("ghost", unknown_sk, sig=sig)
        assert exc_info.value.code == ERR_AUTH_FAILED
        assert not client.authenticated

    asyncio.run(scenario())
    assert not app.state.connection_manager.is_online("ghost")


def test_client_recv_timeout(live_relay) -> None:
    app, ws_url = live_relay
    sig = MLDSA65()
    _, alice_sk = _seed_user(app, "alice", "Alice", sig)

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=0.2)
        async with RelayClient(cfg) as client:
            await client.connect_and_auth("alice", alice_sk, sig=sig)
            with pytest.raises(ClientError) as exc_info:
                await client.recv(timeout=0.2)
            assert exc_info.value.code == ERR_SESSION_CLOSED

    asyncio.run(scenario())
    _wait_until(lambda: not app.state.connection_manager.is_online("alice"), timeout=5.0)
