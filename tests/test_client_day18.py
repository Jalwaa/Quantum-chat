"""Day 18 tests: prompt_toolkit CLI commands, safety numbers, key-change warning, and non-breaking input."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from prompt_toolkit.application import create_app_session
from prompt_toolkit.input import create_pipe_input
from prompt_toolkit.output import DummyOutput

from client import ClientConfig, QuantumChatCLI, QuantumChatClient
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


@pytest.fixture()
def live_relay(tmp_path: Path):
    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / 'day18_cli.db'}",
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


def test_cli_commands_register_chat_fingerprint_group_and_quit(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    alice_lines: list[str] = []
    bob_lines: list[str] = []

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
        ):
            cli_a = QuantumChatCLI(alice, output_fn=alice_lines.append)
            cli_b = QuantumChatCLI(bob, output_fn=bob_lines.append)

            assert await cli_a.handle_line("/register") is True
            assert await cli_b.handle_line("/register") is True
            assert alice.transport.authenticated
            assert bob.transport.authenticated

            # /group create without members shows usage (group chat is tested in test_group_chat.py)
            assert await cli_a.handle_line("/group create test") is True
            assert any(line.startswith("Usage: /group") for line in alice_lines)

            # /chat bob and send message
            assert await cli_a.handle_line("/chat bob") is True
            assert cli_a.active_peer == "bob"
            assert await cli_a.handle_line("hello bob from cli") is True

            sender, pt, _ = await bob.receive_message(timeout=5.0)
            assert (sender, pt) == ("alice", b"hello bob from cli")

            # /fingerprint matches symmetrically
            assert await cli_a.handle_line("/fingerprint bob") is True
            assert await cli_b.handle_line("/fingerprint alice") is True
            fp_a = [l for l in alice_lines if "Safety number" in l][-1].split(": ")[-1]
            fp_b = [l for l in bob_lines if "Safety number" in l][-1].split(": ")[-1]
            assert fp_a == fp_b

            # /quit exits cleanly
            assert await cli_a.handle_line("/quit") is False
            assert await cli_b.handle_line("/quit") is False

    asyncio.run(scenario())


def test_cli_warns_clearly_when_contact_signing_key_changes(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    fake_vk, _ = sig.keygen()

    alice_store.pin_or_verify_contact("bob", fake_vk)
    alice_lines: list[str] = []

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
        ):
            cli_a = QuantumChatCLI(alice, output_fn=alice_lines.append)
            await cli_a.handle_line("/register")
            await bob.connect(register=True)

            await cli_a.handle_line("/chat bob")
            assert cli_a.active_peer is None
            assert any("SECURITY WARNING" in line and "changed" in line for line in alice_lines)

    asyncio.run(scenario())


def test_cli_prompt_toolkit_incoming_message_does_not_break_input(live_relay, tmp_path: Path) -> None:
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)

    bob_lines: list[str] = []

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=5.0)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig) as bob,
        ):
            await alice.connect(register=True, prekey_count=4)
            await bob.connect(register=True, prekey_count=4)

            cli_b = QuantumChatCLI(bob, output_fn=bob_lines.append)
            with create_pipe_input() as pipe_input:
                with create_app_session(input=pipe_input, output=DummyOutput()):
                    run_task = asyncio.create_task(cli_b.run(auto_connect=False))
                    await asyncio.sleep(0.05)

                    # Bob starts typing a partial line before Alice's message arrives.
                    pipe_input.send_text("partial-")
                    await alice.send_message("bob", b"incoming-mid-input")
                    await asyncio.sleep(0.25)

                    # Bob finishes typing and exits.
                    pipe_input.send_text("done\r")
                    await asyncio.sleep(0.1)
                    pipe_input.send_text("/quit\r")
                    await asyncio.wait_for(run_task, timeout=5.0)

            assert any("[alice] incoming-mid-input" in line for line in bob_lines)

    asyncio.run(scenario())


def test_cli_chat_succeeds_after_idle_longer_than_io_timeout(live_relay, tmp_path: Path) -> None:
    """Reproduce live demo bug: staying idle > io_timeout must not kill _dispatch_loop."""
    _, ws_url = live_relay
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_store = _make_store(tmp_path, "alice", "Alice", sig)
    bob_store = _make_store(tmp_path, "bob", "Bob", sig)
    alice_lines: list[str] = []

    async def scenario() -> None:
        cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=0.15)
        async with (
            QuantumChatClient(cfg, alice_store, kem=kem, sig=sig, handshake_timeout=2.0) as alice,
            QuantumChatClient(cfg, bob_store, kem=kem, sig=sig, handshake_timeout=2.0) as bob,
        ):
            cli_a = QuantumChatCLI(alice, output_fn=alice_lines.append)
            await cli_a.handle_line("/register")
            await bob.connect(register=True)

            # Sit idle longer than io_timeout (0.15s) before running /chat bob.
            await asyncio.sleep(0.4)

            await cli_a.handle_line("/chat bob")
            assert cli_a.active_peer == "bob"
            await cli_a.handle_line("hello after idle")
            sender, pt, _ = await bob.receive_message(timeout=2.0)
            assert (sender, pt) == ("alice", b"hello after idle")

    asyncio.run(scenario())
