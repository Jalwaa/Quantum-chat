"""Relay view (demo aid): the server only ever sees routing fields and ciphertext.

Runs real one-to-one and group traffic through a relay with ``relay_view`` enabled and
checks that what the server prints contains no plaintext, in text or hex form.
"""

from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from server.config import ServerConfig
from server.main import create_app
from server.relay_view import format_relay_view
from test_group_chat import RECV_TIMEOUT, _clients, _find_free_port

DIRECT_TEXT = b"meet at the library at 5pm"
GROUP_TEXT = b"the exam answers are in the shared folder"


def test_format_relay_view_direct_and_group() -> None:
    base = {"type": "DATA", "session_id": b"s" * 16, "sender": "alice", "receiver": "bob",
            "counter": 3, "nonce": b"n" * 12, "ciphertext_tag": bytes(range(40))}
    direct = format_relay_view({**base, "group_id": None})
    group = format_relay_view({**base, "group_id": "team"})
    assert direct is not None and group is not None
    assert direct[0] == "alice -> bob  [direct]  #3  encrypted 40 B"
    assert group[0] == "alice -> bob  [group team]  #3  encrypted 40 B"
    assert direct[1].strip().startswith("00 01 02") and direct[1].endswith("...")


def test_format_relay_view_ignores_non_forwarded_types() -> None:
    assert format_relay_view({"type": "FETCH_BUNDLE", "target_user_id": "bob"}) is None


def test_relay_view_is_off_by_default(monkeypatch) -> None:
    monkeypatch.delenv("QUANTUMCHAT_RELAY_VIEW", raising=False)
    assert ServerConfig().relay_view is False


def test_relay_sees_only_ciphertext_for_direct_and_group(tmp_path: Path, capsys) -> None:
    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / 'relay_view.db'}",
        fetch_rate_limit_max=1000,
        low_key_threshold=1,
        relay_view=True,
    )
    app = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started:
        assert time.monotonic() < deadline, "relay did not start"
        time.sleep(0.02)

    sig, kem = MLDSA65(), MLKEMProvider("ML-KEM-768")

    async def scenario() -> None:
        async with _clients(f"ws://127.0.0.1:{port}/ws", tmp_path, ["alice", "bob", "carol"], sig, kem) as c:
            await c["alice"].send_message("bob", DIRECT_TEXT)
            assert (await c["bob"].receive_message(timeout=RECV_TIMEOUT))[1] == DIRECT_TEXT

            await c["alice"].create_group("team", ["bob", "carol"])
            await c["alice"].send_group_message("team", GROUP_TEXT)
            for name in ("bob", "carol"):
                assert (await c[name].receive_message(timeout=RECV_TIMEOUT))[1] == GROUP_TEXT

    try:
        asyncio.run(scenario())
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        app.state.engine.dispose()

    out = capsys.readouterr().out
    assert "Relay view ON" in out
    assert "alice -> bob  [key exchange]  ML-KEM ciphertext 1088 B" in out
    assert "alice -> bob  [direct]" in out
    assert "alice -> bob  [group team]" in out and "alice -> carol  [group team]" in out
    for secret in (DIRECT_TEXT, GROUP_TEXT):
        assert secret.decode() not in out
        assert secret.hex(" ")[:20] not in out
