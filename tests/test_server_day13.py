"""Day 13 tests: secure message forwarding, sender spoofing protection, and offline errors."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_AUTH_FAILED,
    ERR_FRAME_TOO_LARGE,
    ERR_MALFORMED_FRAME,
    ERR_SENDER_MISMATCH,
)
from protocol.handshake import create_bundle
from protocol.messages import (
    build_auth_response,
    build_data,
    build_handshake_ack,
    build_handshake_init,
    build_register,
    decode_frame,
    encode_frame,
)
from server.config import AUTH_DOMAIN_SEPARATOR, ServerConfig
from server.forwarder import ERR_RECIPIENT_OFFLINE
from server.main import create_app


@pytest.fixture()
def server_app(tmp_path: Path):
    db_path = tmp_path / "day13.db"
    cfg = ServerConfig(
        database_url=f"sqlite:///{db_path}",
        max_frame_size=16 * 1024,
    )
    app = create_app(cfg)
    yield app
    app.state.engine.dispose()


def _connect_registered_user(
    client: TestClient,
    app,
    user_id: str,
    sig: MLDSA65,
    kem: MLKEMProvider,
    timeout: float = 5.0,
):
    vk, sk = sig.keygen()
    bundle, _ = create_bundle(user_id, kem, sig, vk, sk, key_id=f"{user_id}-k0")
    prekeys = [
        {
            "key_id": bundle["key_id"],
            "kem_name": bundle["kem_name"],
            "kem_pk": bundle["kem_pk"],
            "signature": bundle["signature"],
        }
    ]
    ws = client.websocket_connect("/ws")
    ws.__enter__()
    challenge = decode_frame(ws.receive_bytes())
    ws.send_bytes(encode_frame(build_register(user_id, user_id, vk, prekeys)))
    auth_sig = sig.sign(sk, challenge["nonce"] + AUTH_DOMAIN_SEPARATOR)
    ws.send_bytes(encode_frame(build_auth_response(user_id, auth_sig)))
    deadline = time.monotonic() + timeout
    while not app.state.connection_manager.is_online(user_id):
        if time.monotonic() >= deadline:
            ws.__exit__(None, None, None)
            raise AssertionError(f"User {user_id!r} did not come online within {timeout}s.")
        time.sleep(0.01)
    return ws


def test_handshake_init_ack_and_data_forwarding_and_multiuser_routing(server_app) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")

    with TestClient(server_app) as client:
        ws_alice = _connect_registered_user(client, server_app, "alice", sig, kem)
        ws_bob = _connect_registered_user(client, server_app, "bob", sig, kem)
        ws_charlie = _connect_registered_user(client, server_app, "charlie", sig, kem)
        try:
            # 1. HANDSHAKE_INIT: Alice -> Bob
            init_msg = build_handshake_init(
                sender="alice",
                receiver="bob",
                key_id="bob-k0",
                ct=b"\x11" * 64,
                timestamp=1700000000,
                signature=b"\x22" * 64,
            )
            ws_alice.send_bytes(encode_frame(init_msg))
            forwarded_init = decode_frame(ws_bob.receive_bytes())
            assert forwarded_init == init_msg

            # 2. HANDSHAKE_ACK: Bob -> Alice
            ack_msg = build_handshake_ack(
                sender="bob",
                receiver="alice",
                session_id=b"\x33" * 16,
                nonce=b"\x44" * 12,
                confirmation=b"\x55" * 23,
            )
            ws_bob.send_bytes(encode_frame(ack_msg))
            forwarded_ack = decode_frame(ws_alice.receive_bytes())
            assert forwarded_ack == ack_msg

            # 3. DATA: Alice -> Bob and Alice -> Charlie
            data_ab = build_data(
                session_id=b"\x33" * 16,
                sender="alice",
                receiver="bob",
                group_id=None,
                counter=1,
                nonce=b"\x66" * 12,
                ciphertext_tag=b"opaque-ciphertext-bob-123456",
            )
            data_ac = build_data(
                session_id=b"\x77" * 16,
                sender="alice",
                receiver="charlie",
                group_id=None,
                counter=1,
                nonce=b"\x88" * 12,
                ciphertext_tag=b"opaque-ciphertext-charlie-123",
            )
            ws_alice.send_bytes(encode_frame(data_ab))
            ws_alice.send_bytes(encode_frame(data_ac))

            assert decode_frame(ws_bob.receive_bytes()) == data_ab
            assert decode_frame(ws_charlie.receive_bytes()) == data_ac
        finally:
            ws_alice.__exit__(None, None, None)
            ws_bob.__exit__(None, None, None)
            ws_charlie.__exit__(None, None, None)


def test_recipient_offline_returns_error_without_persistence(server_app) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")

    with TestClient(server_app) as client:
        ws_alice = _connect_registered_user(client, server_app, "alice", sig, kem)
        try:
            data_msg = build_data(
                session_id=os.urandom(16),
                sender="alice",
                receiver="offline_bob",
                group_id=None,
                counter=1,
                nonce=os.urandom(12),
                ciphertext_tag=b"secret-ciphertext-payload-1234",
            )
            ws_alice.send_bytes(encode_frame(data_msg))
            err = decode_frame(ws_alice.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_RECIPIENT_OFFLINE
        finally:
            ws_alice.__exit__(None, None, None)

    # Confirm no message/queue tables exist in DB
    tables = set(inspect(server_app.state.engine).get_table_names())
    assert tables == {"users", "one_time_keys", "groups", "group_members"}


def test_sender_spoofing_rejected(server_app) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")

    with TestClient(server_app) as client:
        ws_alice = _connect_registered_user(client, server_app, "alice", sig, kem)
        ws_bob = _connect_registered_user(client, server_app, "bob", sig, kem)
        try:
            spoofed_data = build_data(
                session_id=os.urandom(16),
                sender="bob",  # Spoofed! Authenticated as alice
                receiver="bob",
                group_id=None,
                counter=1,
                nonce=os.urandom(12),
                ciphertext_tag=b"spoofed-ciphertext-123456",
            )
            ws_alice.send_bytes(encode_frame(spoofed_data))
            err = decode_frame(ws_alice.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_SENDER_MISMATCH

            spoofed_init = build_handshake_init(
                sender="bob",
                receiver="alice",
                key_id="k1",
                ct=b"\x01" * 32,
                timestamp=1700000000,
                signature=b"\x02" * 32,
            )
            ws_alice.send_bytes(encode_frame(spoofed_init))
            err2 = decode_frame(ws_alice.receive_bytes())
            assert err2["type"] == "ERROR"
            assert err2["code"] == ERR_SENDER_MISMATCH
        finally:
            ws_alice.__exit__(None, None, None)
            ws_bob.__exit__(None, None, None)


def test_authenticated_oversized_malformed_and_unsupported_frames_rejected(server_app) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")

    with TestClient(server_app) as client:
        ws_alice = _connect_registered_user(client, server_app, "alice", sig, kem)
        try:
            # Oversized frame
            ws_alice.send_bytes(b"X" * (server_app.state.config.max_frame_size + 1))
            err1 = decode_frame(ws_alice.receive_bytes())
            assert err1["code"] == ERR_FRAME_TOO_LARGE

            # Malformed CBOR
            ws_alice.send_bytes(b"\xff\xff\x00bad-cbor")
            err2 = decode_frame(ws_alice.receive_bytes())
            assert err2["code"] == ERR_MALFORMED_FRAME

            # Unsupported message type (GROUP_DATA not enabled in Phase 3)
            ws_alice.send_bytes(
                encode_frame(
                    {
                        "type": "GROUP_DATA",
                        "group_id": "g1",
                        "epoch": 0,
                        "sender": "alice",
                        "payload": b"1234",
                    }
                )
            )
            err3 = decode_frame(ws_alice.receive_bytes())
            assert err3["code"] == ERR_MALFORMED_FRAME
        finally:
            ws_alice.__exit__(None, None, None)


def test_unauthenticated_sender_cannot_forward_data(server_app) -> None:
    with TestClient(server_app) as client:
        with client.websocket_connect("/ws") as ws:
            _ = decode_frame(ws.receive_bytes())
            data_msg = build_data(
                session_id=os.urandom(16),
                sender="alice",
                receiver="bob",
                group_id=None,
                counter=1,
                nonce=os.urandom(12),
                ciphertext_tag=b"unauthenticated-payload-1234",
            )
            ws.send_bytes(encode_frame(data_msg))
            err = decode_frame(ws.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_AUTH_FAILED
