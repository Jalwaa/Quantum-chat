"""Tests for FETCH_IDENTITY / IDENTITY framing, auth, rate limiting, and non-consumption."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_AUTH_FAILED,
    ERR_KEY_CONSUMED_OR_MISSING,
    FramingError,
)
from protocol.handshake import LocalPrekey, create_bundle, finish, initiate, respond
from protocol.messages import (
    build_auth_response,
    build_fetch_bundle,
    build_fetch_identity,
    build_identity,
    build_register,
    decode_frame,
    encode_frame,
    validate_message,
)
from server.config import AUTH_DOMAIN_SEPARATOR, ServerConfig
from server.main import create_app
from server.models import OneTimeKey
from server.websocket import ERR_RATE_LIMITED


def _make_user(
    user_id: str,
    kem: MLKEMProvider,
    sig: MLDSA65,
    count: int = 2,
) -> tuple[bytes, bytes, list[dict], dict[str, LocalPrekey]]:
    dsa_pk, dsa_sk = sig.keygen()
    prekey_dicts: list[dict] = []
    local_pool: dict[str, LocalPrekey] = {}
    for i in range(count):
        bundle, local_pk = create_bundle(
            user_id=user_id,
            kem=kem,
            sig=sig,
            dsa_pk=dsa_pk,
            dsa_sk=dsa_sk,
            key_id=f"{user_id}-k-{i}",
        )
        prekey_dicts.append(
            {
                "key_id": bundle["key_id"],
                "kem_name": bundle["kem_name"],
                "kem_pk": bundle["kem_pk"],
                "signature": bundle["signature"],
            }
        )
        local_pool[local_pk.key_id] = local_pk
    return dsa_pk, dsa_sk, prekey_dicts, local_pool


def _make_app(tmp_path: Path, rate_limit_max: int = 30):
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / 'identity.db'}",
        fetch_rate_limit_max=rate_limit_max,
        fetch_rate_limit_window_seconds=60.0,
        low_key_threshold=1,
    )
    return create_app(cfg)


def _register_and_auth(ws, app, user_id: str, display_name: str, vk: bytes, sk: bytes, prekeys: list[dict], sig: MLDSA65) -> None:
    challenge = decode_frame(ws.receive_bytes())
    assert challenge["type"] == "AUTH_CHALLENGE"
    ws.send_bytes(encode_frame(build_register(user_id, display_name, vk, prekeys)))
    auth_sig = sig.sign(sk, challenge["nonce"] + AUTH_DOMAIN_SEPARATOR)
    ws.send_bytes(encode_frame(build_auth_response(user_id, auth_sig)))
    for _ in range(100):
        if app.state.connection_manager.is_online(user_id):
            return
        time.sleep(0.01)
    raise AssertionError(f"User {user_id} did not become online in time.")


def test_fetch_identity_framing_and_validation() -> None:
    req = build_fetch_identity("alice")
    assert decode_frame(encode_frame(req)) == req

    resp = build_identity("alice", "Alice", b"\x01" * 32)
    assert decode_frame(encode_frame(resp)) == resp

    with pytest.raises(FramingError):
        validate_message({"type": "FETCH_IDENTITY"})
    with pytest.raises(FramingError):
        validate_message({"type": "FETCH_IDENTITY", "target_user_id": "alice", "extra": 1})
    with pytest.raises(FramingError):
        validate_message({"type": "IDENTITY", "user_id": "alice", "display_name": "Alice"})


def test_fetch_identity_requires_authentication(tmp_path: Path) -> None:
    app = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            with client.websocket_connect("/ws") as ws:
                _ = decode_frame(ws.receive_bytes())
                ws.send_bytes(encode_frame(build_fetch_identity("alice")))
                err = decode_frame(ws.receive_bytes())
                assert err["type"] == "ERROR"
                assert err["code"] == ERR_AUTH_FAILED
    finally:
        app.state.engine.dispose()


def test_fetch_identity_does_not_consume_prekeys_and_enables_handshake(tmp_path: Path) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_vk, alice_sk, alice_prekeys, _ = _make_user("alice", kem, sig, count=2)
    bob_vk, bob_sk, bob_prekeys, bob_pool = _make_user("bob", kem, sig, count=2)

    app = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            with client.websocket_connect("/ws") as ws_alice, client.websocket_connect("/ws") as ws_bob:
                _register_and_auth(ws_alice, app, "alice", "Alice", alice_vk, alice_sk, alice_prekeys, sig)
                _register_and_auth(ws_bob, app, "bob", "Bob", bob_vk, bob_sk, bob_prekeys, sig)

                # Alice fetches Bob's bundle and initiates handshake.
                ws_alice.send_bytes(encode_frame(build_fetch_bundle("bob")))
                bundle = decode_frame(ws_alice.receive_bytes())
                init_msg, alice_state = initiate("alice", alice_sk, bundle, kem, sig)
                ws_alice.send_bytes(encode_frame(init_msg))

                # Bob receives HANDSHAKE_INIT and fetches Alice's identity without consuming Alice's prekeys.
                recv_init = decode_frame(ws_bob.receive_bytes())
                ws_bob.send_bytes(encode_frame(build_fetch_identity("alice")))
                identity = decode_frame(ws_bob.receive_bytes())
                assert identity == {
                    "type": "IDENTITY",
                    "user_id": "alice",
                    "display_name": "Alice",
                    "dsa_pk": alice_vk,
                }

                # Confirm all of Alice's one-time keys remain unconsumed.
                with app.state.session_factory() as db:
                    unconsumed = db.scalar(
                        select(func.count(OneTimeKey.id)).where(
                            OneTimeKey.user_id == "alice",
                            OneTimeKey.consumed.is_(False),
                        )
                    )
                    assert unconsumed == 2

                # Bob verifies HANDSHAKE_INIT using the fetched identity key and completes handshake.
                ack_msg, bob_session = respond(
                    "bob", recv_init, identity["dsa_pk"], bob_pool, kem, sig
                )
                ws_bob.send_bytes(encode_frame(ack_msg))
                recv_ack = decode_frame(ws_alice.receive_bytes())
                alice_session = finish(alice_state, recv_ack)
                assert alice_session.session_id == bob_session.session_id
    finally:
        app.state.engine.dispose()


def test_fetch_identity_unknown_user_and_rate_limit(tmp_path: Path) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_vk, alice_sk, alice_prekeys, _ = _make_user("alice", kem, sig, count=1)

    app = _make_app(tmp_path, rate_limit_max=2)
    try:
        with TestClient(app) as client:
            with client.websocket_connect("/ws") as ws_alice:
                _register_and_auth(ws_alice, app, "alice", "Alice", alice_vk, alice_sk, alice_prekeys, sig)

                # Request 1: unknown user
                ws_alice.send_bytes(encode_frame(build_fetch_identity("ghost")))
                err = decode_frame(ws_alice.receive_bytes())
                assert err["type"] == "ERROR"
                assert err["code"] == ERR_KEY_CONSUMED_OR_MISSING

                # Request 2: valid self lookup
                ws_alice.send_bytes(encode_frame(build_fetch_identity("alice")))
                ident = decode_frame(ws_alice.receive_bytes())
                assert ident["type"] == "IDENTITY"
                assert ident["dsa_pk"] == alice_vk

                # Request 3: exceeds rate_limit_max=2
                ws_alice.send_bytes(encode_frame(build_fetch_identity("alice")))
                rate_err = decode_frame(ws_alice.receive_bytes())
                assert rate_err["type"] == "ERROR"
                assert rate_err["code"] == ERR_RATE_LIMITED
    finally:
        app.state.engine.dispose()
