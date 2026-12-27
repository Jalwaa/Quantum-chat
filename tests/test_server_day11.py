"""Day 11 tests: FastAPI server skeleton, database schema, health check, and ML-DSA-65 auth."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_AUTH_FAILED, ERR_FRAME_TOO_LARGE, ERR_MALFORMED_FRAME, FramingError
from protocol.messages import build_auth_ok, build_auth_response, decode_frame, encode_frame, validate_message
from server.config import AUTH_DOMAIN_SEPARATOR, ServerConfig
from server.main import create_app
from server.models import User


@pytest.fixture()
def server_app(tmp_path: Path):
    db_path = tmp_path / "day11.db"
    cfg = ServerConfig(
        database_url=f"sqlite:///{db_path}",
        max_frame_size=16 * 1024,
    )
    app = create_app(cfg)
    yield app
    app.state.engine.dispose()


def _register_test_user(app, user_id: str, sig: MLDSA65) -> tuple[bytes, bytes]:
    vk, sk = sig.keygen()
    with app.state.session_factory() as db:
        db.add(User(user_id=user_id, display_name=user_id, dsa_pk=vk))
        db.commit()
    return vk, sk


def test_fastapi_app_starts_and_health_responds(server_app) -> None:
    with TestClient(server_app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok", "database": "connected"}


def test_database_tables_created(server_app) -> None:
    inspector = inspect(server_app.state.engine)
    tables = set(inspector.get_table_names())
    assert {"users", "one_time_keys", "groups", "group_members"}.issubset(tables)


def test_valid_authentication_succeeds_and_disconnect_removes_session(server_app) -> None:
    sig = MLDSA65()
    _, alice_sk = _register_test_user(server_app, "alice", sig)

    with TestClient(server_app) as client:
        with client.websocket_connect("/ws") as ws:
            challenge = decode_frame(ws.receive_bytes())
            assert challenge["type"] == "AUTH_CHALLENGE"
            nonce = challenge["nonce"]
            assert len(nonce) == 32

            signature = sig.sign(alice_sk, nonce + AUTH_DOMAIN_SEPARATOR)
            ws.send_bytes(encode_frame(build_auth_response("alice", signature)))

            auth_ok = decode_frame(ws.receive_bytes())
            assert auth_ok == {"type": "AUTH_OK", "user_id": "alice"}
            assert server_app.state.connection_manager.is_online("alice")

        assert not server_app.state.connection_manager.is_online("alice")


def test_auth_ok_framing_and_validation() -> None:
    msg = build_auth_ok("alice")
    assert decode_frame(encode_frame(msg)) == msg
    with pytest.raises(FramingError):
        validate_message({"type": "AUTH_OK"})
    with pytest.raises(FramingError):
        validate_message({"type": "AUTH_OK", "user_id": "alice", "extra": 1})


def test_invalid_mldsa_signature_rejected_and_not_in_online_sessions(server_app) -> None:
    sig = MLDSA65()
    _register_test_user(server_app, "alice", sig)
    _, attacker_sk = sig.keygen()

    with TestClient(server_app) as client:
        with client.websocket_connect("/ws") as ws:
            challenge = decode_frame(ws.receive_bytes())
            bad_sig = sig.sign(attacker_sk, challenge["nonce"] + AUTH_DOMAIN_SEPARATOR)
            ws.send_bytes(encode_frame(build_auth_response("alice", bad_sig)))

            err = decode_frame(ws.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_AUTH_FAILED

        assert not server_app.state.connection_manager.is_online("alice")


def test_unknown_user_rejected_and_not_in_online_sessions(server_app) -> None:
    sig = MLDSA65()
    _, unknown_sk = sig.keygen()

    with TestClient(server_app) as client:
        with client.websocket_connect("/ws") as ws:
            challenge = decode_frame(ws.receive_bytes())
            signature = sig.sign(unknown_sk, challenge["nonce"] + AUTH_DOMAIN_SEPARATOR)
            ws.send_bytes(encode_frame(build_auth_response("unknown_user", signature)))

            err = decode_frame(ws.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_AUTH_FAILED

        assert not server_app.state.connection_manager.is_online("unknown_user")


def test_invalid_cbor_frame_rejected(server_app) -> None:
    with TestClient(server_app) as client:
        with client.websocket_connect("/ws") as ws:
            _ = decode_frame(ws.receive_bytes())
            ws.send_bytes(b"\xff\xfe\xfd\x00not-cbor")

            err = decode_frame(ws.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_MALFORMED_FRAME


def test_oversized_websocket_frame_rejected(server_app) -> None:
    oversized = b"A" * (server_app.state.config.max_frame_size + 1)

    with TestClient(server_app) as client:
        with client.websocket_connect("/ws") as ws:
            _ = decode_frame(ws.receive_bytes())
            ws.send_bytes(oversized)

            err = decode_frame(ws.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_FRAME_TOO_LARGE
