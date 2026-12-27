"""Day 12 tests: user registration, prekey verification, atomic FETCH_BUNDLE, rate limit, low-key warning."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_INVALID_SIGNATURE,
    ERR_KEY_CONSUMED_OR_MISSING,
    ERR_MALFORMED_FRAME,
)
from protocol.handshake import create_bundle
from protocol.messages import (
    build_auth_response,
    build_fetch_bundle,
    build_register,
    decode_frame,
    encode_frame,
)
from server.config import AUTH_DOMAIN_SEPARATOR, ServerConfig
from server.key_directory import SlidingWindowRateLimiter
from server.main import create_app
from server.models import OneTimeKey, User
from server.services.key_service import KeyDirectoryError
from server.websocket import ERR_RATE_LIMITED, LOW_KEY_WARNING


@pytest.fixture()
def server_app(tmp_path: Path):
    db_path = tmp_path / "day12.db"
    cfg = ServerConfig(
        database_url=f"sqlite:///{db_path}",
        fetch_rate_limit_max=100,
        fetch_rate_limit_window_seconds=60.0,
        low_key_threshold=3,
    )
    app = create_app(cfg)
    yield app
    app.state.engine.dispose()


def _make_signed_prekeys(
    user_id: str,
    kem: MLKEMProvider,
    sig: MLDSA65,
    dsa_pk: bytes,
    dsa_sk: bytes,
    count: int,
    prefix: str = "k",
) -> list[dict]:
    prekeys = []
    for i in range(count):
        bundle, _ = create_bundle(user_id, kem, sig, dsa_pk, dsa_sk, key_id=f"{prefix}-{i}")
        prekeys.append(
            {
                "key_id": bundle["key_id"],
                "kem_name": bundle["kem_name"],
                "kem_pk": bundle["kem_pk"],
                "signature": bundle["signature"],
            }
        )
    return prekeys


def _ws_register_and_auth(
    client: TestClient,
    user_id: str,
    sig: MLDSA65,
    dsa_pk: bytes,
    dsa_sk: bytes,
    prekeys: list[dict],
):
    ws = client.websocket_connect("/ws")
    ws.__enter__()
    challenge = decode_frame(ws.receive_bytes())
    ws.send_bytes(encode_frame(build_register(user_id, user_id, dsa_pk, prekeys)))
    auth_sig = sig.sign(dsa_sk, challenge["nonce"] + AUTH_DOMAIN_SEPARATOR)
    ws.send_bytes(encode_frame(build_auth_response(user_id, auth_sig)))
    auth_ok = decode_frame(ws.receive_bytes())
    assert auth_ok == {"type": "AUTH_OK", "user_id": user_id}
    return ws


def test_first_time_registration_and_fetch_bundle(server_app) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_pk, alice_sk = sig.keygen()
    bob_pk, bob_sk = sig.keygen()

    alice_prekeys = _make_signed_prekeys("alice", kem, sig, alice_pk, alice_sk, 2, "a")
    bob_prekeys = _make_signed_prekeys("bob", kem, sig, bob_pk, bob_sk, 1, "b")

    with TestClient(server_app) as client:
        ws_bob = _ws_register_and_auth(client, "bob", sig, bob_pk, bob_sk, bob_prekeys)
        ws_alice = _ws_register_and_auth(client, "alice", sig, alice_pk, alice_sk, alice_prekeys)
        try:
            ws_alice.send_bytes(encode_frame(build_fetch_bundle("bob")))
            bundle = decode_frame(ws_alice.receive_bytes())
            assert bundle["type"] == "BUNDLE"
            assert bundle["user_id"] == "bob"
            assert bundle["key_id"] == "b-0"
            assert bundle["dsa_pk"] == bob_pk
            assert sig.verify(bundle["dsa_pk"], bundle["kem_pk"], bundle["signature"])

            # Consumed key cannot be fetched again
            ws_alice.send_bytes(encode_frame(build_fetch_bundle("bob")))
            err = decode_frame(ws_alice.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_KEY_CONSUMED_OR_MISSING

            # Bob receives low-key notification (0 remaining < threshold 3)
            warn = decode_frame(ws_bob.receive_bytes())
            assert warn["type"] == "ERROR"
            assert warn["code"] == LOW_KEY_WARNING
        finally:
            ws_alice.__exit__(None, None, None)
            ws_bob.__exit__(None, None, None)


def test_duplicate_user_and_different_identity_key_rejected(server_app) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_pk, alice_sk = sig.keygen()
    other_pk, other_sk = sig.keygen()

    p1 = _make_signed_prekeys("alice", kem, sig, alice_pk, alice_sk, 1, "a1")
    p2 = _make_signed_prekeys("alice", kem, sig, alice_pk, alice_sk, 1, "a2")
    p3 = _make_signed_prekeys("alice", kem, sig, other_pk, other_sk, 1, "a3")

    with TestClient(server_app) as client:
        ws1 = _ws_register_and_auth(client, "alice", sig, alice_pk, alice_sk, p1)
        ws1.__exit__(None, None, None)

        # Duplicate unauthenticated registration with same key rejected
        with client.websocket_connect("/ws") as ws2:
            _ = decode_frame(ws2.receive_bytes())
            ws2.send_bytes(encode_frame(build_register("alice", "alice", alice_pk, p2)))
            err = decode_frame(ws2.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_MALFORMED_FRAME

        # Registration with different ML-DSA key rejected
        with client.websocket_connect("/ws") as ws3:
            _ = decode_frame(ws3.receive_bytes())
            ws3.send_bytes(encode_frame(build_register("alice", "alice", other_pk, p3)))
            err = decode_frame(ws3.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_INVALID_SIGNATURE


def test_invalid_kem_signature_and_malformed_key_rollback_transaction(server_app) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    alice_pk, alice_sk = sig.keygen()
    bob_pk, bob_sk = sig.keygen()

    # Case 1: valid key 0 + invalid signature on key 1 -> full transaction rollback
    prekeys_bad_sig = _make_signed_prekeys("alice", kem, sig, alice_pk, alice_sk, 2, "bad")
    prekeys_bad_sig[1]["signature"] = b"\x00" * len(prekeys_bad_sig[1]["signature"])

    with TestClient(server_app) as client:
        with client.websocket_connect("/ws") as ws:
            _ = decode_frame(ws.receive_bytes())
            ws.send_bytes(encode_frame(build_register("alice", "alice", alice_pk, prekeys_bad_sig)))
            err = decode_frame(ws.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_INVALID_SIGNATURE

        # Case 2: malformed KEM public key length
        bad_len_pk = b"\x01" * 10
        bad_len_sig = sig.sign(bob_sk, bad_len_pk)
        malformed_prekeys = [
            {
                "key_id": "m-0",
                "kem_name": "ML-KEM-768",
                "kem_pk": bad_len_pk,
                "signature": bad_len_sig,
            }
        ]
        with client.websocket_connect("/ws") as ws:
            _ = decode_frame(ws.receive_bytes())
            ws.send_bytes(encode_frame(build_register("bob", "bob", bob_pk, malformed_prekeys)))
            err = decode_frame(ws.receive_bytes())
            assert err["type"] == "ERROR"
            assert err["code"] == ERR_MALFORMED_FRAME

    # Verify DB has zero partial rows for alice or bob
    with server_app.state.session_factory() as db:
        assert db.scalar(select(User).where(User.user_id == "alice")) is None
        assert db.scalar(select(User).where(User.user_id == "bob")) is None
        assert db.scalars(select(OneTimeKey)).all() == []


def test_rate_limiting_on_fetch_bundle(tmp_path: Path) -> None:
    db_path = tmp_path / "ratelimit.db"
    cfg = ServerConfig(
        database_url=f"sqlite:///{db_path}",
        fetch_rate_limit_max=2,
        fetch_rate_limit_window_seconds=60.0,
    )
    app = create_app(cfg)
    try:
        sig = MLDSA65()
        kem = MLKEMProvider("ML-KEM-768")
        alice_pk, alice_sk = sig.keygen()
        bob_pk, bob_sk = sig.keygen()
        alice_p = _make_signed_prekeys("alice", kem, sig, alice_pk, alice_sk, 1, "a")
        bob_p = _make_signed_prekeys("bob", kem, sig, bob_pk, bob_sk, 5, "b")

        with TestClient(app) as client:
            ws_bob = _ws_register_and_auth(client, "bob", sig, bob_pk, bob_sk, bob_p)
            ws_alice = _ws_register_and_auth(client, "alice", sig, alice_pk, alice_sk, alice_p)
            try:
                for _ in range(2):
                    ws_alice.send_bytes(encode_frame(build_fetch_bundle("bob")))
                    msg = decode_frame(ws_alice.receive_bytes())
                    assert msg["type"] == "BUNDLE"

                # 3rd request within window hits rate limit
                ws_alice.send_bytes(encode_frame(build_fetch_bundle("bob")))
                err = decode_frame(ws_alice.receive_bytes())
                assert err["type"] == "ERROR"
                assert err["code"] == ERR_RATE_LIMITED
            finally:
                ws_alice.__exit__(None, None, None)
                ws_bob.__exit__(None, None, None)
    finally:
        app.state.engine.dispose()


def test_rate_limiter_window_resets_with_clock() -> None:
    now = [100.0]
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10.0, clock=lambda: now[0])
    assert limiter.allow("alice")
    assert limiter.allow("alice")
    assert not limiter.allow("alice")
    now[0] += 10.1
    assert limiter.allow("alice")


def test_concurrent_fetch_bundle_50_requests_no_duplicate_keys(server_app) -> None:
    """Critical concurrency test: 50 concurrent FETCH_BUNDLE calls must yield 50 unique keys."""
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    bob_pk, bob_sk = sig.keygen()
    bob_prekeys = _make_signed_prekeys("bob", kem, sig, bob_pk, bob_sk, 50, "conc")

    with server_app.state.session_factory() as db:
        server_app.state.registration_service.register_or_replenish(
            db,
            build_register("bob", "bob", bob_pk, bob_prekeys),
        )

    def fetch_once(_idx: int) -> str:
        with server_app.state.session_factory() as db:
            res = server_app.state.key_service.fetch_and_consume_bundle(db, "bob")
            return res.bundle["key_id"]

    with ThreadPoolExecutor(max_workers=16) as pool:
        key_ids = list(pool.map(fetch_once, range(50)))

    assert len(key_ids) == 50
    assert len(set(key_ids)) == 50

    with server_app.state.session_factory() as db:
        rows = db.scalars(select(OneTimeKey).where(OneTimeKey.user_id == "bob")).all()
        assert len(rows) == 50
        assert all(row.consumed is True for row in rows)
        with pytest.raises(KeyDirectoryError):
            server_app.state.key_service.fetch_and_consume_bundle(db, "bob")
