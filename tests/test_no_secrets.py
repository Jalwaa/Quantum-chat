"""Day 14 security test: verify no private keys, shared secrets, or plaintext leak to DB or logs."""

from __future__ import annotations

import base64
import logging
import time
from pathlib import Path

from fastapi.testclient import TestClient

from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.handshake import create_bundle, finish, initiate, respond
from protocol.messages import (
    build_auth_response,
    build_fetch_bundle,
    build_register,
    decode_frame,
    encode_frame,
)
from server.config import AUTH_DOMAIN_SEPARATOR, ServerConfig
from server.main import create_app


def _all_encodings(secret: bytes) -> list[bytes]:
    """Return raw, hex, and base64 byte representations of a secret."""
    return [
        secret,
        secret.hex().encode("ascii"),
        base64.b64encode(secret),
    ]


def test_no_secrets_or_plaintext_in_database_or_logs(tmp_path: Path) -> None:
    db_path = tmp_path / "nosecrets.db"
    log_path = tmp_path / "server.log"

    server_logger = logging.getLogger("server")
    prev_level = server_logger.level
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    server_logger.setLevel(logging.DEBUG)
    server_logger.addHandler(file_handler)

    cfg = ServerConfig(database_url=f"sqlite:///{db_path}")
    app = create_app(cfg)

    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")

    alice_vk, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()

    bob_bundle, bob_local_prekey = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="sec-k0")
    bob_kem_sk_copy = bytes(bob_local_prekey.kem_sk)
    alice_bundle, _ = create_bundle("alice", kem, sig, alice_vk, alice_sk, key_id="sec-a0")

    bob_pool = {bob_local_prekey.key_id: bob_local_prekey}

    plaintext_ab = b"QUANTUMCHAT_TOP_SECRET_PLAINTEXT_ALICE_TO_BOB_987654321"
    plaintext_ba = b"QUANTUMCHAT_TOP_SECRET_REPLY_BOB_TO_ALICE_123456789"

    secrets_to_check: list[tuple[str, bytes]] = [
        ("alice_dsa_sk", alice_sk),
        ("bob_dsa_sk", bob_sk),
        ("bob_kem_sk", bob_kem_sk_copy),
        ("plaintext_ab", plaintext_ab),
        ("plaintext_ba", plaintext_ba),
    ]

    try:
        with TestClient(app) as client:
            with client.websocket_connect("/ws") as ws_a, client.websocket_connect("/ws") as ws_b:
                ch_a = decode_frame(ws_a.receive_bytes())
                ch_b = decode_frame(ws_b.receive_bytes())

                ws_a.send_bytes(
                    encode_frame(
                        build_register(
                            "alice",
                            "Alice",
                            alice_vk,
                            [
                                {
                                    "key_id": alice_bundle["key_id"],
                                    "kem_name": alice_bundle["kem_name"],
                                    "kem_pk": alice_bundle["kem_pk"],
                                    "signature": alice_bundle["signature"],
                                }
                            ],
                        )
                    )
                )
                ws_b.send_bytes(
                    encode_frame(
                        build_register(
                            "bob",
                            "Bob",
                            bob_vk,
                            [
                                {
                                    "key_id": bob_bundle["key_id"],
                                    "kem_name": bob_bundle["kem_name"],
                                    "kem_pk": bob_bundle["kem_pk"],
                                    "signature": bob_bundle["signature"],
                                }
                            ],
                        )
                    )
                )

                auth_sig_a = sig.sign(alice_sk, ch_a["nonce"] + AUTH_DOMAIN_SEPARATOR)
                auth_sig_b = sig.sign(bob_sk, ch_b["nonce"] + AUTH_DOMAIN_SEPARATOR)
                secrets_to_check.append(("auth_sig_a_prefix", auth_sig_a[:64]))
                secrets_to_check.append(("auth_sig_b_prefix", auth_sig_b[:64]))

                ws_a.send_bytes(encode_frame(build_auth_response("alice", auth_sig_a)))
                ws_b.send_bytes(encode_frame(build_auth_response("bob", auth_sig_b)))

                assert decode_frame(ws_a.receive_bytes()) == {"type": "AUTH_OK", "user_id": "alice"}
                assert decode_frame(ws_b.receive_bytes()) == {"type": "AUTH_OK", "user_id": "bob"}
                assert app.state.connection_manager.is_online("alice")
                assert app.state.connection_manager.is_online("bob")

                ws_a.send_bytes(encode_frame(build_fetch_bundle("bob")))
                fetched_bundle = decode_frame(ws_a.receive_bytes())

                init_msg, alice_state = initiate("alice", alice_sk, fetched_bundle, kem, sig)
                ws_a.send_bytes(encode_frame(init_msg))

                recv_init = decode_frame(ws_b.receive_bytes())
                if recv_init["type"] == "ERROR" and recv_init["code"] == "LOW_KEY_WARNING":
                    recv_init = decode_frame(ws_b.receive_bytes())
                ack_msg, bob_session = respond("bob", recv_init, alice_vk, bob_pool, kem, sig)
                ws_b.send_bytes(encode_frame(ack_msg))

                recv_ack = decode_frame(ws_a.receive_bytes())
                alice_session = finish(alice_state, recv_ack)

                secrets_to_check.append(("k_a2b", bytes(alice_session._send_key)))
                secrets_to_check.append(("k_b2a", bytes(alice_session._recv_key)))

                ws_a.send_bytes(encode_frame(alice_session.encrypt(plaintext_ab)))
                assert bob_session.decrypt(decode_frame(ws_b.receive_bytes())) == plaintext_ab

                ws_b.send_bytes(encode_frame(bob_session.encrypt(plaintext_ba)))
                assert alice_session.decrypt(decode_frame(ws_a.receive_bytes())) == plaintext_ba
    finally:
        app.state.engine.dispose()
        file_handler.flush()
        file_handler.close()
        server_logger.removeHandler(file_handler)
        server_logger.setLevel(prev_level)

    # Read raw database bytes (including WAL if present) and log bytes
    artifact_bytes = bytearray(db_path.read_bytes())
    wal_path = Path(f"{db_path}-wal")
    if wal_path.exists():
        artifact_bytes.extend(wal_path.read_bytes())
    log_bytes = log_path.read_bytes()

    combined = bytes(artifact_bytes) + b"\n" + log_bytes

    for label, secret_bytes in secrets_to_check:
        for encoded in _all_encodings(secret_bytes):
            assert encoded not in combined, f"Secret material '{label}' leaked to DB or logs!"

    # Sanity check: public keys ARE stored in the DB (no false positives)
    assert alice_vk in artifact_bytes
    assert bob_vk in artifact_bytes
