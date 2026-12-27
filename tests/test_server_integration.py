"""Day 14: End-to-end server integration test with real Phase 1 crypto and Phase 2 protocol."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_FRAME_TOO_LARGE, ERR_SENDER_MISMATCH
from protocol.handshake import LocalPrekey, create_bundle, finish, initiate, respond
from protocol.messages import (
    build_auth_response,
    build_data,
    build_fetch_bundle,
    build_register,
    decode_frame,
    encode_frame,
)
from server.config import AUTH_DOMAIN_SEPARATOR, ServerConfig
from server.main import create_app
from server.models import OneTimeKey


@pytest.fixture()
def integration_app(tmp_path: Path):
    db_path = tmp_path / "integration.db"
    cfg = ServerConfig(
        database_url=f"sqlite:///{db_path}",
        low_key_threshold=1,
    )
    app = create_app(cfg)
    yield app
    app.state.engine.dispose()


def _create_user_identity_and_prekeys(
    user_id: str,
    kem: MLKEMProvider,
    sig: MLDSA65,
    count: int = 3,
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
            key_id=f"{user_id}-prekey-{i}",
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


def test_full_end_to_end_messaging_milestone_m1(integration_app) -> None:
    """Verify full flow: register -> auth -> fetch -> handshake -> bidirectional E2EE DATA."""
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")

    alice_vk, alice_sk, alice_prekeys, _ = _create_user_identity_and_prekeys("alice", kem, sig, 2)
    bob_vk, bob_sk, bob_prekeys, bob_pool = _create_user_identity_and_prekeys("bob", kem, sig, 2)

    with TestClient(integration_app) as client:
        with client.websocket_connect("/ws") as ws_alice, client.websocket_connect("/ws") as ws_bob:
            # Step 1 & 2: Challenge, Register, and Authenticate both clients
            ch_alice = decode_frame(ws_alice.receive_bytes())
            ch_bob = decode_frame(ws_bob.receive_bytes())
            assert ch_alice["type"] == "AUTH_CHALLENGE"
            assert ch_bob["type"] == "AUTH_CHALLENGE"

            ws_alice.send_bytes(
                encode_frame(build_register("alice", "Alice", alice_vk, alice_prekeys))
            )
            ws_bob.send_bytes(
                encode_frame(build_register("bob", "Bob", bob_vk, bob_prekeys))
            )

            sig_alice = sig.sign(alice_sk, ch_alice["nonce"] + AUTH_DOMAIN_SEPARATOR)
            sig_bob = sig.sign(bob_sk, ch_bob["nonce"] + AUTH_DOMAIN_SEPARATOR)
            ws_alice.send_bytes(encode_frame(build_auth_response("alice", sig_alice)))
            ws_bob.send_bytes(encode_frame(build_auth_response("bob", sig_bob)))

            # Ensure server has finished processing both registrations and authentications
            for _ in range(100):
                if (
                    integration_app.state.connection_manager.is_online("alice")
                    and integration_app.state.connection_manager.is_online("bob")
                ):
                    break
                time.sleep(0.01)

            # Step 3: Alice fetches Bob's one-time key bundle
            ws_alice.send_bytes(encode_frame(build_fetch_bundle("bob")))
            bundle = decode_frame(ws_alice.receive_bytes())
            assert bundle["type"] == "BUNDLE"
            assert bundle["user_id"] == "bob"
            fetched_key_id = bundle["key_id"]

            assert integration_app.state.connection_manager.is_online("alice")
            assert integration_app.state.connection_manager.is_online("bob")

            with integration_app.state.session_factory() as db:
                key_row = db.scalar(
                    select(OneTimeKey).where(
                        OneTimeKey.user_id == "bob",
                        OneTimeKey.key_id == fetched_key_id,
                    )
                )
                assert key_row is not None
                assert key_row.consumed is True

            # Step 4: Alice initiates Phase 2 handshake and sends HANDSHAKE_INIT
            init_msg, alice_state = initiate("alice", alice_sk, bundle, kem, sig)
            ws_alice.send_bytes(encode_frame(init_msg))

            # Step 5: Bob receives HANDSHAKE_INIT, responds, and sends HANDSHAKE_ACK
            recv_init = decode_frame(ws_bob.receive_bytes())
            assert recv_init == init_msg
            ack_msg, bob_session = respond("bob", recv_init, alice_vk, bob_pool, kem, sig)
            assert fetched_key_id not in bob_pool
            ws_bob.send_bytes(encode_frame(ack_msg))

            # Step 6: Alice receives HANDSHAKE_ACK and finishes handshake
            recv_ack = decode_frame(ws_alice.receive_bytes())
            assert recv_ack == ack_msg
            alice_session = finish(alice_state, recv_ack)

            assert alice_session.session_id == bob_session.session_id
            assert bytes(alice_session._send_key) == bytes(bob_session._recv_key)
            assert bytes(bob_session._send_key) == bytes(alice_session._recv_key)

            # Step 7: Bidirectional encrypted DATA exchange through relay
            pt_ab = b"Hello Bob! Post-quantum ML-KEM-768 + AES-256-GCM works!"
            data_ab = alice_session.encrypt(pt_ab)
            ws_alice.send_bytes(encode_frame(data_ab))
            forwarded_ab = decode_frame(ws_bob.receive_bytes())
            assert bob_session.decrypt(forwarded_ab) == pt_ab

            pt_ba = b"Hello Alice! Decrypted and verified cleanly."
            data_ba = bob_session.encrypt(pt_ba)
            ws_bob.send_bytes(encode_frame(data_ba))
            forwarded_ba = decode_frame(ws_alice.receive_bytes())
            assert alice_session.decrypt(forwarded_ba) == pt_ba

            # Step 8: Security checks on active session (spoofing + oversized)
            spoofed = build_data(
                session_id=alice_session.session_id,
                sender="bob",
                receiver="bob",
                group_id=None,
                counter=99,
                nonce=b"\x00" * 12,
                ciphertext_tag=b"\x00" * 32,
            )
            ws_alice.send_bytes(encode_frame(spoofed))
            spoof_err = decode_frame(ws_alice.receive_bytes())
            assert spoof_err["code"] == ERR_SENDER_MISMATCH

            ws_alice.send_bytes(b"Z" * (integration_app.state.config.max_frame_size + 1))
            size_err = decode_frame(ws_alice.receive_bytes())
            assert size_err["code"] == ERR_FRAME_TOO_LARGE
