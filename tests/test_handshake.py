"""Unit tests for Phase 2 Day 8: in-memory authenticated handshake state machine."""

from __future__ import annotations

import copy
import os

import pytest

from crypto import ECDHKEM, Ed25519, MLDSA65, MLKEMProvider, RSAKEM
from protocol.errors import (
    ERR_AEAD_TAG_FAILED,
    ERR_INVALID_SIGNATURE,
    ERR_KEY_CONSUMED_OR_MISSING,
    ERR_TIMESTAMP_OUT_OF_RANGE,
    HandshakeError,
)
from protocol.handshake import LocalPrekey, create_bundle, finish, initiate, respond


@pytest.mark.parametrize(
    ("kem_factory", "sig_factory"),
    [
        (lambda: MLKEMProvider("ML-KEM-512"), MLDSA65),
        (lambda: MLKEMProvider("ML-KEM-768"), MLDSA65),
        (lambda: MLKEMProvider("ML-KEM-1024"), MLDSA65),
        (lambda: MLKEMProvider("ML-KEM-768"), Ed25519),
        (lambda: RSAKEM("RSA-2048"), Ed25519),
        (lambda: RSAKEM("RSA-3072"), Ed25519),
        (lambda: ECDHKEM("X25519"), Ed25519),
        (lambda: ECDHKEM("P-256"), Ed25519),
    ],
)
def test_handshake_round_trip_across_all_providers(kem_factory, sig_factory) -> None:
    kem = kem_factory()
    sig = sig_factory()

    alice_vk, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()

    bundle, bob_prekey = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="key-1")
    bob_pool: dict[str, LocalPrekey] = {bob_prekey.key_id: bob_prekey}

    init_msg, alice_state = initiate("alice", alice_sk, bundle, kem, sig, now=1700000000)
    ack_msg, bob_session = respond(
        "bob", init_msg, alice_vk, bob_pool, kem, sig, now=1700000010
    )
    alice_session = finish(alice_state, ack_msg)

    # One-time key deleted immediately after respond()
    assert "key-1" not in bob_pool
    assert all(b == 0 for b in bob_prekey.kem_sk)

    # Identical session IDs and directional key agreement verified via DATA exchange
    assert alice_session.session_id == bob_session.session_id
    pkt_ab = alice_session.encrypt(b"hello bob")
    assert bob_session.decrypt(pkt_ab) == b"hello bob"
    pkt_ba = bob_session.encrypt(b"hello alice")
    assert alice_session.decrypt(pkt_ba) == b"hello alice"


def test_swapped_kem_pk_in_bundle_rejected() -> None:
    kem = MLKEMProvider("ML-KEM-768")
    sig = MLDSA65()
    _, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()
    attacker_pk, _ = kem.keygen()

    bundle, _ = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="k1")
    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["kem_pk"] = attacker_pk

    with pytest.raises(HandshakeError) as exc_info:
        initiate("alice", alice_sk, tampered_bundle, kem, sig)
    assert exc_info.value.code == ERR_INVALID_SIGNATURE


def test_swapped_kem_pk_after_bundle_verification_fails_on_respond() -> None:
    kem = MLKEMProvider("ML-KEM-768")
    sig = MLDSA65()
    alice_vk, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()

    bundle, bob_prekey = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="k1")
    # Attacker replaces Bob's stored kem_pk with a different valid key before respond()
    other_pk, _ = kem.keygen()
    bob_pool = {
        "k1": LocalPrekey(
            key_id="k1",
            kem_name=bob_prekey.kem_name,
            kem_pk=other_pk,
            kem_sk=bob_prekey.kem_sk,
            signature=bob_prekey.signature,
        )
    }

    init_msg, _ = initiate("alice", alice_sk, bundle, kem, sig, now=1700000000)
    with pytest.raises(HandshakeError) as exc_info:
        respond("bob", init_msg, alice_vk, bob_pool, kem, sig, now=1700000005)
    assert exc_info.value.code == ERR_INVALID_SIGNATURE


def test_wrong_key_id_fails() -> None:
    kem = MLKEMProvider("ML-KEM-768")
    sig = MLDSA65()
    alice_vk, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()

    bundle, bob_prekey = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="k-real")
    bob_pool = {bob_prekey.key_id: bob_prekey}
    init_msg, _ = initiate("alice", alice_sk, bundle, kem, sig, now=1700000000)

    bad_init = copy.deepcopy(init_msg)
    bad_init["key_id"] = "k-nonexistent"

    with pytest.raises(HandshakeError) as exc_info:
        respond("bob", bad_init, alice_vk, bob_pool, kem, sig, now=1700000005)
    assert exc_info.value.code == ERR_KEY_CONSUMED_OR_MISSING


def test_stale_timestamp_fails() -> None:
    kem = MLKEMProvider("ML-KEM-768")
    sig = MLDSA65()
    alice_vk, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()

    bundle, bob_prekey = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="k1")
    bob_pool = {bob_prekey.key_id: bob_prekey}
    init_msg, _ = initiate("alice", alice_sk, bundle, kem, sig, now=1700000000)

    with pytest.raises(HandshakeError) as exc_info:
        respond("bob", init_msg, alice_vk, bob_pool, kem, sig, now=1700000301)
    assert exc_info.value.code == ERR_TIMESTAMP_OUT_OF_RANGE


def test_replayed_init_fails_because_sk_b_deleted() -> None:
    kem = MLKEMProvider("ML-KEM-768")
    sig = MLDSA65()
    alice_vk, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()

    bundle, bob_prekey = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="k1")
    bob_pool = {bob_prekey.key_id: bob_prekey}
    init_msg, _ = initiate("alice", alice_sk, bundle, kem, sig, now=1700000000)

    respond("bob", init_msg, alice_vk, bob_pool, kem, sig, now=1700000010)

    with pytest.raises(HandshakeError) as exc_info:
        respond("bob", init_msg, alice_vk, bob_pool, kem, sig, now=1700000015)
    assert exc_info.value.code == ERR_KEY_CONSUMED_OR_MISSING


def test_forged_ack_fails() -> None:
    kem = MLKEMProvider("ML-KEM-768")
    sig = MLDSA65()
    alice_vk, alice_sk = sig.keygen()
    bob_vk, bob_sk = sig.keygen()

    bundle, bob_prekey = create_bundle("bob", kem, sig, bob_vk, bob_sk, key_id="k1")
    bob_pool = {bob_prekey.key_id: bob_prekey}
    init_msg, alice_state = initiate("alice", alice_sk, bundle, kem, sig, now=1700000000)
    ack_msg, _ = respond("bob", init_msg, alice_vk, bob_pool, kem, sig, now=1700000010)

    forged_ack = copy.deepcopy(ack_msg)
    bad_conf = bytearray(forged_ack["confirmation"])
    bad_conf[-1] ^= 0xFF
    forged_ack["confirmation"] = bytes(bad_conf)

    with pytest.raises(HandshakeError) as exc_info:
        finish(alice_state, forged_ack)
    assert exc_info.value.code == ERR_AEAD_TAG_FAILED

    # Also fail if an attacker crafts a completely random confirmation
    random_ack = copy.deepcopy(ack_msg)
    random_ack["confirmation"] = os.urandom(23)
    with pytest.raises(HandshakeError) as exc_info2:
        finish(alice_state, random_ack)
    assert exc_info2.value.code == ERR_AEAD_TAG_FAILED

