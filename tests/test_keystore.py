"""Unit tests for Phase 2 Day 10: encrypted key store, key pool, TOFU, and safety numbers."""

from __future__ import annotations

from pathlib import Path

import pytest

from crypto import MLDSA65, MLKEMProvider
from protocol.errors import ERR_AEAD_TAG_FAILED, ERR_KEY_PINNING_VIOLATION, KeyStoreError
from protocol.handshake import finish, initiate, respond
from protocol.keystore import ClientKeyStore, compute_safety_number


def test_keystore_round_trip_and_wrong_passphrase_fails(tmp_path: Path) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")
    store_path = tmp_path / "alice.qcks"

    store = ClientKeyStore.create(
        store_path,
        "correct-horse-battery-staple",
        user_id="alice",
        display_name="Alice",
        sig=sig,
        scrypt_n=1024,
    )
    prekeys = store.generate_one_time_keys(3, kem, sig)
    assert len(prekeys) == 3
    assert len(store.one_time_keys) == 3

    loaded = ClientKeyStore.load(store_path, "correct-horse-battery-staple")
    assert loaded.user_id == "alice"
    assert loaded.display_name == "Alice"
    assert loaded.dsa_pk == store.dsa_pk
    assert bytes(loaded.dsa_sk) == bytes(store.dsa_sk)
    assert set(loaded.one_time_keys.keys()) == set(store.one_time_keys.keys())

    # Wrong passphrase fails
    with pytest.raises(KeyStoreError) as exc_info:
        ClientKeyStore.load(store_path, "wrong-passphrase")
    assert exc_info.value.code == ERR_AEAD_TAG_FAILED


def test_keystore_one_time_key_pool_replenish_and_persistent_consume(tmp_path: Path) -> None:
    sig = MLDSA65()
    kem = MLKEMProvider("ML-KEM-768")

    alice_store = ClientKeyStore.create(
        tmp_path / "alice.qcks", "pass-a", "alice", "Alice", sig, scrypt_n=1024
    )
    bob_store = ClientKeyStore.create(
        tmp_path / "bob.qcks", "pass-b", "bob", "Bob", sig, scrypt_n=1024
    )

    bob_prekeys = bob_store.generate_one_time_keys(2, kem, sig)
    assert bob_store.needs_replenish(threshold=3) is True
    assert bob_store.needs_replenish(threshold=2) is False

    # Use one prekey in a real handshake via bob_store.prekey_pool()
    first = bob_prekeys[0]
    bundle = {
        "type": "BUNDLE",
        "user_id": "bob",
        "dsa_pk": bob_store.dsa_pk,
        "key_id": first["key_id"],
        "kem_name": first["kem_name"],
        "kem_pk": first["kem_pk"],
        "signature": first["signature"],
    }
    init_msg, alice_state = initiate("alice", bytes(alice_store.dsa_sk), bundle, kem, sig)
    ack_msg, bob_sess = respond(
        "bob", init_msg, alice_store.dsa_pk, bob_store.prekey_pool(), kem, sig
    )
    alice_sess = finish(alice_state, ack_msg)

    assert bob_sess.decrypt(alice_sess.encrypt(b"persisted-pool-check")) == b"persisted-pool-check"

    # Reload Bob's key store from disk: consumed key must stay deleted
    bob_reloaded = ClientKeyStore.load(tmp_path / "bob.qcks", "pass-b")
    assert first["key_id"] not in bob_reloaded.one_time_keys
    assert len(bob_reloaded.one_time_keys) == 1
    assert bob_reloaded.needs_replenish(threshold=2) is True


def test_tofu_pinning_alert_and_symmetric_safety_number(tmp_path: Path) -> None:
    sig = MLDSA65()
    alice_store = ClientKeyStore.create(
        tmp_path / "alice.qcks", "pass-a", "alice", "Alice", sig, scrypt_n=1024
    )
    bob_vk_1, _ = sig.keygen()
    bob_vk_2, _ = sig.keygen()

    assert alice_store.pin_or_verify_contact("bob", bob_vk_1) == "PINNED_NEW"
    assert alice_store.pin_or_verify_contact("bob", bob_vk_1) == "VERIFIED"

    # Reload and verify persistence
    reloaded = ClientKeyStore.load(tmp_path / "alice.qcks", "pass-a")
    assert reloaded.pin_or_verify_contact("bob", bob_vk_1) == "VERIFIED"

    # Changed contact identity key raises alert
    with pytest.raises(KeyStoreError) as exc_info:
        reloaded.pin_or_verify_contact("bob", bob_vk_2)
    assert exc_info.value.code == ERR_KEY_PINNING_VIOLATION

    # Safety number is symmetric and formatted as 6 groups of 5 digits
    sn_ab = compute_safety_number(alice_store.dsa_pk, bob_vk_1)
    sn_ba = compute_safety_number(bob_vk_1, alice_store.dsa_pk)
    assert sn_ab == sn_ba
    assert len(sn_ab.split(" ")) == 6
    assert all(len(g) == 5 and g.isdigit() for g in sn_ab.split(" "))
    assert reloaded.safety_number_for("bob") == sn_ab

    # Closing wipes secret key bytes in memory
    reloaded.close()
    assert all(b == 0 for b in reloaded.dsa_sk)

