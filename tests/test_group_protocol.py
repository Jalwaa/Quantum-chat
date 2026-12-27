"""Phase 5 (Day 20-22) unit tests: admin-signed group operations and group AAD binding."""

from __future__ import annotations

import os

import pytest

from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_AEAD_TAG_FAILED, ERR_INVALID_SIGNATURE, FramingError, SessionError
from protocol.group import (
    GroupError,
    GroupState,
    apply_group_op,
    check_group_op_structure,
    group_op_signing_payload,
    sign_group_op,
    verify_group_op,
)
from protocol.messages import build_group_change, build_group_create, decode_frame, encode_frame, validate_message
from protocol.session import Session


@pytest.fixture(scope="module")
def sig() -> MLDSA65:
    return MLDSA65()


@pytest.fixture(scope="module")
def admin_keys(sig: MLDSA65) -> tuple[bytes, bytes]:
    return sig.keygen()


def _create(sig: MLDSA65, sk: bytes, members: list[str], group_id: str = "g1") -> dict:
    unsigned = {"type": "GROUP_CREATE", "group_id": group_id, "epoch": 0, "admin_id": "alice", "members": members}
    return build_group_create(group_id, "alice", members, sign_group_op(unsigned, sk, sig))


def _change(sig: MLDSA65, sk: bytes, op: str, epoch: int, member: str, members: list[str]) -> dict:
    unsigned = {
        "type": op,
        "group_id": "g1",
        "epoch": epoch,
        "admin_id": "alice",
        "member_id": member,
        "members": members,
    }
    return build_group_change(op, "g1", epoch, "alice", member, members, sign_group_op(unsigned, sk, sig))


def test_signing_payload_is_order_independent_and_field_sensitive() -> None:
    base = group_op_signing_payload("GROUP_CREATE", "g1", 0, "alice", ["alice", "bob", "carol"])
    assert base == group_op_signing_payload("GROUP_CREATE", "g1", 0, "alice", ["carol", "alice", "bob"])
    assert base != group_op_signing_payload("GROUP_CREATE", "g2", 0, "alice", ["alice", "bob", "carol"])
    assert base != group_op_signing_payload("GROUP_CREATE", "g1", 1, "alice", ["alice", "bob", "carol"])
    assert base != group_op_signing_payload("GROUP_CREATE", "g1", 0, "alice", ["alice", "bob"])
    with pytest.raises(GroupError):
        group_op_signing_payload("GROUP_CREATE", "g1", 0, "alice", ["alice", "bob", "bob"])


def test_signed_op_roundtrips_through_cbor_and_verifies(sig, admin_keys) -> None:
    pk, sk = admin_keys
    msg = _create(sig, sk, ["bob", "alice", "carol"])
    decoded = decode_frame(encode_frame(msg))
    verify_group_op(decoded, pk, sig)


def test_tampered_member_list_or_wrong_key_fails_verification(sig, admin_keys) -> None:
    pk, sk = admin_keys
    msg = _create(sig, sk, ["alice", "bob", "carol"])

    # A malicious relay slips its own account into the member list.
    tampered = dict(msg, members=["alice", "bob", "carol", "mallory"])
    with pytest.raises(GroupError) as exc:
        verify_group_op(tampered, pk, sig)
    assert exc.value.code == ERR_INVALID_SIGNATURE

    other_pk, _ = sig.keygen()
    with pytest.raises(GroupError):
        verify_group_op(msg, other_pk, sig)


@pytest.mark.parametrize(
    ("msg", "reason"),
    [
        ({"type": "GROUP_CREATE", "group_id": "g", "epoch": 1, "admin_id": "a", "members": ["a", "b"]}, "epoch 0"),
        ({"type": "GROUP_CREATE", "group_id": "g", "epoch": 0, "admin_id": "a", "members": ["b", "c"]}, "admin"),
        ({"type": "GROUP_CREATE", "group_id": "g", "epoch": 0, "admin_id": "a", "members": ["a"]}, "between"),
        (
            {"type": "GROUP_ADD", "group_id": "g", "epoch": 1, "admin_id": "a", "member_id": "c", "members": ["a", "b"]},
            "include the added",
        ),
        (
            {"type": "GROUP_REMOVE", "group_id": "g", "epoch": 1, "admin_id": "a", "member_id": "b", "members": ["a", "b"]},
            "must not include",
        ),
        (
            {"type": "GROUP_REMOVE", "group_id": "g", "epoch": 1, "admin_id": "a", "member_id": "a", "members": ["b", "c"]},
            "admin",
        ),
        (
            {"type": "GROUP_ADD", "group_id": "g", "epoch": 0, "admin_id": "a", "member_id": "c", "members": ["a", "c"]},
            "at least 1",
        ),
    ],
)
def test_structure_rules(msg: dict, reason: str) -> None:
    with pytest.raises(GroupError, match=reason):
        check_group_op_structure(msg)


def test_message_schema_rejects_duplicates_and_missing_signature() -> None:
    with pytest.raises(FramingError):
        validate_message(
            {"type": "GROUP_CREATE", "group_id": "g", "epoch": 0, "admin_id": "a", "members": ["a", "b", "a"], "signature": b"s"}
        )
    with pytest.raises(FramingError):
        validate_message({"type": "GROUP_CREATE", "group_id": "g", "epoch": 0, "admin_id": "a", "members": ["a", "b"]})


def test_apply_rejects_stale_epoch_and_admin_change(sig, admin_keys) -> None:
    _, sk = admin_keys
    state = apply_group_op(None, _create(sig, sk, ["alice", "bob", "carol"]))
    assert state == GroupState("g1", "alice", 0, frozenset({"alice", "bob", "carol"}))

    removed = apply_group_op(state, _change(sig, sk, "GROUP_REMOVE", 1, "carol", ["alice", "bob"]))
    assert removed.members == frozenset({"alice", "bob"}) and removed.epoch == 1

    # Replaying the older CREATE (epoch 0) after the removal must not resurrect carol.
    with pytest.raises(GroupError, match="Stale"):
        apply_group_op(removed, _create(sig, sk, ["alice", "bob", "carol"]))

    hijack = {
        "type": "GROUP_ADD",
        "group_id": "g1",
        "epoch": 2,
        "admin_id": "mallory",
        "member_id": "carol",
        "members": ["alice", "bob", "carol", "mallory"],
        "signature": b"x",
    }
    with pytest.raises(GroupError, match="admin"):
        apply_group_op(removed, hijack)


def test_full_snapshot_lets_a_member_skip_missed_epochs(sig, admin_keys) -> None:
    _, sk = admin_keys
    state = apply_group_op(None, _create(sig, sk, ["alice", "bob", "carol"]))
    # bob missed epochs 1-2 but the epoch-3 snapshot carries the full member list.
    later = apply_group_op(state, _change(sig, sk, "GROUP_ADD", 3, "erin", ["alice", "bob", "erin"]))
    assert later.members == frozenset({"alice", "bob", "erin"}) and later.epoch == 3


def _session_pair() -> tuple[Session, Session]:
    sid = os.urandom(16)
    k_ab, k_ba = os.urandom(32), os.urandom(32)
    alice = Session(sid, "alice", "bob", "initiator", k_ab, k_ba)
    bob = Session(sid, "bob", "alice", "responder", k_ba, k_ab)
    return alice, bob


def test_group_message_cannot_be_replayed_into_another_group() -> None:
    alice, bob = _session_pair()
    packet = alice.encrypt(b"for group A only", group_id="group-a")

    # An attacker relabels the packet for group B. The receiver decrypts with the
    # group_id in the header, which is bound into the AES-GCM AAD, so the tag fails.
    relabelled = dict(packet, group_id="group-b")
    with pytest.raises(SessionError) as exc:
        bob.decrypt(relabelled, expected_group_id="group-b")
    assert exc.value.code == ERR_AEAD_TAG_FAILED

    # Relabelling a group message as a 1:1 message fails the same way.
    with pytest.raises(SessionError):
        bob.decrypt(dict(packet, group_id=None), expected_group_id=None)

    assert bob.decrypt(packet, expected_group_id="group-a") == b"for group A only"
