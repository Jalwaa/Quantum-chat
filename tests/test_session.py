"""Unit tests for Phase 2 Day 9: Session encryption, replay window, and rekey triggers."""

from __future__ import annotations

import copy
import os

import pytest

from protocol.errors import (
    ERR_AEAD_TAG_FAILED,
    ERR_REKEY_REQUIRED,
    ERR_REPLAY_DETECTED,
    ERR_SENDER_MISMATCH,
    ERR_SESSION_CLOSED,
    ReplayError,
    SessionError,
)
from protocol.session import Session


def _make_pair(
    *,
    max_messages: int = 1000,
    max_age_seconds: float = 3600.0,
    clock=None,
) -> tuple[Session, Session]:
    sid = os.urandom(16)
    k_a2b = os.urandom(32)
    k_b2a = os.urandom(32)
    kwargs = {"max_messages": max_messages, "max_age_seconds": max_age_seconds}
    if clock is not None:
        kwargs["clock"] = clock
    alice = Session(sid, "alice", "bob", "initiator", k_a2b, k_b2a, **kwargs)
    bob = Session(sid, "bob", "alice", "responder", k_b2a, k_a2b, **kwargs)
    return alice, bob


def test_session_bidirectional_encrypt_decrypt_and_counters() -> None:
    alice, bob = _make_pair()

    m1 = alice.encrypt(b"msg-1")
    m2 = alice.encrypt(b"msg-2")
    assert m1["counter"] == 1
    assert m2["counter"] == 2

    assert bob.decrypt(m1) == b"msg-1"
    assert bob.decrypt(m2) == b"msg-2"

    r1 = bob.encrypt(b"reply-1")
    assert r1["counter"] == 1
    assert alice.decrypt(r1) == b"reply-1"


def test_session_replay_and_out_of_order_below_last_rejected() -> None:
    alice, bob = _make_pair()

    m1 = alice.encrypt(b"msg-1")
    m2 = alice.encrypt(b"msg-2")
    m3 = alice.encrypt(b"msg-3")

    # Accepting m3 jumps last_accepted_counter to 3; m1 and m2 must now be rejected.
    assert bob.decrypt(m3) == b"msg-3"

    with pytest.raises(ReplayError) as exc_replay:
        bob.decrypt(m3)
    assert exc_replay.value.code == ERR_REPLAY_DETECTED

    with pytest.raises(ReplayError):
        bob.decrypt(m2)
    with pytest.raises(ReplayError):
        bob.decrypt(m1)


def test_session_tampered_header_or_ciphertext_rejected_without_poisoning_counter() -> None:
    alice, bob = _make_pair()
    m1 = alice.encrypt(b"legitimate")

    # Tamper counter in header to a huge value — must fail tag check and NOT advance counter
    tampered_counter = copy.deepcopy(m1)
    tampered_counter["counter"] = 9999
    with pytest.raises(SessionError) as exc_info:
        bob.decrypt(tampered_counter)
    assert exc_info.value.code == ERR_AEAD_TAG_FAILED
    assert bob.last_accepted_counter == 0

    # Original m1 must still succeed afterward
    assert bob.decrypt(m1) == b"legitimate"

    # Tamper ciphertext
    m2 = alice.encrypt(b"second")
    tampered_ct = copy.deepcopy(m2)
    buf = bytearray(tampered_ct["ciphertext_tag"])
    buf[0] ^= 0x01
    tampered_ct["ciphertext_tag"] = bytes(buf)
    with pytest.raises(SessionError) as exc_ct:
        bob.decrypt(tampered_ct)
    assert exc_ct.value.code == ERR_AEAD_TAG_FAILED


def test_cross_session_and_cross_direction_rejected() -> None:
    alice1, bob1 = _make_pair()
    alice2, bob2 = _make_pair()

    pkt = alice1.encrypt(b"session1-only")

    # Cross-session use
    with pytest.raises(SessionError) as exc_sid:
        bob2.decrypt(pkt)
    assert exc_sid.value.code == ERR_AEAD_TAG_FAILED

    # Reflection / cross-direction use (Alice feeding her own packet back to Alice)
    with pytest.raises(SessionError) as exc_dir:
        alice1.decrypt(pkt)
    assert exc_dir.value.code == ERR_SENDER_MISMATCH

    # Wrong group_id context
    grp_pkt = alice1.encrypt(b"group-msg", group_id="grp-a")
    with pytest.raises(SessionError):
        bob1.decrypt(grp_pkt, expected_group_id=None)
    with pytest.raises(SessionError):
        bob1.decrypt(grp_pkt, expected_group_id="grp-b")
    assert bob1.decrypt(grp_pkt, expected_group_id="grp-a") == b"group-msg"


def test_rekey_thresholds_and_key_wipe_on_close() -> None:
    now = [1000.0]
    alice, bob = _make_pair(max_messages=3, max_age_seconds=3600.0, clock=lambda: now[0])

    assert alice.needsRekey() is False
    p1 = alice.encrypt(b"1")
    p2 = alice.encrypt(b"2")
    p3 = alice.encrypt(b"3")
    assert alice.needsRekey() is True

    with pytest.raises(SessionError) as exc_rekey:
        alice.encrypt(b"4")
    assert exc_rekey.value.code == ERR_REKEY_REQUIRED

    bob.decrypt(p1)
    bob.decrypt(p2)
    bob.decrypt(p3)
    assert bob.needsRekey() is True

    # Time-based rekey (1 hour elapsed)
    alice_t, _ = _make_pair(max_messages=1000, max_age_seconds=3600.0, clock=lambda: now[0])
    assert alice_t.needsRekey() is False
    now[0] += 3600.0
    assert alice_t.needsRekey() is True

    # Close wipes keys and blocks further operations
    alice.close()
    assert alice.closed is True
    assert all(b == 0 for b in alice._send_key)
    assert all(b == 0 for b in alice._recv_key)
    with pytest.raises(SessionError) as exc_closed:
        alice.encrypt(b"after-close")
    assert exc_closed.value.code == ERR_SESSION_CLOSED

