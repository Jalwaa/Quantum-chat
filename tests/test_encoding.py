"""Unit tests for Phase 2 Day 7: canonical encoding and CBOR message framing."""

from __future__ import annotations

import os

import cbor2
import pytest

from protocol.encoding import (
    build_data_aad,
    build_init_signed_payload,
    build_transcript_hash,
    enc,
)
from protocol.errors import ERR_FRAME_TOO_LARGE, FramingError, ProtocolError
from protocol.messages import (
    build_auth_challenge,
    build_auth_response,
    build_bundle,
    build_data,
    build_error,
    build_fetch_bundle,
    build_handshake_ack,
    build_handshake_init,
    build_register,
    decode_frame,
    encode_frame,
)


def test_canonical_encoding_is_unambiguous() -> None:
    assert enc(b"ab", b"c") != enc(b"a", b"bc")
    assert enc("ab", "c") != enc("a", "bc")
    assert enc("alice", 1) != enc("alice\x00\x00\x00\x00\x00\x00\x00\x01")
    assert enc(b"", b"x") != enc(b"x")


def test_canonical_encoding_rejects_invalid_types() -> None:
    with pytest.raises(ProtocolError):
        enc(True)  # type: ignore[arg-type]

    with pytest.raises(ProtocolError):
        enc(-1)

    with pytest.raises(ProtocolError):
        enc({"bad": "type"})  # type: ignore[arg-type]


def test_transcript_and_aad_helpers_bind_all_fields() -> None:
    p1 = build_init_signed_payload("alice", "bob", "k1", b"ct", b"pk", 1700000000)
    p2 = build_init_signed_payload("alice", "bob", "k1", b"ct", b"pk2", 1700000000)
    assert p1 != p2

    th1 = build_transcript_hash("alice", "bob", "k1", "ML-KEM-768", "ML-DSA-65", b"pk", b"ct")
    th2 = build_transcript_hash("alice", "bob", "k1", "ML-KEM-512", "ML-DSA-65", b"pk", b"ct")
    assert len(th1) == 32
    assert th1 != th2

    aad1 = build_data_aad("DATA", b"\x01" * 16, "alice", "bob", None, 1)
    aad2 = build_data_aad("DATA", b"\x01" * 16, "alice", "bob", "grp1", 1)
    assert aad1 != aad2

    with pytest.raises(ProtocolError):
        build_data_aad("DATA", b"\x01" * 16, "alice", "bob", None, 0)


@pytest.mark.parametrize(
    "msg",
    [
        build_auth_challenge(os.urandom(32)),
        build_auth_response("alice", b"sig-bytes"),
        build_register(
            "alice",
            "Alice",
            b"dsa-pk",
            [{"key_id": "k1", "kem_name": "ML-KEM-768", "kem_pk": b"pk", "signature": b"sig"}],
        ),
        build_fetch_bundle("bob"),
        build_bundle("bob", b"dsa-pk", "k1", "ML-KEM-768", b"kem-pk", b"sig"),
        build_handshake_init("alice", "bob", "k1", b"ct", 1700000000, b"sig"),
        build_handshake_ack("bob", "alice", b"\xaa" * 16, b"\xbb" * 12, b"\xcc" * 23),
        build_data(b"\xaa" * 16, "alice", "bob", None, 1, b"\xbb" * 12, b"\xcc" * 32),
        build_data(b"\xaa" * 16, "alice", "bob", "group-1", 42, b"\xbb" * 12, b"\xcc" * 32),
        build_error("ERR_REPLAY_DETECTED", "Replay detected"),
    ],
)
def test_cbor_message_round_trip(msg: dict[str, object]) -> None:
    frame = encode_frame(msg)
    decoded = decode_frame(frame)
    assert decoded == msg


def test_malformed_and_oversized_frames_rejected() -> None:
    # Empty or invalid CBOR
    with pytest.raises(FramingError):
        decode_frame(b"")
    with pytest.raises(FramingError):
        decode_frame(b"\xff\xff\xfe")
    with pytest.raises(FramingError):
        decode_frame(cbor2.dumps(["not", "a", "dict"]))

    # Unknown message type
    with pytest.raises(FramingError):
        decode_frame(cbor2.dumps({"type": "UNKNOWN"}))

    # Extra or missing fields
    with pytest.raises(FramingError):
        decode_frame(cbor2.dumps({"type": "FETCH_BUNDLE", "target_user_id": "bob", "extra": 1}))
    with pytest.raises(FramingError):
        decode_frame(cbor2.dumps({"type": "FETCH_BUNDLE"}))

    # Invalid counter / nonce / session_id lengths
    with pytest.raises(FramingError):
        decode_frame(
            cbor2.dumps(
                {
                    "type": "DATA",
                    "session_id": b"short",
                    "sender": "alice",
                    "receiver": "bob",
                    "group_id": None,
                    "counter": 1,
                    "nonce": b"\x00" * 12,
                    "ciphertext_tag": b"\x00" * 16,
                }
            )
        )
    with pytest.raises(FramingError):
        decode_frame(
            cbor2.dumps(
                {
                    "type": "DATA",
                    "session_id": b"\x00" * 16,
                    "sender": "alice",
                    "receiver": "bob",
                    "group_id": None,
                    "counter": 0,
                    "nonce": b"\x00" * 12,
                    "ciphertext_tag": b"\x00" * 16,
                }
            )
        )

    # Frame exceeding max_frame_size on both encode and decode
    oversized_msg = build_error("ERR_TEST", "x" * 2048)
    with pytest.raises(FramingError) as exc_info:
        encode_frame(oversized_msg, max_frame_size=512)
    assert exc_info.value.code == ERR_FRAME_TOO_LARGE

    frame = encode_frame(oversized_msg)
    with pytest.raises(FramingError) as exc_info_dec:
        decode_frame(frame, max_frame_size=512)
    assert exc_info_dec.value.code == ERR_FRAME_TOO_LARGE

