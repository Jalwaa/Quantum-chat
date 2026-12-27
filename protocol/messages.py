"""CBOR wire message framing and strict schema validation (SPEC Section 6)."""

from __future__ import annotations

from typing import Any

import cbor2

from protocol.errors import ERR_FRAME_TOO_LARGE, ERR_MALFORMED_FRAME, FramingError

# 1 MiB frame cap accommodates REGISTER batches (~100 ML-KEM-768 prekeys ≈ 460 KB)
# while preventing memory-exhaustion frames.
DEFAULT_MAX_FRAME_SIZE = 1024 * 1024
MAX_ID_LENGTH = 256
MAX_PREKEYS_PER_REGISTER = 200
MAX_GROUP_MEMBERS = 256
MAX_UINT64 = 0xFFFFFFFFFFFFFFFF

SESSION_ID_SIZE = 16
NONCE_SIZE = 12
AEAD_TAG_SIZE = 16

MESSAGE_TYPES: frozenset[str] = frozenset(
    {
        "AUTH_CHALLENGE",
        "AUTH_RESPONSE",
        "AUTH_OK",
        "REGISTER",
        "FETCH_BUNDLE",
        "BUNDLE",
        "FETCH_IDENTITY",
        "IDENTITY",
        "HANDSHAKE_INIT",
        "HANDSHAKE_ACK",
        "DATA",
        "GROUP_CREATE",
        "GROUP_ADD",
        "GROUP_REMOVE",
        "GROUP_DATA",
        "ERROR",
    }
)


def _require_non_empty_str(obj: dict[str, Any], key: str, max_len: int = MAX_ID_LENGTH) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val or len(val.encode("utf-8")) > max_len:
        raise FramingError(f"Field '{key}' must be a non-empty string (<= {max_len} UTF-8 bytes).")
    return val


def _require_optional_str(obj: dict[str, Any], key: str, max_len: int = MAX_ID_LENGTH) -> str | None:
    val = obj.get(key)
    if val is None or val == "":
        return None
    if not isinstance(val, str) or len(val.encode("utf-8")) > max_len:
        raise FramingError(f"Field '{key}' must be a string (<= {max_len} UTF-8 bytes) or None.")
    return val


def _require_bytes(
    obj: dict[str, Any],
    key: str,
    *,
    exact_len: int | None = None,
    min_len: int = 1,
) -> bytes:
    val = obj.get(key)
    if not isinstance(val, bytes):
        raise FramingError(f"Field '{key}' must be bytes.")
    if exact_len is not None:
        if len(val) != exact_len:
            raise FramingError(f"Field '{key}' must be exactly {exact_len} bytes, got {len(val)}.")
    elif len(val) < min_len:
        raise FramingError(f"Field '{key}' must be at least {min_len} bytes, got {len(val)}.")
    return val


def _require_uint64(obj: dict[str, Any], key: str, *, min_value: int = 0) -> int:
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, int) or val < min_value or val > MAX_UINT64:
        raise FramingError(f"Field '{key}' must be an integer in [{min_value}, {MAX_UINT64}].")
    return val


def _check_exact_keys(obj: dict[str, Any], expected: set[str], context: str) -> None:
    actual = set(obj.keys())
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise FramingError(
            f"Invalid keys for {context}: missing={missing}, unexpected={extra}."
        )


def _require_member_list(obj: dict[str, Any], context: str) -> list[str]:
    members = obj.get("members")
    if not isinstance(members, list) or not members or len(members) > MAX_GROUP_MEMBERS:
        raise FramingError(
            f"{context} 'members' must be a non-empty list of at most {MAX_GROUP_MEMBERS} user_ids."
        )
    validated: list[str] = []
    for m in members:
        if not isinstance(m, str) or not m or len(m.encode("utf-8")) > MAX_ID_LENGTH:
            raise FramingError("Each group member ID must be a non-empty string.")
        validated.append(m)
    if len(set(validated)) != len(validated):
        raise FramingError(f"{context} 'members' must not contain duplicates.")
    return validated


def _validate_prekey_entry(entry: Any) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise FramingError("Each prekey entry must be a dict.")
    _check_exact_keys(entry, {"key_id", "kem_name", "kem_pk", "signature"}, "prekey")
    return {
        "key_id": _require_non_empty_str(entry, "key_id"),
        "kem_name": _require_non_empty_str(entry, "kem_name", max_len=64),
        "kem_pk": _require_bytes(entry, "kem_pk", min_len=1),
        "signature": _require_bytes(entry, "signature", min_len=1),
    }


def validate_message(msg: Any) -> dict[str, Any]:
    """Validate a decoded protocol message dict against SPEC Section 6."""
    if not isinstance(msg, dict):
        raise FramingError("Protocol message must be a CBOR map/dict.")
    if not all(isinstance(k, str) for k in msg.keys()):
        raise FramingError("All protocol message keys must be strings.")

    msg_type = msg.get("type")
    if not isinstance(msg_type, str) or msg_type not in MESSAGE_TYPES:
        raise FramingError(f"Unknown or missing message type: {msg_type!r}.")

    if msg_type == "AUTH_CHALLENGE":
        _check_exact_keys(msg, {"type", "nonce"}, msg_type)
        return {
            "type": msg_type,
            "nonce": _require_bytes(msg, "nonce", min_len=16),
        }

    if msg_type == "AUTH_RESPONSE":
        _check_exact_keys(msg, {"type", "user_id", "signature"}, msg_type)
        return {
            "type": msg_type,
            "user_id": _require_non_empty_str(msg, "user_id"),
            "signature": _require_bytes(msg, "signature", min_len=1),
        }

    if msg_type == "AUTH_OK":
        _check_exact_keys(msg, {"type", "user_id"}, msg_type)
        return {
            "type": msg_type,
            "user_id": _require_non_empty_str(msg, "user_id"),
        }

    if msg_type == "REGISTER":
        _check_exact_keys(msg, {"type", "user_id", "display_name", "dsa_pk", "prekeys"}, msg_type)
        prekeys = msg.get("prekeys")
        if not isinstance(prekeys, list) or len(prekeys) > MAX_PREKEYS_PER_REGISTER:
            raise FramingError(
                f"Field 'prekeys' must be a list of at most {MAX_PREKEYS_PER_REGISTER} items."
            )
        return {
            "type": msg_type,
            "user_id": _require_non_empty_str(msg, "user_id"),
            "display_name": _require_non_empty_str(msg, "display_name", max_len=256),
            "dsa_pk": _require_bytes(msg, "dsa_pk", min_len=1),
            "prekeys": [_validate_prekey_entry(pk) for pk in prekeys],
        }

    if msg_type == "FETCH_BUNDLE":
        _check_exact_keys(msg, {"type", "target_user_id"}, msg_type)
        return {
            "type": msg_type,
            "target_user_id": _require_non_empty_str(msg, "target_user_id"),
        }

    if msg_type == "FETCH_IDENTITY":
        _check_exact_keys(msg, {"type", "target_user_id"}, msg_type)
        return {
            "type": msg_type,
            "target_user_id": _require_non_empty_str(msg, "target_user_id"),
        }

    if msg_type == "IDENTITY":
        _check_exact_keys(msg, {"type", "user_id", "display_name", "dsa_pk"}, msg_type)
        return {
            "type": msg_type,
            "user_id": _require_non_empty_str(msg, "user_id"),
            "display_name": _require_non_empty_str(msg, "display_name", max_len=256),
            "dsa_pk": _require_bytes(msg, "dsa_pk", min_len=1),
        }

    if msg_type == "BUNDLE":
        _check_exact_keys(
            msg,
            {"type", "user_id", "dsa_pk", "key_id", "kem_name", "kem_pk", "signature"},
            msg_type,
        )
        return {
            "type": msg_type,
            "user_id": _require_non_empty_str(msg, "user_id"),
            "dsa_pk": _require_bytes(msg, "dsa_pk", min_len=1),
            "key_id": _require_non_empty_str(msg, "key_id"),
            "kem_name": _require_non_empty_str(msg, "kem_name", max_len=64),
            "kem_pk": _require_bytes(msg, "kem_pk", min_len=1),
            "signature": _require_bytes(msg, "signature", min_len=1),
        }

    if msg_type == "HANDSHAKE_INIT":
        _check_exact_keys(
            msg,
            {"type", "from", "to", "key_id", "ct", "timestamp", "signature"},
            msg_type,
        )
        return {
            "type": msg_type,
            "from": _require_non_empty_str(msg, "from"),
            "to": _require_non_empty_str(msg, "to"),
            "key_id": _require_non_empty_str(msg, "key_id"),
            "ct": _require_bytes(msg, "ct", min_len=1),
            "timestamp": _require_uint64(msg, "timestamp", min_value=0),
            "signature": _require_bytes(msg, "signature", min_len=1),
        }

    if msg_type == "HANDSHAKE_ACK":
        _check_exact_keys(
            msg,
            {"type", "from", "to", "session_id", "nonce", "confirmation"},
            msg_type,
        )
        return {
            "type": msg_type,
            "from": _require_non_empty_str(msg, "from"),
            "to": _require_non_empty_str(msg, "to"),
            "session_id": _require_bytes(msg, "session_id", exact_len=SESSION_ID_SIZE),
            "nonce": _require_bytes(msg, "nonce", exact_len=NONCE_SIZE),
            "confirmation": _require_bytes(msg, "confirmation", min_len=AEAD_TAG_SIZE),
        }

    if msg_type == "DATA":
        _check_exact_keys(
            msg,
            {"type", "session_id", "sender", "receiver", "group_id", "counter", "nonce", "ciphertext_tag"},
            msg_type,
        )
        return {
            "type": msg_type,
            "session_id": _require_bytes(msg, "session_id", exact_len=SESSION_ID_SIZE),
            "sender": _require_non_empty_str(msg, "sender"),
            "receiver": _require_non_empty_str(msg, "receiver"),
            "group_id": _require_optional_str(msg, "group_id"),
            "counter": _require_uint64(msg, "counter", min_value=1),
            "nonce": _require_bytes(msg, "nonce", exact_len=NONCE_SIZE),
            "ciphertext_tag": _require_bytes(msg, "ciphertext_tag", min_len=AEAD_TAG_SIZE),
        }

    if msg_type == "GROUP_CREATE":
        _check_exact_keys(
            msg, {"type", "group_id", "epoch", "admin_id", "members", "signature"}, msg_type
        )
        return {
            "type": msg_type,
            "group_id": _require_non_empty_str(msg, "group_id"),
            "epoch": _require_uint64(msg, "epoch", min_value=0),
            "admin_id": _require_non_empty_str(msg, "admin_id"),
            "members": _require_member_list(msg, msg_type),
            "signature": _require_bytes(msg, "signature", min_len=1),
        }

    if msg_type in ("GROUP_ADD", "GROUP_REMOVE"):
        # ``members`` is the complete member list *after* the change, so every recipient
        # (including a newly added member) receives a full, admin-signed snapshot.
        _check_exact_keys(
            msg,
            {"type", "group_id", "epoch", "admin_id", "member_id", "members", "signature"},
            msg_type,
        )
        return {
            "type": msg_type,
            "group_id": _require_non_empty_str(msg, "group_id"),
            "epoch": _require_uint64(msg, "epoch", min_value=0),
            "admin_id": _require_non_empty_str(msg, "admin_id"),
            "member_id": _require_non_empty_str(msg, "member_id"),
            "members": _require_member_list(msg, msg_type),
            "signature": _require_bytes(msg, "signature", min_len=1),
        }

    if msg_type == "GROUP_DATA":
        _check_exact_keys(msg, {"type", "group_id", "epoch", "sender", "payload"}, msg_type)
        return {
            "type": msg_type,
            "group_id": _require_non_empty_str(msg, "group_id"),
            "epoch": _require_uint64(msg, "epoch", min_value=0),
            "sender": _require_non_empty_str(msg, "sender"),
            "payload": _require_bytes(msg, "payload", min_len=1),
        }

    # ERROR
    _check_exact_keys(msg, {"type", "code", "message"}, msg_type)
    return {
        "type": msg_type,
        "code": _require_non_empty_str(msg, "code", max_len=128),
        "message": _require_non_empty_str(msg, "message", max_len=4096),
    }


def encode_frame(msg: dict[str, Any], max_frame_size: int = DEFAULT_MAX_FRAME_SIZE) -> bytes:
    """Validate ``msg`` and serialize it to a CBOR binary frame within ``max_frame_size``."""
    validated = validate_message(msg)
    try:
        frame = cbor2.dumps(validated)
    except Exception as exc:
        raise FramingError(f"CBOR encoding failed: {exc}", code=ERR_MALFORMED_FRAME) from exc

    if len(frame) > max_frame_size:
        raise FramingError(
            f"Encoded frame size {len(frame)} exceeds maximum {max_frame_size} bytes.",
            code=ERR_FRAME_TOO_LARGE,
        )
    return frame


def decode_frame(frame: bytes, max_frame_size: int = DEFAULT_MAX_FRAME_SIZE) -> dict[str, Any]:
    """Decode a CBOR binary frame and strictly validate its structure and size."""
    if not isinstance(frame, (bytes, bytearray, memoryview)):
        raise FramingError("Frame must be bytes.", code=ERR_MALFORMED_FRAME)
    raw = bytes(frame)
    if not raw:
        raise FramingError("Frame cannot be empty.", code=ERR_MALFORMED_FRAME)
    if len(raw) > max_frame_size:
        raise FramingError(
            f"Incoming frame size {len(raw)} exceeds maximum {max_frame_size} bytes.",
            code=ERR_FRAME_TOO_LARGE,
        )
    try:
        decoded = cbor2.loads(raw)
    except Exception as exc:
        raise FramingError(f"Malformed CBOR frame: {exc}", code=ERR_MALFORMED_FRAME) from exc

    return validate_message(decoded)


# Convenience message builders matching SPEC Section 6
def build_auth_challenge(nonce: bytes) -> dict[str, Any]:
    return validate_message({"type": "AUTH_CHALLENGE", "nonce": nonce})


def build_auth_response(user_id: str, signature: bytes) -> dict[str, Any]:
    return validate_message({"type": "AUTH_RESPONSE", "user_id": user_id, "signature": signature})


def build_auth_ok(user_id: str) -> dict[str, Any]:
    return validate_message({"type": "AUTH_OK", "user_id": user_id})


def build_register(
    user_id: str,
    display_name: str,
    dsa_pk: bytes,
    prekeys: list[dict[str, Any]],
) -> dict[str, Any]:
    return validate_message(
        {
            "type": "REGISTER",
            "user_id": user_id,
            "display_name": display_name,
            "dsa_pk": dsa_pk,
            "prekeys": prekeys,
        }
    )


def build_fetch_bundle(target_user_id: str) -> dict[str, Any]:
    return validate_message({"type": "FETCH_BUNDLE", "target_user_id": target_user_id})


def build_fetch_identity(target_user_id: str) -> dict[str, Any]:
    return validate_message({"type": "FETCH_IDENTITY", "target_user_id": target_user_id})


def build_identity(user_id: str, display_name: str, dsa_pk: bytes) -> dict[str, Any]:
    return validate_message(
        {
            "type": "IDENTITY",
            "user_id": user_id,
            "display_name": display_name,
            "dsa_pk": dsa_pk,
        }
    )


def build_bundle(
    user_id: str,
    dsa_pk: bytes,
    key_id: str,
    kem_name: str,
    kem_pk: bytes,
    signature: bytes,
) -> dict[str, Any]:
    return validate_message(
        {
            "type": "BUNDLE",
            "user_id": user_id,
            "dsa_pk": dsa_pk,
            "key_id": key_id,
            "kem_name": kem_name,
            "kem_pk": kem_pk,
            "signature": signature,
        }
    )


def build_handshake_init(
    sender: str,
    receiver: str,
    key_id: str,
    ct: bytes,
    timestamp: int,
    signature: bytes,
) -> dict[str, Any]:
    return validate_message(
        {
            "type": "HANDSHAKE_INIT",
            "from": sender,
            "to": receiver,
            "key_id": key_id,
            "ct": ct,
            "timestamp": timestamp,
            "signature": signature,
        }
    )


def build_handshake_ack(
    sender: str,
    receiver: str,
    session_id: bytes,
    nonce: bytes,
    confirmation: bytes,
) -> dict[str, Any]:
    return validate_message(
        {
            "type": "HANDSHAKE_ACK",
            "from": sender,
            "to": receiver,
            "session_id": session_id,
            "nonce": nonce,
            "confirmation": confirmation,
        }
    )


def build_data(
    session_id: bytes,
    sender: str,
    receiver: str,
    group_id: str | None,
    counter: int,
    nonce: bytes,
    ciphertext_tag: bytes,
) -> dict[str, Any]:
    return validate_message(
        {
            "type": "DATA",
            "session_id": session_id,
            "sender": sender,
            "receiver": receiver,
            "group_id": group_id,
            "counter": counter,
            "nonce": nonce,
            "ciphertext_tag": ciphertext_tag,
        }
    )


def build_group_create(
    group_id: str,
    admin_id: str,
    members: list[str],
    signature: bytes,
    epoch: int = 0,
) -> dict[str, Any]:
    return validate_message(
        {
            "type": "GROUP_CREATE",
            "group_id": group_id,
            "epoch": epoch,
            "admin_id": admin_id,
            "members": sorted(members),
            "signature": signature,
        }
    )


def build_group_change(
    op_type: str,
    group_id: str,
    epoch: int,
    admin_id: str,
    member_id: str,
    members: list[str],
    signature: bytes,
) -> dict[str, Any]:
    """Build a GROUP_ADD or GROUP_REMOVE message carrying the post-change member list."""
    if op_type not in ("GROUP_ADD", "GROUP_REMOVE"):
        raise FramingError(f"build_group_change expects GROUP_ADD or GROUP_REMOVE, got {op_type!r}.")
    return validate_message(
        {
            "type": op_type,
            "group_id": group_id,
            "epoch": epoch,
            "admin_id": admin_id,
            "member_id": member_id,
            "members": sorted(members),
            "signature": signature,
        }
    )


def build_error(code: str, message: str) -> dict[str, Any]:
    return validate_message({"type": "ERROR", "code": code, "message": message})

