"""Canonical length-prefixed encoding and transcript/AAD helpers (SPEC Sections 7, 8, 10, 11)."""

from __future__ import annotations

import hashlib
import struct
from typing import Union

from protocol.errors import ERR_MALFORMED_FRAME, ProtocolError

EncodableField = Union[bytes, bytearray, memoryview, str, int, None]

_UINT32_MAX = 0xFFFFFFFF
_UINT64_MAX = 0xFFFFFFFFFFFFFFFF


def u32_be(value: int) -> bytes:
    """Serialize an unsigned 32-bit integer in big-endian byte order."""
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= _UINT32_MAX):
        raise ProtocolError(f"Expected uint32 integer, got {value!r}.", code=ERR_MALFORMED_FRAME)
    return struct.pack(">I", value)


def u64_be(value: int) -> bytes:
    """Serialize an unsigned 64-bit integer in fixed-width 8-byte big-endian order."""
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= _UINT64_MAX):
        raise ProtocolError(f"Expected uint64 integer, got {value!r}.", code=ERR_MALFORMED_FRAME)
    return struct.pack(">Q", value)


def _field_to_bytes(field: EncodableField) -> bytes:
    if isinstance(field, (bytes, bytearray, memoryview)):
        return bytes(field)
    if isinstance(field, str):
        return field.encode("utf-8")
    if isinstance(field, int) and not isinstance(field, bool):
        return u64_be(field)
    if field is None:
        return b""
    raise ProtocolError(
        f"Unsupported field type for canonical encoding: {type(field).__name__}.",
        code=ERR_MALFORMED_FRAME,
    )


def enc(*fields: EncodableField) -> bytes:
    """Encode ``fields`` unambiguously as ``uint32_be(len(x)) || x`` per field.

    - ``str`` values are UTF-8 encoded before prefixing.
    - ``int`` values are encoded as fixed-width 8-byte big-endian unsigned integers.
    - ``None`` is encoded as empty bytes (length prefix ``0``).
    - Raw concatenation is never used, preventing length-extension and splicing attacks.
    """
    parts: list[bytes] = []
    for field in fields:
        raw = _field_to_bytes(field)
        if len(raw) > _UINT32_MAX:
            raise ProtocolError("Encoded field exceeds uint32 length limit.", code=ERR_MALFORMED_FRAME)
        parts.append(u32_be(len(raw)))
        parts.append(raw)
    return b"".join(parts)


def sha256(data: bytes) -> bytes:
    """Compute SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def build_init_signed_payload(
    sender_id: str,
    receiver_id: str,
    key_id: str,
    ct: bytes,
    kem_pk: bytes,
    timestamp: int,
) -> bytes:
    """Build canonical payload signed in ``HANDSHAKE_INIT`` (SPEC Section 10)."""
    return enc(sender_id, receiver_id, key_id, ct, sha256(kem_pk), timestamp)


def build_transcript_hash(
    id_a: str,
    id_b: str,
    key_id: str,
    kem_name: str,
    sig_name: str,
    kem_pk_b: bytes,
    ct: bytes,
) -> bytes:
    """Compute handshake transcript hash ``th`` (SPEC Section 8)."""
    return sha256(enc(id_a, id_b, key_id, kem_name, sig_name, sha256(kem_pk_b), ct))


def build_data_aad(
    msg_type: str,
    session_id: bytes,
    sender: str,
    receiver: str,
    group_id: str | None,
    counter: int,
) -> bytes:
    """Build canonical AES-GCM AAD for ``DATA`` messages (SPEC Section 11.1)."""
    if counter < 1:
        raise ProtocolError("DATA counter must be >= 1.", code=ERR_MALFORMED_FRAME)
    return enc(msg_type, session_id, sender, receiver, group_id or "", counter)


def build_group_sender_key_aad(
    group_id: str,
    epoch: int,
    sender_id: str,
    counter: int,
) -> bytes:
    """Build canonical AAD for optional sender-key group mode (SPEC Section 11.2)."""
    if counter < 1:
        raise ProtocolError("Group DATA counter must be >= 1.", code=ERR_MALFORMED_FRAME)
    return enc(group_id, epoch, sender_id, counter)

