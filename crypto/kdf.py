"""HKDF-SHA256 key derivation helper (RFC 5869) backed by ``cryptography``."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto.base import InvalidInputError

_SHA256_DIGEST_LEN = 32
_MAX_HKDF_LEN = 255 * _SHA256_DIGEST_LEN


def hkdf(
    ikm: bytes,
    salt: bytes | None,
    info: bytes | None,
    length: int,
) -> bytes:
    """Derive ``length`` bytes from ``ikm`` using HKDF-SHA256 (RFC 5869).

    Args:
        ikm: Input key material (non-empty bytes).
        salt: Optional salt bytes (or ``None``).
        info: Optional context/application info bytes (or ``None``).
        length: Desired output key material length in bytes (1..8160).

    Returns:
        Derived key bytes of length ``length``.
    """
    if not isinstance(ikm, (bytes, bytearray)) or not ikm:
        raise InvalidInputError("HKDF input key material (ikm) must be non-empty bytes.")
    if salt is not None and not isinstance(salt, (bytes, bytearray)):
        raise InvalidInputError("HKDF salt must be bytes or None.")
    if info is not None and not isinstance(info, (bytes, bytearray)):
        raise InvalidInputError("HKDF info must be bytes or None.")
    if not isinstance(length, int) or isinstance(length, bool) or not (1 <= length <= _MAX_HKDF_LEN):
        raise InvalidInputError(f"HKDF output length must be an integer between 1 and {_MAX_HKDF_LEN}.")

    kdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=bytes(salt) if salt is not None else None,
        info=bytes(info) if info is not None else None,
    )
    return kdf.derive(bytes(ikm))
