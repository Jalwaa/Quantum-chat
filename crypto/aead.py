"""AES-256-GCM authenticated encryption helpers backed by ``cryptography``."""

from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.base import AuthenticationError, InvalidInputError

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16


def _validate_key_and_nonce(key: bytes, nonce: bytes) -> tuple[bytes, bytes]:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise InvalidInputError(f"AES-256-GCM key must be {KEY_SIZE} bytes.")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != NONCE_SIZE:
        raise InvalidInputError(f"AES-256-GCM nonce must be {NONCE_SIZE} bytes.")
    return bytes(key), bytes(nonce)


def aead_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes | None = None,
) -> bytes:
    """Encrypt ``plaintext`` with AES-256-GCM and return ``ciphertext || tag``."""
    key_bytes, nonce_bytes = _validate_key_and_nonce(key, nonce)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise InvalidInputError("Plaintext must be bytes.")
    if aad is not None and not isinstance(aad, (bytes, bytearray)):
        raise InvalidInputError("Associated data (aad) must be bytes or None.")

    aesgcm = AESGCM(key_bytes)
    return aesgcm.encrypt(
        nonce_bytes,
        bytes(plaintext),
        bytes(aad) if aad is not None else None,
    )


def aead_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes | None = None,
) -> bytes:
    """Decrypt ``ciphertext || tag`` with AES-256-GCM and verify authentication.

    Raises:
        InvalidInputError: On invalid key, nonce, or malformed ciphertext length.
        AuthenticationError: If authentication tag verification fails.
    """
    key_bytes, nonce_bytes = _validate_key_and_nonce(key, nonce)
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < TAG_SIZE:
        raise InvalidInputError(
            f"Ciphertext+tag must be at least {TAG_SIZE} bytes."
        )
    if aad is not None and not isinstance(aad, (bytes, bytearray)):
        raise InvalidInputError("Associated data (aad) must be bytes or None.")

    aesgcm = AESGCM(key_bytes)
    try:
        return aesgcm.decrypt(
            nonce_bytes,
            bytes(ciphertext),
            bytes(aad) if aad is not None else None,
        )
    except InvalidTag as exc:
        raise AuthenticationError("AES-256-GCM authentication tag verification failed.") from exc
