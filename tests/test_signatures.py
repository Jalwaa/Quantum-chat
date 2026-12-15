"""Unit tests for ML-DSA-65 and Ed25519 signature providers (Day 5)."""

from __future__ import annotations

import pytest

from crypto.base import InvalidInputError
from crypto.signatures.ed25519 import Ed25519
from crypto.signatures.mldsa import MLDSA65


@pytest.mark.parametrize(
    ("provider_cls", "expected_pk_len", "expected_sig_len"),
    [
        (MLDSA65, 1952, 3309),
        (Ed25519, 32, 64),
    ],
)
def test_signature_round_trip_and_rejections(
    provider_cls: type[MLDSA65] | type[Ed25519],
    expected_pk_len: int,
    expected_sig_len: int,
) -> None:
    signer = provider_cls()
    vk, sk = signer.keygen()
    other_vk, _ = signer.keygen()

    assert len(vk) == expected_pk_len
    assert signer.export_public_key(vk) == vk

    message = b"QuantumChat authenticated handshake transcript"
    sig = signer.sign(sk, message)
    assert len(sig) == expected_sig_len

    # Valid signature
    assert signer.verify(vk, message, sig) is True

    # Modified message rejection
    assert signer.verify(vk, b"QuantumChat tampered transcript", sig) is False

    # Modified signature rejection
    tampered_sig = bytearray(sig)
    tampered_sig[0] ^= 0x01
    assert signer.verify(vk, message, bytes(tampered_sig)) is False

    # Incorrect public key rejection
    assert signer.verify(other_vk, message, sig) is False


def test_signature_invalid_public_key_length() -> None:
    mldsa = MLDSA65()
    ed = Ed25519()

    with pytest.raises(InvalidInputError):
        mldsa.export_public_key(b"short")

    with pytest.raises(InvalidInputError):
        ed.export_public_key(b"short")
