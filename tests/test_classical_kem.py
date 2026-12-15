"""Unit tests for classical RSA-KEM and ECDH-KEM baseline providers (Day 4)."""

from __future__ import annotations

import pytest

from crypto.base import (
    CryptographicVerificationError,
    InvalidInputError,
    UnsupportedAlgorithmError,
)
from crypto.kem.ecdh_kem import ECDHKEM
from crypto.kem.rsa_kem import RSAKEM


@pytest.mark.parametrize(
    ("alg_name", "expected_ct_len"),
    [("RSA-2048", 256), ("RSA-3072", 384)],
)
def test_rsa_kem_round_trip_and_sizes(alg_name: str, expected_ct_len: int) -> None:
    kem = RSAKEM(alg_name)
    pk, sk = kem.keygen()
    ct, ss_sender = kem.encaps(pk)
    ss_receiver = kem.decaps(sk, ct)

    assert len(ct) == expected_ct_len
    assert len(ss_sender) == 32
    assert ss_sender == ss_receiver


@pytest.mark.parametrize(
    ("alg_name", "expected_pk_len"),
    [("X25519", 32), ("P-256", 65)],
)
def test_ecdh_kem_round_trip_and_sizes(alg_name: str, expected_pk_len: int) -> None:
    kem = ECDHKEM(alg_name)
    pk, sk = kem.keygen()
    ct, ss_sender = kem.encaps(pk)
    ss_receiver = kem.decaps(sk, ct)

    assert len(pk) == expected_pk_len
    assert len(ct) == expected_pk_len
    assert len(ss_sender) == 32
    assert ss_sender == ss_receiver


def test_rsa_kem_tampered_ciphertext_and_wrong_key() -> None:
    kem = RSAKEM("RSA-2048")
    pk1, _ = kem.keygen()
    _, sk2 = kem.keygen()
    ct, _ = kem.encaps(pk1)

    # Wrong key pair
    with pytest.raises(CryptographicVerificationError):
        kem.decaps(sk2, ct)

    # Tampered ciphertext
    tampered = bytearray(ct)
    tampered[10] ^= 0xFF
    with pytest.raises(CryptographicVerificationError):
        kem.decaps(sk2, bytes(tampered))

    # Invalid ciphertext length
    with pytest.raises(InvalidInputError):
        kem.decaps(sk2, ct[:-1])

    # Invalid public key
    with pytest.raises(InvalidInputError):
        kem.encaps(b"not-a-der-key")


def test_ecdh_kem_invalid_inputs_and_wrong_key() -> None:
    for alg_name in ("X25519", "P-256"):
        kem = ECDHKEM(alg_name)
        pk1, _ = kem.keygen()
        _, sk2 = kem.keygen()
        ct, ss_sender = kem.encaps(pk1)

        # Decapsulating with a different recipient key yields a different shared secret
        ss_wrong = kem.decaps(sk2, ct)
        assert ss_wrong != ss_sender

        # Invalid public key length
        with pytest.raises(InvalidInputError):
            kem.encaps(b"\x01\x02")

        # Invalid ciphertext length
        with pytest.raises(InvalidInputError):
            kem.decaps(sk2, b"\x01\x02")

    # Invalid P-256 point encoding (wrong prefix byte)
    p256 = ECDHKEM("P-256")
    _, sk_p256 = p256.keygen()
    bad_point = b"\x00" + b"\x01" * 64
    with pytest.raises(InvalidInputError):
        p256.encaps(bad_point)
    with pytest.raises(InvalidInputError):
        p256.decaps(sk_p256, bad_point)


def test_classical_kem_rejects_unsupported_algorithms() -> None:
    with pytest.raises(UnsupportedAlgorithmError):
        RSAKEM("RSA-1024")
    with pytest.raises(UnsupportedAlgorithmError):
        ECDHKEM("P-521")
