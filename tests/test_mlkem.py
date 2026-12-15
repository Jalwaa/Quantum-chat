"""Unit tests for the standardized ML-KEM provider (Day 3)."""

from __future__ import annotations

import pytest

from crypto.base import InvalidInputError, UnsupportedAlgorithmError
from crypto.kem.mlkem import MLKEMProvider

EXPECTED_SIZES: dict[str, tuple[int, int, int]] = {
    "ML-KEM-512": (800, 768, 32),
    "ML-KEM-768": (1184, 1088, 32),
    "ML-KEM-1024": (1568, 1568, 32),
}


@pytest.mark.parametrize("alg_name", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
def test_mlkem_round_trip_and_sizes(alg_name: str) -> None:
    kem = MLKEMProvider(alg_name)
    pk, sk = kem.keygen()
    ct, ss_sender = kem.encaps(pk)
    ss_receiver = kem.decaps(sk, ct)

    exp_pk_len, exp_ct_len, exp_ss_len = EXPECTED_SIZES[alg_name]
    assert len(pk) == exp_pk_len
    assert len(ct) == exp_ct_len
    assert len(ss_sender) == exp_ss_len
    assert len(ss_receiver) == exp_ss_len
    assert ss_sender == ss_receiver


@pytest.mark.parametrize("alg_name", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
def test_mlkem_tampered_ciphertext_implicit_rejection(alg_name: str) -> None:
    kem = MLKEMProvider(alg_name)
    pk, sk = kem.keygen()
    ct, ss_original = kem.encaps(pk)

    tampered_ct = bytearray(ct)
    tampered_ct[0] ^= 0x01

    ss_tampered = kem.decaps(sk, bytes(tampered_ct))
    assert len(ss_tampered) == 32
    assert ss_tampered != ss_original


@pytest.mark.parametrize("bad_name", ["Kyber512", "Kyber768", "Kyber1024", "ML-KEM-999", ""])
def test_mlkem_rejects_unsupported_or_legacy_names(bad_name: str) -> None:
    with pytest.raises(UnsupportedAlgorithmError):
        MLKEMProvider(bad_name)


def test_mlkem_rejects_malformed_inputs() -> None:
    kem = MLKEMProvider("ML-KEM-768")
    pk, sk = kem.keygen()
    ct, _ = kem.encaps(pk)

    with pytest.raises(InvalidInputError):
        kem.encaps(pk[:-1])

    with pytest.raises(InvalidInputError):
        kem.decaps(sk[:-1], ct)

    with pytest.raises(InvalidInputError):
        kem.decaps(sk, ct[:-1])
