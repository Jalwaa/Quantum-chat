"""Unit tests for HKDF-SHA256 using official RFC 5869 test vectors (Day 5)."""

from __future__ import annotations

import pytest

from crypto.base import InvalidInputError
from crypto.kdf import hkdf


def test_hkdf_rfc5869_test_case_1() -> None:
    """RFC 5869 Appendix A.1 (SHA-256, basic test case)."""
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected_okm = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )

    okm = hkdf(ikm=ikm, salt=salt, info=info, length=42)
    assert okm == expected_okm


def test_hkdf_rfc5869_test_case_3() -> None:
    """RFC 5869 Appendix A.3 (SHA-256, zero-length salt and info)."""
    ikm = bytes.fromhex("0b" * 22)
    expected_okm = bytes.fromhex(
        "8da4e775a563c18f715f802a063c5a31"
        "b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8"
    )

    okm = hkdf(ikm=ikm, salt=b"", info=b"", length=42)
    assert okm == expected_okm


def test_hkdf_rejects_invalid_inputs() -> None:
    with pytest.raises(InvalidInputError):
        hkdf(ikm=b"", salt=b"salt", info=b"info", length=32)

    with pytest.raises(InvalidInputError):
        hkdf(ikm=b"secret", salt=None, info=None, length=0)

    with pytest.raises(InvalidInputError):
        hkdf(ikm=b"secret", salt=None, info=None, length=255 * 32 + 1)
