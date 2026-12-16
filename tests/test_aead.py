"""Unit tests for AES-256-GCM AEAD encryption and authentication (Day 5)."""

from __future__ import annotations

import os

import pytest

from crypto.aead import aead_decrypt, aead_encrypt
from crypto.base import AuthenticationError, InvalidInputError


def test_aead_round_trip_with_and_without_aad() -> None:
    key = os.urandom(32)
    nonce = os.urandom(12)
    plaintext = b"Post-quantum secure message payload"
    aad = b"header-metadata"

    ct = aead_encrypt(key, nonce, plaintext, aad)
    assert len(ct) == len(plaintext) + 16
    assert aead_decrypt(key, nonce, ct, aad) == plaintext

    ct_no_aad = aead_encrypt(key, nonce, plaintext, None)
    assert aead_decrypt(key, nonce, ct_no_aad, None) == plaintext


def test_aead_empty_plaintext() -> None:
    key = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"confirm"

    ct = aead_encrypt(key, nonce, b"", aad)
    assert len(ct) == 16
    assert aead_decrypt(key, nonce, ct, aad) == b""


def test_aead_tampered_ciphertext_bit_fails() -> None:
    key = os.urandom(32)
    nonce = os.urandom(12)
    ct = bytearray(aead_encrypt(key, nonce, b"hello quantum world", b"aad"))
    ct[0] ^= 0x01

    with pytest.raises(AuthenticationError):
        aead_decrypt(key, nonce, bytes(ct), b"aad")


def test_aead_tampered_tag_bit_fails() -> None:
    key = os.urandom(32)
    nonce = os.urandom(12)
    ct = bytearray(aead_encrypt(key, nonce, b"hello quantum world", b"aad"))
    ct[-1] ^= 0x80

    with pytest.raises(AuthenticationError):
        aead_decrypt(key, nonce, bytes(ct), b"aad")


def test_aead_tampered_aad_fails() -> None:
    key = os.urandom(32)
    nonce = os.urandom(12)
    ct = aead_encrypt(key, nonce, b"hello quantum world", b"aad-v1")

    with pytest.raises(AuthenticationError):
        aead_decrypt(key, nonce, ct, b"aad-v2")


def test_aead_wrong_key_fails() -> None:
    key1 = os.urandom(32)
    key2 = os.urandom(32)
    nonce = os.urandom(12)
    ct = aead_encrypt(key1, nonce, b"secret", b"aad")

    with pytest.raises(AuthenticationError):
        aead_decrypt(key2, nonce, ct, b"aad")


def test_aead_invalid_key_and_nonce_lengths() -> None:
    valid_key = os.urandom(32)
    valid_nonce = os.urandom(12)

    with pytest.raises(InvalidInputError):
        aead_encrypt(b"short-key", valid_nonce, b"msg", None)

    with pytest.raises(InvalidInputError):
        aead_encrypt(valid_key, b"short-nonce", b"msg", None)

    with pytest.raises(InvalidInputError):
        aead_decrypt(b"short-key", valid_nonce, b"\x00" * 16, None)

    with pytest.raises(InvalidInputError):
        aead_decrypt(valid_key, b"short-nonce", b"\x00" * 16, None)

    with pytest.raises(InvalidInputError):
        aead_decrypt(valid_key, valid_nonce, b"too-short", None)
