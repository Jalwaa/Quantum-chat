"""Unit tests for the Day 25 evidence scanner (bench/security_evidence.py).

The scan is only meaningful if it would catch a real leak, so these check that it finds
secrets hidden in a blob (raw or hex), unmasks WebSocket frames correctly, and does not
report public bytes that legitimately sit inside private keys as leaks.
"""

from __future__ import annotations

import os
import struct
import zlib

import pytest

from bench.security_evidence import count_key_hits, count_text_hits, secret_probes, websocket_payloads
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65


def _ws_frame(payload: bytes, masked: bool, rsv1: bool = False) -> bytes:
    header = bytes([0x82 | (0x40 if rsv1 else 0)])  # FIN + binary (+ RSV1 = compressed)
    n = len(payload)
    mask_bit = 0x80 if masked else 0
    if n < 126:
        header += bytes([mask_bit | n])
    elif n < 65536:
        header += bytes([mask_bit | 126]) + struct.pack(">H", n)
    else:
        header += bytes([mask_bit | 127]) + struct.pack(">Q", n)
    if not masked:
        return header + payload
    key = os.urandom(4)
    return header + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload))


def test_websocket_payloads_unmasks_client_frames_of_every_length() -> None:
    payloads = [b"hi", os.urandom(300), os.urandom(70000)]
    stream = b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n" + b"".join(_ws_frame(p, True) for p in payloads)
    assert websocket_payloads(stream) == payloads
    # Masking hides the plaintext in the raw stream; unmasking reveals it to the search.
    secret = b"PLAINTEXT-THAT-MUST-NOT-LEAK"
    raw = b"HTTP/1.1 101\r\n\r\n" + _ws_frame(secret, True)
    assert secret not in raw
    assert count_text_hits(b"".join(websocket_payloads(raw)), {"m": secret}) == 1


def test_key_search_finds_raw_and_hex_leaks() -> None:
    pk, sk = MLDSA65().keygen()
    clean = os.urandom(10000) + pk  # public key present, private key absent
    assert count_key_hits(clean, {"alice": sk}, public=pk) == 0
    assert count_key_hits(clean[:5000] + sk + clean[5000:], {"alice": sk}, public=pk) == 1
    assert count_key_hits(clean + sk.hex().encode(), {"alice": sk}, public=pk) == 1


@pytest.mark.parametrize("keygen", [MLDSA65().keygen, MLKEMProvider("ML-KEM-768").keygen])
def test_probes_skip_bytes_shared_with_the_public_key(keygen) -> None:
    pk, sk = keygen()
    probes = secret_probes(sk, public=pk)
    assert probes and not any(p in pk for p in probes)
    # A blob holding only the public key is not reported as a private-key leak.
    assert count_key_hits(pk, {"k": sk}, public=pk) == 0


def test_websocket_payloads_inflates_permessage_deflate_frames() -> None:
    messages = [b"EVIDENCE: first message " * 20, b"EVIDENCE: second message " * 20]
    deflater = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    frames = b""
    for m in messages:
        body = deflater.compress(m) + deflater.flush(zlib.Z_SYNC_FLUSH)
        frames += _ws_frame(body[:-4], masked=True, rsv1=True)  # RFC 7692 strips 00 00 ff ff
    stream = b"GET /ws HTTP/1.1\r\n\r\n" + frames
    assert b"second message" not in stream  # compression hides the text from a raw search
    assert websocket_payloads(stream) == messages
