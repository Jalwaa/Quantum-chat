# Phase 6: Evidence Scan (Day 25)

A real relay ran behind a capture proxy while alice, bob and carol registered, completed
ML-KEM handshakes, and exchanged one-to-one and group messages with known plaintexts.
Every secret the clients held was then searched for in everything the server side
could see. **All checks passed.**

Captured 3 WebSocket connections and 42 messages. Frames are
unmasked and decompressed (permessage-deflate) before searching; neither is encryption,
and Wireshark undoes both too, so this matches what it shows.
Each key is probed with 32-byte slices from its start, middle and end, as raw bytes and as hex.
Slices that also occur in public keys are skipped: an ML-DSA private key starts with the public
seed rho and an ML-KEM private key embeds its public key (FIPS 204 / FIPS 203), so those bytes are
legitimately on the server. Plaintexts are searched as UTF-8 and hex.

## Secrets: must never appear

| Where | Searched for | Expected hits | Found | Result |
|---|---|---|---|---|
| Network capture | Message plaintexts | 0 | 0 of 3 | **PASS** |
| Network capture | ML-DSA identity private keys | 0 | 0 of 3 | **PASS** |
| Network capture | ML-KEM one-time private keys | 0 | 0 of 30 | **PASS** |
| Network capture | AES-256-GCM session keys | 0 | 0 of 8 | **PASS** |
| Server database | Message plaintexts | 0 | 0 of 3 | **PASS** |
| Server database | ML-DSA identity private keys | 0 | 0 of 3 | **PASS** |
| Server database | ML-KEM one-time private keys | 0 | 0 of 30 | **PASS** |
| Server database | AES-256-GCM session keys | 0 | 0 of 8 | **PASS** |
| Server log | Message plaintexts | 0 | 0 of 3 | **PASS** |
| Server log | ML-DSA identity private keys | 0 | 0 of 3 | **PASS** |
| Server log | ML-KEM one-time private keys | 0 | 0 of 30 | **PASS** |
| Server log | AES-256-GCM session keys | 0 | 0 of 8 | **PASS** |

## Positive controls: public data that should appear

These prove the searches work: data that is meant to be visible is found.

| Where | Searched for | Found | Result |
|---|---|---|---|
| Network capture | User ids (routing metadata) | 3 of 3 | **PASS** |
| Network capture | ML-DSA public keys | 3 of 3 | **PASS** |
| Server database | ML-DSA public keys | 3 of 3 | **PASS** |
| Server database | Display names | 3 of 3 | **PASS** |
| Server log | User ids | 3 of 3 | **PASS** |

## Client keystores at rest

ML-DSA private keys found in the encrypted keystore files: 0 of 3 (**PASS**: keys are stored only scrypt + AES-GCM encrypted).

## Server database schema

No table has a column for private keys, plaintext or session keys.

| Table | Columns |
|---|---|
| group_members | id, group_id, user_id, joined_epoch, joined_at |
| groups | id, group_id, admin_id, epoch, created_at |
| one_time_keys | id, user_id, key_id, kem_name, kem_pk, kem_pk_signature, created_at, consumed_at, consumed |
| users | id, user_id, display_name, dsa_pk, created_at |

## What the network sees for one DATA frame

```
DATA session_id=<16 bytes> sender='bob' receiver='alice' group_id=None counter=1 nonce=<12 bytes> ciphertext_tag=<55 bytes>
  0000  a8 64 74 79 70 65 64 44 41 54 41 6a 73 65 73 73  .dtypedDATAjsess
  0010  69 6f 6e 5f 69 64 50 f5 19 b7 47 92 9e 2e 5f 23  ion_idP...G..._#
  0020  2f c9 bd 3c 77 75 ab 66 73 65 6e 64 65 72 63 62  /..<wu.fsendercb
  0030  6f 62 68 72 65 63 65 69 76 65 72 65 61 6c 69 63  obhreceiverealic
  0040  65 68 67 72 6f 75 70 5f 69 64 f6 67 63 6f 75 6e  ehgroup_id.gcoun
  0050  74 65 72 01 65 6e 6f 6e 63 65 4c bc de ea 26 55  ter.enonceL...&U
  0060  7e 87 a5 e5 29 84 89 6e 63 69 70 68 65 72 74 65  ~...)..ncipherte
  0070  78 74 5f 74 61 67 58 37 03 16 95 78 ba b7 92 79  xt_tagX7...x...y
  0080  d1 5b a3 66 df 13 61 c0 e7 8a 4c 5b 1b b8 ff 0e  .[.f..a...L[....
  0090  05 4e c8 ba 24 0f 56 10 41 aa 9d 11 7c 8a e6 ea  .N..$.V.A...|...
  ... (15 more bytes)
```

Routing metadata (sender, receiver, group, counter, sizes) is visible by design; the
message body is AES-256-GCM ciphertext. The full capture is in `capture_frames.txt`.

Generated 2026-12-28 09:49 UTC by `python -m bench.security_evidence`.
