# Phase 6: Attack Test Results (Day 24)

**17 of 17 attacks rejected.** PASS means the attack was detected and nothing forged was accepted or shown to the user.

| ID | Attack | Defence that stops it | Observed | Result |
|---|---|---|---|---|
| A1 | Bit-flip tamper on a DATA frame | AES-256-GCM tag over ciphertext and header (AAD) | ciphertext_tag flipped -> ERR_AEAD_TAG_FAILED, not delivered | **PASS** |
| A1 | Bit-flip tamper on a DATA frame | AES-256-GCM tag over ciphertext and header (AAD) | counter flipped -> ERR_AEAD_TAG_FAILED, not delivered | **PASS** |
| A1 | Bit-flip tamper on a DATA frame | AES-256-GCM tag over ciphertext and header (AAD) | nonce flipped -> ERR_AEAD_TAG_FAILED, not delivered | **PASS** |
| A2 | Replay of a captured DATA frame | Strictly increasing per-session counter | delivered once; 2 replays -> ERR_REPLAY_DETECTED | **PASS** |
| A3 | Server swaps the whole identity (dsa_pk + kem_pk) of a known contact | TOFU pinning of the contact's ML-DSA key | ERR_KEY_PINNING_VIOLATION; handshake aborted | **PASS** |
| A3 | Server swaps the responder's kem_pk in the bundle | ML-DSA signature on kem_pk | ERR_INVALID_SIGNATURE; no HANDSHAKE_INIT sent | **PASS** |
| A4 | Replay of a captured HANDSHAKE_INIT | One-time prekey deleted after first use | replay -> ERR_KEY_CONSUMED_OR_MISSING; session unchanged | **PASS** |
| A5 | HANDSHAKE_INIT with a stale timestamp | +/-5 minute window; timestamp is signed | stale -> ERR_TIMESTAMP_OUT_OF_RANGE; re-stamped -> ERR_INVALID_SIGNATURE; prekey kept | **PASS** |
| A6 | Compromised relay delivers frames with a spoofed sender | Client checks ML-DSA signature / session keys | DATA -> ERR_AEAD_TAG_FAILED; INIT -> ERR_INVALID_SIGNATURE | **PASS** |
| A6 | Authenticated user sends frames claiming another sender | Relay binds sender to the authenticated account | DATA and INIT -> ERR_SENDER_MISMATCH at relay; bob received nothing | **PASS** |
| A7 | HANDSHAKE_ACK from the wrong identity | ACK must come from the expected peer | ACK relabelled as mallory ignored; no session created | **PASS** |
| A7 | HANDSHAKE_ACK with a forged key confirmation | AES-GCM key confirmation bound to the transcript | ERR_AEAD_TAG_FAILED; no session created | **PASS** |
| A7 | ACK whose sender field names another user (protocol level) | finish() checks from/to | ERR_SENDER_MISMATCH | **PASS** |
| A8 | DATA from the new session relabelled as the previous session | session_id is in the AAD; keys differ per session | ERR_AEAD_TAG_FAILED; not delivered | **PASS** |
| A8 | DATA relabelled with an unknown session_id | Receiver only accepts its own sessions | ERR_UNKNOWN_SESSION; not delivered | **PASS** |
| G1 | Group message replayed into a different group | group_id is in the AAD | ERR_AEAD_TAG_FAILED; not shown in 'party' | **PASS** |
| G2 | Removed member tries to read or post to the group | Fan-out excludes them; relay refuses non-member group DATA | no copy sent to carol; her group DATA -> ERR_UNAUTHORIZED_GROUP_OP | **PASS** |

Environment:

- date (UTC): 2026-12-28 17:59
- git commit: 36a491f
- platform: Windows-11-10.0.22631-SP0
- python: 3.14.3
- liboqs-python: 0.17.0
- cryptography: 51.0.1

Regenerate with `python -m bench.security_validation`.
