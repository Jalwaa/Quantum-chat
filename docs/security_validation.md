# Phase 6: Security Validation (Days 24 and 25)

This phase checks that QuantumChat's defences hold against active attacks and collects
evidence that the relay never holds plaintext or private keys. Everything here is
automated and can be rerun at any time.

| What | Command | Output |
|---|---|---|
| Day 24: attack tests and pass/fail table | `python -m bench.security_validation` | `results/experiment_g/attack_results.md` and `.csv` |
| Day 25: evidence scan (network, database, log) | `python -m bench.security_evidence` | `results/experiment_g/evidence_scan.md`, `capture_frames.txt` |

Both commands exit with a non-zero status if any check fails. The attack tests also run as
part of the normal suite (`pytest`), in `tests/test_attacks.py`.

## 1. Attackers considered

| Attacker | What they can do | How the tests model them |
|---|---|---|
| Malicious user | Holds a real account; sends any frame they like | An authenticated client (`mallory`) sending forged frames |
| Compromised relay | Sees, drops, rewrites, duplicates, reorders and injects every frame; answers key requests with anything | `MaliciousRelay` in `tests/test_attacks.py`, which replaces the server's forwarder, and a patched key directory for bundle swaps |
| Network observer | Records all traffic between clients and relay | The Day 25 capture proxy |

The compromised relay is the strongest of the three, so most attacks are run through it.
All tests use real clients, a real relay and real ML-KEM-768 / ML-DSA-65 keys. No crypto
is mocked.

## 2. Day 24: attack tests

The plan lists eight attacks (A1 to A8). Two group-chat attacks from Phase 5 were added (G1
and G2), and some attacks are tested in more than one form, for 17 checks in total. The
current results, with the error each victim reported, are in
`results/experiment_g/attack_results.md`.

| ID | Attack | Defence |
|---|---|---|
| A1 | Flip a bit in the ciphertext, nonce or counter of a message | AES-256-GCM tag covers the ciphertext and the header (AAD) |
| A2 | Replay a captured message | Per-session counter must strictly increase |
| A3 | Relay swaps the responder's ML-KEM public key, or their whole identity | ML-DSA signature on the prekey; TOFU pinning of the contact's signing key |
| A4 | Replay a captured handshake start (INIT) | One-time prekey is deleted after first use |
| A5 | Send an INIT with an old timestamp, or re-stamp it to look fresh | ±5 minute window, and the timestamp is covered by the signature |
| A6 | Claim to be another sender | The relay binds the sender to the logged-in account; clients check signatures and session keys anyway |
| A7 | Handshake reply (ACK) from the wrong identity or with a forged confirmation | ACK must come from the expected peer; the key confirmation is bound to the transcript |
| A8 | Relabel a message with another session's id | `session_id` is in the AAD and every session has its own keys |
| G1 | Move a group message into a different group | `group_id` is in the AAD |
| G2 | A removed member tries to read or post | No copies are sent to them; the relay refuses group messages from non-members |

For every attack, the test also checks that nothing forged was delivered to the user, and
where it matters, that the attack left no lasting damage. For example, the next genuine
message still arrives after a tamper, and a stale INIT does not burn the victim's one-time key.

**Do the tests really test the defences?** Each defence was switched off in turn, and the
matching test failed every time:
- the replay counter check (A2),
- the timestamp window (A5),
- the prekey signature check (A3).

## 3. Day 25: evidence

`bench/security_evidence.py` starts a fresh relay behind a recording proxy and runs a real
session: three users register, complete handshakes, and send one-to-one and group messages
with known text. It then searches three places for every secret the clients held: the
captured traffic, the server database, and the server log. The secrets are:
- the message plaintexts,
- the ML-DSA identity private keys,
- the ML-KEM one-time private keys,
- the AES-256-GCM session keys.

Every search finds nothing. A few details make the result trustworthy:
- **Masking and compression are undone first.** WebSocket clients mask their frames, and
  this connection also negotiates permessage-deflate compression. Either would hide text
  from a plain byte search, even without any encryption. The scanner unmasks and inflates
  every frame first, as Wireshark does.
- **Public bytes are not counted as leaks.** An ML-DSA private key starts with a public
  seed that is also in the public key, and an ML-KEM private key contains its public key
  (FIPS 204 and FIPS 203). Those bytes are rightly on the server, so the scanner searches
  only the secret parts of each key, as raw bytes and as hex.
- **Positive controls.** The same searches do find public data that should be there: user
  ids in the traffic and the log, and public keys and display names in the database.
- **The scanner is tested.** `tests/test_security_evidence.py` checks that it finds a key
  hidden in a blob (raw or hex), and that it unmasks and inflates frames correctly.

The report also lists the database schema, which has no column for plaintext, private keys
or session keys. It also shows one decoded DATA frame as an observer sees it.

## 4. Taking Wireshark screenshots for the report

The scan above is the reproducible evidence. For screenshots, a real Wireshark capture
shows the same thing.

1. Install Wireshark and, when it asks, **Npcap with loopback support**. Capturing on
   `127.0.0.1` needs this on Windows.
2. Start the relay on plain `ws://` (`python -m uvicorn server.main:app --port 8000`) and
   start capturing on **Adapter for loopback traffic capture**.
3. Use the display filter `tcp.port == 8000 && websocket`.
4. Run a chat in the CLI and send a message you'll recognise, such as `hello examiner`.
5. Select a WebSocket frame from the client. Wireshark shows it unmasked and decompressed:
   the field names (`type`, `sender`, `ciphertext_tag`) are readable, but the message body
   is random bytes.
6. Use **Edit > Find Packet**, choose **String** and **Packet bytes**, and search for
   `hello examiner`. Nothing is found.

The normal deployment should run behind TLS (`wss://`). A capture of TLS traffic shows only
TLS ciphertext, so it proves nothing about end-to-end encryption. That's why this capture
deliberately uses plain `ws://`.

## 5. Limitations

These go in the final report's limitations list.

- **First contact is trust-on-first-use.** If the relay substitutes a key before two users
  have ever talked, the client cannot detect it automatically. Users must compare safety
  numbers (`/fingerprint`). A3 shows that substitution *after* first contact is caught.
- **Metadata is visible to the relay.** It sees who talks to whom, when, group membership
  and message sizes. QuantumChat protects message content, not metadata.
- **Denial of service is not prevented.** A malicious relay can drop messages or use up a
  user's one-time keys. Every such attack makes the operation fail visibly. None of them
  lets the relay read or forge a message.
- **liboqs is research-grade.** It has not been formally audited or FIPS 140-3 validated.
  See `docs/experiment_g_report.md` for the conformance (KAT) results.
- **Session keys in memory.** Keys are wiped from Python `bytearray`s on close, but
  Python cannot guarantee that no other copies exist in memory.
