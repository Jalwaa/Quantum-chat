# QuantumChat – Frozen Technical Specification (v1.1)

> **Status:** Frozen for Phase 0 (Specification Freeze)  
> **Source of Truth:** *QuantumChat: A Post-Quantum Secure Messaging System using ML-KEM — System Architecture and Design Document (v1.1)*

---

## 1. Project Overview and Objectives

**QuantumChat** is an end-to-end encrypted (E2EE) messaging system using NIST-standardized post-quantum cryptography—**ML-KEM (FIPS 203)** for key encapsulation and **ML-DSA (FIPS 204)** for digital signatures—paired with **HKDF-SHA256** and **AES-256-GCM**. An untrusted relay server stores only public keys and routes opaque CBOR-encoded binary WebSocket frames.

### Objectives
1. Build a working E2EE 1:1 and group chat (3 to $N$ users) with post-quantum key establishment (**ML-KEM-768** default; **ML-KEM-512** and **ML-KEM-1024** selectable).
2. Authenticate users, prekeys, and handshakes with **ML-DSA-65** to prevent man-in-the-middle (MitM) and key-substitution attacks.
3. Enforce replay protection and automatic session rekeying.
4. Benchmark ML-KEM against classical baselines (**RSA-2048/3072 OAEP**, **ECDH X25519 / P-256**) behind a uniform `KEM` interface.
5. Evaluate scalability (10 to 1,000 simulated users) and validate security properties through attack tests and traffic inspection.

---

## 2. Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Language | Python 3.11+ | Runtime for client, server, and benchmark harness |
| Post-quantum crypto | `liboqs` + `liboqs-python` | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65` |
| Classical crypto | `cryptography` | `AES-256-GCM`, `HKDF-SHA256`, `X25519`, `P-256`, `RSA-OAEP`, `Ed25519`, `scrypt` |
| Server | `FastAPI` + `uvicorn` | Authenticated binary WebSocket relay; REST `/health` endpoint only |
| Database | `SQLite` via `SQLAlchemy` | Public key directory, user registry, and group metadata (PostgreSQL optional) |
| Serialization | `cbor2` | Compact binary CBOR framing over WebSockets |
| Client UI | `prompt_toolkit` + `websockets` | Terminal chat interface |
| Transport security | TLS 1.3 (self-signed / `mkcert`) | Link-layer encryption only (E2EE does not depend on it) |
| Testing | `pytest` | Unit, integration, tamper, replay, key-substitution, and group tests |
| Benchmarking & analysis | `asyncio`, `psutil`, `pandas`, `matplotlib` | Experiments A–G |
| Packaging | Docker Compose | Reproducible multi-node runs |

---

## 3. System Architecture and Component Responsibilities

### 3.1 Trust Zones & Runtime Components

| Component | Responsibility | Holds Secrets? |
|---|---|---|
| **Client** | UI, keygen, handshake, encrypt/decrypt, replay checks, rekeying, local key store | **Yes** (private keys, session keys, plaintext) |
| **Relay Server** | Authenticated WebSocket gateway, user registry, one-time key directory, frame forwarder | **No** (public keys and routing metadata only) |
| **Benchmark Harness** | Runs Experiments A–G across providers, simulates users, outputs CSVs & plots | **No** |

### 3.2 Five-Layer Software Stack (Downward Dependencies Only)

1. **Application layer:** chat CLI, group management, benchmark CLI.
2. **Protocol layer:** handshake state machine, session manager, replay window, rekey policy, CBOR framing.
3. **Crypto layer:** `KEM` interface, `Signature` interface, `hkdf`, `aead_encrypt` / `aead_decrypt`.
4. **Transport layer:** WebSocket client/server over TLS, binary CBOR frames.
5. **Library layer:** `liboqs-python`, `cryptography`, `FastAPI`, `uvicorn`, `websockets`.

### 3.3 Team & Directory Ownership

| Team Member | Ownership | Directories |
|---|---|---|
| **Alka Roy** | Cryptographic stack and benchmarking | `crypto/`, `bench/` |
| **Deva Krishna R** | Relay server and protocol networking | `server/` |
| **Fathima A** | Client application and protocol security controls | `client/`, `protocol/` |
| **Jalwa Jabbar** | Group chat, load testing, and analysis | Group chat, load tests, and evaluation |

---

## 4. Cryptographic Algorithm Choices

| Method | Role | Public Key (B) | Ciphertext / Share (B) | Shared Secret / Output (B) | Quantum-Safe |
|---|---|---|---|---|---|
| `ML-KEM-512` | KEM (Cat 1) | 800 | 768 | 32 | Yes |
| `ML-KEM-768` *(default)* | KEM (Cat 3) | 1,184 | 1,088 | 32 | Yes |
| `ML-KEM-1024` | KEM (Cat 5) | 1,568 | 1,568 | 32 | Yes |
| `ML-DSA-65` *(default)* | Signature (Cat 3) | 1,952 | — | 3,309 (sig) | Yes |
| `X25519` | Classical KEM baseline | 32 | 32 | 32 | No |
| `P-256` (uncompressed) | Classical KEM baseline | 65 | 65 | 32 | No |
| `RSA-2048` (OAEP-SHA256) | Classical KEM baseline | ~294 (DER) | 256 | 32 (chosen) | No |
| `RSA-3072` (OAEP-SHA256) | Classical KEM baseline | ~422 (DER) | 384 | 32 (chosen) | No |
| `Ed25519` | Classical Sig baseline | 32 | — | 64 (sig) | No |
| `HKDF-SHA256` | Key Derivation | — | — | 64 (OKM) | Symmetric |
| `AES-256-GCM` | AEAD Cipher | — | — | 12 B nonce + 16 B tag (28 B overhead) | Symmetric (~128-bit vs Grover) |

**Strict Rule:** Only standardized NIST FIPS 203/204 names (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65`) are permitted. Legacy Kyber/Dilithium names must not be used. No custom cryptography is allowed.

---

## 5. KEM, Signature, HKDF, and AEAD Interfaces

All providers in `crypto/` must conform to these exact interfaces:

```python
class KEM:  # MLKEMProvider, RSAProvider, ECDHProvider
    name: str
    def keygen(self) -> tuple[bytes, bytes]: ...             # (pk, sk)
    def encaps(self, pk: bytes) -> tuple[bytes, bytes]: ...  # (ct, ss), ss = 32 bytes
    def decaps(self, sk: bytes, ct: bytes) -> bytes: ...     # ss = 32 bytes

class Signature:  # MLDSA65, Ed25519
    def keygen(self) -> tuple[bytes, bytes]: ...             # (vk, sk)
    def sign(self, sk: bytes, msg: bytes) -> bytes: ...      # sig
    def verify(self, vk: bytes, msg: bytes, sig: bytes) -> bool: ...

def hkdf(ss: bytes, salt: bytes, info: bytes, length: int) -> bytes: ...  # HKDF-SHA256
def aead_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes: ...  # ct || tag
def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes) -> bytes: ...  # raises on tag failure
```

- **RSA-OAEP wrapper:** Encrypts a random 32-byte secret with RSA-OAEP (SHA-256); RSA output is `ct`.
- **ECDH wrapper:** Generates an ephemeral key pair; ephemeral public key is `ct`, ECDH output is `ss`.

---

## 6. Protocol Message Types and CBOR Fields

All messages are serialized with `cbor2` and sent over binary WebSocket frames.

| Message Type | Direction | Main CBOR Fields | Notes |
|---|---|---|---|
| `AUTH_CHALLENGE` | Server → Client | `type`, `nonce` | Random login challenge per WebSocket connection |
| `AUTH_RESPONSE` | Client → Server | `type`, `user_id`, `signature` | ML-DSA-65 signature over `nonce` |
| `AUTH_OK` | Server → Client | `type`, `user_id` | *(Pending team review)* Sent only after the user is added to `online_sessions` |
| `REGISTER` | Client → Server | `type`, `user_id`, `display_name`, `dsa_pk`, `prekeys` (list of `{key_id, kem_name, kem_pk, signature}`) | Server verifies every signature; used for initial registration & key replenishment |
| `FETCH_BUNDLE` | Client → Server | `type`, `target_user_id` | Requests a one-time key bundle for `target_user_id` |
| `BUNDLE` | Server → Client | `type`, `user_id`, `dsa_pk`, `key_id`, `kem_name`, `kem_pk`, `signature` | Server atomically marks `key_id` as `consumed = True` |
| `FETCH_IDENTITY` | Client → Server | `type`, `target_user_id` | *(Pending team review)* Requests `target_user_id`'s public signing key without consuming a one-time key; requires auth and is rate-limited |
| `IDENTITY` | Server → Client | `type`, `user_id`, `display_name`, `dsa_pk` | *(Pending team review)* Returns user's public ML-DSA-65 identity key only |
| `HANDSHAKE_INIT` | A → Relay → B | `type`, `from`, `to`, `key_id`, `ct`, `timestamp`, `signature` | Forwarded unchanged by relay; `signature` covers canonical INIT fields |
| `HANDSHAKE_ACK` | B → Relay → A | `type`, `from`, `to`, `session_id`, `nonce`, `confirmation` | `confirmation` is AES-256-GCM encryption of `b"confirm"` |
| `DATA` | Client ↔ Relay ↔ Client | `type`, `session_id`, `sender`, `receiver`, `group_id`, `counter`, `nonce`, `ciphertext_tag` | Header fields are passed as AAD; `group_id` is `None`/empty for 1:1 |
| `GROUP_CREATE` | Admin → Relay → Members | `type`, `group_id`, `epoch` (= 0), `admin_id`, `members`, `signature` | *(Phase 5)* Admin's ML-DSA-65 signature over the canonical op (Section 11.3); relay verifies, stores membership, forwards unchanged to all members (including the admin, as confirmation) |
| `GROUP_ADD` / `GROUP_REMOVE` | Admin → Relay → Members | `type`, `group_id`, `epoch` (= previous + 1), `admin_id`, `member_id`, `members` (full list *after* the change), `signature` | *(Phase 5)* Admin-only; relay requires epoch + 1 and a member list matching its own view; `GROUP_REMOVE` is also sent to the removed member |
| `GROUP_DATA` | Client ↔ Relay | `type`, `group_id`, `epoch`, `sender`, `payload` | Reserved for optional sender-key mode (Section 11.2); not enabled — pairwise group messages use `DATA` with `group_id` |
| `ERROR` | Server → Client / Peer | `type`, `code`, `message` | Structured protocol error response |

---

## 7. Canonical Encoding Rules

Every signed or hashed field list **must** use 4-byte big-endian unsigned integer length prefixes:

```text
enc(x_1, x_2, ..., x_n) = uint32_be(len(x_1)) || x_1 || uint32_be(len(x_2)) || x_2 || ... || uint32_be(len(x_n)) || x_n
```

- Strings (e.g., `id_A`, `id_B`, `kem_name`, `sig_name`) are UTF-8 encoded before prefixing.
- Integers (e.g., `timestamp`, `counter`) are serialized in fixed-width big-endian bytes before prefixing.
- **Raw concatenation is strictly forbidden** to prevent length-extension and splicing attacks.

---

## 8. Transcript Hash and HKDF Key Derivation

Given initiator `id_A`, responder `id_B`, one-time key `key_id`, algorithm names `kem_name` and `sig_name`, responder's KEM public key `kem_pk_B`, and KEM ciphertext `ct`:

```python
th = SHA256(
    enc(id_A, id_B, key_id, kem_name, sig_name, SHA256(kem_pk_B), ct)
)
okm = HKDF_SHA256(
    ikm=ss,
    salt=th,
    info=b"QuantumChat v1",
    length=64,
)
k_A2B = okm[0:32]   # A encrypts, B decrypts
k_B2A = okm[32:64]  # B encrypts, A decrypts
```

Using separate directional keys (`k_A2B` and `k_B2A`) prevents nonce/counter collisions and blocks reflection attacks.

---

## 9. Session ID Generation

```python
session_id = th[0:16]  # 16 bytes (128 bits)
```

---

## 10. INIT Signature and ACK Confirmation Format

1. **Bundle verification (A):** A verifies `Sig_B(kem_pk_B)` using B's pinned/fetched `dsa_pk_B`, then computes `(ct, ss) = Encaps(kem_pk_B)`.
2. **HANDSHAKE_INIT signature (A):**
   ```text
   init_payload = enc(from, to, key_id, ct, SHA256(kem_pk_B), timestamp)
   signature    = MLDSA65.sign(sk_dsa_A, init_payload)
   ```
3. **HANDSHAKE_INIT verification (B):** B verifies `signature` against A's `dsa_pk_A`, checks `|now - timestamp| <= 300` seconds (`±5 minutes`), computes `ss = Decaps(sk_B, ct)`, and **immediately deletes `sk_B`**.
4. **HANDSHAKE_ACK (B):**
   ```text
   ACK = AES_GCM_Encrypt(key=k_B2A, nonce=nonce_12B, plaintext=b"confirm", aad=th)
   ```
   A decrypts `ACK` with `k_B2A` and `aad=th`, confirming mutual key possession and completing mutual authentication.

---

## 11. DATA Message Format and AES-GCM Associated Data

### 11.1 1:1 Messaging Wire Format
- **Header (AAD):**
  ```text
  aad = enc(type, session_id, sender, receiver, group_id, counter_8B)
  ```
- **Encrypted payload:**
  ```text
  nonce (12 B) || ciphertext || tag (16 B)
  ```
  - Overhead: 28 bytes per message (12-byte random nonce + 16-byte GCM authentication tag).
  - Any modification to header fields (`type`, `session_id`, `sender`, `receiver`, `group_id`, `counter`) invalidates the GCM tag.

### 11.2 Group Chat Modes
- **Phase 1 (Baseline, Required):** Pairwise fan-out over each member's pairwise post-quantum session ($N - 1$ packets), with `group_id` bound in `aad`.
- **Phase 2 (Optional Optimization):** Sender key `GK` (256-bit random symmetric key) distributed over pairwise sessions; messages encrypted once with `aad = enc(group_id, epoch, sender_id, counter)`. Every join/leave increments `epoch` and rotates `GK`.

### 11.3 Group Membership Operations (Phase 5, implemented)

- **Admin-signed membership.** The admin signs every `GROUP_CREATE` / `GROUP_ADD` / `GROUP_REMOVE` with ML-DSA-65 over:
  ```text
  enc("QuantumChat-group-v1", type, group_id, epoch, admin_id, member_id or "", len(members), sorted(members)...)
  ```
  The relay verifies the signature before storing anything, and **every client verifies it again** against the admin's TOFU-pinned identity key before trusting the member list. A malicious relay therefore cannot add its own account to a group.
- **Epochs.** `epoch` is `0` at creation and increases by exactly `1` per add/remove. The relay rejects any other value; clients reject any epoch `<=` the one they hold, so replayed or stale operations are ignored. Each op carries the full member list, so a client that missed an op still converges.
- **Rules.** The admin is always a member and cannot add/remove themselves; groups have 2–256 members; only the group's admin may change it (`ERR_UNAUTHORIZED_GROUP_OP`).
- **Pairwise fan-out.** A group message is sent as `N − 1` ordinary `DATA` frames, one per other member, each on that pair's own session with `group_id` in the AAD (Section 11.1). Relabelling a frame for another group or as 1:1 fails the GCM tag.
- **Routing check.** The relay forwards `DATA` with a `group_id` only if sender and receiver are both current members. Clients additionally drop group messages whose sender is not in their verified member list.
- **Removal.** After `GROUP_REMOVE`, nobody fans out to the removed member and the relay refuses to route group traffic to or from them, so they cannot read new group messages.
- **State.** Group state is held in client memory (like sessions). Members must be online to receive a membership change; offline delivery remains out of scope (Section 16).

---

## 12. Counter Validation and Replay Protection

- Each session maintains independent 8-byte unsigned monotonic counters for send and receive directions (starting at `1`).
- **Rule:** On receiving a `DATA` message, the receiver must verify `counter > last_accepted_counter`. Any message with `counter <= last_accepted_counter` is **rejected** as a replay or out-of-order duplicate.
- On rekeying, old session keys and counters are discarded and reset.

---

## 13. Rekeying Conditions

A session **must** initiate a fresh authenticated handshake using a new one-time ML-KEM key when **either** threshold is reached (whichever comes first):
1. **Message count:** `1,000` messages sent or received on the session.
2. **Elapsed time:** `1 hour` (`3,600` seconds) since session establishment.

Upon completion of the new handshake, old session keys and counters are wiped.

---

## 14. Database Schema

### 14.1 Relay Server Storage (SQLite via SQLAlchemy — Public Data & Routing Only)

| Table | Columns | Purpose |
|---|---|---|
| `users` | `user_id` (PK), `display_name`, `dsa_pk`, `created_at` | User registry and ML-DSA-65 identity public key |
| `one_time_keys` | `key_id` (PK), `user_id` (FK → `users.user_id`), `kem_name`, `kem_pk`, `signature`, `consumed` | One-time KEM prekey directory; consumed keys are never reissued |
| `groups` | `group_id` (PK), `admin_id`, `epoch`, `created_at` | Group metadata and current epoch |
| `group_members` | `group_id` (FK → `groups.group_id`), `user_id` (FK → `users.user_id`), `joined_epoch` | Group membership for routing |

Online WebSocket connections are held in memory only. Messages are never persisted on the server.

### 14.2 Client Local Storage
- **Key store:** ML-DSA-65 private key, unused one-time ML-KEM private keys, and TOFU-pinned contact keys, encrypted on disk with a key derived via `scrypt` + `AES-256-GCM`.
- **Session state (in-memory only):** `session_id`, `k_A2B`, `k_B2A`, send/receive counters, message count, and session start timestamp.

---

## 15. Error Codes and Validation Rules

| Error Code | Condition | Action |
|---|---|---|
| `ERR_AUTH_FAILED` | Invalid `AUTH_RESPONSE` signature over login `nonce` | Reject WebSocket connection |
| `ERR_INVALID_SIGNATURE` | Invalid ML-DSA signature on `REGISTER` prekey or `HANDSHAKE_INIT` | Reject registration / abort handshake |
| `ERR_TIMESTAMP_OUT_OF_RANGE` | `HANDSHAKE_INIT` timestamp outside `±300 s` (`±5 min`) | Reject handshake |
| `ERR_KEY_CONSUMED_OR_MISSING` | Requested `one_time_keys` depleted or already consumed | Return error; prompt target client to replenish |
| `ERR_SENDER_MISMATCH` | `sender` field does not match authenticated WebSocket `user_id` | Drop frame and return error |
| `ERR_REPLAY_DETECTED` | `counter <= last_accepted_counter` | Reject `DATA` frame |
| `ERR_AEAD_TAG_FAILED` | AES-256-GCM authentication tag verification fails | Reject frame / abort `HANDSHAKE_ACK` |
| `ERR_REKEY_REQUIRED` | Session exceeded 1,000 messages or 1 hour | Trigger new handshake before sending |
| `ERR_UNAUTHORIZED_GROUP_OP` | Non-admin attempts `GROUP_ADD` or `GROUP_REMOVE`, or group `DATA` between non-members | Reject operation / drop frame |
| `ERR_INVALID_GROUP_OP` | *(Phase 5)* Wrong epoch, member list mismatch, unknown member, duplicate group, or broken group rules | Reject operation |
| `ERR_UNKNOWN_GROUP` | *(Phase 5)* `GROUP_ADD` / `GROUP_REMOVE` for a group that does not exist | Reject operation |

---

## 16. Security Assumptions and Limitations

1. **`liboqs` maturity:** `liboqs` is research-grade and unaudited; no side-channel resistance guarantees are claimed.
2. **Forward secrecy model:** Deleting `sk_B` after decapsulation and rekeying every 1,000 messages / 1 hour provides **per-session** forward secrecy, not per-message forward secrecy or post-compromise security (Double Ratchet is future work).
3. **Metadata & offline delivery:** The relay server observes routing metadata (`sender`, `receiver`, timestamps); offline store-and-forward messaging is out of scope.
4. **Transport TLS:** Client-to-relay TLS 1.3 is classical; E2EE confidentiality does not rely on it.
5. **Memory wiping:** Python's managed runtime cannot guarantee immediate zeroization of key material in memory.
6. **Directory trust:** Initial identity verification relies on Trust-On-First-Use (TOFU) pinning and optional out-of-band safety-number (fingerprint) verification.
7. **Logging invariant:** Private keys, shared secrets, session keys, and plaintext messages must **never** be logged.
