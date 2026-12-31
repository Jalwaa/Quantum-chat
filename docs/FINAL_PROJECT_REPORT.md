# QuantumChat: A Post-Quantum Secure Messaging System Using ML-KEM

**Final Year B.Tech Project Report**  
**Department of Computer Science and Engineering**  
**Saintgits College of Engineering (Autonomous), Kottayam, Kerala, India**  
*(Affiliated to APJ Abdul Kalam Technological University | Academic Year 2026–2027)*

**Project Team:**
- Alka Roy (MGP23CS021, Roll No. 21) — Cryptographic Stack & Benchmarking (`crypto/`, `bench/`)
- Deva Krishna R (MGP23CS048, Roll No. 48) — Relay Server & Protocol Networking (`server/`)
- Fathima A (MGP23CS062, Roll No. 62) — Client Application & Security Controls (`client/`, `protocol/`)
- Jalwa Jabbar (MGP23CS072, Roll No. 72) — Group Chat, Load Testing & Analysis (`protocol/group.py`, `bench/`, `docs/PHASE8_ANALYSIS.md`)

**Faculty:**
- **Project Guide & Supervisor:** Er. Justin Mathew (Assistant Professor, Dept. of CSE)
- **Project Coordinator:** Er. Prince Abraham
- **Head of the Department (CSE):** Dr. Nisha Joseph

---

## Chapter 1 – Introduction

### 1.1 Background of Secure Messaging
Modern instant messaging systems rely on end-to-end encryption (E2EE) so that only the communicating endpoints—never intermediate relay servers or network observers—can read message contents. In conventional E2EE architectures, two communicating parties establish a shared symmetric session key using public-key cryptography (such as Elliptic-Curve Diffie-Hellman, ECDH, or RSA), authenticate identities using digital signatures (such as Ed25519 or ECDSA), derive directional keys using a Key Derivation Function (KDF), and encrypt payloads using Authenticated Encryption with Associated Data (AEAD), typically AES-256-GCM.

### 1.2 Motivation for Post-Quantum Cryptography
Although RSA and ECDH are secure against classical computers at current key sizes, a sufficiently large fault-tolerant quantum computer running Shor's algorithm [7] can solve integer factorization and discrete logarithms in polynomial time, breaking RSA, Diffie-Hellman, ECDH, and ECDSA. This creates an immediate threat known as **"Harvest Now, Decrypt Later" (HNDL)**: adversaries can intercept and archive encrypted traffic today and decrypt it years later once quantum hardware matures. To address this risk, the National Institute of Standards and Technology (NIST) standardized **FIPS 203 (ML-KEM)** [1] for post-quantum key encapsulation and **FIPS 204 (ML-DSA)** [2] for post-quantum digital signatures in August 2024.

### 1.3 Problem Statement
Migrating an E2EE messaging application to post-quantum cryptography introduces larger public keys, ciphertexts, and signatures than classical elliptic-curve schemes. The central engineering question addressed by this project is whether standardized post-quantum key establishment (`ML-KEM`) and authentication (`ML-DSA-65`) can be integrated into a working, secure 1:1 and group messaging system while maintaining practical latency, throughput, and scalability compared to classical baselines (`RSA-2048/3072`, `X25519`, `P-256`, `Ed25519`).

### 1.4 Project Objectives
1. Build a working E2EE 1:1 and group messaging system (3 to *N* users) with post-quantum key establishment (`ML-KEM-768` by default; `ML-KEM-512` and `ML-KEM-1024` selectable).
2. Authenticate users, one-time prekeys, and handshakes using `ML-DSA-65` to prevent impersonation, man-in-the-middle (MitM), and key-substitution attacks.
3. Enforce strict replay protection, transcript binding, and automatic session rekeying (`1,000` messages or `1 hour`).
4. Compare `ML-KEM` against `RSA-2048/3072` and `ECDH` (`X25519`, `P-256`) behind a uniform `KEM` interface (`crypto/base.py`) so all algorithms execute through the exact same protocol and relay code.
5. Evaluate scalability up to `1,000` simulated users and validate security through automated attack tests, traffic/database/log inspection, and upstream `liboqs` conformance/KAT execution.

### 1.5 Scope of QuantumChat
QuantumChat comprises a Python CLI client (`client/`), a protocol and encrypted key-store core (`protocol/`), a pluggable cryptographic layer (`crypto/`), a blind FastAPI WebSocket relay server (`server/`), and a decoupled benchmark and security validation harness (`bench/`). Offline message queueing, formal symbolic verification, and sender-key group encryption (`GROUP_DATA`) are outside the implemented scope.

### 1.6 Proposed Approach
All key-establishment schemes share an abstract `KEM` interface and all signature schemes share an abstract `Signature` interface. Production defaults enforce `ML-KEM-768` + `ML-DSA-65`, while a benchmark registry (`bench/providers.py`) swaps in `ML-KEM-512/1024`, `RSA-2048/3072`, `X25519`, `P-256`, and `Ed25519` without modifying chat or relay logic. Every handshake binds all identities, algorithm names, and ciphertexts into a canonical length-prefixed transcript hash (`th`), deriving directional `AES-256-GCM` keys via `HKDF-SHA256`.

### 1.7 Organization of the Report
Chapter 2 covers the cryptographic and protocol background. Chapter 3 details system requirements and architecture. Chapter 4 documents the cryptographic implementations, and Chapter 5 details the protocol, relay, client, and group messaging design. Chapter 6 presents security validation (Experiment G). Chapter 7 reports benchmark results (Experiments A–F), Chapter 8 discusses findings, Chapter 9 presents the corrected threat matrix and limitations, and Chapter 10 concludes.

---

## Chapter 2 – Literature and Technical Background

### 2.1 Classical Public-Key Cryptography
Classical public-key systems rely on number-theoretic hardness assumptions: **RSA** [8] depends on the difficulty of factoring large semiprime integers ($N = p \cdot q$), while **Elliptic-Curve Diffie-Hellman (ECDH)** over curves such as **Curve25519 / X25519** [5] and **NIST P-256** depends on the Elliptic-Curve Discrete Logarithm Problem (ECDLP). Elliptic-curve primitives offer compact keys (32–65 bytes) and fast microsecond-scale operations, whereas RSA requires much larger moduli (2,048–3,072 bits) and slower modular exponentiation.

### 2.2 Quantum Computing Threats
In 1994/1997, Peter Shor [7] demonstrated a quantum algorithm capable of factoring integers and computing discrete logarithms in polynomial time, which breaks RSA, finite-field Diffie-Hellman, ECDH, ECDSA, and EdDSA once a cryptographically relevant quantum computer is built. For symmetric primitives, Grover's algorithm [9] offers at most a quadratic speedup for unstructured search, reducing the effective security of a 256-bit symmetric key to roughly 128 bits—meaning `AES-256` and `SHA-256` remain quantum-resistant when 256-bit keys and digests are used.

### 2.3 Post-Quantum Cryptography and Key Encapsulation Mechanisms (KEMs)
Post-quantum cryptography (PQC) uses mathematical problems believed to remain hard for both classical and quantum computers, including structured lattice problems such as Module Learning With Errors (MLWE). Unlike interactive Diffie-Hellman key agreement, a **Key Encapsulation Mechanism (KEM)** defines three algorithms: `KeyGen() -> (pk, sk)`, `Encaps(pk) -> (ct, ss)`, and `Decaps(sk, ct) -> ss`, producing a fixed-length shared secret `ss`.

### 2.4 ML-KEM (NIST FIPS 203)
Published by NIST in August 2024, **ML-KEM** (Module-Lattice-Based Key-Encapsulation Mechanism, FIPS 203) [1] is derived from CRYSTALS-Kyber and provides IND-CCA2 security via the Fujisaki–Okamoto transform with **implicit rejection**: if a ciphertext is tampered with, decapsulation returns a pseudorandom value rather than raising a decryption error. NIST standardized three parameter sets: `ML-KEM-512` (Category 1), `ML-KEM-768` (Category 3), and `ML-KEM-1024` (Category 5).

### 2.5 Digital Signatures: ML-DSA (FIPS 204) and Ed25519
KEMs alone do not authenticate who owns a public key. **ML-DSA** (FIPS 204) [2], derived from CRYSTALS-Dilithium, provides post-quantum EUF-CMA/SUF-CMA signatures based on Module-LWE and Module-SIS using a Fiat–Shamir with Aborts (rejection-sampling) construction. `ML-DSA-65` targets NIST Category 3 security with a `1,952 B` public key and `3,309 B` signature. **Ed25519** [6] is a classical Edwards-curve signature scheme (`32 B` public key, `64 B` signature) included in QuantumChat as a benchmark baseline.

### 2.6 Symmetric Primitives: HKDF-SHA256 and AES-256-GCM
**HKDF-SHA256** (RFC 5869) [4] follows an extract-and-expand structure (`HMAC-SHA256`) to derive uniform, domain-separated directional keys from a shared secret and transcript salt. **AES-256-GCM** (NIST SP 800-38D) [3] provides 256-bit authenticated encryption with a 96-bit (12-byte) nonce and 128-bit (16-byte) authentication tag, authenticating both ciphertext and unencrypted Associated Authenticated Data (AAD).

### 2.7 Secure Messaging Protocols
Modern E2EE messaging protocols combine long-term identity keys, one-time prekeys (for asynchronous or session-level forward secrecy), transcript-bound key derivation, and monotonic counters to block replay attacks. QuantumChat adopts a simplified one-time prekey authenticated handshake with per-session forward secrecy (rekeying at `1,000` messages or `1 hour`), leaving a full Double Ratchet for future work.

---

## Chapter 3 – System Requirements and Architecture

### 3.1 Functional Requirements
- **FR1:** User registration binding a unique `user_id` to an `ML-DSA-65` public key (`dsa_pk`) and uploading signed one-time `ML-KEM` prekeys.
- **FR2:** Challenge-response WebSocket login verifying ownership of `user_id` via `ML-DSA-65` signature over a server-issued random nonce.
- **FR3:** Authenticated 1:1 key establishment using one-time prekeys, transcript hashing, and explicit key confirmation (`HANDSHAKE_ACK`).
- **FR4:** End-to-end encrypted messaging (`DATA`) with per-direction monotonic counters, AAD header protection, and automatic rekeying (`1,000` messages or `1 hour`).
- **FR5:** Encrypted local key store (`scrypt` + `AES-256-GCM`), Trust-On-First-Use (TOFU) contact pinning, and out-of-band safety numbers (`/fingerprint`).
- **FR6:** Admin-controlled group chat (`GROUP_CREATE`, `GROUP_ADD`, `GROUP_REMOVE`) with pairwise fan-out encryption.
- **FR7:** Automated benchmark harness (Experiments A–F) and security validation suite (Experiment G).

### 3.2 Non-Functional Requirements
- **Blind Relay Invariant:** The server never stores or logs private keys, shared secrets, session keys, or plaintext messages.
- **Cryptographic Agility:** All KEM and signature algorithms are interchangeable behind `KEM` and `Signature` interfaces.
- **Compact Binary Framing:** All WebSocket messages use `cbor2` binary frames (no Base64/JSON inflation), enforcing a maximum frame size (`MAX_FRAME_BYTES`).
- **No Custom Cryptography:** Only `liboqs 0.17.0` and `cryptography 51.0.1` primitives are used.

### 3.3 Five-Layer System Architecture and Trust Zones
QuantumChat separates **Trusted Client Endpoints** from the **Untrusted Network & Blind Relay Server**. Dependencies flow strictly downward across five layers:

| Layer | Modules / Technologies | Responsibility |
|---|---|---|
| **1. Application** | `client/cli.py`, `bench/*.py` | `prompt_toolkit` chat CLI (`/register`, `/chat`, `/fingerprint`, `/group`, `/quit`) and benchmark runners |
| **2. Protocol** | `protocol/*.py` | Canonical CBOR framing, handshake state machine, `Session`, replay window, rekeying, `ClientKeyStore`, `GroupState` |
| **3. Crypto** | `crypto/*.py` | `KEM` (`MLKEMProvider`, `RSAKEM`, `ECDHKEM`), `Signature` (`MLDSA65`, `Ed25519`), `hkdf`, `aead_encrypt/decrypt` |
| **4. Transport** | `client/transport.py`, `server/websocket.py`, `server/main.py` | FastAPI + `uvicorn` binary WebSocket endpoint (`/ws`), REST `/health`, `websockets` async client |
| **5. Libraries & Storage** | `liboqs-python 0.17.0`, `cryptography 51.0.1`, `cbor2 6.3.0`, `SQLAlchemy 2.1.10` | Native PQC/classical primitives, CBOR encoding, SQLite public key directory (`quantumchat_server.db`) |

*Table 3.1: Five-layer software architecture and module mapping.*

```mermaid
flowchart LR
    subgraph ClientA["Client A (Trusted)"]
        CLI_A["CLI / App"] --> ProtoA["Protocol & Session"]
        ProtoA --> CryptoA["Crypto (ML-KEM / ML-DSA / AES-GCM)"]
        ProtoA --> KSA["Encrypted KeyStore (scrypt + AES-GCM)"]
    end
    subgraph Relay["Blind Relay Server (Untrusted)"]
        WS["FastAPI Binary WebSocket (/ws)"] --> Auth["AuthService (Challenge-Response)"]
        WS --> Reg["Registration & KeyService (Atomic Consume)"]
        WS --> Fwd["Forwarder & GroupService"]
        Reg --> DB[("SQLite: users, one_time_keys, groups, group_members")]
    end
    subgraph ClientB["Client B (Trusted)"]
        CLI_B["CLI / App"] --> ProtoB["Protocol & Session"]
        ProtoB --> CryptoB["Crypto (ML-KEM / ML-DSA / AES-GCM)"]
        ProtoB --> KSB["Encrypted KeyStore (scrypt + AES-GCM)"]
    end
    ProtoA <-->|"cbor2 Binary WebSocket Frames"| WS
    WS <-->|"cbor2 Binary WebSocket Frames"| ProtoB
```
*Figure 3.1: QuantumChat runtime component architecture and trust boundaries.*

---

## Chapter 4 – Cryptographic Implementation

### 4.1 Standardized Post-Quantum vs. Classical Wrapper Distinction
All key-establishment providers implement the abstract `KEM` base class in `crypto/base.py` (`keygen()`, `encaps(pk)`, `decaps(sk, ct)` returning a 32-byte `ss`). Crucially, QuantumChat distinguishes:

- **Standardized NIST FIPS 203 (`MLKEMProvider` in `crypto/kem/mlkem.py`):** Supports `ML-KEM-512`, `ML-KEM-768` (default), and `ML-KEM-1024` via `oqs.KeyEncapsulation`. Uses `with` context managers so C-allocated `liboqs` memory is freed deterministically. Implements true KEM implicit rejection on tampered ciphertexts.
- **Project-Specific Classical Wrappers (Benchmarking Only):**
  - `RSAKEM` (`crypto/kem/rsa_kem.py`, `RSA-2048` and `RSA-3072`): **Not** a standardized KEM (such as RFC 5990 RSA-KEM). `encaps(pk)` generates 32 random bytes (`os.urandom(32)`) and encrypts them with `RSA-OAEP` (SHA-256, MGF1-SHA256); `decaps(sk, ct)` decrypts and raises `CryptographicVerificationError` on invalid padding.
  - `ECDHKEM` (`crypto/kem/ecdh_kem.py`, `X25519` and `P-256`): **Not** a standardized KEM. `encaps(pk)` generates an ephemeral key pair, serializes the ephemeral public key as `ct` (`32 B` raw for X25519; `65 B` X9.62 uncompressed point for P-256), and computes raw ECDH shared secret `ss` (`32 B`).

### 4.2 Digital Signatures (`crypto/signatures/`)
Both providers implement `Signature` (`crypto/signatures/base.py`): `keygen() -> (vk, sk)`, `sign(sk, msg) -> sig`, `verify(vk, msg, sig) -> bool`.
- **`MLDSA65` (`crypto/signatures/mldsa.py`):** Wraps `oqs.Signature("ML-DSA-65")` (`vk = 1,952 B`, `sk = 4,032 B`, `sig = 3,309 B`). Production default for identity, prekey signing, login, handshakes, and group operations.
- **`Ed25519` (`crypto/signatures/ed25519.py`):** Wraps `cryptography` Ed25519 (`vk = 32 B` raw, `sk = 48 B` DER PKCS#8, `sig = 64 B` raw) for benchmark isolation.

### 4.3 Key Derivation and Authenticated Encryption
- **`hkdf(ikm, salt, info, length)` (`crypto/kdf.py`):** Wraps `HKDF(algorithm=hashes.SHA256(), ...)`. In the protocol, `salt = th`, `info = b"QuantumChat v1"`, `length = 64`, splitting output into `k_A2B = okm[0:32]` and `k_B2A = okm[32:64]`.
- **`aead_encrypt` / `aead_decrypt` (`crypto/aead.py`):** Wraps `AESGCM` (256-bit key, 12-byte nonce, 16-byte tag appended to ciphertext), raising `CryptographicVerificationError` on any tag failure.

---

## Chapter 5 – Protocol and System Implementation

### 5.1 Canonical Encoding and CBOR Framing
To prevent length-extension and splicing attacks (`enc(b"ab", b"c") != enc(b"a", b"bc")`), `protocol/encoding.py` provides `encode_canonical(*fields)` which prefixes each UTF-8 string, fixed-width big-endian integer, or byte string with a 4-byte unsigned big-endian length (`uint32_be(len(x)) || x`). All wire messages are serialized with `cbor2` (`protocol/messages.py`) and validated for types, field lengths, and `MAX_FRAME_BYTES`.

### 5.2 Authenticated Handshake State Machine
Implemented as pure functions in `protocol/handshake.py`:
1. **`create_bundle(...)`:** Signs each one-time `kem_pk` with the user's `ML-DSA-65` secret key.
2. **`initiate(initiator_id, initiator_dsa_sk, bundle, kem, sig)`:** Verifies `Sig_B(kem_pk_B)`, encapsulates `(ct, ss) = kem.encaps(kem_pk_B)`, signs `enc(from, to, key_id, ct, SHA256(kem_pk_B), timestamp)` with `sk_dsa_A`, derives `th`, `session_id = th[:16]`, `k_A2B`, `k_B2A`, and returns `HANDSHAKE_INIT` + `InitiatorState`.
3. **`respond(...)`:** Verifies `HANDSHAKE_INIT` signature against `dsa_pk_A`, enforces `|now - timestamp| <= 300 s` (`DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS`), decapsulates `ss = kem.decaps(sk_B, ct)`, **immediately deletes `sk_B`**, derives keys, and encrypts `HANDSHAKE_CONFIRM_PLAINTEXT = b"confirm"` with `k_B2A` and `aad = th` to produce `HANDSHAKE_ACK`.
4. **`finish(state, ack_msg)`:** Verifies `from`/`to`/`session_id`, decrypts `ACK` with `k_B2A` and `aad = th`, and returns an active `Session`.

```mermaid
sequenceDiagram
    participant A as Client A (Alice)
    participant R as Blind Relay Server
    participant B as Client B (Bob)
    R->>A: AUTH_CHALLENGE (nonce)
    A->>R: AUTH_RESPONSE (user_id, ML-DSA sig)
    R-->>A: AUTH_OK
    A->>R: FETCH_BUNDLE (target=bob)
    R->>A: BUNDLE (dsa_pk_B, key_id, kem_pk_B, sig_B) [key marked consumed]
    Note over A: Verify sig_B; (ct, ss) = ML-KEM.Encaps(kem_pk_B)<br/>Derive th, k_A2B, k_B2A, session_id = th[:16]
    A->>R: HANDSHAKE_INIT (from, to, key_id, ct, ts, sig_A)
    R->>B: HANDSHAKE_INIT (forwarded unchanged)
    Note over B: Verify sig_A & ts (±5m); ss = ML-KEM.Decaps(sk_B, ct)<br/>Delete sk_B; Derive th, k_A2B, k_B2A
    B->>R: HANDSHAKE_ACK (session_id, nonce, AES-GCM(k_B2A, "confirm", aad=th))
    R->>A: HANDSHAKE_ACK
    Note over A: Decrypt & verify ACK; Session Active
```
*Figure 5.1: Challenge-response authentication and ML-KEM authenticated handshake flow.*

### 5.3 Session Management, Replay Protection & Rekeying
`Session` (`protocol/session.py`) maintains directional keys (`send_key`, `recv_key`), monotonic 8-byte counters (`send_counter` starting at 1, `last_recv_counter`), and `needs_rekey()` returning `True` when `message_count >= 1000` (`MAX_MESSAGES_PER_SESSION`) or elapsed time reaches `3600.0 s` (`MAX_SESSION_AGE_SECONDS`). Every `DATA` frame binds `enc(type, session_id, sender, receiver, group_id, counter_8B)` as AES-GCM AAD. Incoming frames with `counter <= last_recv_counter` raise `ReplayError` (`ERR_REPLAY_DETECTED`). On close or rekey, keys are overwritten via `wipe_bytearray()`.

### 5.4 Encrypted Client Key Store & CLI
`ClientKeyStore` (`protocol/keystore.py`) persists the `ML-DSA-65` secret key, unused `ML-KEM` prekeys (`_PersistentPrekeyPool`), and TOFU-pinned contact public keys encrypted on disk (`QCKS1` format) using `scrypt` (`N=2^14, r=8, p=1`) and `AES-256-GCM`. `compute_safety_number()` hashes both identity keys into digit groups for `/fingerprint <user>`. `QuantumChatCLI` (`client/cli.py`) provides `/register`, `/chat <user>`, `/fingerprint <user>`, `/group ...`, and `/quit` over `prompt_toolkit` and `RelayClient` (`client/client.py`, `client/transport.py`), automatically replenishing prekeys when remaining count drops below `5` (`DEFAULT_REPLENISH_THRESHOLD`).

### 5.5 Relay Server & Group Messaging
The FastAPI server (`server/main.py`, `server/websocket.py`) exposes REST `/health` and binary WebSocket `/ws`. `RegistrationService` verifies every prekey's `ML-DSA-65` signature before insertion; `KeyService` atomically selects and marks `one_time_keys.consumed = True` in a single SQLite transaction and enforces a `30/min` per-user fetch rate limit. `Forwarder` requires `from`/`sender == authenticated_user` and routes frames strictly in memory. Group chat (`protocol/group.py`, `server/services/group_service.py`) uses admin-signed `GROUP_CREATE`, `GROUP_ADD`, and `GROUP_REMOVE` messages (`QuantumChat-group-v1`, strict `epoch + 1`) verified by both relay and clients, with pairwise `DATA` fan-out (`N - 1` packets, `group_id` in AAD).

---

## Chapter 6 – Security Validation

Security validation (Phase 6 / Experiment G) was executed using `pytest`, `bench/security_validation.py`, `bench/security_evidence.py`, and upstream `liboqs 0.17.0` C test binaries (`docs/security_validation.md`, `docs/experiment_g_report.md`).

### 6.1 Automated Attack Suite (Day 24 — `tests/test_attacks.py`)
All **17 attack checks** across categories `A1–A8` and `G1–G2` **PASSED** against a live relay with real `ML-KEM-768` and `ML-DSA-65` keys (using `MaliciousRelay` and a malicious client `mallory`):

- **A1 (Bit-flip tamper, 3 checks):** Flipping `ciphertext_tag`, `counter`, or `nonce` raises `ERR_AEAD_TAG_FAILED`; frame not delivered.
- **A2 (Data replay, 1 check):** Replaying a captured `DATA` frame triggers `ERR_REPLAY_DETECTED`.
- **A3 (Key substitution, 2 checks):** Swapped `kem_pk` fails `ERR_INVALID_SIGNATURE`; swapped pinned identity fails `ERR_KEY_PINNING_VIOLATION`.
- **A4 (Replayed `HANDSHAKE_INIT`, 1 check):** Rejected with `ERR_KEY_CONSUMED_OR_MISSING` because `sk_B` was deleted on first use.
- **A5 (Stale / re-stamped `INIT`, 1 check):** Stale timestamp fails `ERR_TIMESTAMP_OUT_OF_RANGE`; re-stamping fails `ERR_INVALID_SIGNATURE` without consuming prekey.
- **A6 (Spoofed sender, 2 checks):** Relay rejects spoofed `sender`/`from` (`ERR_SENDER_MISMATCH`); client rejects compromised-relay spoofed frames (`ERR_AEAD_TAG_FAILED` / `ERR_INVALID_SIGNATURE`).
- **A7 (Wrong-identity / forged `ACK`, 3 checks):** Ignored or rejected (`ERR_AEAD_TAG_FAILED` / `ERR_SENDER_MISMATCH`).
- **A8 (Cross-session relabel, 2 checks):** Rejected (`ERR_AEAD_TAG_FAILED` / `ERR_UNKNOWN_SESSION`).
- **G1 & G2 (Group replay & removed member, 2 checks):** Cross-group replay fails `ERR_AEAD_TAG_FAILED`; removed member receives no copies and cannot post (`ERR_UNAUTHORIZED_GROUP_OP`).

### 6.2 Network, Database, Log & Keystore Evidence Scan (Day 25)
`bench/security_evidence.py` captured 3 WebSocket connections and 42 unmasked/decompressed frames (`results/experiment_g/capture_frames.txt`), finding **0 leaks** of message plaintexts (`0/3`), `ML-DSA` secret keys (`0/3`), `ML-KEM` secret keys (`0/30`), or `AES-256-GCM` session keys (`0/8`) across network capture, SQLite database, server logs, and encrypted keystores, while positive controls confirmed public routing IDs and public keys were detected (`results/experiment_g/evidence_scan.md`).

### 6.3 Upstream `liboqs 0.17.0` Conformance and KAT Evidence
As documented in `docs/experiment_g_report.md`, **20 of 20** executed `liboqs 0.17.0` C functional (`test_kem.exe`, `test_sig.exe`), memory (`test_kem_mem.exe`, `test_sig_mem.exe`), and Known Answer Test (`kat_kem.exe`, `kat_sig.exe`) binaries **PASSED** against upstream `kats.json` SHA-256 digests. *Scope note: these tests provide evidence for the underlying `liboqs` C library, not formal FIPS 140-3/ACVP certification of QuantumChat's Python wrapper.*

---

## Chapter 7 – Performance Evaluation

All official Day 30 5-repeat measurements were collected on Windows 11 (`Intel64 Family 6 Model 186 Stepping 3`, 10 physical / 12 logical cores, `7.65 GB` RAM, Python `3.14.3`, `liboqs 0.17.0`, `cryptography 51.0.1`), with Experiment A repeat-5 and 5-run cross-checks from `results/raw/run_1..5/exp_a.csv` (`docs/PHASE8_ANALYSIS.md`).

### 7.1 Primitive Microbenchmarks (Experiment A)

| Algorithm | Operation | Repeat-5 Median (µs) | Repeat-5 p95 (µs) | 5-Run Median Mean ± SD (µs) |
|---|---|---:|---:|---:|
| `ML-KEM-512` | `keygen` / `encaps` / `decaps` | 148.60 / 184.10 / 227.45 | 230.80 / 227.60 / 313.40 | 148.77 ± 1.06 / 185.37 ± 2.88 / 229.03 ± 3.47 |
| `ML-KEM-768` | `keygen` / `encaps` / `decaps` | 231.80 / 272.75 / 330.10 | 321.30 / 642.20 / 452.90 | 234.08 ± 3.35 / 274.10 ± 6.73 / 328.07 ± 2.00 |
| `ML-KEM-1024` | `keygen` / `encaps` / `decaps` | 332.60 / 376.20 / 441.75 | 445.70 / 508.50 / 591.30 | 332.91 ± 0.98 / 370.66 ± 3.29 / 435.48 ± 3.74 |
| `X25519` *(wrapper)* | `keygen` / `encaps` / `decaps` | 44.50 / 78.70 / 75.10 | 46.20 / 104.50 / 124.50 | 44.74 ± 0.29 / 78.44 ± 0.33 / 74.36 ± 0.53 |
| `P-256` *(wrapper)* | `keygen` / `encaps` / `decaps` | 32.60 / 97.10 / 91.90 | 36.90 / 125.10 / 106.40 | 33.01 ± 0.94 / 95.46 ± 0.95 / 90.62 ± 0.73 |
| `RSA-2048` *(wrapper)* | `keygen` / `encaps` / `decaps` | 46,839.30 / 40.20 / 38,935.75 | 109,178.10 / 44.00 / 44,355.60 | 45,919.49 ± 1,767 / 43.16 ± 6.57 / 38,793.23 ± 297 |
| `RSA-3072` *(wrapper)* | `keygen` / `encaps` / `decaps` | 196,243.85 / 67.45 / 121,197.55 | 377,961.90 / 89.60 / 138,981.00 | 161,231.51 ± 25,590 / 67.25 ± 0.23 / 121,895.06 ± 764 |
| `ML-DSA-65` | `keygen` / `sign` / `verify` | 645.95 / 2,028.45 / 693.80 | 781.80 / 5,924.20 / 948.50 | 636.70 ± 5.32 / 2,088.19 ± 42.17 / 692.85 ± 1.04 |
| `Ed25519` | `keygen` / `sign` / `verify` | 44.10 / 77.00 / 109.90 | 45.20 / 100.70 / 145.00 | 44.50 ± 0.55 / 77.08 ± 0.25 / 110.20 ± 0.91 |

*Table 7.1: Experiment A primitive microbenchmark latencies (`1,000` iterations; `50` for RSA keygen).*

![ML-KEM Performance](../results/figures/kem_performance.png)  
*Figure 7.1: ML-KEM-512/768/1024 median microbenchmark latency (Experiment A).*

![Signature Performance](../results/figures/signature_performance.png)  
*Figure 7.2: ML-DSA-65 vs. Ed25519 median latency (Experiment A).*

### 7.2 Handshake Latency & Wire Bytes (Experiments B & C)

| Suite | HS→Decrypt Mean ± SD (ms) | p95 ± SD (ms) | HS Wire Bytes (B) | First DATA (B) |
|---|---:|---:|---:|---:|
| `ML-KEM-512+ML-DSA-65` | 18.24 ± 1.00 | 24.35 ± 1.51 | 12,759 | 244 |
| `ML-KEM-768+ML-DSA-65` *(default)* | 19.51 ± 1.48 | 25.29 ± 1.69 | 13,463 | 244 |
| `ML-KEM-1024+ML-DSA-65` | 19.71 ± 0.82 | 25.55 ± 1.41 | 14,336 | 246 |
| `ML-KEM-768+Ed25519` | 13.32 ± 0.96 | 17.51 ± 2.13 | 3,109 | 239 |
| `X25519+Ed25519` | 10.84 ± 0.79 | 12.92 ± 1.48 | 859 | 230 |
| `P-256+Ed25519` | 10.88 ± 0.44 | 12.97 ± 0.78 | 916 | 228 |
| `RSA-2048+Ed25519` | 53.03 ± 2.11 | 59.48 ± 4.32 | 1,365 | 234 |
| `RSA-3072+Ed25519` | 137.28 ± 2.71 | 148.46 ± 5.85 | 1,621 | 234 |

*Table 7.2: Experiment C end-to-end handshake latency and measured CBOR wire bytes (200 runs × 5 repeats).*

![Handshake Latency](../results/figures/handshake_latency.png)  
*Figure 7.3: End-to-end handshake latency across all 8 suites (5-run mean ± SD and p95).*

![Handshake Latency CDF](../results/figures/latency_cdf.png)  
*Figure 7.4: Empirical CDF of raw handshake-to-decrypt latency (`n = 1,000` per suite).*

![Size Overhead](../results/figures/size_overhead.png)  
*Figure 7.5: KEM key/ciphertext sizes (Exp B) and total CBOR handshake wire bytes (Exp C).*

### 7.3 AES-256-GCM Throughput (Experiment D)
Across 5 repeats, `AES-256-GCM` achieved `378.6 ± 21.5 MB/s` (`encrypt`) and `394.3 ± 4.2 MB/s` (`decrypt`) at `1 KB` (`~2.5 µs`/msg), peaking at `2,014.8 ± 251.2 MB/s` (`encrypt`) and `2,014.4 ± 303.9 MB/s` (`decrypt`) at `10 KB`, and sustaining `1,893.0 ± 170.5 MB/s` (`encrypt`) and `2,008.8 ± 102.7 MB/s` (`decrypt`) at `1 MB`.

![Encryption and Decryption Throughput](../results/figures/encryption_decryption.png)  
*Figure 7.6: AES-256-GCM encryption and decryption throughput (Experiment D).*

### 7.4 Scalability, Group Fan-Out & Resource Usage (Experiments E & F)
In Experiment E (`ML-KEM-768+ML-DSA-65`, 4 client worker processes), **all 8,050 simulated handshake pairs succeeded (0.00% failure rate)** across `10`, `100`, `500`, and `1,000` users. Concurrent throughput reached `234.50 ± 13.70 hs/s` at 500 users and `239.62 ± 10.25 hs/s` at 1,000 users (mean queueing latency `2,030.4 ± 90.7 ms`). Group pairwise fan-out (64 B payload) scaled linearly from 3 members (`427.3 B`, `3.145 ± 0.309 ms` E2E) to 5 members (`854.6 B`, `4.240 ± 0.375 ms`) and 10 members (`1,949.8 B`, `7.450 ± 0.440 ms`). In Experiment F at 1,000 concurrent users, the relay server averaged `19.04%` CPU (`149.90%` peak) and `208.27 MB` RSS (`393.12 MB` peak), while the 4 client workers averaged `133.81%` CPU (`546.80%` peak) and `515.46 MB` RSS (`727.37 MB` peak).

![Scalability vs Users](../results/figures/scalability_users.png)  
*Figure 7.7: Handshake throughput and latency vs. simulated users (Experiment E).*

![Resource Usage Scaling](../results/figures/resource_usage_scaling.png)  
*Figure 7.8: Relay server and client worker CPU and RSS RAM vs. concurrent users (Experiment F).*

---

## Chapter 8 – Results and Discussion

### 8.1 Measured Observations
1. **Sub-20 ms PQ handshakes:** `ML-KEM-768+ML-DSA-65` completed in `19.51 ± 1.48 ms` mean on loopback—`7.0×` faster than `RSA-3072+Ed25519` (`137.28 ms`) and only `8.67 ms` above `X25519+Ed25519` (`10.84 ms`).
2. **ML-DSA-65 dominates both wire and latency overhead:** Replacing `X25519` with `ML-KEM-768` (`ML-KEM-768+Ed25519`) added only `+2.48 ms` and `+2,250 B`, whereas replacing `Ed25519` with `ML-DSA-65` added `+6.19 ms` and `+10,354 B` (`13,463 B` total vs. `859 B` for `X25519+Ed25519`).
3. **Uniform data plane:** First `DATA` frame size (`228–246 B`) and `AES-256-GCM` throughput (`~2.0 GB/s` at ≥10 KB) are identical across all suites.
4. **High concurrency reliability:** `0.00%` handshake failure at 1,000 simulated users with modest relay server footprint (`208.27 MB` mean RSS).

### 8.2 Possible Explanations & Interpretation
`ML-DSA-65` rejection sampling produces right-skewed signing tails (`p95 = 5,924.2 µs` vs. median `2,028.5 µs`) and larger keys/signatures repeated across `BUNDLE`, `IDENTITY`, and `HANDSHAKE_INIT` frames. Meanwhile, `ML-KEM` relies on fast deterministic symmetric hashing and polynomial arithmetic. Because QuantumChat rekeys only every `1,000` messages or `1 hour`, handshake bandwidth and latency overhead are amortized across long sessions.

### 8.3 Limitations of the Evidence
Descriptive statistics across 5 repeats are reported without formal inferential significance tests. Moreover, `exp_f_netem.csv` is missing (native Windows lacks Linux `tc netem`), so loopback measurements exclude physical WAN propagation delay and packet loss.

---

## Chapter 9 – Threat Model, Limitations and Future Work

### 9.1 Summary of Corrected Threat Matrix
The complete 13-row threat matrix is maintained in [docs/THREAT_MATRIX.md](file:///d:/Downloads/Quantum-chat/docs/THREAT_MATRIX.md). Under the stated assumptions:
- **Mitigated:** Passive network interception / HNDL (`T1`, under `liboqs` assumption), active bit-flip tampering (`T2`), data replay (`T3`), cross-session relabelling (`T4`), known-identity impersonation (`T6`), handshake replay (`T7`), and relay server secret/plaintext exposure (`T8`).
- **Partially Mitigated:** Key substitution (`T5`, due to first-contact TOFU gap), key exhaustion / DoS (`T9`), group membership manipulation (`T11`, relay can withhold updates), endpoint key compromise (`T12`, per-session FS only and Python memory immutability), and library/side-channel risk (`T13`, `liboqs` is unaudited).
- **Unmitigated (Out of Scope):** Metadata and traffic analysis (`T10`, relay observes `sender`, `receiver`, timestamps, and frame sizes).

### 9.2 Key Project Limitations
Detailed in [docs/LIMITATIONS.md](file:///d:/Downloads/Quantum-chat/docs/LIMITATIONS.md): research-grade `liboqs 0.17.0` (unaudited, no FIPS 140-3/ACVP certification), per-session forward secrecy without Double Ratchet PCS, first-contact TOFU assumption, Python `bytes` memory retention, metadata visibility, no offline queueing, pairwise `O(N)` group fan-out without sender-key mode, and loopback-only Windows benchmarks without `tc netem`.

### 9.3 Future Work
1. **Hybrid Key Exchange (`X25519 + ML-KEM-768`):** Add a hybrid provider behind `crypto/base.py` so security holds if either classical or lattice assumptions remain unbroken.
2. **Double Ratchet Integration:** Provide per-message forward secrecy and post-compromise security.
3. **Sender-Key Group Mode (`GROUP_DATA`):** Implement epoch-based symmetric group keys to reduce group broadcast cost from $O(N)$ to $O(1)$ per message.
4. **Hybrid PQ TLS & Offline Store-and-Forward:** Upgrade transport TLS and add encrypted offline message queueing.
5. **Formal Verification & Linux `tc netem` Evaluation:** Model the handshake in ProVerif/Tamarin and run `bench/netem_bench.py` under Docker/Linux WAN emulation.

---

## Chapter 10 – Conclusion

QuantumChat demonstrates that standardized post-quantum cryptography (`ML-KEM-768` and `ML-DSA-65`) can be integrated into a complete end-to-end encrypted 1:1 and group messaging application with practical performance. Across 5-repeat loopback benchmarks, the default post-quantum handshake averaged **`19.51 ± 1.48 ms`**—**7.0× faster** than `RSA-3072+Ed25519` and within `8.7 ms` of `X25519+Ed25519`—while sustaining **`~240 handshakes/s`** with **0.00% failures** at 1,000 concurrent users. The primary trade-off is handshake wire size (`13,463 B` vs. `859 B` for `X25519+Ed25519`), driven mainly by `ML-DSA-65` signatures and keys rather than `ML-KEM-768`, and amortized over long sessions by a `~2.0 GB/s` `AES-256-GCM` data plane. Empirical security validation (`17/17` attack tests passed, `0` leaks, `20/20` `liboqs` C/KAT checks passed) confirms the protocol's implemented defences within clearly documented architectural and experimental boundaries.

---

## References

1. National Institute of Standards and Technology (NIST), *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, FIPS PUB 203, August 2024.
2. National Institute of Standards and Technology (NIST), *Module-Lattice-Based Digital Signature Standard (ML-DSA)*, FIPS PUB 204, August 2024.
3. National Institute of Standards and Technology (NIST), *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, November 2007.
4. H. Krawczyk and P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, IETF RFC 5869, May 2010.
5. A. Langley, M. Hamburg, and S. Turner, *Elliptic Curves for Security*, IETF RFC 7748, January 2016.
6. S. Josefsson and I. Liusvaara, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, IETF RFC 8032, January 2017.
7. P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer," *SIAM Journal on Computing*, vol. 26, no. 5, pp. 1484–1509, October 1997.
8. K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, *PKCS #1: RSA Cryptography Specifications Version 2.2*, IETF RFC 8017, November 2016.
9. L. K. Grover, "A Fast Quantum Mechanical Algorithm for Database Search," *Proceedings of the 28th Annual ACM Symposium on Theory of Computing (STOC)*, pp. 212–219, 1996.
10. C. Bormann and P. Hoffman, *Concise Binary Object Representation (CBOR)*, IETF RFC 8949, December 2020.
11. Open Quantum Safe (OQS) Project, *liboqs and liboqs-python (v0.17.0)*, https://openquantumsafe.org/.
12. Python Cryptographic Authority (PyCA), *cryptography (v51.0.1)*, https://cryptography.io/.
