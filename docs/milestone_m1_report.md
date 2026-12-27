# QuantumChat – Milestone M1 Report (Phase 3: Relay Server Implementation)

> **Phase:** Phase 3 (Days 11–14)  
> **Lead:** Deva Krishna R (`server/`)  
> **Status:** Complete — All 88 pytest tests pass (including 20 new Phase 3 server, concurrency, integration, and secret-leak tests)

---

## 1. Server Architecture

The relay server is implemented as a modular FastAPI application under `server/`, strictly operating as an untrusted end-to-end encrypted relay over binary CBOR WebSocket frames (`cbor2`) with a single REST liveness endpoint (`GET /health`).

| Module | Responsibility |
|---|---|
| [server/main.py](file:///d:/Downloads/Quantum-chat/server/main.py) | `create_app()` FastAPI factory, dependency wiring, `GET /health`, and `WebSocket /ws` |
| [server/config.py](file:///d:/Downloads/Quantum-chat/server/config.py) | `ServerConfig` (`database_url`, `max_frame_size`, `auth_nonce_bytes`, rate limit & low-key thresholds) |
| [server/database.py](file:///d:/Downloads/Quantum-chat/server/database.py) | SQLAlchemy engine, `sessionmaker`, SQLite WAL/FK/busy_timeout pragmas, `init_db()` |
| [server/models.py](file:///d:/Downloads/Quantum-chat/server/models.py) | ORM models: `User`, `OneTimeKey`, `Group`, `GroupMember` |
| [server/connection_manager.py](file:///d:/Downloads/Quantum-chat/server/connection_manager.py) | In-memory `online_sessions` tracking, reconnect replacement, stale-socket safe cleanup |
| [server/services/auth_service.py](file:///d:/Downloads/Quantum-chat/server/services/auth_service.py) | `AuthService` challenge generation and `MLDSA65` signature verification |
| [server/authentication.py](file:///d:/Downloads/Quantum-chat/server/authentication.py) | Synchronous DB/crypto wrapper for WebSocket authentication |
| [server/services/registration_service.py](file:///d:/Downloads/Quantum-chat/server/services/registration_service.py) | `RegistrationService` identity binding, prekey signature & length validation, transactional persistence |
| [server/services/key_service.py](file:///d:/Downloads/Quantum-chat/server/services/key_service.py) | `KeyService` atomic one-time key selection & consumption |
| [server/key_directory.py](file:///d:/Downloads/Quantum-chat/server/key_directory.py) | `SlidingWindowRateLimiter` and synchronous registration/fetch wrappers |
| [server/forwarder.py](file:///d:/Downloads/Quantum-chat/server/forwarder.py) | `MessageForwarder` sender-spoofing checks and live frame routing |
| [server/websocket.py](file:///d:/Downloads/Quantum-chat/server/websocket.py) | Binary frame enforcement, frame-size cap, CBOR validation, and protocol dispatch |
| [server/dependencies.py](file:///d:/Downloads/Quantum-chat/server/dependencies.py) | FastAPI `get_db` dependency |

---

## 2. Database Structure

SQLite is configured via SQLAlchemy with `PRAGMA foreign_keys=ON`, `PRAGMA journal_mode=WAL`, and `PRAGMA busy_timeout=5000`:

- **`users`**: `id` (PK), `user_id` (unique, indexed), `display_name`, `dsa_pk` (ML-DSA-65 public key), `created_at`.
- **`one_time_keys`**: `id` (PK), `user_id` (FK -> `users.user_id` CASCADE), `key_id`, `kem_name`, `kem_pk`, `kem_pk_signature`, `created_at`, `consumed_at`, `consumed` (boolean). Enforces `UniqueConstraint("user_id", "key_id")` and `Index("ix_one_time_keys_user_consumed", "user_id", "consumed")`.
- **`groups`**: `id` (PK), `group_id` (unique, indexed), `admin_id` (FK -> `users.user_id`), `epoch`, `created_at` (foundation only; group messaging deferred to Phase 4).
- **`group_members`**: `id` (PK), `group_id` (FK -> `groups.group_id` CASCADE), `user_id` (FK -> `users.user_id` CASCADE), `joined_epoch`, `joined_at`. Enforces `UniqueConstraint("group_id", "user_id")`.

---

## 3. Protocol Workflows

### 3.1 Authentication Workflow
1. Client connects to `/ws`.
2. Server generates a 32-byte CSPRNG nonce (`secrets.token_bytes(32)`) and sends a binary CBOR `AUTH_CHALLENGE` frame.
3. Client responds with `AUTH_RESPONSE(user_id, signature)` where `signature` is an `MLDSA65` signature over `nonce || b"QuantumChat-auth"`.
4. Server marks the challenge nonce as single-use (`nonce_used = True`), loads `User.dsa_pk` from SQLite, and verifies the signature via `MLDSA65.verify`.
5. Only upon valid verification is the WebSocket added to `ConnectionManager.online_sessions`. Invalid signatures, unknown users, or replay attempts receive `ERROR(ERR_AUTH_FAILED)` and the socket is closed.

### 3.2 Registration & Key Directory Workflow
- **`REGISTER`**: Validates `dsa_pk` via `MLDSA65.export_public_key`, verifies every prekey's `kem_name`, `kem_pk` length against `MLKEMProvider`, and `MLDSA65.verify(dsa_pk, kem_pk, signature)`. Rejects duplicate users (unauthenticated), identity key mismatches (`ERR_INVALID_SIGNATURE`), and duplicate `key_id`s. All writes execute inside a single transaction that rolls back cleanly on any failure.
- **`FETCH_BUNDLE`**: Enforces per-user sliding-window rate limiting (`SlidingWindowRateLimiter`, returning `ERR_RATE_LIMITED` when exceeded). Selects and marks a single prekey consumed atomically using:
  `UPDATE one_time_keys SET consumed = 1, consumed_at = :consumed_at WHERE id = (SELECT id FROM one_time_keys WHERE user_id = :user_id AND consumed = 0 ORDER BY id ASC LIMIT 1) RETURNING key_id, kem_name, kem_pk, kem_pk_signature`.
  When remaining unconsumed keys fall below `low_key_threshold`, the server sends `ERROR(LOW_KEY_WARNING)` to the target user if online.

### 3.3 Message Forwarding Workflow
- Supports `HANDSHAKE_INIT`, `HANDSHAKE_ACK`, and `DATA`.
- Enforces `max_frame_size` (`DEFAULT_MAX_FRAME_SIZE = 1 MiB`) before CBOR decoding.
- Verifies that the claimed sender (`from` or `sender`) matches the authenticated WebSocket identity (`ERR_SENDER_MISMATCH` otherwise).
- Forwards the validated binary CBOR frame directly to the recipient's active WebSocket in `online_sessions`, or returns `ERR_RECIPIENT_OFFLINE` without queuing or persisting payloads.

---

## 4. Security Protections

- **No server-side secrets or plaintext:** Server never stores private keys, shared secrets, or encrypted/plaintext `DATA` payloads.
- **No sensitive logging:** Auth signatures, private keys, and message payloads are never logged.
- **Binary CBOR enforcement:** Text WebSocket frames and malformed CBOR frames are rejected before processing.
- **Sender spoofing prevention:** Sender identity is bound to the authenticated `ConnectionManager` session.
- **Atomic key consumption:** Single-statement `UPDATE ... RETURNING` prevents race conditions and key reuse under concurrency.

---

## 5. Verification & Test Results

Executed full test suite (`pytest -q`): **88 passed, 0 failed**.

- **Phase 1 & 2 existing suite:** 68 tests passed (KEMs, signatures, HKDF, AEAD, CBOR framing, handshake state machine, session replay/rekey, encrypted keystore).
- **Day 11 ([tests/test_server_day11.py](file:///d:/Downloads/Quantum-chat/tests/test_server_day11.py)):** 7 passed — app startup, `/health`, DB schema creation, valid ML-DSA-65 auth & disconnect cleanup, invalid signature rejection, unknown user rejection, invalid CBOR rejection, oversized frame rejection.
- **Day 12 ([tests/test_server_day12.py](file:///d:/Downloads/Quantum-chat/tests/test_server_day12.py)):** 6 passed — first-time registration & `FETCH_BUNDLE`, duplicate/mismatched identity rejection, transaction rollback on invalid signature/malformed key, rate limiting, and **50-concurrent `FETCH_BUNDLE` concurrency test** yielding 50 unique consumed keys.
- **Day 13 ([tests/test_server_day13.py](file:///d:/Downloads/Quantum-chat/tests/test_server_day13.py)):** 5 passed — `HANDSHAKE_INIT`/`HANDSHAKE_ACK`/`DATA` forwarding, multi-user routing, recipient-offline error without persistence, sender spoofing rejection, oversized/malformed/unsupported frame rejection, unauthenticated sender rejection.
- **Day 14 Integration ([tests/test_server_integration.py](file:///d:/Downloads/Quantum-chat/tests/test_server_integration.py)):** 1 passed — full end-to-end flow between Alice and Bob using real `MLDSA65`, `MLKEMProvider("ML-KEM-768")`, `initiate`/`respond`/`finish`, and bidirectional `Session.encrypt`/`decrypt`.
- **Day 14 Secret-Leak Audit ([tests/test_no_secrets.py](file:///d:/Downloads/Quantum-chat/tests/test_no_secrets.py)):** 1 passed — verified raw, hex, and base64 representations of private keys, ephemeral KEM secret keys, derived session keys, auth signatures, and plaintext messages are absent from the SQLite database (including WAL) and server logs.

---

## 6. Known Limitations & Remaining Work

1. **Authentication payload alignment:** Per Phase 3 Day 11 specification, `AUTH_RESPONSE` signs `nonce || b"QuantumChat-auth"`, whereas `docs/SPEC.md` Section 6 briefly summarizes `nonce`; clients in Phase 4 must use `nonce || b"QuantumChat-auth"`.
2. **Group messaging:** Database tables (`groups`, `group_members`) are created; group message routing (`GROUP_CREATE`, `GROUP_ADD`, `GROUP_REMOVE`, `GROUP_DATA`) is deferred to Phase 4.
3. **Offline delivery:** By design (`SPEC.md` Section 16.3), offline store-and-forward queuing is not supported.
4. **SQLAlchemy Python 3.12 datetime warning:** `one_time_keys.consumed_at` triggers a benign Python 3.12 `sqlite3` default datetime adapter deprecation warning.
