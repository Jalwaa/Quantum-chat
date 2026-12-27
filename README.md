# QuantumChat

**A Post-Quantum Secure Messaging System using ML-KEM and ML-DSA.**

> Status: **Phase 0 (Environment Setup & Specification Freeze)**

---

## Table of Contents

1. [Overview](#overview)
2. [Objectives](#objectives)
3. [Team & Ownership](#team--ownership)
4. [Technology Stack](#technology-stack)
5. [Project Structure](#project-structure)
6. [Setup Guide (Phase 0)](#setup-guide-phase-0)
7. [Cryptographic Smoke Test](#cryptographic-smoke-test)
8. [Group Chat (Phase 5)](#group-chat-phase-5)
9. [Security Validation (Phase 6)](#security-validation-phase-6)
10. [Specification](#specification)
11. [Git Workflow & Branch Recommendations](#git-workflow--branch-recommendations)
12. [References](#references)

---

## Overview

QuantumChat is an end-to-end encrypted (E2EE) messaging system that uses NIST-standardized post-quantum cryptography:

- **ML-KEM** (FIPS 203) for key encapsulation (`ML-KEM-768` default; `ML-KEM-512` and `ML-KEM-1024` selectable)
- **ML-DSA** (FIPS 204) for digital signatures (`ML-DSA-65`)
- **HKDF-SHA256** and **AES-256-GCM** for key derivation and authenticated message encryption

A blind relay server routes CBOR-encoded binary WebSocket frames and stores only public keys and routing metadata. A decoupled benchmark harness compares ML-KEM against classical baselines (RSA-2048/3072 OAEP, ECDH X25519 / P-256).

## Objectives

1. Build a working E2EE 1:1 and group chat (3 to $N$ users) with post-quantum key establishment.
2. Authenticate users and handshakes with ML-DSA-65 to prevent MitM and key-substitution attacks.
3. Enforce replay protection and automatic rekeying (1,000 messages or 1 hour).
4. Benchmark ML-KEM against RSA and ECDH behind a unified `KEM` interface.
5. Evaluate scalability (10 to 1,000 simulated users) and validate security properties.

## Team & Ownership

| Team Member | GitHub | Ownership |
|---|---|---|
| Alka Roy | [@Alkkaa21](https://github.com/Alkkaa21) | `crypto/` and `bench/` |
| Deva Krishna R | [@devakrishnar](https://github.com/devakrishnar) | `server/` |
| Fathima A | [@Fathima-Ansal](https://github.com/Fathima-Ansal) | `client/` and `protocol/` security |
| Jalwa Jabbar | [@Jalwaa](https://github.com/Jalwaa) | Group chat, load testing, and analysis |

## Technology Stack

- **Language:** Python 3.11+
- **Post-Quantum Crypto:** `liboqs` + `liboqs-python` (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65`)
- **Classical Crypto:** `cryptography` (`AES-256-GCM`, `HKDF-SHA256`, `X25519`, `P-256`, `RSA-OAEP`, `Ed25519`, `scrypt`)
- **Server:** `FastAPI` + `uvicorn` (binary WebSockets + `/health`)
- **Database:** `SQLite` + `SQLAlchemy`
- **Serialization:** `cbor2`
- **Client CLI:** `prompt_toolkit` + `websockets`
- **Testing & Packaging:** `pytest`, Docker Compose

## Project Structure

```text
Quantum-chat/
├── crypto/                 # KEM, Signature, HKDF, AEAD providers (Phase 1+)
├── protocol/               # Canonical encoding, handshake, session, replay, rekey (Phase 2+)
├── server/                 # FastAPI + WebSocket relay server & SQLite models (Phase 3+)
├── client/                 # CLI client, key store, group chat (Phase 4+)
├── bench/                  # Experiments A–G benchmark harness (Phase 1 & 7)
├── tests/                  # pytest test suites
├── docs/
│   └── SPEC.md             # Frozen Phase 0 technical specification
├── scripts/
│   └── crypto_smoke_test.py
├── pyproject.toml
├── requirements.txt        # Pinned dependencies (pip freeze)
├── README.md
└── .gitignore
```

## Setup Guide (Phase 0)

### Prerequisites

- Python **3.11+** (verified on Python 3.12)
- Git
- CMake and a C compiler (if building `liboqs` from source)
- *(Recommended for Linux/Docker runs)* Ubuntu 22.04/24.04, WSL2, or Docker Compose

### Windows (PowerShell)

```powershell
git clone https://github.com/Jalwaa/Quantum-chat.git
cd Quantum-chat

python -m venv .venv
.\.venv\Scripts\Activate.ps1

pip install --upgrade pip
pip install -r requirements.txt
```

### Linux / macOS / WSL2

```bash
git clone https://github.com/Jalwaa/Quantum-chat.git
cd Quantum-chat

python3 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
```

## Cryptographic Smoke Test

Verify that `liboqs` and `liboqs-python` expose the standardized NIST FIPS 203/204 algorithms (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65`) and pass round-trip checks:

```bash
python scripts/crypto_smoke_test.py
```

## Group Chat (Phase 5)

Group chat uses **pairwise fan-out**: each group message is encrypted separately over every member's own post-quantum session. Membership changes are signed by the group admin with ML-DSA-65 and verified by every member, so the relay cannot add anyone to a group. Details are in [docs/SPEC.md](docs/SPEC.md) Section 11.3.

In the chat client:

| Command | What it does |
|---|---|
| `/group create <group> <user> [user ...]` | Create a group with you as admin and open it |
| `/group open <group>` | Make the group the active chat; typed lines go to all members |
| `/group add <group> <user>` | Admin only: add a member |
| `/group remove <group> <user>` | Admin only: remove a member (they can't read later messages) |
| `/group members <group>` | Show members, admin and epoch |
| `/group list` | List your groups |

Group messages appear as `[group] sender: text`. Members must be online when the group is created or changed.

## Security Validation (Phase 6)

Automated attack tests run real clients against a real relay, with the test playing a malicious user or a compromised relay (tampering, replays, key substitution, stale and spoofed handshakes, cross-session and cross-group relabelling). A second script captures a real session and proves that the network traffic, server database and server log contain no plaintext and no private or session keys.

```bash
python -m bench.security_validation   # Day 24: pass/fail table -> results/experiment_g/attack_results.md
python -m bench.security_evidence     # Day 25: evidence scan  -> results/experiment_g/evidence_scan.md
```

The threat model, method, Wireshark steps and limitations are in [docs/security_validation.md](docs/security_validation.md).

## Specification

The frozen protocol, interface, database schema, and security specification is maintained in [docs/SPEC.md](docs/SPEC.md).

## Git Workflow & Branch Recommendations

- **Branch naming:** `<member>/<phase-or-feature>` (e.g., `alka/phase0`, `deva/relay-server`, `fathima/protocol-core`, `jalwa/group-chat`).
- **Branch protection on `main`:**
  - Require pull request reviews before merging (at least 1 teammate approval).
  - Disallow direct pushes and force pushes to `main`.
  - Require status checks (`pytest` / smoke test) to pass before merge.
- **Security rule:** Never commit `.env`, private keys (`*.key`, `*.pem`), or local SQLite databases (`*.db`, `*.sqlite`).

## References

1. NIST FIPS 203: *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, 2024.
2. NIST FIPS 204: *Module-Lattice-Based Digital Signature Standard (ML-DSA)*, 2024.
3. RFC 5869: *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
4. NIST SP 800-38D: *Galois/Counter Mode (GCM)*.
5. Open Quantum Safe project: <https://openquantumsafe.org>
