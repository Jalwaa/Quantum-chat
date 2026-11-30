# QuantumChat

**An end-to-end encrypted chat application comparing post-quantum cryptography (ML-KEM, ML-DSA) with classical cryptography (RSA, ECDH).**

> Status: 🚧 In development (college main project). Commands and sections marked *(planned)* will be finalised as each stage is completed.

---

## Table of Contents

1. [Overview](#overview)
2. [Objectives](#objectives)
3. [Team](#team)
4. [Architecture](#architecture)
5. [Cryptographic Design](#cryptographic-design)
6. [Tech Stack](#tech-stack)
7. [Project Structure](#project-structure)
8. [Setup](#setup)
9. [Usage](#usage)
10. [Testing](#testing)
11. [Benchmarking](#benchmarking)
12. [Roadmap and Progress](#roadmap-and-progress)
13. [Contributing](#contributing)
14. [References](#references)
15. [License](#license)

---

## Overview

Today's secure messaging relies on RSA and elliptic-curve Diffie-Hellman (ECDH) for key exchange. A sufficiently large quantum computer running **Shor's algorithm** could break both, and attackers can already **"harvest now, decrypt later"**: record encrypted traffic today and decrypt it once quantum computers are available.

In 2024 NIST standardised post-quantum replacements:

- **ML-KEM** (FIPS 203, formerly CRYSTALS-Kyber) for key encapsulation
- **ML-DSA** (FIPS 204, formerly CRYSTALS-Dilithium) for digital signatures

QuantumChat is a working chat system that can run its handshake with **ML-KEM, RSA or ECDH**, so the three can be compared fairly inside a real application on speed, message size, latency, throughput, scalability, resource usage and security.

## Objectives

1. Build a secure one-to-one and group chat with end-to-end encryption, where the server never sees plaintext or keys.
2. Implement a pluggable key-exchange layer supporting ML-KEM, RSA and ECDH behind one interface.
3. Authenticate users and handshakes with ML-DSA signatures, and defend against replay and key-substitution attacks.
4. Benchmark post-quantum and classical algorithms in seven experiments (A to G).
5. Analyse the results and assess whether post-quantum cryptography is practical for real-time messaging.

## Team

| Name | GitHub | Responsibilities |
|------|--------|------------------|
| Jalwa | [@Jalwaa](https://github.com/Jalwaa) | *TBD* |
| *Member 2* | *@username* | *TBD* |
| *Member 3* | *@username* | *TBD* |
| *Member 4* | *@username* | *TBD* |

**Guide / Supervisor:** *TBD*
**Institution / Department:** *TBD*

## Architecture

```
 ┌──────────────┐        WebSocket (opaque frames)        ┌──────────────┐
 │   Client A   │ ───────────────┐       ┌──────────────── │   Client B   │
 │              │                ▼       ▼                 │              │
 │ KEM + ML-DSA │          ┌─────────────────────┐         │ KEM + ML-DSA │
 │ HKDF         │          │    Relay Server     │         │ HKDF         │
 │ AES-256-GCM  │          │                     │         │ AES-256-GCM  │
 └──────────────┘          │ • User registry     │         └──────────────┘
                           │ • Key directory     │
                           │ • Message forwarder │
                           └─────────────────────┘
              The server only stores public keys and forwards
              encrypted blobs. It cannot read any message.
```

- **Clients** do all cryptography: key generation, handshake, encryption, decryption and signature checks.
- **Relay server** keeps track of who is online, publishes users' public keys, and forwards `{from, to, payload}` frames without looking inside them.

## Cryptographic Design

### Algorithms

| Purpose | Post-quantum | Classical baselines |
|---------|--------------|---------------------|
| Key exchange | ML-KEM-768 | RSA-3072 (OAEP-based KEM), ECDH (X25519) |
| Signatures | ML-DSA-65 | *(optional comparison: Ed25519 / RSA-PSS)* |
| Key derivation | HKDF-SHA256 | HKDF-SHA256 |
| Message encryption | AES-256-GCM | AES-256-GCM |

All key-exchange algorithms implement one common interface:

```python
class KEM:
    def keygen(self) -> tuple[bytes, bytes]: ...           # (public_key, secret_key)
    def encaps(self, pk: bytes) -> tuple[bytes, bytes]: ... # (ciphertext, shared_secret)
    def decaps(self, sk: bytes, ct: bytes) -> bytes: ...    # shared_secret
```

- **ML-KEM:** native encapsulation via liboqs.
- **RSA-KEM:** a random 32-byte secret encrypted with RSA-OAEP.
- **ECDH:** an ephemeral X25519 key pair. The ephemeral public key acts as the "ciphertext".

### One-to-one handshake

1. A fetches B's public KEM key and ML-DSA verification key from the key directory.
2. A runs `encaps(pk_B)`, signs the transcript with ML-DSA and sends the ciphertext and signature to B.
3. B verifies the signature and runs `decaps(sk_B, ct)`.
4. Both derive session keys: `HKDF-SHA256(shared_secret, salt, info="quantumchat v1" || transcript)`.
5. **Key confirmation:** each side sends an HMAC of the transcript to prove it holds the same key.

### Message protection

- AES-256-GCM with the sender, receiver and counter as associated data (AAD).
- **Nonce** = 4-byte random prefix + 8-byte message counter, so a nonce is never reused under the same key.
- **Replay protection:** the receiver rejects any counter it has already seen or that is lower than one it accepted.

### Group chat

- The group creator generates a random group key and sends it to each member over their pairwise secure session (fan-out).
- Messages are encrypted once with the group key, and the server forwards them to every member.
- **Epochs:** when a member leaves, the epoch number increases and a fresh group key goes to the remaining members, so the removed member cannot read future messages.

### Threat model

| Threat | Mitigation |
|--------|------------|
| Passive eavesdropper or honest-but-curious server | End-to-end encryption; the server only sees ciphertext |
| Future quantum attacker (harvest now, decrypt later) | ML-KEM key exchange |
| Message tampering | AES-GCM authentication tag |
| Replay attack | Message counters and rejection window |
| Key substitution / man-in-the-middle | ML-DSA-signed keys and handshake, key confirmation |
| Removed group member | Group key rotation on membership change (epochs) |

**Out of scope:** endpoint compromise, traffic analysis or metadata hiding, denial of service.

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Python 3.11+ |
| Post-quantum crypto | [liboqs](https://github.com/open-quantum-safe/liboqs) / [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) |
| Classical crypto, HKDF, AES-GCM | [`cryptography`](https://cryptography.io) |
| Networking | `websockets` + `asyncio` |
| Testing | `pytest` |
| Benchmarking | `time.perf_counter`, `psutil` |
| Analysis | `pandas`, `matplotlib`, Jupyter |

## Project Structure

*(planned)*

```
Quantum-chat/
├── quantumchat/
│   ├── crypto/
│   │   ├── kem.py          # KEM interface + ML-KEM, RSA, ECDH
│   │   ├── sig.py          # ML-DSA signing wrapper
│   │   ├── kdf.py          # HKDF-SHA256
│   │   └── aead.py         # AES-256-GCM helpers
│   ├── server/
│   │   └── relay.py        # WebSocket relay server
│   └── client/
│       ├── cli.py          # Command-line client
│       ├── session.py      # Handshake and 1:1 sessions
│       └── group.py        # Group keys and epochs
├── tests/                  # pytest suites (one per stage)
├── bench/                  # Experiments A to G
├── results/                # Generated CSV files
├── report/                 # Analysis notebook, figures, final report
├── requirements.txt
└── README.md
```

## Setup

*(planned; will be confirmed once Stage 1 is complete)*

### Prerequisites

- Python 3.11 or newer
- Git
- CMake and a C compiler (needed to build liboqs)

### Installation

```bash
git clone https://github.com/Jalwaa/Quantum-chat.git
cd Quantum-chat

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

`liboqs-python` builds liboqs automatically on first import if it isn't installed. See the [liboqs-python instructions](https://github.com/open-quantum-safe/liboqs-python) if that fails.

## Usage

*(planned)*

```bash
# Start the relay server
python -m quantumchat.server.relay --host 0.0.0.0 --port 8765

# Start two clients in separate terminals
python -m quantumchat.client.cli --user alice --kem mlkem
python -m quantumchat.client.cli --user bob   --kem mlkem
```

`--kem` accepts `mlkem`, `rsa` or `ecdh`.

## Testing

*(planned)*

```bash
pytest                     # all tests
pytest tests/test_kem.py   # a single stage
```

| Stage | Tests |
|-------|-------|
| 1 | KEM round-trip, ML-DSA sign/verify, NIST known-answer tests |
| 2 | HKDF output, AES-GCM tamper rejection |
| 3 | Two dummy clients exchange opaque frames through the relay |
| 4 | End-to-end chat between two clients |
| 5 | Replay attack and key-substitution attack are rejected |
| 6 | Group chat with 3 to N users, key rotation on leave |

## Benchmarking

*(planned)*

```bash
python -m bench.run_all    # runs experiments A to G and writes results/*.csv
```

| Exp. | Measures | Output |
|------|----------|--------|
| A: Speed | keygen, encaps/decaps, sign/verify time | `results/exp_a_speed.csv` |
| B: Size | public key, ciphertext and signature sizes | `results/exp_b_size.csv` |
| C: Latency | full handshake round-trip time | `results/exp_c_latency.csv` |
| D: Throughput | messages per second | `results/exp_d_throughput.csv` |
| E: Scalability | group setup and rekey time vs. group size | `results/exp_e_scalability.csv` |
| F: Resources | CPU and memory usage | `results/exp_f_resources.csv` |
| G: Security | attack-test pass rates | `results/exp_g_security.csv` |

For reproducibility, each experiment repeats 100+ times with fixed seeds and records the machine specs (CPU, RAM, OS, Python and library versions) in its output.

## Roadmap and Progress

- [ ] **Stage 1: Crypto module.** Common KEM interface for ML-KEM, RSA and ECDH, plus an ML-DSA wrapper. *Done when:* round-trip and known-answer tests pass.
- [ ] **Stage 2: Key derivation and encryption.** HKDF-SHA256 and AES-256-GCM helpers. *Done when:* tampered messages are rejected.
- [ ] **Stage 3: Server.** WebSocket relay with user registry, key directory and message forwarder. *Done when:* two dummy clients exchange opaque encrypted frames.
- [ ] **Stage 4: Client.** CLI with the full handshake. *Done when:* A and B can chat end to end.
- [ ] **Stage 5: Authentication.** ML-DSA signing, message counters, nonce handling and key confirmation. *Done when:* replay and key-substitution attack tests pass.
- [ ] **Stage 6: Group chat.** Group key distribution, epochs and fan-out. *Done when:* 3 to N users can chat and the key rotates when a member leaves.
- [ ] **Stage 7: Benchmarking.** Experiments A to G. *Done when:* all CSV results are generated and reproducible.
- [ ] **Stage 8: Analysis and report.** Graphs, discussion and conclusion. *Done when:* the report and presentation are complete.

Stages 1, 2 and 3 can be developed in parallel. Stage 4 depends on all three.

## Contributing

1. Each team member works on their own branch (for example `jalwa`).
2. Keep commits small and descriptive.
3. Make sure `pytest` passes before opening a pull request.
4. Open a pull request into `main` when a stage is done. At least one teammate reviews it before merging.
5. Tick the stage off in [Roadmap and Progress](#roadmap-and-progress).

## References

1. NIST FIPS 203: *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, 2024.
2. NIST FIPS 204: *Module-Lattice-Based Digital Signature Standard (ML-DSA)*, 2024.
3. RFC 5869: *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
4. NIST SP 800-38D: *Galois/Counter Mode (GCM)*.
5. RFC 7748: *Elliptic Curves for Security (X25519)*.
6. RFC 8017: *PKCS #1 v2.2: RSA Cryptography Specifications (RSA-OAEP)*.
7. Open Quantum Safe project: <https://openquantumsafe.org>
8. P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer," *SIAM J. Comput.*, 1997.

## License

This project is developed for academic purposes. *License to be decided by the team (for example MIT).*
