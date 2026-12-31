# QuantumChat — Five-Minute Live Demo Script

**Project:** QuantumChat — A Post-Quantum Secure Messaging System Using ML-KEM  
**Target Duration:** ~5 minutes (`0:00` to `5:00`)  
**Environment:** Windows PowerShell (`.venv` activated or invoked via `.\.venv\Scripts\python.exe`)

---

## Pre-Demo Terminal Setup (Do Before Evaluators Arrive)

Open **3 PowerShell windows** side-by-side in `d:\Downloads\Quantum-chat`:
- **Terminal 1 (Relay Server):** runs `uvicorn server.main:app`
- **Terminal 2 (Client A — `alice`):** runs `client.cli`
- **Terminal 3 (Client B — `bob`):** runs `client.cli`

Also keep `results/figures/handshake_latency.png` and `results/figures/scalability_users.png` open in an image viewer for the `3:30–4:30` segment.

> **Clean-slate tip (optional before demo):** If you want fresh keystores and a fresh DB before starting, remove `~/.quantumchat/alice.keystore`, `~/.quantumchat/bob.keystore`, and `quantumchat_server.db` (skip `--register` on subsequent runs if reusing existing keystores).

---

## Segment 1 (`0:00 – 0:40`) — Introduction

- **What to show:** Title slide (`QuantumChat_Final_Presentation.pptx`) or project directory in PowerShell.
- **Exact command:** *(None — spoken introduction)*
- **What to explain to evaluators:**
  > "QuantumChat is an end-to-end encrypted messaging system built with NIST's post-quantum standards: **ML-KEM-768** for key establishment and **ML-DSA-65** for authentication, paired with **HKDF-SHA256** and **AES-256-GCM**. Today's chat apps use RSA or ECDH, which a future quantum computer running Shor's algorithm can break—exposing even traffic recorded today. In this 5-minute demo, we will launch our blind relay server, run a live post-quantum handshake between Alice and Bob, verify safety numbers, and review our security and benchmark results."
- **If behind schedule:** Keep this under 40 seconds and move immediately to Terminal 1.

---

## Segment 2 (`0:40 – 1:30`) — Architecture & Relay Startup

- **What to show:** **Terminal 1** — start the FastAPI relay server with relay-view enabled so evaluators can see that the server only observes opaque ciphertext and routing metadata.
- **Exact command (Terminal 1):**
  ```powershell
  $env:QUANTUMCHAT_RELAY_VIEW="1"
  .\.venv\Scripts\python.exe -m uvicorn server.main:app --host 127.0.0.1 --port 8000
  ```
- **Expected output:**
  - `RELAY VIEW` banner printed on startup.
  - `INFO: Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)`
- **Quick health verification (optional in a spare prompt or before demo):**
  ```powershell
  Invoke-RestMethod http://127.0.0.1:8000/health
  ```
  Expected: `status: ok`, `database: connected`.
- **What to explain to evaluators:**
  > "Our architecture has two trust zones: trusted client endpoints and an untrusted blind relay server. The server uses FastAPI with a single authenticated binary WebSocket (`/ws`) using `cbor2` frames and SQLite for public keys only. It never stores or sees private keys or plaintexts."
- **Fallback if port 8000 is busy:**
  Run on `--port 8001` and pass `--url ws://127.0.0.1:8001/ws` to both clients.

---

## Segment 3 (`1:30 – 3:30`) — Live End-to-End Encrypted Demonstration

### Step 3.1: Start and Register Alice & Bob (`1:30 – 2:15`)
- **What to show:** **Terminal 2** (`alice`) and **Terminal 3** (`bob`) connecting and authenticating.
- **Exact command (Terminal 2 — Alice):**
  ```powershell
  .\.venv\Scripts\python.exe -m client.cli --user alice --register --passphrase demo-alice-pass
  ```
- **Exact command (Terminal 3 — Bob):**
  ```powershell
  .\.venv\Scripts\python.exe -m client.cli --user bob --register --passphrase demo-bob-pass
  ```
- **Expected output:**
  - Encrypted local keystore created (`scrypt` + `AES-256-GCM`).
  - Challenge-response `AUTH_CHALLENGE` / `AUTH_RESPONSE` login succeeds (`ML-DSA-65` signature verified by server).
  - Signed one-time `ML-KEM-768` prekeys uploaded; interactive `prompt_toolkit` prompt appears.
- **What to explain to evaluators:**
  > "Each client creates an encrypted local keystore protected by `scrypt` and `AES-256-GCM`, signs a login challenge nonce with `ML-DSA-65`, and uploads signed one-time `ML-KEM-768` prekeys."
- **Fallback if `alice`/`bob` already registered:** Omit `--register` (or use fresh usernames like `alice_demo` / `bob_demo`).

### Step 3.2: Handshake, Encrypted Message & Fingerprint (`2:15 – 3:30`)
- **What to show:** Initiate chat from Alice to Bob, send an encrypted message, check Terminal 1 (relay view), and verify `/fingerprint`.
- **Exact commands in Alice's CLI (Terminal 2):**
  ```text
  /chat bob
  Hello Bob! This message is protected by ML-KEM-768 and AES-256-GCM.
  /fingerprint bob
  ```
- **Expected output:**
  - **Terminal 2 (Alice):** Handshake completes (`FETCH_BUNDLE` → `ML-KEM-768` encaps → `HANDSHAKE_INIT` → `HANDSHAKE_ACK`); message sent.
  - **Terminal 3 (Bob):** Displays decrypted plaintext from `alice` (`Hello Bob! This message is protected by ML-KEM-768 and AES-256-GCM.`).
  - **Terminal 1 (Relay):** Shows only routing metadata (`sender=alice`, `receiver=bob`, `counter=1`) and opaque encrypted bytes—no plaintext.
  - **Terminal 2 (`/fingerprint bob`):** Prints the out-of-band safety number derived from both `ML-DSA-65` identity public keys.
- **Optional (only if ahead of schedule, ~20 sec):**
  ```text
  /group create pqc_team bob
  /group send pqc_team Group message via pairwise ML-KEM sessions
  ```
- **Clean exit at end of demo:** Type `/quit` in Terminals 2 and 3, and `Ctrl+C` in Terminal 1.
- **Fallback if live client fails:** Switch immediately to the backup screen recording (`submission/` or `QuantumChat_Demo_Backup_2026-12-31.mp4`) and show `docs/screenshots/terminal-chat-demo.png` + `docs/screenshots/server-sees-only-encrypted.png`.

---

## Segment 4 (`3:30 – 4:30`) — Security Validation & Benchmark Results

- **What to show:** Run or display the Experiment G attack summary and open the two Day 31 benchmark charts.
- **Exact command (optional live check, or show `results/experiment_g/attack_results.md`):**
  ```powershell
  .\.venv\Scripts\python.exe -m bench.security_validation
  ```
  *(Note: `security_validation` takes ~20–25 seconds; if time is tight, display `results/experiment_g/attack_results.md` directly and open the two PNG charts.)*
- **Charts to display (`results/figures/`):**
  1. `results/figures/handshake_latency.png`
  2. `results/figures/scalability_users.png`
- **What to explain to evaluators:**
  > "All 17 automated attack checks—including bit-flip tampering, replay, key substitution, and spoofed senders—passed against a live relay, with 0 secret leaks in our network/DB/log scan. Across 5 repeated benchmark runs, `ML-KEM-768+ML-DSA-65` completed handshakes in **19.51 ms** mean—**7× faster than RSA-3072** and only ~8.7 ms slower than `X25519+Ed25519`—with **0% failure up to 1,000 concurrent users**."

---

## Segment 5 (`4:30 – 5:00`) — Conclusion & Honest Limitations

- **What to explain to evaluators:**
  > "In summary, QuantumChat shows that standardized post-quantum E2EE messaging is practical today, with `ML-DSA-65` signatures—not `ML-KEM`—driving most of the ~13.5 KB handshake wire size. Honest limitations include using research-grade `liboqs`, per-session forward secrecy without a Double Ratchet, TOFU first-contact trust, and loopback-only Windows benchmarks without `tc netem`. Thank you—we are ready for questions."
