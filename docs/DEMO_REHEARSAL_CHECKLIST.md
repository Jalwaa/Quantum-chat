# QuantumChat — Demo Rehearsal & Pre-Evaluation Checklist

**Project:** QuantumChat — A Post-Quantum Secure Messaging System Using ML-KEM  
**Target:** Reliable 5-Minute Live Demo (`docs/DEMO_SCRIPT.md`)

---

## 1. Environment & Dependency Checks
- [ ] `.venv` is present and active (`.\.venv\Scripts\python.exe --version` returns Python 3.11+).
- [ ] `liboqs 0.17.0` loads cleanly outside sandbox (`.\.venv\Scripts\python.exe -c "import oqs; print(oqs.oqs_version())"`).
- [ ] `cryptography`, `fastapi`, `uvicorn`, `cbor2`, `websockets`, `prompt_toolkit`, `SQLAlchemy`, `pandas`, `matplotlib` are installed.
- [ ] Terminal font size set to 16–18 pt; Windows Do Not Disturb enabled.

## 2. Port, Database & Keystore Checks
- [ ] Port `8000` is free (`Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue` returns nothing).
- [ ] Decide whether to start with a clean DB (`quantumchat_server.db` removed) + `--register`, or reuse pre-registered keystores (omit `--register`).
- [ ] `$HOME\.quantumchat\` directory is writable.

## 3. Server & Client Startup Checks
- [ ] Terminal 1 starts relay cleanly:
  `$env:QUANTUMCHAT_RELAY_VIEW="1"; .\.venv\Scripts\python.exe -m uvicorn server.main:app --host 127.0.0.1 --port 8000`
- [ ] `Invoke-RestMethod http://127.0.0.1:8000/health` returns `{"status": "ok", "database": "connected"}`.
- [ ] Terminal 2 (`alice`) and Terminal 3 (`bob`) connect, complete `AUTH_CHALLENGE`/`AUTH_RESPONSE`, and show the interactive CLI prompt.

## 4. Cryptography, Handshake & Messaging Checks
- [ ] `/chat bob` completes `FETCH_BUNDLE` → `HANDSHAKE_INIT` → `HANDSHAKE_ACK` without timeout.
- [ ] Message sent by `alice` appears decrypted in `bob`'s terminal.
- [ ] Terminal 1 (`RELAY VIEW`) shows routing metadata and opaque ciphertext only (no plaintext).
- [ ] `/fingerprint bob` displays the safety number clearly.
- [ ] *(Optional)* `/group create pqc_team bob` and `/group send` work if time permits.

## 5. Security & Benchmark Figures Checks
- [ ] `results/figures/handshake_latency.png` and `results/figures/scalability_users.png` open cleanly.
- [ ] `results/experiment_g/attack_results.md` (17/17 PASS) and `docs/THREAT_MATRIX.md` are ready to reference.
- [ ] `submission/QuantumChat_Final_Presentation.pptx` opens in PowerPoint with all 15 slides and charts intact.

## 6. Audio, Recording & Backup Plan Checks
- [ ] Backup video `QuantumChat_Demo_Backup_2026-12-31.mp4` recorded, played back, and stored on laptop + USB + cloud.
- [ ] Microphone/screen-share tested on the evaluation projector/display.
- [ ] Fallback commands ready (e.g., port `8001` if `8000` is blocked; backup MP4 + `docs/screenshots/` if live CLI fails).

---

## 7. Five-Minute Timing Checklist

| Time Window | Segment | Target Check | Done |
|---|---|---|---|
| **0:00 – 0:40** | Introduction | Problem (Shor/HNDL) + QuantumChat goal | [ ] |
| **0:40 – 1:30** | Architecture | Start Relay (`RELAY_VIEW=1`), explain 2 trust zones | [ ] |
| **1:30 – 2:15** | Auth & Keys | Start `alice` & `bob`, ML-DSA login + prekey upload | [ ] |
| **2:15 – 3:30** | Live E2EE Chat | `/chat bob`, send message, show relay sees ciphertext, `/fingerprint` | [ ] |
| **3:30 – 4:30** | Security & Bench | 17/17 attack suite + `handshake_latency.png` & `scalability_users.png` | [ ] |
| **4:30 – 5:00** | Conclusion | Key finding (`ML-DSA-65` wire/latency dominance) + honest limitations | [ ] |
