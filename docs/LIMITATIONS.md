# QuantumChat — Project Limitations

**Project:** QuantumChat — A Post-Quantum Secure Messaging System Using ML-KEM  
**Scope:** Phase 8, Day 32 — Honest Documentation of Technical, Security, and Experimental Limitations

This document records the known limitations of QuantumChat based on the actual codebase, frozen specification (`docs/SPEC.md`), security validation (`docs/security_validation.md`, `docs/experiment_g_report.md`), and Phase 7/8 benchmark evidence (`docs/PHASE7_RESULTS.md`, `docs/PHASE8_ANALYSIS.md`).

---

## 1. Cryptographic & Security Limitations

1. **Research-Grade PQ Library (`liboqs 0.17.0`):**
   - `liboqs` is an open-source research-grade C library; it has **not** undergone a formal security audit or NIST FIPS 140-3 / ACVP certification, and it makes **no side-channel resistance guarantees**.
   - Upstream C functional, memory, and KAT tests (`20/20` PASS in `docs/experiment_g_report.md`) verify the compiled `liboqs 0.17.0` C library on the test machine, not formal conformance of QuantumChat's Python wrapper.

2. **Per-Session Forward Secrecy Only (No Post-Compromise Security):**
   - Deleting one-time `ML-KEM` private keys (`sk_B`) immediately after decapsulation and rekeying every `1,000` messages or `1 hour` provides **per-session** forward secrecy.
   - QuantumChat does **not** implement a per-message symmetric/asymmetric ratchet (such as the Double Ratchet). Consequently, compromise of an active session key exposes all messages within that session window until the next rekey, and there is no automatic post-compromise recovery.

3. **First-Contact Identity Trust (TOFU Gap):**
   - Identity verification uses Trust-On-First-Use (TOFU) pinning in `protocol/keystore.py`.
   - Key substitution *after* first contact is detected (`ERR_KEY_PINNING_VIOLATION` in `A3`), but if a compromised relay substitutes a user's `ML-DSA-65` identity key *before* two users have ever communicated, the client cannot detect the attack automatically unless users compare `/fingerprint` safety numbers out of band.

4. **Python Memory Management & Key Zeroization:**
   - Although `protocol/session.py` and `protocol/keystore.py` use `bytearray` and `wipe_bytearray()` to overwrite sensitive buffers on close or rekey, Python's `bytes` objects are immutable and garbage collection can leave copies of key material or plaintext in process memory.

5. **Classical Client–Relay Transport Security:**
   - Link-layer encryption between client and relay uses classical TLS 1.3 (`wss://`) when deployed with TLS; end-to-end confidentiality does not depend on TLS, and plain `ws://` was used for loopback benchmarking and Wireshark evidence captures.

6. **No Formal Protocol Verification:**
   - Security properties were validated empirically through `209` pytest tests, `17` automated attack checks (`tests/test_attacks.py`), and `0`-leak evidence scans (`bench/security_evidence.py`), rather than formal symbolic or computational verification (e.g., ProVerif or Tamarin).

---

## 2. Architecture, Relay & Messaging Limitations

7. **Metadata Leakage:**
   - The relay server observes who communicates with whom, connection and message timestamps, frame sizes, and group membership (`results/experiment_g/evidence_scan.md`). QuantumChat protects message payloads, not communication metadata.

8. **No Offline Messaging / Store-and-Forward:**
   - Online WebSocket sessions are stored strictly in memory (`server/connection_manager.py`). If a recipient is offline, message forwarding and group membership notifications fail immediately; offline queueing is out of scope.

9. **Pairwise Group Fan-Out Only (Sender-Key Mode Not Implemented):**
   - Group chat (`protocol/group.py`, `server/services/group_service.py`) implements pairwise fan-out (`N - 1` encrypted `DATA` frames per message).
   - The optional Day 23 sender-key optimization (`GROUP_DATA`) was skipped per the Phase 5 decision gate and remains unimplemented. Bandwidth and encryption work per group message therefore scale linearly (`O(N)`) with group size.

10. **Denial-of-Service Exposure:**
    - While `FETCH_BUNDLE` / `FETCH_IDENTITY` endpoints enforce a per-user rate limit (`30/min` default), a Sybil attacker with multiple accounts or a malicious relay can still drop frames, withhold group updates, or attempt to deplete prekeys, causing visible availability failures.

11. **Single-Relay & SQLite Storage Scope:**
    - The default deployment uses a single FastAPI/uvicorn relay backed by SQLite (`quantumchat_server.db`), without horizontal multi-node clustering or distributed session state.

---

## 3. Experimental & Benchmark Limitations

12. **Missing Optional Network Emulation Dataset (`exp_f_netem.csv`):**
    - Native Windows lacks Linux `tc netem`, so `bench/netem_bench.py` could not run on the Windows benchmark host (`results/exp_f_netem.csv` is unavailable). All latency measurements reflect local loopback (`127.0.0.1`) conditions without emulated WAN delay, jitter, or packet loss.

13. **Hardware, OS, and Runtime Variability:**
    - The official 5-repeat Day 30 benchmark run (`results/exp_*.csv`) executed on an 8 GB RAM (`7.65 GB`) Windows 11 laptop running Python `3.14.3` with background applications closed, whereas the Phase 7 single-run verification ran on a 16 GB Windows 10 machine running Python `3.11.9`. Absolute latencies and RAM margins depend on host hardware and Python version.

14. **Benchmark-Only Environment Overrides:**
    - Day 30 benchmarks enabled `QUANTUMCHAT_BENCH_ALGORITHMS=1` (allowing classical algorithms in Experiment C) and `QUANTUMCHAT_BENCH_DISABLE_RATE_LIMIT=1` (disabling fetch rate limits in 100–1,000 user load tests), and batched prekey uploads (`PREKEY_UPLOAD_BATCH = 20`) to prevent RSA-3072 keygen from triggering WebSocket keepalive timeouts.

15. **Gitignored Raw CSVs & Experiment A Overwrite:**
    - Raw CSVs (`results/*.csv`, `results/raw/`) are excluded by `.gitignore` and archived separately in `QuantumChat_Day30_results.zip`.
    - In `bench/run_all.py`, top-level `results/exp_a.csv` is overwritten on each repeat (holding repeat 5), while `results/raw/run_1..5/exp_a.csv` retain all 5 repeats.

16. **Scope of Load & Group Benchmarks:**
    - Experiment E (10–1,000 users) and Experiment F (CPU/RAM) evaluated `ML-KEM-768+ML-DSA-65` only (not classical suites under 1,000-user load), and Experiment E Group evaluated 3–10 members with 64 B payloads.
    - Analysis reports descriptive statistics across 5 repeats without formal inferential hypothesis tests.
