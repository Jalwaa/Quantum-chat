# QuantumChat — Phase 8 Benchmark Analysis and Technical Evaluation

**Project:** QuantumChat — A Post-Quantum Secure Messaging System Using ML-KEM  
**Document Scope:** Phase 8, Day 31 — Research Analysis and Technical Documentation  
**Primary Dataset:** Official Day 30 5-repeat benchmark suite (`QuantumChat_Day30_results.zip`, generated 2026-12-28)  
**Secondary Reference:** Phase 7 single-run verification machine summary (`docs/PHASE7_RESULTS.md`, Section 3)  
**Visualizations Referenced:** Person 1's generated figures in `results/figures/` (`analysis/plot_results.py`)

---

## 1. Introduction

QuantumChat is an end-to-end encrypted (E2EE) one-to-one and group messaging system that replaces classical public-key establishment and authentication with NIST-standardized post-quantum primitives: **ML-KEM** (FIPS 203; `ML-KEM-512`, `ML-KEM-768` default, `ML-KEM-1024`) for key encapsulation and **ML-DSA-65** (FIPS 204) for digital signatures. Symmetric encryption and key derivation use **AES-256-GCM** and **HKDF-SHA256**. A blind FastAPI WebSocket relay forwards CBOR-encoded frames without access to plaintext messages or private keys.

This document presents a rigorous, evidence-grounded analysis of QuantumChat's completed benchmark suite (Experiments A–G). Its purpose is to quantify the computational latency, wire-bandwidth overhead, scalability under concurrent load, resource consumption, and security validation outcomes of the implemented system, comparing the post-quantum defaults against classical baseline wrappers (`RSA-2048`, `RSA-3072`, `X25519`, `P-256`, and `Ed25519`).

Throughout this analysis, we strictly separate:

- **Measured observations:** Quantitative results directly present in the benchmark CSV files, metadata logs, and generated figures.
- **Possible explanations:** Plausible engineering or algorithmic reasons consistent with the observations (not independently isolated by profiling).
- **Research interpretation:** Practical implications for QuantumChat's design and deployment trade-offs.
- **Limitations:** What cannot be concluded from the available data.

---

## 2. Experimental Dataset Overview

### 2.1 Experiments A–G and What Each Measures

| Experiment | Script | Primary Measurement | Metric Units | Key Outputs |
|---|---|---|---|---|
| **A** | `bench/micro.py` | Isolated primitive latency for KEMs (`keygen`, `encaps`, `decaps`), signatures (`keygen`, `sign`, `verify`), `HKDF-SHA256`, and `AES-256-GCM` (`1 KB`, `10 KB`, `1 MB`) using `time.perf_counter_ns()` | nanoseconds / microseconds (`µs`) | `results/exp_a.csv`, `results/exp_a_metadata.json` |
| **B** | `bench/sizes.py` | Static byte sizes of public keys, private/secret keys, ciphertexts (or ephemeral public keys), shared secrets, and signatures emitted by the implemented providers | bytes (`B`) | `results/exp_b.csv`, `results/exp_b_metadata.json`, `docs/experiment_b_report.md` |
| **C** | `bench/handshake_latency.py` | End-to-end handshake latency from initiating chat through first decrypted message over a live loopback FastAPI WebSocket relay across 8 `(KEM, Signature)` suites, plus separate identity/prekey keygen timing and CBOR wire bytes | milliseconds (`ms`), bytes (`B`) | `results/exp_c.csv`, `results/raw/run_*/exp_c_raw.csv`, `results/exp_c_metadata.json` |
| **D** | `bench/aead_throughput.py` | `AES-256-GCM` encryption and decryption latency and throughput at `1 KB`, `10 KB`, and `1 MB` payloads | `µs`, `msgs/s`, `MB/s` | `results/exp_d.csv`, `results/raw/run_*/exp_d_raw.csv`, `results/exp_d_metadata.json` |
| **E** | `bench/scalability.py` | Sequential and concurrent handshake throughput, success/failure rate, and latency for `10`, `100`, `500`, and `1,000` simulated users (`ML-KEM-768+ML-DSA-65`, 4 worker processes) | `handshakes/s`, `ms`, `%` | `results/exp_e.csv`, `results/raw/run_*/exp_e_raw.csv`, `results/exp_e_metadata.json` |
| **E (Group)** | `bench/group_bench.py` | Pairwise fan-out wire bytes and latency (send fan-out and all-recipients decrypted E2E) for group sizes `3`, `5`, and `10` (`ML-KEM-768+ML-DSA-65`, 64 B payload, 50 messages + 5 warm-up) | bytes (`B`), `ms` | `results/exp_e_group.csv`, `results/exp_e_group_metadata.json` |
| **F** | `bench/resource_bench.py` | Process-level CPU utilization and resident set size (RSS) memory via `psutil` (50 ms polling) for the relay server and 4 client worker processes during concurrent Experiment E load | `%` (multi-core scale), `MB` | `results/exp_f.csv`, `results/raw/run_*/exp_f_raw.csv`, `results/exp_f_metadata.json` |
| **G** | `bench/security_validation.py`, `bench/security_evidence.py`, and upstream `liboqs` tests | Automated attack tests against a live relay, plaintext/key leakage scan across network/DB/logs/keystore, and upstream `liboqs` CTest/KAT checks | pass/fail counts, leak counts | `results/experiment_g/*`, `docs/experiment_g_report.md` |

### 2.2 Dataset Inventory: Repository vs. Supplied Day 30 Archive

Because `.gitignore` excludes `results/*.csv` and `results/raw/`, the raw benchmark CSVs are not committed directly in the Git repository. Instead, they were supplied via the official Day 30 archive (`QuantumChat_Day30_results.zip`) and independently verified for this analysis.

| Artifact | In Git Repo? | In Day 30 ZIP? | Rows / Scope | Status |
|---|---|---|---|---|
| `results/exp_a.csv` | No (gitignored) | Yes | 34 rows (repeat 5 summary; `raw/run_1..5/exp_a.csv` hold all 5 repeats) | **Available** |
| `results/exp_b.csv` | No (gitignored) | Yes | 34 rows (static provider output sizes) | **Available** |
| `results/exp_c.csv` | No (gitignored) | Yes | 40 rows (8 suites × 5 repeats) | **Available** |
| `results/exp_d.csv` | No (gitignored) | Yes | 30 rows (2 ops × 3 payloads × 5 repeats) | **Available** |
| `results/exp_e.csv` | No (gitignored) | Yes | 40 rows (4 user counts × 2 modes × 5 repeats) | **Available** |
| `results/exp_e_group.csv` | No (gitignored) | Yes | 15 rows (3 group sizes × 5 repeats) | **Available** |
| `results/exp_f.csv` | No (gitignored) | Yes | 20 rows (4 user counts × 5 repeats) | **Available** |
| `results/exp_*_metadata.json` | Yes | Yes | 7 JSON files (identical Day 30 provenance) | **Available** |
| `results/raw/run_1..5/exp_c_raw.csv` | No (gitignored) | Yes | 8,000 raw handshake rows (1,000 per suite) | **Available** |
| `results/raw/run_1..5/exp_d_raw.csv` | No (gitignored) | Yes | 22,000 raw AEAD operation rows | **Available** |
| `results/raw/run_1..5/exp_e_raw.csv` | No (gitignored) | Yes | 8,050 raw scalability handshake rows | **Available** |
| `results/raw/run_1..5/exp_f_raw.csv` | No (gitignored) | Yes | 3,182 raw `psutil` polling rows | **Available** |
| `results/experiment_g/*` | Yes | Yes | 17/17 attack checks PASS, 0 leaks, 20/20 `liboqs` C/KAT checks PASS | **Available** |
| `results/exp_f_netem.csv` | No | No | Optional Linux `tc netem` delay/jitter/loss suite | **Missing** (native Windows lacks `tc`) |
| Sender-key group mode (`GROUP_DATA`) | No | No | Optional Phase 5 optimization not implemented | **Not implemented** |

> **Important integrity note:** All missing artifacts (`exp_f_netem.csv`, sender-key group mode) are reported as unavailable/unimplemented and are never treated as zero measurements.

### 2.3 Benchmark Environment and Provenance

From the 7 `results/*_metadata.json` files for the official Day 30 5-repeat run (`python -m bench.run_all --repeats 5`, 2026-12-28, 17:08–17:59 UTC, ~51 minutes):

| Property | Day 30 Official 5× Run (`results/*_metadata.json`) | Phase 7 Single-Run Verification (`docs/PHASE7_RESULTS.md`, §1) |
|---|---|---|
| **OS** | `Windows-11-10.0.22631-SP0` (AMD64) | `Windows-10-10.0.26200-SP0` (AMD64) |
| **CPU** | `Intel64 Family 6 Model 186 Stepping 3, GenuineIntel` (`10` physical / `12` logical) | `Intel64 Family 6 Model 154 Stepping 4, GenuineIntel` (`10` physical / `12` logical) |
| **RAM** | `7.65 GB` (`8,212,680,704` B; ~2 GB free) | `15.68 GB` |
| **Python** | `3.14.3` (`.venv`) | `3.11.9` (`.venv`) |
| **Crypto Libraries** | `liboqs 0.17.0`, `liboqs-python 0.17.0`, `cryptography 51.0.1`, `OpenSSL 3.0.18` | `liboqs 0.17.0`, `liboqs-python 0.17.0`, `cryptography 51.0.1` |
| **Git State** | `641ff46-dirty` (fixes later committed as `36a491f`, `9dee519`) | `7d8d77a` (Phase 7 Stage 5–7 branch) |

Two benchmark-only environment adjustments were active during Day 30: (1) `QUANTUMCHAT_BENCH_ALGORITHMS=1` allowed classical algorithms in Experiment C only, and (2) `QUANTUMCHAT_BENCH_DISABLE_RATE_LIMIT=1` disabled the 30/min `FETCH_BUNDLE`/`FETCH_IDENTITY` cap during load testing. Production defaults (`ML-KEM-768` + `ML-DSA-65` with rate limiting) remained unchanged.

### 2.4 Methodological Note on Experiment A Aggregation

During `bench/run_all.py`, the top-level `results/exp_a.csv` was overwritten on each repeat, so `results/exp_a.csv` stores **repeat 5 only** (1,000 iterations per operation, except 50 iterations for RSA key generation). Person 1's Experiment A figures therefore visualize repeat-5 medians directly from `results/exp_a.csv`. To check cross-run stability, this analysis also computed the 5-run mean ± sample standard deviation of per-run medians across `results/raw/run_1..5/exp_a.csv` and reports both side by side below.

---

## 3. Computational Performance

Across isolated microbenchmarks (Experiment A), all symmetric and lattice-based operations (`ML-KEM-512/768/1024`, `ML-DSA-65`, `HKDF-SHA256`, `AES-256-GCM`) and all elliptic-curve operations (`X25519`, `P-256`, `Ed25519`) complete in the **microsecond to low-millisecond** range. By contrast, `RSA-2048` and `RSA-3072` key generation and decapsulation operate in the **tens to hundreds of milliseconds** range—two to three orders of magnitude slower than ML-KEM and ECDH equivalents on the same host.

| Primitive | Operation | Repeat-5 Median (µs) | Repeat-5 Mean (µs) | Repeat-5 p95 (µs) | 5-Run Median Mean ± SD (µs) | Iterations |
|---|---|---:|---:|---:|---:|---:|
| `HKDF-SHA256` | `derive_64B` | 6.80 | 6.90 | 8.20 | 6.00 ± 0.46 | 1,000 |
| `AES-256-GCM` | `encrypt_1KB` | 2.40 | 2.44 | 2.50 | 2.48 ± 0.18 | 1,000 |
| `AES-256-GCM` | `decrypt_1KB` | 2.50 | 2.66 | 3.30 | 2.60 ± 0.28 | 1,000 |
| `AES-256-GCM` | `encrypt_10KB` | 4.60 | 4.73 | 5.30 | 4.84 ± 0.65 | 1,000 |
| `AES-256-GCM` | `decrypt_10KB` | 6.00 | 5.96 | 6.10 | 4.82 ± 0.66 | 1,000 |
| `AES-256-GCM` | `encrypt_1MB` | 504.15 | 510.05 | 568.30 | 502.53 ± 11.59 | 1,000 |
| `AES-256-GCM` | `decrypt_1MB` | 502.80 | 520.98 | 641.60 | 505.11 ± 12.72 | 1,000 |

**Measured observation:** Per-message symmetric cryptography (`HKDF-SHA256` at 6.0–6.8 µs and `AES-256-GCM` 1 KB at ~2.5 µs) is negligible compared to both asymmetric handshake primitives and loopback WebSocket round-trip times (10–20 ms).

---

## 4. Key Generation Performance

Table 4.1 summarizes isolated key-generation latency from Experiment A (`results/exp_a.csv` and `results/raw/run_1..5/exp_a.csv`).

| Algorithm | Family | Repeat-5 Median (µs) | Repeat-5 p95 (µs) | 5-Run Median Mean ± SD (µs) | Iterations |
|---|---|---:|---:|---:|---:|
| `ML-KEM-512` | Post-quantum KEM | 148.60 | 230.80 | 148.77 ± 1.06 | 1,000 |
| `ML-KEM-768` | Post-quantum KEM | 231.80 | 321.30 | 234.08 ± 3.35 | 1,000 |
| `ML-KEM-1024` | Post-quantum KEM | 332.60 | 445.70 | 332.91 ± 0.98 | 1,000 |
| `X25519` | Classical ECDH wrapper | 44.50 | 46.20 | 44.74 ± 0.29 | 1,000 |
| `P-256` | Classical ECDH wrapper | 32.60 | 36.90 | 33.01 ± 0.94 | 1,000 |
| `RSA-2048` | Classical RSA-OAEP wrapper | 46,839.30 | 109,178.10 | 45,919.49 ± 1,767.16 | 50 |
| `RSA-3072` | Classical RSA-OAEP wrapper | 196,243.85 | 377,961.90 | 161,231.51 ± 25,590.08 | 50 |

![ML-KEM Microbenchmark Latency](../results/figures/kem_performance.png)  
*Figure 1 (`results/figures/kem_performance.png`): Median microbenchmark latency (µs) for ML-KEM-512, ML-KEM-768, and ML-KEM-1024 across keygen, encaps, and decaps (Experiment A, repeat 5).*

![RSA-OAEP Microbenchmark Latency](../results/figures/rsa_performance.png)  
*Figure 2 (`results/figures/rsa_performance.png`): Median microbenchmark latency (µs, log scale) for RSA-2048 and RSA-3072 OAEP wrappers (Experiment A, repeat 5).*

![ECDH Microbenchmark Latency](../results/figures/ecdh_performance.png)  
*Figure 3 (`results/figures/ecdh_performance.png`): Median microbenchmark latency (µs) for X25519 and P-256 ECDH wrappers (Experiment A, repeat 5).*

**Measured observations:**

- `ML-KEM-768` key generation (repeat-5 median `231.8 µs`; 5-run mean `234.1 ± 3.4 µs`) is approximately **5.2× slower** than `X25519` (`44.5 µs`) and **7.1× slower** than `P-256` (`32.6 µs`), yet approximately **202× faster** than `RSA-2048` (`46.8 ms`) and **847× faster** than `RSA-3072` (`196.2 ms`, repeat 5; `161.2 ± 25.6 ms` across 5 runs).
- `RSA-3072` key generation exhibits large variance both within a single run (`p95 = 378.0 ms`, `stddev = 101.1 ms`) and across the 5 repeats (`133.3–196.2 ms`), consistent with probabilistic prime generation. During Day 30 benchmark execution, this blocking cost even required batching prekey uploads in Experiment C (`PREKEY_UPLOAD_BATCH = 20`) to avoid tripping the relay's 20 s WebSocket keepalive timeout.

**Possible explanation:** ML-KEM key generation relies on symmetric hashing (SHAKE/SHA-3) and polynomial sampling over fixed ring dimensions, yielding tight, deterministic timings. RSA key generation performs probabilistic prime search and primality testing, whose runtime depends strongly on random candidates and key modulus size.

**Research interpretation:** Because QuantumChat uses **one-time prekeys** (each prekey is consumed once per handshake and replenished in batches), key generation latency affects client onboarding and replenishment responsiveness. `ML-KEM` keeps prekey replenishment sub-millisecond per key, whereas `RSA-3072` imposes noticeable multi-second blocking costs when generating batches of 200 prekeys.

---

## 5. Encapsulation and Decapsulation Performance

### 5.1 Architectural Distinction: Standardized ML-KEM vs. Classical Wrappers

Before comparing numbers, it is essential to distinguish the **algorithmic semantics** behind QuantumChat's unified `KEM` interface (`crypto/base.py`):

- **`MLKEMProvider` (`crypto/kem/mlkem.py`):** Wraps standardized **NIST FIPS 203 ML-KEM** via `liboqs 0.17.0`. It is a native IND-CCA2-secure key-encapsulation mechanism featuring **implicit rejection** on tampered ciphertexts (`decaps` returns a pseudorandom derived secret rather than raising a padding error).
- **`RSAKEM` (`crypto/kem/rsa_kem.py`):** A **project-specific benchmark wrapper** that generates a random 32-byte secret with `os.urandom(32)` and encrypts it using `RSA-OAEP` (SHA-256). It is **not** a standardized KEM (e.g., RSA-KEM / RFC 5990) and explicitly raises `CryptographicVerificationError` on invalid ciphertext padding.
- **`ECDHKEM` (`crypto/kem/ecdh_kem.py`):** A **project-specific benchmark wrapper** implementing ephemeral-static Diffie-Hellman key agreement over `X25519` or `P-256` (`SECP256R1`), returning the serialized ephemeral public key as `ct` and the raw ECDH output as `ss` (which the protocol passes through `HKDF-SHA256`).

### 5.2 Measured Encapsulation and Decapsulation Latency

| Algorithm | Operation | Repeat-5 Median (µs) | Repeat-5 p95 (µs) | 5-Run Median Mean ± SD (µs) | Iterations |
|---|---|---:|---:|---:|---:|
| `ML-KEM-512` | `encaps` | 184.10 | 227.60 | 185.37 ± 2.88 | 1,000 |
| `ML-KEM-512` | `decaps` | 227.45 | 313.40 | 229.03 ± 3.47 | 1,000 |
| `ML-KEM-768` | `encaps` | 272.75 | 642.20 | 274.10 ± 6.73 | 1,000 |
| `ML-KEM-768` | `decaps` | 330.10 | 452.90 | 328.07 ± 2.00 | 1,000 |
| `ML-KEM-1024` | `encaps` | 376.20 | 508.50 | 370.66 ± 3.29 | 1,000 |
| `ML-KEM-1024` | `decaps` | 441.75 | 591.30 | 435.48 ± 3.74 | 1,000 |
| `X25519` (wrapper) | `encaps` | 78.70 | 104.50 | 78.44 ± 0.33 | 1,000 |
| `X25519` (wrapper) | `decaps` | 75.10 | 124.50 | 74.36 ± 0.53 | 1,000 |
| `P-256` (wrapper) | `encaps` | 97.10 | 125.10 | 95.46 ± 0.95 | 1,000 |
| `P-256` (wrapper) | `decaps` | 91.90 | 106.40 | 90.62 ± 0.73 | 1,000 |
| `RSA-2048` (wrapper) | `encaps` | 40.20 | 44.00 | 43.16 ± 6.57 | 1,000 |
| `RSA-2048` (wrapper) | `decaps` | 38,935.75 | 44,355.60 | 38,793.23 ± 296.75 | 1,000 |
| `RSA-3072` (wrapper) | `encaps` | 67.45 | 89.60 | 67.25 ± 0.23 | 1,000 |
| `RSA-3072` (wrapper) | `decaps` | 121,197.55 | 138,981.00 | 121,895.06 ± 763.97 | 1,000 |

**Measured observations:**

- `ML-KEM` encapsulation and decapsulation are highly balanced (`decaps` is ~1.17–1.24× `encaps`), ranging from `184–227 µs` (`ML-KEM-512`) to `376–442 µs` (`ML-KEM-1024`).
- `RSA-OAEP` is sharply asymmetric: `encaps` is very fast (`40.2 µs` for RSA-2048, `67.5 µs` for RSA-3072), while `decaps` is **969× slower** for RSA-2048 (`38.9 ms`) and **1,797× slower** for RSA-3072 (`121.2 ms`).
- Against `X25519` (`78.7 µs` encaps, `75.1 µs` decaps), `ML-KEM-768` (`272.8 µs` encaps, `330.1 µs` decaps) is ~3.5× slower on encapsulation and ~4.4× slower on decapsulation in isolated microbenchmarks—a difference of **~0.2–0.25 ms** per operation.

**Possible explanation:** The Python provider in `MLKEMProvider` constructs and tears down a `liboqs.KeyEncapsulation` context per call (`with self._oqs.KeyEncapsulation(...) as kem:`), introducing FFI/wrapper overhead alongside the underlying C lattice computation. RSA encryption uses the small public exponent `e = 65537`, whereas decryption requires full modular exponentiation with the large private exponent `d`.

---

## 6. Signature Generation and Verification

Table 6.1 compares `ML-DSA-65` (FIPS 204, via `liboqs 0.17.0`) and `Ed25519` (via `cryptography` / OpenSSL) from Experiment A.

| Algorithm | Operation | Repeat-5 Median (µs) | Repeat-5 p95 (µs) | 5-Run Median Mean ± SD (µs) | Iterations |
|---|---|---:|---:|---:|---:|
| `ML-DSA-65` | `keygen` | 645.95 | 781.80 | 636.70 ± 5.32 | 1,000 |
| `ML-DSA-65` | `sign` | 2,028.45 | 5,924.20 | 2,088.19 ± 42.17 | 1,000 |
| `ML-DSA-65` | `verify` | 693.80 | 948.50 | 692.85 ± 1.04 | 1,000 |
| `Ed25519` | `keygen` | 44.10 | 45.20 | 44.50 ± 0.55 | 1,000 |
| `Ed25519` | `sign` | 77.00 | 100.70 | 77.08 ± 0.25 | 1,000 |
| `Ed25519` | `verify` | 109.90 | 145.00 | 110.20 ± 0.91 | 1,000 |

![Signature Microbenchmark Latency](../results/figures/signature_performance.png)  
*Figure 4 (`results/figures/signature_performance.png`): Median microbenchmark latency (µs) for ML-DSA-65 vs. Ed25519 across keygen, sign, and verify (Experiment A, repeat 5).*

**Measured observations:**

- `ML-DSA-65` is substantially slower than `Ed25519` across all three operations in repeat 5: **14.6×** for keygen (`646.0` vs. `44.1 µs`), **26.3×** for signing (`2,028.5` vs. `77.0 µs`), and **6.3×** for verification (`693.8` vs. `109.9 µs`).
- `ML-DSA-65` signing exhibits noticeable **right-skewed tail latency**: repeat-5 mean is `2,609.3 µs` with `stddev = 1,799.4 µs` and `p95 = 5,924.2 µs` (nearly 3× the median).

**Possible explanation:** ML-DSA uses rejection sampling ("Fiat-Shamir with Aborts") during signing, so some signatures require multiple loop iterations before producing a valid norm-bounded candidate. This naturally produces a right-skewed signing latency distribution.

**Research interpretation:** Within QuantumChat's handshake, `ML-DSA-65` accounts for a **larger share of both CPU time and wire overhead** than `ML-KEM-768` itself (see Sections 7 and 9). However, ~2 ms median signing time per handshake remains imperceptible to interactive messaging users.

---

## 7. Handshake Latency

Experiment C measures full end-to-end latency from initiating a chat handshake (`FETCH_BUNDLE` / `FETCH_IDENTITY` / `HANDSHAKE_INIT` / `HANDSHAKE_ACK`) through receipt and decryption of the first `DATA` message over a live loopback FastAPI WebSocket relay (200 runs + 5 warm-up per suite × 5 repeats = **1,000 raw observations per suite**).

| Suite | Prekey Keygen Mean ± SD (ms) | HS→Decrypt Mean ± SD (ms) | p50 ± SD (ms) | p95 ± SD (ms) | p99 ± SD (ms) | HS Wire (B) | First DATA (B) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ML-KEM-512+ML-DSA-65` | 2.95 ± 0.20 | 18.24 ± 1.00 | 17.48 ± 0.73 | 24.35 ± 1.51 | 28.78 ± 3.43 | 12,759 | 244 |
| `ML-KEM-768+ML-DSA-65` *(default)* | 2.98 ± 0.17 | 19.51 ± 1.48 | 19.00 ± 1.72 | 25.29 ± 1.69 | 30.49 ± 1.58 | 13,463 | 244 |
| `ML-KEM-1024+ML-DSA-65` | 3.05 ± 0.07 | 19.71 ± 0.82 | 19.14 ± 0.66 | 25.55 ± 1.41 | 29.38 ± 2.03 | 14,336 | 246 |
| `ML-KEM-768+Ed25519` | 0.34 ± 0.01 | 13.32 ± 0.96 | 12.70 ± 0.78 | 17.51 ± 2.13 | 19.69 ± 2.18 | 3,109 | 239 |
| `X25519+Ed25519` | 0.16 ± 0.03 | 10.84 ± 0.79 | 10.44 ± 0.72 | 12.92 ± 1.48 | 15.18 ± 1.66 | 859 | 230 |
| `P-256+Ed25519` | 0.12 ± 0.01 | 10.88 ± 0.44 | 10.48 ± 0.45 | 12.97 ± 0.78 | 15.84 ± 1.70 | 916 | 228 |
| `RSA-2048+Ed25519` | 48.37 ± 7.46 | 53.03 ± 2.11 | 52.28 ± 1.97 | 59.48 ± 4.32 | 64.81 ± 6.75 | 1,365 | 234 |
| `RSA-3072+Ed25519` | 177.92 ± 36.17 | 137.28 ± 2.71 | 135.98 ± 2.02 | 148.46 ± 5.85 | 157.20 ± 10.32 | 1,621 | 234 |

![End-to-End Handshake Latency Across Suites](../results/figures/handshake_latency.png)  
*Figure 5 (`results/figures/handshake_latency.png`): End-to-end handshake-to-decrypt latency across all 8 suites showing 5-run mean ± SD bars and mean p95 diamonds (Experiment C).*

![Handshake Latency CDF](../results/figures/latency_cdf.png)  
*Figure 6 (`results/figures/latency_cdf.png`): Empirical CDF of raw handshake-to-decrypt latency across all 8 suites (n = 1,000 per suite across 5 runs; log x-scale left, sub-35 ms linear zoom right).*

**Measured observations:**

- Replacing `X25519+Ed25519` (`10.84 ± 0.79 ms`) with the hybrid diagnostic suite `ML-KEM-768+Ed25519` (`13.32 ± 0.96 ms`) adds only **~2.48 ms** (+22.9%) to mean end-to-end handshake latency.
- Upgrading the signature from `Ed25519` to `ML-DSA-65` (`ML-KEM-768+ML-DSA-65`, `19.51 ± 1.48 ms`) adds a further **~6.19 ms**—so **~71% of the 8.67 ms total PQ latency overhead** relative to `X25519+Ed25519` is associated with `ML-DSA-65`, not `ML-KEM-768`.
- The default PQ suite (`ML-KEM-768+ML-DSA-65`) completes **2.7× faster** than `RSA-2048+Ed25519` (`53.03 ms`) and **7.0× faster** than `RSA-3072+Ed25519` (`137.28 ms`).
- As shown in Figure 6, the CDF curves for `X25519+Ed25519`, `P-256+Ed25519`, `ML-KEM-768+Ed25519`, and all three `ML-KEM+ML-DSA-65` suites cluster tightly between `10` and `35 ms`, clearly separated from the `RSA-2048` and `RSA-3072` distributions.
- **Cross-machine consistency:** On the separate 16 GB Python 3.11 verification machine (`docs/PHASE7_RESULTS.md`, §3.2), absolute latencies shifted modestly (`ML-KEM-768+ML-DSA-65`: `18.02 ms`, `X25519+Ed25519`: `14.80 ms`, `RSA-3072+Ed25519`: `137.55 ms`), while the relative ordering of the suite families was preserved.

---

## 8. Message Encryption and Decryption

Once a session is established, all post-quantum and classical suites share the exact same `HKDF-SHA256` + `AES-256-GCM` symmetric layer (28 B per-message overhead: 12 B nonce + 16 B authentication tag). Experiment D measures `AES-256-GCM` throughput across 5 repeats.

| Operation | Payload Size | Iterations / Run | Mean ± SD (µs) | p95 ± SD (µs) | p99 ± SD (µs) | Msgs/s ± SD | Throughput ± SD (MB/s) |
|---|---|---:|---:|---:|---:|---:|---:|
| `encrypt` | `1 KB` | 1,000 | 2.586 ± 0.150 | 2.7 ± 0.2 | 3.1 ± 0.3 | 387,712 ± 22,023 | 378.6 ± 21.5 |
| `decrypt` | `1 KB` | 1,000 | 2.477 ± 0.027 | 2.6 ± 0.1 | 2.9 ± 0.1 | 403,738 ± 4,274 | 394.3 ± 4.2 |
| `encrypt` | `10 KB` | 1,000 | 4.919 ± 0.725 | 5.2 ± 1.0 | 5.8 ± 1.2 | 206,318 ± 25,725 | 2,014.8 ± 251.2 |
| `decrypt` | `10 KB` | 1,000 | 4.961 ± 0.938 | 5.1 ± 1.1 | 5.3 ± 1.0 | 206,272 ± 31,116 | 2,014.4 ± 303.9 |
| `encrypt` | `1 MB` | 200 | 531.684 ± 47.640 | 676.8 ± 149.9 | 849.5 ± 186.7 | 1,893 ± 171 | 1,893.0 ± 170.5 |
| `decrypt` | `1 MB` | 200 | 498.809 ± 24.615 | 586.8 ± 53.0 | 723.1 ± 130.9 | 2,009 ± 103 | 2,008.8 ± 102.7 |

![AES-256-GCM Throughput](../results/figures/encryption_decryption.png)  
*Figure 7 (`results/figures/encryption_decryption.png`): AES-256-GCM encryption and decryption throughput (MB/s, 5-run mean ± SD) at 1 KB, 10 KB, and 1 MB payloads (Experiment D).*

![AES-256-GCM Latency CDF](../results/figures/aead_latency_cdf.png)  
*Figure 8 (`results/figures/aead_latency_cdf.png`): Empirical CDF of raw AES-256-GCM operation latencies across 1 KB, 10 KB, and 1 MB payloads (Experiment D raw runs).*

**Measured observations:**

- Encryption and decryption throughput are nearly symmetric across all tested payload sizes.
- Peak throughput occurs at `10 KB` (`~2,015 MB/s` mean) and remains near `1.9–2.0 GB/s` at `1 MB`, while `1 KB` achieves `~379–394 MB/s` (`~388k–404k msgs/s`) due to fixed per-call Python/OpenSSL overhead.

**Research interpretation:** Because QuantumChat rekeys every 1,000 messages or 1 hour, ongoing chat message encryption is entirely independent of the chosen KEM/signature algorithm and achieves gigabyte-per-second symmetric throughput.

---

## 9. Bandwidth and Key-Size Overhead

### 9.1 Static Cryptographic Sizes (Experiment B)

Values below come directly from the official Day 30 `results/exp_b.csv` (`liboqs 0.17.0`, `cryptography 51.0.1`).

| Algorithm | Public Key (B) | Private / Secret Key (B) | Ciphertext / Ephem. PK / Sig (B) | Shared Secret (B) | Size Type / Serialization |
|---|---:|---:|---:|---:|---|
| `ML-KEM-512` | 800 | 1,632 | 768 *(ct)* | 32 | Standardized FIPS 203 |
| `ML-KEM-768` | 1,184 | 2,400 | 1,088 *(ct)* | 32 | Standardized FIPS 203 |
| `ML-KEM-1024` | 1,568 | 3,168 | 1,568 *(ct)* | 32 | Standardized FIPS 203 |
| `RSA-2048` | 294 | 1,219\* | 256 *(ct)* | 32 | DER SPKI / PKCS#8 / OAEP |
| `RSA-3072` | 422 | 1,795\* | 384 *(ct)* | 32 | DER SPKI / PKCS#8 / OAEP |
| `X25519` | 32 | 48 | 32 *(ephem. pk)* | 32 | Raw pk/ephem. pk; DER PKCS#8 sk |
| `P-256` | 65 | 138 | 65 *(ephem. pk)* | 32 | X9.62 uncompressed; DER PKCS#8 sk |
| `ML-DSA-65` | 1,952 | 4,032 | 3,309 *(sig)* | — | Standardized FIPS 204 |
| `Ed25519` | 32 | 48 | 64 *(sig)* | — | Raw pk/sig; DER PKCS#8 sk |

*\*Note: Earlier `docs/experiment_b_report.md` recorded `1,216 B` (`RSA-2048`) and `1,794 B` (`RSA-3072`) for DER PKCS#8 private keys. Small 1–3 B differences are expected because ASN.1 DER integer encoding adds or omits leading zero bytes depending on randomly generated key values.*

![Size Overhead](../results/figures/size_overhead.png)  
*Figure 9 (`results/figures/size_overhead.png`): Left — KEM public key and ciphertext/ephemeral public key sizes (Experiment B). Right — Measured total CBOR handshake wire bytes across all 8 suites (Experiment C).*

### 9.2 Protocol Wire-Level Overhead (Experiment C & Experiment E Group)

**Measured observations:**

- **KEM-only exchange (`pk + ct`):** `ML-KEM-768` totals `2,272 B`, which is **35.5× larger** than `X25519` (`64 B`), **17.5× larger** than `P-256` (`130 B`), **4.1× larger** than `RSA-2048` (`550 B`), and **2.8× larger** than `RSA-3072` (`806 B`).
- **Signature dominance in full handshake CBOR wire size:** Comparing `ML-KEM-768+Ed25519` (`3,109 B`) against `ML-KEM-768+ML-DSA-65` (`13,463 B`) shows an increase of **+10,354 B**. This happens because `ML-DSA-65` identity keys (`1,952 B`) and signatures (`3,309 B`) appear across multiple handshake frames (`BUNDLE`, `IDENTITY`, and `HANDSHAKE_INIT`). Relative to `X25519+Ed25519` (`859 B`), the full PQ default handshake is **15.7× larger** (~13.1 KiB total).
- **Data-plane impact:** The first encrypted `DATA` frame is nearly constant across suites (`228–246 B`), because post-handshake messaging uses only `AES-256-GCM` with a 28 B nonce+tag overhead and fixed CBOR header fields.
- **Group pairwise fan-out (Experiment E Group, 64 B payload, `ML-KEM-768+ML-DSA-65`):** Wire bytes scale linearly with `N − 1` copies: `427.3 B` (3 members, 2 copies), `854.6 B` (5 members, 4 copies), and `1,949.8 B` (10 members, 9 copies).

---

## 10. Scaling Behaviour

### 10.1 ML-KEM Security Level Scaling (512 → 768 → 1024)

![KEM Security Scaling](../results/figures/kem_security_scaling.png)  
*Figure 10 (`results/figures/kem_security_scaling.png`): Handshake latency (left) and CBOR handshake wire size (right) across ML-KEM-512, ML-KEM-768, and ML-KEM-1024 paired with ML-DSA-65 (Experiment C).*

Increasing ML-KEM from NIST Category 1 (`512`) to Category 5 (`1024`) causes isolated primitive latency to rise roughly linearly (`148.6 → 231.8 → 332.6 µs` keygen; `227.5 → 330.1 → 441.8 µs` decaps), while end-to-end handshake mean latency increases by only **+1.47 ms** (`18.24 → 19.51 → 19.71 ms`) and wire size increases by **+1,577 B** (`12,759 → 13,463 → 14,336 B`, +12.4%).

### 10.2 RSA Key-Size Scaling (2048 → 3072)

![RSA Key Size Scaling](../results/figures/rsa_keysize_scaling.png)  
*Figure 11 (`results/figures/rsa_keysize_scaling.png`): RSA-OAEP wrapper latency scaling from 2048 to 3072 bits on a log scale (Experiment A, repeat 5).*

Moving from `RSA-2048` to `RSA-3072` multiplies median keygen latency by **4.19×** (`46.8 ms → 196.2 ms`, repeat 5; 5-run mean `3.51×`) and decapsulation latency by **3.11×** (`38.9 ms → 121.2 ms`), directly inflating end-to-end handshake latency from `53.03 ms` to `137.28 ms` (+2.59×).

### 10.3 AES-256-GCM Payload-Size Scaling

![AES-256-GCM Payload Scaling](../results/figures/payload_scaling.png)  
*Figure 12 (`results/figures/payload_scaling.png`): AES-256-GCM throughput (left) and mean latency (right, log scale) across 1 KB, 10 KB, and 1 MB payloads (Experiment D).*

Mean latency rises modestly from `1 KB` (`~2.5 µs`) to `10 KB` (`~4.9 µs`)—a 10× payload increase for only ~2× latency—causing effective throughput to jump from `~386 MB/s` to `~2,015 MB/s` as fixed call overhead is amortized. From `10 KB` to `1 MB`, latency grows roughly proportionally to payload size (`~500–532 µs`), keeping throughput steady at `~1.9–2.0 GB/s`.

### 10.4 User Scalability and Group Fan-Out (Experiment E)

| Users | Mode | Pairs OK / Total (5 runs) | Failure Rate | Handshakes/s ± SD | Mean Latency ± SD (ms) | p95 ± SD (ms) | p99 ± SD (ms) |
|---:|---|---:|---:|---:|---:|---:|---:|
| `10` | `sequential` | 25 / 25 | 0.00% | 55.40 ± 2.53 | 18.1 ± 0.8 | 24.8 ± 2.9 | 24.8 ± 2.9 |
| `10` | `concurrent` | 25 / 25 | 0.00% | 57.28 ± 6.51 | 50.9 ± 6.4 | 88.0 ± 10.8 | 88.0 ± 10.8 |
| `100` | `sequential` | 250 / 250 | 0.00% | 67.12 ± 3.83 | 14.9 ± 0.8 | 21.5 ± 0.7 | 27.3 ± 3.6 |
| `100` | `concurrent` | 250 / 250 | 0.00% | 89.17 ± 18.55 | 236.2 ± 22.9 | 438.1 ± 95.2 | 583.5 ± 141.3 |
| `500` | `sequential` | 1,250 / 1,250 | 0.00% | 68.55 ± 4.53 | 14.6 ± 1.0 | 21.4 ± 3.1 | 24.8 ± 3.1 |
| `500` | `concurrent` | 1,250 / 1,250 | 0.00% | 234.50 ± 13.70 | 996.2 ± 16.2 | 1,026.4 ± 18.6 | 1,037.1 ± 22.6 |
| `1,000` | `sequential` | 2,500 / 2,500 | 0.00% | 65.73 ± 8.41 | 15.5 ± 2.4 | 24.9 ± 10.8 | 37.7 ± 28.2 |
| `1,000` | `concurrent` | 2,500 / 2,500 | 0.00% | 239.62 ± 10.25 | 2,030.4 ± 90.7 | 2,072.3 ± 97.1 | 2,086.2 ± 93.3 |

![Scalability vs Simulated Users](../results/figures/scalability_users.png)  
*Figure 13 (`results/figures/scalability_users.png`): Handshake throughput (left) and latency mean/p95 (right, log scale) across 10–1,000 simulated users (Experiment E).*

![Scalability Latency CDF](../results/figures/scalability_latency_cdf.png)  
*Figure 14 (`results/figures/scalability_latency_cdf.png`): Empirical CDF of raw handshake latencies in sequential (left) and concurrent (right, log x-scale) modes (Experiment E raw runs).*

![Group Fan-Out Scaling](../results/figures/group_fanout_scaling.png)  
*Figure 15 (`results/figures/group_fanout_scaling.png`): Pairwise group fan-out wire overhead (left) and all-recipients decrypted end-to-end latency (right) for 3, 5, and 10 members (Experiment E Group).*

**Measured observations:**

- **Zero handshake failures** across all 8,050 simulated handshake pairs (sequential and concurrent, up to 1,000 users).
- Sequential throughput plateaus around **66–69 handshakes/s** (mean latency ~14.6–15.5 ms for 100–1,000 users), reflecting the single-pair round-trip ceiling.
- Concurrent throughput climbs from `57.3 hs/s` (10 users) to `234.5 hs/s` (500 users) and begins saturating near **`239.6 hs/s`** at 1,000 users, while mean queueing latency increases linearly with concurrency (`50.9 ms → 236.2 ms → 996.2 ms → 2,030.4 ms`).
- Group pairwise fan-out (64 B payload) scales near-linearly from `3` members (`427.3 B`, `0.143 ms` send fan-out, `3.145 ms` E2E) to `5` members (`854.6 B`, `0.192 ms`, `4.240 ms`) and `10` members (`1,949.8 B`, `0.350 ms`, `7.450 ms`).

### 10.5 Process CPU and RAM Scaling (Experiment F)

| Users | Handshakes/s ± SD | Server CPU Mean / Peak (%) | Server RAM Mean / Peak (MB) | Client Workers CPU Mean / Peak (%) | Client Workers RAM Mean / Peak (MB) |
|---:|---:|---:|---:|---:|---:|
| `10` | 74.22 ± 22.06 | 2.01 / 50.10 | 84.88 / 89.68 | 106.53 / 426.70 | 227.92 / 378.15 |
| `100` | 82.34 ± 21.24 | 6.78 / 124.90 | 100.23 / 121.59 | 89.05 / 475.00 | 297.06 / 411.64 |
| `500` | 214.00 ± 32.62 | 16.05 / 125.30 | 147.00 / 240.47 | 125.80 / 500.00 | 415.33 / 552.93 |
| `1,000` | 243.33 ± 4.59 | 19.04 / 149.90 | 208.27 / 393.12 | 133.81 / 546.80 | 515.46 / 727.37 |

*(CPU % uses `psutil.Process.cpu_percent()` multi-core scale: 100% = 1 core; 1,200% = 12 logical processors.)*

![Resource Usage Scaling](../results/figures/resource_usage_scaling.png)  
*Figure 16 (`results/figures/resource_usage_scaling.png`): Process-level CPU utilization (left) and RSS memory (right) for the relay server and 4 client workers across 10–1,000 concurrent users (Experiment F).*

**Measured observation:** The relay server remains comparatively lightweight at 1,000 concurrent users (`19.04%` mean / `149.90%` peak CPU; `208.27 MB` mean / `393.12 MB` peak RSS), while the 4 client worker processes dominate both CPU (`546.80%` peak) and RAM (`727.37 MB` peak, starting from a `~378 MB` baseline already present at 10 users). This pattern matches QuantumChat's blind-relay design: asymmetric cryptography executes on the clients, whereas the server handles CBOR routing, signature verification on registration/auth, and WebSocket framing.

---

## 11. Post-Quantum versus Classical Comparisons

Comparing post-quantum (`ML-KEM`, `ML-DSA-65`) and classical (`RSA-OAEP`, `X25519`, `P-256`, `Ed25519`) algorithms measures **engineering performance and wire cost only**. It does **not** establish security equivalence:

- Classical RSA and ECDH/EdDSA rely on factoring and discrete-logarithm problems vulnerable to quantum algorithms (e.g., Shor's algorithm) in a cryptographically relevant quantum computer scenario.
- `ML-KEM` (FIPS 203) and `ML-DSA` (FIPS 204) are lattice-based primitives standardized for post-quantum resistance under NIST security categories 1, 3, and 5, while `liboqs 0.17.0` itself is research-grade and unaudited.
- No formal claims of side-channel resistance, FIPS 140-3 certification, or quantum-security guarantees beyond the scope of the implemented algorithms are made in this evaluation.

With that caveat explicit, the measured engineering trade-offs on the Day 30 host are:

1. **Latency vs. RSA:** `ML-KEM-768+ML-DSA-65` is **7.0× faster** end-to-end than `RSA-3072+Ed25519` (`19.51` vs. `137.28 ms`) and **2.7× faster** than `RSA-2048+Ed25519` (`53.03 ms`).
2. **Latency vs. ECDH/Ed25519:** `ML-KEM-768+ML-DSA-65` is **1.8× slower** end-to-end than `X25519+Ed25519` (`19.51` vs. `10.84 ms`), adding ~`8.67 ms` per handshake.
3. **Wire bandwidth:** `ML-KEM-768+ML-DSA-65` uses **15.7× more handshake wire bytes** than `X25519+Ed25519` (`13,463` vs. `859 B`) and **8.3× more** than `RSA-3072+Ed25519` (`1,621 B`), with `ML-DSA-65` responsible for the majority of the expansion.
4. **Data plane:** After handshake completion, message encryption performance (`AES-256-GCM`) and wire size (`228–246 B` first `DATA` frame) are effectively identical across all suites.

---

## 12. Research Findings

### Measured Observations

1. **ML-KEM handshakes are sub-20 ms on loopback:** `ML-KEM-512/768/1024 + ML-DSA-65` completed in `18.24–19.71 ms` mean (`p95 ≈ 24.4–25.6 ms`).
2. **Bandwidth overhead is dominated by ML-DSA-65, not ML-KEM:** Adding `ML-KEM-768` to `Ed25519` increased handshake wire bytes from `859 B` to `3,109 B` (`+2,250 B`), whereas replacing `Ed25519` with `ML-DSA-65` increased wire bytes from `3,109 B` to `13,463 B` (`+10,354 B`).
3. **ML-DSA-65 also dominates the PQ latency penalty vs. ECDH:** Of the `+8.67 ms` mean handshake difference between `ML-KEM-768+ML-DSA-65` and `X25519+Ed25519`, `+2.48 ms` arose from `ML-KEM-768` and `+6.19 ms` from `ML-DSA-65`.
4. **RSA-3072 keygen and decaps are severe outliers:** Median keygen was `161.2 ± 25.6 ms` across 5 repeats (peaking at `196.2 ms` in repeat 5), and median decaps was `121.2 ms`.
5. **System reliability and security validation passed:** Experiment E achieved `0.00%` handshake failure across all 8,050 simulated pairs up to 1,000 users; Experiment G passed `17/17` automated attack tests, recorded `0` plaintext/key leaks across network/DB/log/keystore probes, and passed `20/20` executed upstream `liboqs 0.17.0` C functional, memory, and KAT tests (`docs/experiment_g_report.md`).

### Possible Explanations

- `ML-DSA-65` rejection sampling produces right-skewed signing tails (`p95 = 5,924.2 µs` vs. median `2,028.5 µs`) and contributes larger keys/signatures repeated across multiple CBOR handshake messages.
- `liboqs-python` creates and destroys a `KeyEncapsulation` wrapper object per operation, adding minor Python/FFI overhead to sub-millisecond `ML-KEM` microbenchmarks.
- Concurrent throughput saturation near `~240 hs/s` at 500–1,000 users likely reflects combined CPU contention between the relay process and 4 client worker processes sharing the same 10-core host.

### Research Interpretation

The initial project hypothesis—that ML-KEM would exhibit competitive computation with bandwidth overhead as the main trade-off—is **broadly consistent with the measurements**, with an important refinement: in an **authenticated** messaging protocol like QuantumChat, **`ML-DSA-65` signatures** (rather than `ML-KEM` key encapsulation alone) represent the dominant contributor to both handshake byte expansion and latency overhead relative to `X25519+Ed25519`. Because the symmetric data plane (`AES-256-GCM`) runs at ~2 GB/s for ≥10 KB payloads and rekeys only once per 1,000 messages or 1 hour, both overheads are amortized across long sessions.

### Note on Statistical Significance

This analysis reports descriptive statistics (`mean`, `median`, `sample SD`, `p95`, `p99`, and empirical CDFs) across 5 repeats. Formal inferential hypothesis tests (e.g., t-tests, Mann–Whitney U, or confidence-interval equivalence tests) were **not** performed; accordingly, differences are described strictly in terms of measured magnitudes and variability rather than claims of statistical significance.

---

## 13. Limitations

1. **Gitignored raw CSVs:** Raw CSV files are excluded from Git via `.gitignore`; reproduction of plots and raw statistics requires obtaining `QuantumChat_Day30_results.zip` or re-running `bench/run_all.py`.
2. **Missing optional datasets:** Native Windows lacks Linux `tc netem`, so `results/exp_f_netem.csv` (WAN delay/jitter/loss emulation) is unavailable. Additionally, sender-key group mode (`GROUP_DATA`) was not implemented in Phase 5, so Experiment E Group characterizes pairwise fan-out only.
3. **Single-machine loopback topology:** Client load workers and the FastAPI relay ran on the same host over `127.0.0.1` (`ws://` without TLS 1.3 handshake overhead). Real WAN latency, packet loss, and TLS overhead would reduce the *relative* percentage impact of cryptographic latency while potentially increasing the importance of the ~13.1 KiB handshake size across high-RTT or lossy links.
4. **Hardware and runtime differences:** The official 5-repeat run used an 8 GB RAM Windows 11 laptop running Python `3.14.3` with background apps closed rather than a dedicated server; the Phase 7 single-run verification used a 16 GB Windows 10 host running Python `3.11.9`. Absolute values are not directly comparable across hosts.
5. **Experiment A overwrite behavior:** Top-level `results/exp_a.csv` stores repeat 5 only (`results/raw/run_1..5/exp_a.csv` were separately inspected here to verify cross-run stability).
6. **Implementation-specific effects:** Measurements reflect Python + `liboqs-python` wrapper overhead, `cryptography` OpenSSL bindings, and `psutil` multi-core CPU sampling at 50 ms intervals. They do not represent optimized C/Rust native binaries or hardware-accelerated deployments.
7. **Group and load parameters:** Scalability testing used `ML-KEM-768+ML-DSA-65` only (not classical suites under 1,000-user load), and group fan-out tested 3–10 members with 64 B payloads.
8. **Security validation scope:** As noted in `docs/experiment_g_report.md`, upstream `liboqs` CTest/KAT passes provide evidence for the underlying C library (`liboqs 0.17.0`), not formal FIPS 140-3/ACVP certification of QuantumChat or its Python wrapper.

---

## 14. Conclusion

The completed Phase 7 / Day 30 benchmark evidence demonstrates that QuantumChat's standardized post-quantum default suite (`ML-KEM-768+ML-DSA-65`) is **computationally practical** for interactive end-to-end encrypted messaging on consumer hardware. In the 5-repeat loopback evaluation, post-quantum handshakes averaged **`19.51 ± 1.48 ms`**—only ~`8.7 ms` above `X25519+Ed25519` and **7.0× faster** than `RSA-3072+Ed25519`—while sustaining **`~240 handshakes/s`** with **0.00% failures** at 1,000 simulated concurrent users. The primary measured cost is **handshake wire overhead (`13,463 B` vs. `859 B` for `X25519+Ed25519`)**, driven predominantly by `ML-DSA-65` public keys and signatures rather than `ML-KEM-768`, and amortized after session setup by a uniform `AES-256-GCM` data plane (~`2.0 GB/s` at 10 KB–1 MB). Security validation (`17/17` attack tests passed, `0` leaks, `20/20` `liboqs` C/KAT checks passed) corroborates the protocol's functional integrity within the stated research-grade implementation boundaries.
