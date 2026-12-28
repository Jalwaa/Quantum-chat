# QuantumChat – Phase 7 Benchmark Implementation & Execution Summary (Days 26–30)

> **Status:** Phase 7 instrumentation, benchmark suites, single-run verification, and the final Day 30 5× run complete (see [Section 4](#4-day-30-final-5-run-official-results)). Optional Docker Compose build test and Linux `netem` runs remain.  
> **Scope:** Documents what was built and run, exact reproduction commands, observed raw measurements, and environment limitations (analysis, plots, and conclusions belong to Phase 8).

---

## 1. Environment & Provenance

Recorded during the Phase 7 single-run verification in Section 3 (`bench/common.py`). The Day 30 5× run used a different machine, listed in [Section 4](#4-day-30-final-5-run-official-results).

- **OS:** `Windows-10-10.0.26200-SP0` (AMD64)
- **CPU:** `Intel64 Family 6 Model 154 Stepping 4, GenuineIntel` (`10` physical cores / `12` logical processors)
- **RAM:** `15.68 GB`
- **Python:** `3.11.9` (`.venv`)
- **Cryptographic Libraries:** `liboqs 0.17.0`, `liboqs-python 0.17.0`, `cryptography 51.0.1`
- **Base Commit:** `7d8d77a` (with Phase 7 Stage 5–7 additions on branch `deva-phase7-benchmarks`)

---

## 2. Implemented Phase 7 Modules

| Module | Purpose | Output(s) |
|---|---|---|
| `bench/common.py` | `compute_stats` (`min`, `mean`, `stddev`, `p50`, `p95`, `p99`, `max`), git/hardware/library provenance, backup-safe CSV writer | Embedded metadata columns + `*_metadata.json` |
| `bench/providers.py` | Pluggable registry for the 8 Experiment C suites (`ML-KEM-512/768/1024 + ML-DSA-65`, `ML-KEM-768 + Ed25519`, `X25519/RSA-2048/RSA-3072/P-256 + Ed25519`) | Runtime `(KEM, Signature)` pairs |
| `bench/handshake_latency.py` | **Experiment C:** `"start chat"` → `"first message decrypted"` across all 8 suites over a live relay, separate keygen timing, warm-ups, real CBOR wire bytes from `RelayClient` + Day 17 counters | `results/exp_c.csv` |
| `bench/aead_throughput.py` | **Experiment D:** `AES-256-GCM` encrypt/decrypt latency and throughput (`msgs/s`, `MB/s`) at `1 KB`, `10 KB`, `1 MB` | `results/exp_d.csv` |
| `bench/load_generator.py` | Multi-process `asyncio` + `websockets` load generator with pre-generated user keys against an isolated relay subprocess (`QUANTUMCHAT_BENCH_DISABLE_RATE_LIMIT=1`) | `LoadRunResult` |
| `bench/scalability.py` | **Experiment E:** Sequential and concurrent handshakes at `10`, `100`, `500`, `1,000` simulated users with RAM/FD pre-checks | `results/exp_e.csv` |
| `bench/group_bench.py` | **Experiment E (Group):** Pairwise fan-out bytes and latency for `3`, `5`, and `10` members | `results/exp_e_group.csv` |
| `bench/resource_bench.py` | **Experiment F:** Separate `psutil` CPU % and RSS RAM sampling for server and client worker processes during Experiment E | `results/exp_f.csv` |
| `bench/netem_bench.py` | **Optional Network Emulation:** Linux `tc netem` delay/jitter/loss runner with `--check` mode and guaranteed `finally` rule cleanup | `results/exp_f_netem.csv` *(Linux/Docker only)* |
| `Dockerfile`, `docker-compose.yml` | Reproducible Linux container packaging (`Python 3.11`, `liboqs 0.17.0`, `iproute2` for `tc netem`, `relay` + `bench` services) | Containerized runs |
| `bench/run_all.py` | **Day 30 Runner:** Runs Experiments A–F `N` times (default `5`), preserves `results/raw/run_<k>/`, re-runs Experiment G, and provides `--checklist` | `results/raw/run_<k>/` + `results/exp_*.csv` |

### Opt-in Benchmark-Only Settings (Off by Default)

- `ServerConfig.allow_benchmark_algorithms` (`QUANTUMCHAT_BENCH_ALGORITHMS=1`, default `False`): allows classical `Ed25519` / `RSA` / `X25519` / `P-256` registration & auth verification during Experiment C only.
- `ServerConfig.disable_fetch_rate_limit` (`QUANTUMCHAT_BENCH_DISABLE_RATE_LIMIT=1`, default `False`): disables the 30/min `FETCH_BUNDLE`/`FETCH_IDENTITY` cap during 100–1,000 user load tests only.
- Production defaults (`ML-KEM-768` + `ML-DSA-65` and rate limiting) remain strictly enforced in `ServerConfig()` and `client/cli.py`.

---

## 3. Single-Run Verification & Observed Measurements

One full run of each experiment on the Section 1 machine, to verify the benchmark suites. The official repeated measurements are in [Section 4](#4-day-30-final-5-run-official-results).

### 3.1 Test Suite & Security Validation (Experiment G)

- **`python -m pytest tests/ -q`:** **209 passed** (`91.35s`), including all Phase 0–6 suites plus Phase 7 unit/smoke tests (`test_bench_common.py`, `test_pluggable_handshake.py`, `test_exp_c_d.py`, `test_exp_e.py`, `test_exp_f.py`, `test_run_all.py`).
- **`python -m bench.security_validation`:** **17 of 17** attack checks **PASS** (`results/experiment_g/attack_results.md`).
- **`python -m bench.security_evidence`:** **0 leaks** across network capture, SQLite DB (+WAL/SHM), server logs, and keystore probes (`results/experiment_g/evidence_scan.md`).

### 3.2 Experiment C — Handshake Latency & Wire Bytes (`results/exp_c.csv`, 200 runs + 5 warm-up)

| Suite | ID Keygen Mean (ms) | Prekey Keygen Mean (ms) | HS→Decrypt Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | HS Wire Bytes | First DATA (B) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ML-KEM-512+ML-DSA-65` | 1.128 | 3.454 | 18.407 | 17.157 | 27.411 | 32.826 | 12,759 | 244 |
| `ML-KEM-768+ML-DSA-65` | 0.618 | 3.009 | 18.018 | 17.631 | 23.203 | 27.749 | 13,463 | 244 |
| `ML-KEM-1024+ML-DSA-65` | 0.500 | 2.946 | 20.075 | 18.348 | 31.003 | 34.702 | 14,336 | 246 |
| `ML-KEM-768+Ed25519` | 0.036 | 0.255 | 13.710 | 13.005 | 18.838 | 21.075 | 3,109 | 239 |
| `X25519+Ed25519` | 0.068 | 0.108 | 14.803 | 12.062 | 23.703 | 50.424 | 859 | 230 |
| `RSA-2048+Ed25519` | 0.033 | 43.244 | 46.971 | 43.986 | 62.878 | 97.385 | 1,365 | 234 |
| `RSA-3072+Ed25519` | 0.032 | 122.169 | 137.554 | 122.909 | 197.732 | 203.507 | 1,621 | 234 |
| `P-256+Ed25519` | 0.033 | 0.086 | 12.496 | 12.176 | 15.554 | 17.255 | 916 | 228 |

### 3.3 Experiment D — AES-256-GCM Throughput (`results/exp_d.csv`)

| Operation | Size | Iterations | Mean (µs) | p95 (µs) | p99 (µs) | Msgs/s | Throughput (MB/s) |
|---|---|---:|---:|---:|---:|---:|---:|
| `encrypt` | 1KB | 1,000 | 2.193 | 3.3 | 4.1 | 456,058.74 | 445.37 |
| `decrypt` | 1KB | 1,000 | 2.635 | 4.8 | 6.8 | 379,535.45 | 370.64 |
| `encrypt` | 10KB | 1,000 | 3.831 | 5.3 | 7.0 | 261,035.27 | 2,549.17 |
| `decrypt` | 10KB | 1,000 | 4.080 | 4.4 | 7.4 | 245,116.06 | 2,393.71 |
| `encrypt` | 1MB | 200 | 551.913 | 810.0 | 1,060.6 | 1,811.88 | 1,811.88 |
| `decrypt` | 1MB | 200 | 431.284 | 549.9 | 656.5 | 2,318.66 | 2,318.66 |

### 3.4 Experiment E — Scalability & Group Fan-Out (`results/exp_e.csv`, `results/exp_e_group.csv`)

**Scalability (`ML-KEM-768+ML-DSA-65`, 4 concurrent worker processes):**

| Users | Mode | Pairs OK / Total | Failure Rate | Handshakes/s | Mean (ms) | p95 (ms) | p99 (ms) |
|---:|---|---:|---:|---:|---:|---:|---:|
| 10 | sequential | 5 / 5 | 0.00% | 47.77 | 20.929 | 26.176 | 26.176 |
| 10 | concurrent | 5 / 5 | 0.00% | 60.35 | 49.568 | 82.710 | 82.710 |
| 100 | sequential | 50 / 50 | 0.00% | 76.81 | 13.016 | 18.501 | 18.956 |
| 100 | concurrent | 50 / 50 | 0.00% | 71.20 | 249.635 | 489.444 | 701.323 |
| 500 | sequential | 250 / 250 | 0.00% | 85.55 | 11.685 | 17.565 | 23.367 |
| 500 | concurrent | 250 / 250 | 0.00% | 118.47 | 1,348.144 | 1,399.712 | 1,884.415 |
| 1,000 | sequential | 500 / 500 | 0.00% | 74.74 | 13.377 | 20.796 | 27.991 |
| 1,000 | concurrent | 500 / 500 | 0.00% | 168.20 | 2,895.751 | 2,959.985 | 2,964.079 |

**Group Pairwise Fan-Out (`ML-KEM-768+ML-DSA-65`, 50 messages + 5 warm-up, 64 B payload):**

| Members | Copies (`N-1`) | Wire Bytes / Msg | Send Fan-out Mean (ms) | E2E All-Decrypted Mean (ms) | E2E p95 (ms) |
|---:|---:|---:|---:|---:|---:|
| 3 | 2 | 427.3 | 0.267 | 1.406 | 1.752 |
| 5 | 4 | 854.6 | 0.535 | 2.765 | 3.369 |
| 10 | 9 | 1,949.8 | 1.160 | 5.703 | 6.771 |

### 3.5 Experiment F — Process CPU & RAM (`results/exp_f.csv`, 50 ms sampling)

| Users | Mode | Handshakes/s | Server CPU Mean / Peak (%) | Server RAM Mean / Peak (MB) | Client Total CPU Mean / Peak (%) | Client Total RAM Mean / Peak (MB) |
|---:|---|---:|---:|---:|---:|---:|
| 10 | concurrent | 67.45 | 18.45 / 166.20 | 73.92 / 77.07 | 221.84 / 365.70 | 132.83 / 180.86 |
| 100 | concurrent | 81.68 | 48.32 / 248.00 | 84.01 / 96.96 | 189.06 / 532.00 | 164.29 / 204.12 |
| 500 | concurrent | 153.37 | 62.05 / 266.00 | 111.87 / 162.73 | 180.37 / 543.60 | 231.27 / 295.50 |
| 1,000 | concurrent | 186.38 | 69.75 / 299.20 | 144.62 / 246.07 | 179.41 / 543.60 | 296.42 / 407.42 |

*(Note: `psutil.Process.cpu_percent()` reports multi-core usage on a `100% × logical_cores` scale.)*

---

## 4. Day 30 Final 5× Run (Official Results)

`python -m bench.run_all --repeats 5`, which completed with exit code 0 in about 51 minutes (2026-12-28, 17:08–17:59 UTC). Per-run CSVs are in `results/raw/run_1..5/`, and the combined CSVs (with a `repeat` column) are in `results/exp_*.csv`. Both are gitignored, so they are shared separately.

**Environment** (from `results/*_metadata.json`):

- **OS:** `Windows-11-10.0.22631-SP0` (AMD64)
- **CPU:** `Intel64 Family 6 Model 186 Stepping 3, GenuineIntel` (`10` physical cores / `12` logical processors)
- **RAM:** `7.65 GB`, with about 2 GB free during the run (background apps closed, on mains power)
- **Python:** `3.14.3` (`.venv`)
- **Cryptographic Libraries:** `liboqs 0.17.0`, `liboqs-python 0.17.0`, `cryptography 51.0.1`, `OpenSSL 3.0.18`
- **Code:** commit `641ff46` plus the two benchmark fixes below (recorded as `641ff46-dirty`; committed as `36a491f` and `9dee519` on `jalwa`)

**Benchmark fixes needed for this run:**

1. **Experiment C:** RSA-3072 prekey generation blocked the event loop for 25–40 s, past the relay's 20 s keepalive, so the relay dropped the client ("Connection closed by server"). Prekeys are now uploaded in batches of 20, with a short yield after each batch. This happens before timing starts, so measurements are unaffected.
2. **Experiment E:** the RAM pre-check assumed 2.5 MB per user (2.44 GB at 1,000 users) and refused to run on this 8 GB machine. It now uses `512 MB + 1.0 MB per user`, based on the Experiment F peaks measured below.

**Format:** `mean ± sample standard deviation` across the 5 repeats of each per-run statistic. In Experiment F, peaks are the maximum across the 5 repeats.

### 4.1 Experiment G — Security Validation

- **`python -m bench.security_validation`:** **17 of 17** attack checks **PASS**.
- **`python -m bench.security_evidence`:** **0 leaks** of plaintexts, private keys, or session keys in the network capture, server database, server log, or keystore files. All positive controls were found as expected.

### 4.2 Experiment C — Handshake Latency & Wire Bytes (200 runs + 5 warm-up, × 5 repeats)

| Suite | Prekey Keygen Mean (ms) | HS→Decrypt Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | HS Wire Bytes | First DATA (B) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ML-KEM-512+ML-DSA-65` | 2.95 ± 0.20 | 18.24 ± 1.00 | 17.48 ± 0.73 | 24.35 ± 1.51 | 28.78 ± 3.43 | 12,759 | 244 |
| `ML-KEM-768+ML-DSA-65` | 2.98 ± 0.17 | 19.51 ± 1.48 | 19.00 ± 1.72 | 25.29 ± 1.69 | 30.49 ± 1.58 | 13,463 | 244 |
| `ML-KEM-1024+ML-DSA-65` | 3.05 ± 0.07 | 19.71 ± 0.82 | 19.14 ± 0.66 | 25.55 ± 1.41 | 29.38 ± 2.03 | 14,336 | 246 |
| `ML-KEM-768+Ed25519` | 0.34 ± 0.01 | 13.32 ± 0.96 | 12.70 ± 0.78 | 17.51 ± 2.13 | 19.69 ± 2.18 | 3,109 | 239 |
| `X25519+Ed25519` | 0.16 ± 0.03 | 10.84 ± 0.79 | 10.44 ± 0.72 | 12.92 ± 1.48 | 15.18 ± 1.66 | 859 | 230 |
| `RSA-2048+Ed25519` | 48.37 ± 7.46 | 53.03 ± 2.11 | 52.28 ± 1.97 | 59.48 ± 4.32 | 64.81 ± 6.75 | 1,365 | 234 |
| `RSA-3072+Ed25519` | 177.92 ± 36.17 | 137.28 ± 2.71 | 135.98 ± 2.02 | 148.46 ± 5.85 | 157.20 ± 10.32 | 1,621 | 234 |
| `P-256+Ed25519` | 0.12 ± 0.01 | 10.88 ± 0.44 | 10.48 ± 0.45 | 12.97 ± 0.78 | 15.84 ± 1.70 | 916 | 228 |

### 4.3 Experiment D — AES-256-GCM Throughput (× 5 repeats)

| Operation | Size | Iterations | Mean (µs) | p95 (µs) | Msgs/s | Throughput (MB/s) |
|---|---|---:|---:|---:|---:|---:|
| `encrypt` | 1KB | 1,000 | 2.586 ± 0.150 | 2.7 ± 0.2 | 387,712 ± 22,023 | 378.6 ± 21.5 |
| `decrypt` | 1KB | 1,000 | 2.477 ± 0.027 | 2.6 ± 0.1 | 403,738 ± 4,274 | 394.3 ± 4.2 |
| `encrypt` | 10KB | 1,000 | 4.919 ± 0.725 | 5.2 ± 1.0 | 206,318 ± 25,725 | 2,014.8 ± 251.2 |
| `decrypt` | 10KB | 1,000 | 4.961 ± 0.938 | 5.1 ± 1.1 | 206,272 ± 31,116 | 2,014.4 ± 303.9 |
| `encrypt` | 1MB | 200 | 531.684 ± 47.640 | 676.8 ± 149.9 | 1,893 ± 171 | 1,893.0 ± 170.5 |
| `decrypt` | 1MB | 200 | 498.809 ± 24.615 | 586.8 ± 53.0 | 2,009 ± 103 | 2,008.8 ± 102.7 |

### 4.4 Experiment E — Scalability & Group Fan-Out (× 5 repeats)

**Scalability (`ML-KEM-768+ML-DSA-65`, 4 concurrent worker processes):**

| Users | Mode | Pairs OK / Total (5 runs) | Failure Rate | Handshakes/s | Mean (ms) | p95 (ms) | p99 (ms) |
|---:|---|---:|---:|---:|---:|---:|---:|
| 10 | sequential | 25 / 25 | 0.00% | 55.40 ± 2.53 | 18.1 ± 0.8 | 24.8 ± 2.9 | 24.8 ± 2.9 |
| 10 | concurrent | 25 / 25 | 0.00% | 57.28 ± 6.51 | 50.9 ± 6.4 | 88.0 ± 10.8 | 88.0 ± 10.8 |
| 100 | sequential | 250 / 250 | 0.00% | 67.12 ± 3.83 | 14.9 ± 0.8 | 21.5 ± 0.7 | 27.3 ± 3.6 |
| 100 | concurrent | 250 / 250 | 0.00% | 89.17 ± 18.55 | 236.2 ± 22.9 | 438.1 ± 95.2 | 583.5 ± 141.3 |
| 500 | sequential | 1,250 / 1,250 | 0.00% | 68.55 ± 4.53 | 14.6 ± 1.0 | 21.4 ± 3.1 | 24.8 ± 3.1 |
| 500 | concurrent | 1,250 / 1,250 | 0.00% | 234.50 ± 13.70 | 996.2 ± 16.2 | 1,026.4 ± 18.6 | 1,037.1 ± 22.6 |
| 1,000 | sequential | 2,500 / 2,500 | 0.00% | 65.73 ± 8.41 | 15.5 ± 2.4 | 24.9 ± 10.8 | 37.7 ± 28.2 |
| 1,000 | concurrent | 2,500 / 2,500 | 0.00% | 239.62 ± 10.25 | 2,030.4 ± 90.7 | 2,072.3 ± 97.1 | 2,086.2 ± 93.3 |

**Group Pairwise Fan-Out (`ML-KEM-768+ML-DSA-65`, 50 messages + 5 warm-up, 64 B payload, × 5 repeats):**

| Members | Copies (`N-1`) | Wire Bytes / Msg | Send Fan-out Mean (ms) | E2E All-Decrypted Mean (ms) | E2E p95 (ms) |
|---:|---:|---:|---:|---:|---:|
| 3 | 2 | 427.3 | 0.143 ± 0.026 | 3.145 ± 0.309 | 4.227 ± 0.911 |
| 5 | 4 | 854.6 | 0.192 ± 0.008 | 4.240 ± 0.375 | 6.459 ± 1.067 |
| 10 | 9 | 1,949.8 | 0.350 ± 0.007 | 7.450 ± 0.440 | 8.639 ± 1.002 |

### 4.5 Experiment F — Process CPU & RAM (50 ms sampling, × 5 repeats)

All 5 repeats completed with 0 failed handshakes at every level.

| Users | Mode | Handshakes/s | Server CPU Mean / Peak (%) | Server RAM Mean / Peak (MB) | Client Total CPU Mean / Peak (%) | Client Total RAM Mean / Peak (MB) |
|---:|---|---:|---:|---:|---:|---:|
| 10 | concurrent | 74.22 ± 22.06 | 2.01 / 50.10 | 84.88 / 89.68 | 106.53 / 426.70 | 227.92 / 378.15 |
| 100 | concurrent | 82.34 ± 21.24 | 6.78 / 124.90 | 100.23 / 121.59 | 89.05 / 475.00 | 297.06 / 411.64 |
| 500 | concurrent | 214.00 ± 32.62 | 16.05 / 125.30 | 147.00 / 240.47 | 125.80 / 500.00 | 415.33 / 552.93 |
| 1,000 | concurrent | 243.34 ± 4.59 | 19.04 / 149.90 | 208.27 / 393.12 | 133.81 / 546.80 | 515.46 / 727.37 |

*(CPU uses the same `100% × logical_cores` scale as Section 3.5.)*

### 4.6 Comparison with the Single Run (Section 3)

The two machines differ (16 GB vs 8 GB RAM, Python 3.11 vs 3.14), so the absolute numbers are not directly comparable. The trends match:

- **Handshake latency:** ML-KEM + ML-DSA handshakes take about 18–20 ms on both machines, against about 10–15 ms for classical X25519/P-256 and about 135 ms for RSA-3072.
- **Scalability:** there were no handshake failures at any user level on either machine.
- **Concurrent throughput:** throughput rises with load up to 1,000 users on both machines.
- **Memory:** peak RAM at 1,000 users is higher on this machine (about 1.1 GB vs 0.65 GB combined). Client RAM is mostly fixed per-worker overhead (about 380 MB already at 10 users).

---

## 5. How to Reproduce

### Individual Experiments (`.venv` activated)
```powershell
python -m bench.micro --overwrite
python -m bench.sizes --overwrite
python -m bench.handshake_latency --runs 200 --warmup 5 --overwrite
python -m bench.aead_throughput --overwrite
python -m bench.scalability --users 10 100 500 1000 --timeout 120 --overwrite
python -m bench.group_bench --overwrite
python -m bench.resource_bench --users 10 100 500 1000 --timeout 120 --overwrite
python -m bench.security_validation
python -m bench.security_evidence
```

### Final 5× Code-Freeze Run (Day 30)
```powershell
python -m bench.run_all --checklist --repeats 5
python -m bench.run_all --repeats 5
```

### Docker Compose (once Docker Desktop is installed)
```powershell
docker compose build --no-cache
docker compose --profile bench run --rm bench python -m pytest tests/ -q
docker compose --profile bench run --rm bench python -m bench.netem_bench --apply --no-sudo --interface lo
```

---

## 6. Limitations Observed During Phase 7

1. **Sender-key group mode (Day 23) not present:** Phase 5 implemented pairwise fan-out only (`GROUP_DATA` reserved in `docs/SPEC.md`), so `results/exp_e_group.csv` reports pairwise fan-out metrics without sender-key comparison.
2. **Native Windows lacks `tc netem` and CPU governor CLI control:** `bench/netem_bench.py --check` confirmed `tc` is unavailable natively on Windows (`exp_f_netem.csv` requires running inside the Linux Docker container or WSL2 Ubuntu with `iproute2`), and Windows manages clock scaling via OS Power Plans rather than Linux `cpupower`.
3. **Docker Compose clean-build test pending Docker Desktop:** `Dockerfile` and `docker-compose.yml` were created and syntax-checked against the project configuration, but `docker` is not installed on this Windows host yet.
4. **Single-machine loopback benchmarking:** Client load workers and the relay ran on the same 10-core host over `127.0.0.1` (`ws://` loopback), isolating cryptographic and relay-concurrency costs without physical WAN propagation delay unless `tc netem` is applied in Linux/Docker.
5. **5× full repetition executed on an 8 GB laptop:** The Day 30 run (Section 4) completed all 5 repeats on a 7.65 GB machine with about 2 GB free. That is enough for 1,000 users, but less headroom than the 16 GB verification machine. Background apps were closed and the laptop was on mains power, but it was not a dedicated benchmark host.
