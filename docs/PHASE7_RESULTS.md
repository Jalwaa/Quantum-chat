# QuantumChat – Phase 7 Benchmark Implementation & Execution Summary (Days 26–30)

> **Status:** Phase 7 instrumentation, benchmark suites, and single-run verification complete; ready for optional Docker Compose build test and final 5× code-freeze execution.  
> **Scope:** Documents what was built and run, exact reproduction commands, observed raw measurements, and environment limitations (analysis, plots, and conclusions belong to Phase 8).

---

## 1. Environment & Provenance

Recorded during the executed Phase 7 runs (`bench/common.py`):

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

## 3. Executed Runs & Observed Measurements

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

## 4. How to Reproduce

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

## 5. Limitations Observed During Phase 7

1. **Sender-key group mode (Day 23) not present:** Phase 5 implemented pairwise fan-out only (`GROUP_DATA` reserved in `docs/SPEC.md`), so `results/exp_e_group.csv` reports pairwise fan-out metrics without sender-key comparison.
2. **Native Windows lacks `tc netem` and CPU governor CLI control:** `bench/netem_bench.py --check` confirmed `tc` is unavailable natively on Windows (`exp_f_netem.csv` requires running inside the Linux Docker container or WSL2 Ubuntu with `iproute2`), and Windows manages clock scaling via OS Power Plans rather than Linux `cpupower`.
3. **Docker Compose clean-build test pending Docker Desktop:** `Dockerfile` and `docker-compose.yml` were created and syntax-checked against the project configuration, but `docker` is not installed on this Windows host yet.
4. **Single-machine loopback benchmarking:** Client load workers and the relay ran on the same 10-core host over `127.0.0.1` (`ws://` loopback), isolating cryptographic and relay-concurrency costs without physical WAN propagation delay unless `tc netem` is applied in Linux/Docker.
5. **5× full repetition not yet executed:** Single full runs of Experiments A–F and G completed and passed; running `python -m bench.run_all --repeats 5` (~30.5 min estimated on plugged-in idle machine) produces the 5× raw archive in `results/raw/run_1..5/`.
