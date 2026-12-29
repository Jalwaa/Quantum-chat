# QuantumChat Analysis & Visualization Reproducibility Guide

This folder contains the Phase 8 (Day 31) benchmark analysis script and reproducibility documentation for **QuantumChat**.

- **`analysis/plot_results.py`** *(owned by Person 1 — visualization)*: validates available CSV datasets in `results/` (and raw per-repeat files in `results/raw/run_*/`), prints a dataset inventory and summary statistics, and generates 16 publication-quality charts (300-DPI PNG + vector PDF = 32 files) in `results/figures/`.
- **`analysis/README.md`** *(owned by Person 2 — research documentation)*: this reproducibility guide.
- **`docs/PHASE8_ANALYSIS.md`** *(owned by Person 2 — research documentation)*: academic interpretation of the verified Day 30 benchmark results.

---

## 1. Required Python Version

Verified project environments:

- **Official Day 30 5-repeat benchmark run (`results/*_metadata.json`):** Python `3.14.3` (`.venv`)
- **Phase 7 single-run verification (`docs/PHASE7_RESULTS.md`, §1):** Python `3.11.9` (`.venv`)
- **Repository minimum (`README.md`):** Python `3.11+` (also tested on Python `3.12.10`)

> **Note:** This repository expects a local virtual environment at `.venv\`. If `.venv` is not present on your machine, create it first using the commands in Section 3.

---

## 2. Required Dependencies

To run `analysis/plot_results.py`:

- `pandas`
- `matplotlib`
- `numpy` *(installed automatically as a dependency of `pandas` and `matplotlib`)*

To re-run the benchmark scripts in `bench/` (optional, only if regenerating CSVs):

- Full project dependencies from `requirements.txt` (including `liboqs-python 0.17.0`, `cryptography 51.0.1`, `psutil`, `fastapi`, `uvicorn`, `websockets`, `cbor2`, and `sqlalchemy`).

---

## 3. Environment Setup & Installation (Windows PowerShell)

If `.venv` already exists in the repository root, install the plotting dependencies directly:

```powershell
.\.venv\Scripts\python.exe -m pip install pandas matplotlib
```

If `.venv` does not yet exist on your machine, create it and install dependencies first:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install pandas matplotlib
```

To also support running the benchmark scripts (`bench/`):

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

---

## 4. Running the Visualization Script

From the repository root:

```powershell
.\.venv\Scripts\python.exe analysis/plot_results.py
```

The script automatically:

1. Checks for all expected CSV datasets inside `results/` and `results/experiment_g/`.
2. Checks for per-repeat raw observation CSVs inside `results/raw/run_*/`.
3. Validates required columns and non-emptiness for every discovered CSV.
4. Prints a `[FOUND]` / `[MISSING]` dataset inventory and summary statistics to stdout.
5. Saves charts to `results/figures/`.

---

## 5. Expected Figure Output Directory

When all Day 30 CSVs and raw run folders are present, `analysis/plot_results.py` outputs **16 charts** (each as `.png` at 300 DPI and vector `.pdf`, **32 files total**) inside `results/figures/`:

| Output Stem | Source Dataset | Description |
|---|---|---|
| `kem_performance` | `exp_a.csv` | ML-KEM-512/768/1024 median latency (`keygen`, `encaps`, `decaps`) |
| `rsa_performance` | `exp_a.csv` | RSA-2048/3072 OAEP wrapper median latency (log scale) |
| `ecdh_performance` | `exp_a.csv` | X25519 / P-256 ECDH wrapper median latency |
| `signature_performance` | `exp_a.csv` | ML-DSA-65 vs. Ed25519 median latency (`keygen`, `sign`, `verify`) |
| `rsa_keysize_scaling` | `exp_a.csv` | RSA latency scaling from 2048 to 3072 bits |
| `size_overhead` | `exp_b.csv`, `exp_c.csv` | KEM key/ciphertext sizes and CBOR handshake wire bytes |
| `handshake_latency` | `exp_c.csv` | End-to-end handshake latency (5-run mean ± SD and mean p95) |
| `kem_security_scaling` | `exp_c.csv` | Handshake latency & wire overhead vs. ML-KEM security level |
| `latency_cdf` | `raw/run_*/exp_c_raw.csv` | Raw handshake latency CDF across all 8 suites |
| `encryption_decryption` | `exp_d.csv` | AES-256-GCM throughput (MB/s) at 1 KB, 10 KB, 1 MB |
| `payload_scaling` | `exp_d.csv` | AES-256-GCM throughput and latency scaling by payload size |
| `aead_latency_cdf` | `raw/run_*/exp_d_raw.csv` | Raw AES-256-GCM latency CDF by payload size |
| `scalability_users` | `exp_e.csv` | Handshake throughput and latency vs. 10–1,000 simulated users |
| `scalability_latency_cdf` | `raw/run_*/exp_e_raw.csv` | Raw scalability handshake latency CDF (sequential & concurrent) |
| `group_fanout_scaling` | `exp_e_group.csv` | Pairwise group fan-out wire bytes and E2E latency (3/5/10 members) |
| `resource_usage_scaling` | `exp_f.csv` | Process CPU % and RSS RAM scaling across concurrent users |

---

## 6. Required Input Files

Because `.gitignore` ignores `results/*.csv` and `results/raw/`, place the extracted contents of `QuantumChat_Day30_results.zip` into `results/` before running `analysis/plot_results.py`:

```text
results/
├── exp_a.csv
├── exp_a_metadata.json
├── exp_b.csv
├── exp_b_metadata.json
├── exp_c.csv
├── exp_c_metadata.json
├── exp_d.csv
├── exp_d_metadata.json
├── exp_e.csv
├── exp_e_metadata.json
├── exp_e_group.csv
├── exp_e_group_metadata.json
├── exp_f.csv
├── exp_f_metadata.json
├── experiment_g/
│   └── attack_results.csv          # (already tracked in Git)
└── raw/
    ├── run_1/ .. run_5/
    │   ├── exp_a.csv
    │   ├── exp_b.csv
    │   ├── exp_c.csv
    │   ├── exp_c_raw.csv
    │   ├── exp_d.csv
    │   ├── exp_d_raw.csv
    │   ├── exp_e.csv
    │   ├── exp_e_group.csv
    │   ├── exp_e_raw.csv
    │   ├── exp_f.csv
    │   └── exp_f_raw.csv
```

*Note:* The optional `results/exp_f_netem.csv` file is produced only on Linux/Docker with `iproute2` (`tc netem`).

---

## 7. How Missing Datasets Are Handled

`analysis/plot_results.py` handles missing inputs gracefully and transparently:

- Each dataset in `specs` is checked with `Path.exists()` before loading.
- Missing files are logged as `[MISSING]` in the dataset inventory and listed again under `=== Unavailable Datasets ===` at the end of execution.
- Plots that depend on a missing CSV (or missing `results/raw/run_*/` files for CDF plots) are **skipped** rather than failing or substituting synthetic/zero data.
- If a CSV *is* present but empty or missing required columns, `load_csv_validated()` raises a `ValueError` to prevent silently plotting malformed data.

---

## 8. Reproducing Benchmark Datasets from Scratch

If you need to regenerate the CSV files instead of using `QuantumChat_Day30_results.zip`, run the verified benchmark commands from `docs/PHASE7_RESULTS.md` Section 5 (with `.venv` activated or using `.\.venv\Scripts\python.exe`):

### Individual Experiments

```powershell
.\.venv\Scripts\python.exe -m bench.micro --overwrite
.\.venv\Scripts\python.exe -m bench.sizes --overwrite
.\.venv\Scripts\python.exe -m bench.handshake_latency --runs 200 --warmup 5 --overwrite
.\.venv\Scripts\python.exe -m bench.aead_throughput --overwrite
.\.venv\Scripts\python.exe -m bench.scalability --users 10 100 500 1000 --timeout 120 --overwrite
.\.venv\Scripts\python.exe -m bench.group_bench --overwrite
.\.venv\Scripts\python.exe -m bench.resource_bench --users 10 100 500 1000 --timeout 120 --overwrite
.\.venv\Scripts\python.exe -m bench.security_validation
.\.venv\Scripts\python.exe -m bench.security_evidence
```

### Full 5-Repeat Code-Freeze Run (~50 minutes)

```powershell
.\.venv\Scripts\python.exe -m bench.run_all --checklist --repeats 5
.\.venv\Scripts\python.exe -m bench.run_all --repeats 5
```

### Optional Linux Network Emulation (`tc netem`)

Native Windows does not include `tc`. On Linux or inside Docker with `iproute2`:

```powershell
docker compose build --no-cache
docker compose --profile bench run --rm bench python -m bench.netem_bench --apply --no-sudo --interface lo
```
