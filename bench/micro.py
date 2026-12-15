"""Experiment A: Cryptographic Microbenchmarks for QuantumChat.

Measures per-operation latency using ``time.perf_counter_ns()`` across:
- ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024)
- RSA-KEM (RSA-2048, RSA-3072)
- ECDH-KEM (X25519, P-256)
- Signatures (ML-DSA-65, Ed25519)
- HKDF-SHA256
- AES-256-GCM (1 KB, 10 KB, 1 MB payloads)
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import os
import platform
import shutil
import ssl
import statistics
import sys
from pathlib import Path
from typing import Callable

import cryptography
import psutil

from crypto import (
    ECDHKEM,
    Ed25519,
    MLDSA65,
    MLKEMProvider,
    RSAKEM,
    aead_decrypt,
    aead_encrypt,
    hkdf,
)
from crypto._liboqs import load_oqs

BENCH_SCRIPT_VERSION = "1.0.0"

CSV_FIELDNAMES = [
    "algorithm",
    "operation",
    "iterations",
    "warmup_iterations",
    "mean_ns",
    "median_ns",
    "min_ns",
    "max_ns",
    "stddev_ns",
    "p95_ns",
    "mean_us",
    "median_us",
    "p95_us",
    "status",
]


def _percentile_95(sorted_samples: list[int]) -> float:
    if not sorted_samples:
        return 0.0
    idx = math.ceil(0.95 * len(sorted_samples)) - 1
    idx = max(0, min(idx, len(sorted_samples) - 1))
    return float(sorted_samples[idx])


def _backup_if_exists(path: Path, overwrite: bool) -> None:
    if path.exists() and not overwrite:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = path.with_name(f"{path.stem}.{stamp}.bak{path.suffix}")
        shutil.copy2(path, backup_path)
        print(
            f"[WARN] Existing file {path} backed up to {backup_path} "
            "(pass --overwrite to replace without backup)."
        )


def _measure_operation(
    algorithm: str,
    operation: str,
    fn: Callable[[], object],
    iterations: int,
    warmup: int,
) -> dict[str, object]:
    try:
        for _ in range(warmup):
            fn()

        samples_ns: list[int] = []
        for _ in range(iterations):
            t0 = time.perf_counter_ns()
            fn()
            t1 = time.perf_counter_ns()
            samples_ns.append(t1 - t0)

        samples_sorted = sorted(samples_ns)
        mean_ns = statistics.fmean(samples_ns)
        median_ns = statistics.median(samples_sorted)
        min_ns = samples_sorted[0]
        max_ns = samples_sorted[-1]
        stddev_ns = statistics.stdev(samples_ns) if len(samples_ns) > 1 else 0.0
        p95_ns = _percentile_95(samples_sorted)

        return {
            "algorithm": algorithm,
            "operation": operation,
            "iterations": iterations,
            "warmup_iterations": warmup,
            "mean_ns": round(mean_ns, 2),
            "median_ns": round(median_ns, 2),
            "min_ns": min_ns,
            "max_ns": max_ns,
            "stddev_ns": round(stddev_ns, 2),
            "p95_ns": round(p95_ns, 2),
            "mean_us": round(mean_ns / 1_000.0, 3),
            "median_us": round(median_ns / 1_000.0, 3),
            "p95_us": round(p95_ns / 1_000.0, 3),
            "status": "PASS",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "algorithm": algorithm,
            "operation": operation,
            "iterations": iterations,
            "warmup_iterations": warmup,
            "mean_ns": "",
            "median_ns": "",
            "min_ns": "",
            "max_ns": "",
            "stddev_ns": "",
            "p95_ns": "",
            "mean_us": "",
            "median_us": "",
            "p95_us": "",
            "status": f"FAIL: {type(exc).__name__}: {exc}",
        }


import time  # placed after typing imports; used inside _measure_operation


def collect_metadata(args: argparse.Namespace) -> dict[str, object]:
    """Collect hardware, OS, Python, and cryptographic library version metadata."""
    oqs = load_oqs()
    cpu_freq = psutil.cpu_freq()
    vm = psutil.virtual_memory()

    return {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "benchmark_script_version": BENCH_SCRIPT_VERSION,
        "cli_args": {
            "iterations": args.iterations,
            "warmup": args.warmup,
            "rsa_keygen_iterations": args.rsa_keygen_iterations,
        },
        "hardware": {
            "cpu_model": platform.processor() or platform.machine(),
            "physical_cores": psutil.cpu_count(logical=False),
            "logical_processors": psutil.cpu_count(logical=True),
            "cpu_freq_mhz": round(cpu_freq.max, 2) if cpu_freq else None,
            "total_ram_bytes": vm.total,
            "total_ram_gb": round(vm.total / (1024**3), 2),
            "architecture": platform.machine(),
        },
        "software": {
            "os": platform.platform(),
            "python_version": sys.version.split()[0],
            "liboqs_version": oqs.oqs_version(),
            "liboqs_python_version": oqs.oqs_python_version(),
            "cryptography_version": cryptography.__version__,
            "openssl_version": ssl.OPENSSL_VERSION,
        },
    }


def run_benchmarks(
    iterations: int,
    warmup: int,
    rsa_keygen_iterations: int,
) -> list[dict[str, object]]:
    """Run all Experiment A microbenchmarks and return result rows."""
    rows: list[dict[str, object]] = []

    # 1. KEM providers
    kem_configs: list[tuple[str, object, int]] = [
        ("ML-KEM-512", MLKEMProvider("ML-KEM-512"), iterations),
        ("ML-KEM-768", MLKEMProvider("ML-KEM-768"), iterations),
        ("ML-KEM-1024", MLKEMProvider("ML-KEM-1024"), iterations),
        ("RSA-2048", RSAKEM("RSA-2048"), rsa_keygen_iterations),
        ("RSA-3072", RSAKEM("RSA-3072"), rsa_keygen_iterations),
        ("X25519", ECDHKEM("X25519"), iterations),
        ("P-256", ECDHKEM("P-256"), iterations),
    ]

    for alg_name, kem, keygen_iters in kem_configs:
        pk, sk = kem.keygen()
        ct, _ = kem.encaps(pk)
        keygen_warmup = min(warmup, max(5, keygen_iters // 10))

        rows.append(_measure_operation(alg_name, "keygen", kem.keygen, keygen_iters, keygen_warmup))
        rows.append(_measure_operation(alg_name, "encaps", lambda k=kem, p=pk: k.encaps(p), iterations, warmup))
        rows.append(_measure_operation(alg_name, "decaps", lambda k=kem, s=sk, c=ct: k.decaps(s, c), iterations, warmup))

    # 2. Digital Signatures
    sig_message = b"QuantumChat Experiment A signature benchmark payload (64 bytes)"
    for alg_name, signer in [("ML-DSA-65", MLDSA65()), ("Ed25519", Ed25519())]:
        vk, sk = signer.keygen()
        signature = signer.sign(sk, sig_message)

        rows.append(_measure_operation(alg_name, "keygen", signer.keygen, iterations, warmup))
        rows.append(_measure_operation(alg_name, "sign", lambda s=signer, k=sk, m=sig_message: s.sign(k, m), iterations, warmup))
        rows.append(_measure_operation(alg_name, "verify", lambda s=signer, v=vk, m=sig_message, sig=signature: s.verify(v, m, sig), iterations, warmup))

    # 3. HKDF-SHA256 (64-byte OKM matching QuantumChat key schedule)
    ikm = os.urandom(32)
    salt = os.urandom(32)
    info = b"QuantumChat v1"
    rows.append(
        _measure_operation(
            "HKDF-SHA256",
            "derive_64B",
            lambda: hkdf(ikm, salt, info, 64),
            iterations,
            warmup,
        )
    )

    # 4. AES-256-GCM at 1 KB, 10 KB, and 1 MB
    aead_key = os.urandom(32)
    aead_nonce = os.urandom(12)
    aead_aad = b"QuantumChat-AAD-header"
    for label, size_bytes in [("1KB", 1024), ("10KB", 10 * 1024), ("1MB", 1024 * 1024)]:
        pt = os.urandom(size_bytes)
        ct = aead_encrypt(aead_key, aead_nonce, pt, aead_aad)
        rows.append(
            _measure_operation(
                "AES-256-GCM",
                f"encrypt_{label}",
                lambda p=pt: aead_encrypt(aead_key, aead_nonce, p, aead_aad),
                iterations,
                warmup,
            )
        )
        rows.append(
            _measure_operation(
                "AES-256-GCM",
                f"decrypt_{label}",
                lambda c=ct: aead_decrypt(aead_key, aead_nonce, c, aead_aad),
                iterations,
                warmup,
            )
        )

    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Experiment A: Microbenchmarks")
    parser.add_argument("--iterations", type=int, default=1000, help="Measured iterations per operation (default: 1000)")
    parser.add_argument("--warmup", type=int, default=100, help="Warm-up iterations per operation (default: 100)")
    parser.add_argument(
        "--rsa-keygen-iterations",
        type=int,
        default=50,
        help="Measured iterations for expensive RSA-2048/3072 keygen (default: 50)",
    )
    parser.add_argument("--output", type=Path, default=Path("results/exp_a.csv"), help="Output CSV path")
    parser.add_argument(
        "--metadata-output",
        type=Path,
        default=Path("results/exp_a_metadata.json"),
        help="Output metadata JSON path",
    )
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.metadata_output.parent.mkdir(parents=True, exist_ok=True)
    _backup_if_exists(args.output, args.overwrite)
    _backup_if_exists(args.metadata_output, args.overwrite)

    metadata = collect_metadata(args)
    rows = run_benchmarks(args.iterations, args.warmup, args.rsa_keygen_iterations)

    with args.output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    with args.metadata_output.open("w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"Saved Experiment A CSV     -> {args.output}")
    print(f"Saved Experiment A JSON    -> {args.metadata_output}")
    print(f"Total operations measured  : {len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
