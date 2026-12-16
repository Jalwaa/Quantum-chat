"""Experiment B: Cryptographic Size Comparison for QuantumChat.

Measures actual key, ciphertext, shared-secret, and signature sizes from
the implemented Phase 1 providers and writes ``results/exp_b.csv`` and
``docs/experiment_b_report.md``.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import shutil
from pathlib import Path

from crypto import ECDHKEM, Ed25519, MLDSA65, MLKEMProvider, RSAKEM
from crypto._liboqs import load_oqs

CSV_FIELDNAMES = [
    "algorithm",
    "component",
    "size_bytes",
    "size_type",
    "source_or_method",
]


def _backup_if_exists(path: Path, overwrite: bool) -> None:
    if path.exists() and not overwrite:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = path.with_name(f"{path.stem}.{stamp}.bak{path.suffix}")
        shutil.copy2(path, backup_path)
        print(
            f"[WARN] Existing file {path} backed up to {backup_path} "
            "(pass --overwrite to replace without backup)."
        )


def collect_sizes() -> list[dict[str, object]]:
    """Measure actual byte sizes from each implemented KEM and Signature provider."""
    oqs_ver = load_oqs().oqs_version()
    rows: list[dict[str, object]] = []

    def add_row(alg: str, comp: str, size: int, size_type: str, source: str) -> None:
        rows.append(
            {
                "algorithm": alg,
                "component": comp,
                "size_bytes": size,
                "size_type": size_type,
                "source_or_method": source,
            }
        )

    # 1. ML-KEM (NIST FIPS 203)
    for alg_name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        kem = MLKEMProvider(alg_name)
        pk, sk = kem.keygen()
        ct, ss = kem.encaps(pk)
        src = f"liboqs {oqs_ver} (FIPS 203)"
        add_row(alg_name, "public_key", len(pk), "standardized_parameter_size", src)
        add_row(alg_name, "secret_key", len(sk), "standardized_parameter_size", src)
        add_row(alg_name, "ciphertext", len(ct), "ciphertext_size", src)
        add_row(alg_name, "shared_secret", len(ss), "standardized_parameter_size", src)

    # 2. RSA-KEM (Classical OAEP-SHA256)
    for alg_name in ("RSA-2048", "RSA-3072"):
        kem = RSAKEM(alg_name)
        pk, sk = kem.keygen()
        ct, ss = kem.encaps(pk)
        add_row(alg_name, "public_key", len(pk), "serialized_key_size", "DER SubjectPublicKeyInfo")
        add_row(alg_name, "private_key", len(sk), "serialized_key_size", "DER PKCS8 (NoEncryption)")
        add_row(alg_name, "ciphertext", len(ct), "ciphertext_size", "RSA-OAEP (SHA-256)")
        add_row(alg_name, "shared_secret", len(ss), "raw_key_size", "32-byte random secret")

    # 3. ECDH-KEM (Classical X25519 and P-256)
    for alg_name, pk_fmt in [
        ("X25519", "Raw 32B point"),
        ("P-256", "X9.62 UncompressedPoint (65B)"),
    ]:
        kem = ECDHKEM(alg_name)
        pk, sk = kem.keygen()
        ct, ss = kem.encaps(pk)
        add_row(alg_name, "public_key", len(pk), "raw_key_size", pk_fmt)
        add_row(alg_name, "private_key", len(sk), "serialized_key_size", "DER PKCS8 (NoEncryption)")
        add_row(alg_name, "ciphertext_ephemeral_pk", len(ct), "ciphertext_size", f"Ephemeral {pk_fmt}")
        add_row(alg_name, "shared_secret", len(ss), "raw_key_size", "Raw ECDH output")

    # 4. Digital Signatures (ML-DSA-65 and Ed25519)
    mldsa = MLDSA65()
    vk_pq, sk_pq = mldsa.keygen()
    sig_pq = mldsa.sign(sk_pq, b"QuantumChat size benchmark")
    src_pq = f"liboqs {oqs_ver} (FIPS 204)"
    add_row("ML-DSA-65", "public_key", len(vk_pq), "standardized_parameter_size", src_pq)
    add_row("ML-DSA-65", "secret_key", len(sk_pq), "standardized_parameter_size", src_pq)
    add_row("ML-DSA-65", "signature", len(sig_pq), "signature_size", src_pq)

    ed = Ed25519()
    vk_cl, sk_cl = ed.keygen()
    sig_cl = ed.sign(sk_cl, b"QuantumChat size benchmark")
    add_row("Ed25519", "public_key", len(vk_cl), "raw_key_size", "Raw 32B Ed25519")
    add_row("Ed25519", "private_key", len(sk_cl), "serialized_key_size", "DER PKCS8 (NoEncryption)")
    add_row("Ed25519", "signature", len(sig_cl), "signature_size", "Raw 64B Ed25519")

    return rows


def generate_markdown_report(rows: list[dict[str, object]]) -> str:
    """Render a readable Markdown report from measured Experiment B rows."""
    lines = [
        "# Experiment B: Cryptographic Size Comparison Report",
        "",
        "Measured byte sizes of keys, ciphertexts, shared secrets, and signatures across "
        "standardized post-quantum algorithms (ML-KEM, ML-DSA) and classical baselines (RSA-OAEP, ECDH, Ed25519).",
        "",
        "| Algorithm | Component | Size (Bytes) | Size Type | Source / Serialization |",
        "|---|---|---:|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['algorithm']}` | {r['component']} | {r['size_bytes']} | {r['size_type']} | {r['source_or_method']} |"
        )

    lines.extend(
        [
            "",
            "## Key Observations",
            "",
            "1. **KEM Overhead (ML-KEM-768 vs. X25519):** `ML-KEM-768` uses a 1,184 B public key and 1,088 B ciphertext "
            "(2,272 B total wire exchange for key encapsulation), compared to 32 B + 32 B = 64 B for `X25519` (~35.5× larger) "
            "and 422 B + 384 B = 806 B for `RSA-3072` (~2.8× larger).",
            "2. **Signature Overhead (ML-DSA-65 vs. Ed25519):** `ML-DSA-65` dominates the post-quantum handshake wire budget "
            "with a 1,952 B public key and 3,309 B signature, compared to 32 B and 64 B for `Ed25519`.",
            "3. **Shared Secret Uniformity:** Every KEM produces a 32-byte (256-bit) shared secret, keeping the symmetric "
            "HKDF-SHA256 + AES-256-GCM layer identical across all providers.",
            "4. **Serialization Distinction:** `ML-KEM` and `ML-DSA` sizes are standardized FIPS 203/204 parameter sizes; "
            "`RSA` and `Ed25519`/`ECDH` private keys include ASN.1 DER PKCS#8 framing.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumChat Experiment B: Cryptographic Size Comparison")
    parser.add_argument("--output", type=Path, default=Path("results/exp_b.csv"), help="Output CSV path")
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("docs/experiment_b_report.md"),
        help="Output Markdown report path",
    )
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files without backup")
    args = parser.parse_args(argv)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    _backup_if_exists(args.output, args.overwrite)
    _backup_if_exists(args.report, args.overwrite)

    rows = collect_sizes()

    with args.output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    args.report.write_text(generate_markdown_report(rows), encoding="utf-8")

    print(f"Saved Experiment B CSV    -> {args.output}")
    print(f"Saved Experiment B Report -> {args.report}")
    print(f"Total size records        : {len(rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
