"""Phase 0 Cryptographic Smoke Test for QuantumChat.

Verifies that liboqs and liboqs-python are installed and expose the
standardized NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) algorithms,
and runs end-to-end ML-KEM-768 and ML-DSA-65 round-trip checks.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

REQUIRED_KEMS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
REQUIRED_SIGS = ("ML-DSA-65",)


def _configure_windows_dll_dirs() -> None:
    """Register liboqs and MSYS2 UCRT64 DLL directories on Windows (Python 3.8+)."""
    if sys.platform != "win32" or not hasattr(os, "add_dll_directory"):
        return

    candidates = [
        Path(os.environ["OQS_INSTALL_PATH"]) / "bin" if "OQS_INSTALL_PATH" in os.environ else None,
        Path.home() / "_oqs" / "bin",
        Path(r"C:\msys64\ucrt64\bin"),
    ]
    for path in candidates:
        if path is not None and path.is_dir():
            os.add_dll_directory(str(path))


def main() -> int:
    print("=== QuantumChat Phase 0: Cryptographic Smoke Test ===")
    _configure_windows_dll_dirs()

    try:
        import oqs
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] Could not import 'oqs': {exc}")
        return 1

    oqs_version = getattr(oqs, "oqs_version", lambda: "unknown")()
    oqs_py_version = getattr(oqs, "oqs_python_version", lambda: "unknown")()
    print(f"liboqs version: {oqs_version}")
    print(f"liboqs-python version: {oqs_py_version}")

    enabled_kems = list(oqs.get_enabled_kem_mechanisms())
    enabled_sigs = list(oqs.get_enabled_sig_mechanisms())

    print(f"\nEnabled KEM mechanisms ({len(enabled_kems)}):")
    print(enabled_kems)

    print(f"\nEnabled Signature mechanisms ({len(enabled_sigs)}):")
    print(enabled_sigs)

    all_passed = True

    # 1. Verify required standardized algorithm names (no Kyber/Dilithium fallbacks)
    print("\n--- Algorithm Availability Check ---")
    for alg in REQUIRED_KEMS:
        if alg in enabled_kems:
            print(f"[PASS] KEM available: {alg}")
        else:
            print(f"[FAIL] Missing required KEM: {alg}")
            all_passed = False

    for alg in REQUIRED_SIGS:
        if alg in enabled_sigs:
            print(f"[PASS] Signature available: {alg}")
        else:
            print(f"[FAIL] Missing required Signature: {alg}")
            all_passed = False

    if not all_passed:
        print("\nOVERALL RESULT: FAIL (required standardized algorithms missing)")
        return 1

    # 2. ML-KEM-768 round trip
    print("\n--- ML-KEM-768 Round-Trip Check ---")
    try:
        with oqs.KeyEncapsulation("ML-KEM-768") as receiver, oqs.KeyEncapsulation("ML-KEM-768") as sender:
            public_key = receiver.generate_keypair()
            ciphertext, shared_secret_sender = sender.encap_secret(public_key)
            shared_secret_receiver = receiver.decap_secret(ciphertext)

            print(f"ML-KEM-768 public key bytes : {len(public_key)}")
            print(f"ML-KEM-768 ciphertext bytes : {len(ciphertext)}")
            print(f"ML-KEM-768 shared secret    : {len(shared_secret_sender)} bytes")

            if shared_secret_sender == shared_secret_receiver and len(shared_secret_sender) == 32:
                print("[PASS] ML-KEM-768 shared secrets match (32 bytes)")
            else:
                print("[FAIL] ML-KEM-768 shared secret mismatch or unexpected length")
                all_passed = False
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] ML-KEM-768 round-trip raised exception: {exc}")
        all_passed = False

    # 3. ML-DSA-65 sign/verify round trip
    print("\n--- ML-DSA-65 Sign/Verify Check ---")
    try:
        message = b"QuantumChat Phase 0 ML-DSA-65 smoke test"
        tampered = b"QuantumChat Phase 0 ML-DSA-65 tampered"

        with oqs.Signature("ML-DSA-65") as signer, oqs.Signature("ML-DSA-65") as verifier:
            public_key = signer.generate_keypair()
            signature = signer.sign(message)
            valid = verifier.verify(message, signature, public_key)
            tampered_valid = verifier.verify(tampered, signature, public_key)

            print(f"ML-DSA-65 public key bytes  : {len(public_key)}")
            print(f"ML-DSA-65 signature bytes   : {len(signature)}")

            if valid and not tampered_valid:
                print("[PASS] ML-DSA-65 valid signature accepted, tampered message rejected")
            else:
                print(f"[FAIL] ML-DSA-65 unexpected verification result (valid={valid}, tampered={tampered_valid})")
                all_passed = False
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] ML-DSA-65 sign/verify raised exception: {exc}")
        all_passed = False

    print("\n" + ("OVERALL RESULT: PASS" if all_passed else "OVERALL RESULT: FAIL"))
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
