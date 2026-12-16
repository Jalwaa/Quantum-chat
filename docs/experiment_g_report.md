# Experiment G: `liboqs` C Conformance and KAT Testing Report

> **Important Statement:**  
> "Conformance testing was performed using the original liboqs library's CTest and available Known Answer Test (KAT) tests. These results provide evidence about the underlying liboqs implementation. They do not independently establish conformance or certification of the QuantumChat Python wrapper."

---

## 1. What `liboqs` Is

[`liboqs`](https://github.com/open-quantum-safe/liboqs) is an open-source C library developed by the Open Quantum Safe (OQS) project that provides implementations of quantum-resistant cryptographic algorithms, including NIST FIPS 203 (**ML-KEM**) and NIST FIPS 204 (**ML-DSA**). QuantumChat accesses `liboqs` (`0.17.0`) through `liboqs-python` (`0.17.0`).

---

## 2. Why Its Original C Test Suite Was Executed

Running `liboqs`'s native C test and Known Answer Test (KAT) executables verifies that the compiled C implementations of `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, and `ML-DSA-65` behave deterministically and pass upstream correctness, EUF-CMA/SUF-CMA tamper checks, and NIST-style KAT checks on this exact machine and compiler (`gcc 16.1.0`, Windows 11 AMD64).

---

## 3. What CTest Checks

`ctest --test-dir C:\Users\Fathima\_oqs_src\build --output-on-failure` was executed against the `liboqs 0.17.0` CMake build directory. In `liboqs 0.17.0`, CTest reports `No tests were found!!!` unless constant-time Valgrind/CTest targets (`OQS_ENABLE_TEST_CONSTANT_TIME`) are enabled; instead, `liboqs` builds standalone C test binaries (`test_kem.exe`, `test_sig.exe`, `kat_kem.exe`, `kat_sig.exe`). Those standalone C test and KAT binaries were executed directly for all QuantumChat algorithms.

---

## 4. What Known Answer Tests (KATs) Are

Known Answer Tests (KATs) feed deterministic DRBG seeds into key generation, encapsulation/decapsulation (`kat_kem.exe`), and signing/verification (`kat_sig.exe`) and verify that the resulting public keys, secret keys, ciphertexts, shared secrets, and signatures match expected reference outputs (`count = 0` .. `count = 99` with `--all`, or single-vector deterministic verification).

---

## 5. Which Tests Actually Ran

All tests were built from `liboqs` tag `0.17.0` (commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`) with `OQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_65`:

- **C Functional & Security Tests:**
  - `test_kem.exe ML-KEM-512` (FIPS 203)
  - `test_kem.exe ML-KEM-768` (FIPS 203)
  - `test_kem.exe ML-KEM-1024` (FIPS 203)
  - `test_sig.exe ML-DSA-65` (FIPS 204; includes 50-bit message flip EUF-CMA and 50-bit signature flip SUF-CMA checks)
- **C Known Answer Tests (KAT):**
  - `kat_kem.exe ML-KEM-512`
  - `kat_kem.exe ML-KEM-768`
  - `kat_kem.exe ML-KEM-1024`
  - `kat_sig.exe ML-DSA-65`

Raw outputs are preserved in:
- [results/experiment_g/ctest_output.txt](file:///c:/Users/Fathima/Downloads/Quantum-chat/results/experiment_g/ctest_output.txt)
- [results/experiment_g/kat_output.txt](file:///c:/Users/Fathima/Downloads/Quantum-chat/results/experiment_g/kat_output.txt)
- [results/experiment_g/test_summary.txt](file:///c:/Users/Fathima/Downloads/Quantum-chat/results/experiment_g/test_summary.txt)
- [results/experiment_g/environment.txt](file:///c:/Users/Fathima/Downloads/Quantum-chat/results/experiment_g/environment.txt)

---

## 6. Actual Test Results

| Test Executable | Algorithm | Result | Notes |
|---|---|---|---|
| `ctest` | *(CMake CTest)* | `No tests were found!!!` | `liboqs` does not register `add_test()` targets without constant-time test mode |
| `test_kem.exe` | `ML-KEM-512` | **PASS** | `shared secrets are equal` (`FIPS203`) |
| `test_kem.exe` | `ML-KEM-768` | **PASS** | `shared secrets are equal` (`FIPS203`) |
| `test_kem.exe` | `ML-KEM-1024` | **PASS** | `shared secrets are equal` (`FIPS203`) |
| `test_sig.exe` | `ML-DSA-65` | **PASS** | `verification passes as expected` (`FIPS204`, EUF-CMA + SUF-CMA) |
| `kat_kem.exe` | `ML-KEM-512` | **PASS** | Deterministic KAT output verified (exit code 0) |
| `kat_kem.exe` | `ML-KEM-768` | **PASS** | Deterministic KAT output verified (exit code 0) |
| `kat_kem.exe` | `ML-KEM-1024` | **PASS** | Deterministic KAT output verified (exit code 0) |
| `kat_sig.exe` | `ML-DSA-65` | **PASS** | Deterministic KAT output verified (exit code 0) |

**Summary:** 8 of 8 executed C test and KAT runs **PASSED** (0 failed, 0 skipped among enabled algorithms).

---

## 7. Limitations

1. **Minimal C test build:** Due to Windows `C:` drive space constraints during compilation, `liboqs` C tests were built with `OQS_MINIMAL_BUILD` restricted to `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, and `ML-DSA-65` rather than all 280+ experimental non-QuantumChat algorithms.
2. **No FIPS 140-3 / ACVP certification:** `liboqs` is research-grade and unaudited; passing upstream C tests and KATs does not constitute formal NIST ACVP or FIPS 140-3 validation, nor does it independently certify the QuantumChat Python wrapper.
