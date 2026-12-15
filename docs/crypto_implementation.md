# QuantumChat – Phase 1 Cryptographic Layer Documentation

> **Phase:** Phase 1 (Days 3–5)  
> **Lead:** Alka Roy (`crypto/`) | **Security Review:** Fathima A (`protocol/` & security controls)

---

## 1. Overview

The `crypto/` package implements QuantumChat's pluggable post-quantum and classical cryptographic primitives behind uniform abstract interfaces defined in [crypto/base.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/base.py) and [crypto/signatures/base.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/signatures/base.py).

- **Standardized Post-Quantum Algorithms (Production Default):**
  - **ML-KEM** (NIST FIPS 203): `ML-KEM-512`, `ML-KEM-768` *(default)*, `ML-KEM-1024`
  - **ML-DSA** (NIST FIPS 204): `ML-DSA-65`
- **Classical Comparison Baselines (Benchmarking Only — Not Quantum-Safe):**
  - **RSA-OAEP (SHA-256):** `RSA-2048`, `RSA-3072`
  - **ECDH:** `X25519`, `P-256`
  - **Signatures:** `Ed25519`
- **Symmetric Primitives:**
  - **HKDF-SHA256** (RFC 5869)
  - **AES-256-GCM** (NIST SP 800-38D)

Legacy Kyber/Dilithium names are intentionally rejected; only standardized FIPS 203/204 algorithm names are accepted.

---

## 2. Implemented Modules & Classes

| Module | Class / Functions | Purpose |
|---|---|---|
| [crypto/base.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/base.py) | `KEM`, `CryptoError`, `InvalidInputError`, `UnsupportedAlgorithmError`, `CryptographicVerificationError`, `AuthenticationError`, `CryptoRuntimeError` | Abstract KEM interface and typed exception hierarchy |
| [crypto/_liboqs.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/_liboqs.py) | `load_oqs()` | Cross-platform `liboqs-python` loader (configures Windows DLL directories) |
| [crypto/kem/mlkem.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/kem/mlkem.py) | `MLKEMProvider(name)` | Standardized ML-KEM-512/768/1024 via `oqs.KeyEncapsulation` |
| [crypto/kem/rsa_kem.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/kem/rsa_kem.py) | `RSAKEM(name)` | Classical RSA-2048/3072 OAEP (SHA-256) KEM wrapper |
| [crypto/kem/ecdh_kem.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/kem/ecdh_kem.py) | `ECDHKEM(name)` | Classical X25519 / P-256 ephemeral-static ECDH KEM wrapper |
| [crypto/signatures/base.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/signatures/base.py) | `Signature` | Abstract digital signature interface |
| [crypto/signatures/mldsa.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/signatures/mldsa.py) | `MLDSA65` | Standardized ML-DSA-65 via `oqs.Signature` |
| [crypto/signatures/ed25519.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/signatures/ed25519.py) | `Ed25519` | Classical Ed25519 signature baseline |
| [crypto/kdf.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/kdf.py) | `hkdf(ikm, salt, info, length)` | HKDF-SHA256 key derivation |
| [crypto/aead.py](file:///c:/Users/Fathima/Downloads/Quantum-chat/crypto/aead.py) | `aead_encrypt(...)`, `aead_decrypt(...)` | AES-256-GCM authenticated encryption (32 B key, 12 B nonce, 16 B tag) |

---

## 3. Measured Algorithm Sizes & Comparison

All sizes below were measured directly at runtime against `liboqs 0.17.0` and `cryptography 51.0.1`:

### 3.1 Key Encapsulation Mechanisms (KEM)

| Provider / Algorithm | Category | Public Key (B) | Ciphertext (B) | Shared Secret (B) | Quantum-Safe |
|---|---|---:|---:|---:|---|
| `ML-KEM-512` | Post-Quantum (NIST Cat 1) | 800 | 768 | 32 | **Yes** |
| `ML-KEM-768` *(default)* | Post-Quantum (NIST Cat 3) | 1,184 | 1,088 | 32 | **Yes** |
| `ML-KEM-1024` | Post-Quantum (NIST Cat 5) | 1,568 | 1,568 | 32 | **Yes** |
| `RSA-2048` (OAEP-SHA256) | Classical Baseline | 294 *(DER)* | 256 | 32 | No |
| `RSA-3072` (OAEP-SHA256) | Classical Baseline | 422 *(DER)* | 384 | 32 | No |
| `X25519` | Classical Baseline | 32 *(raw)* | 32 | 32 | No |
| `P-256` | Classical Baseline | 65 *(uncompressed)* | 65 | 32 | No |

### 3.2 Digital Signatures

| Provider / Algorithm | Category | Public Key (B) | Signature (B) | Quantum-Safe |
|---|---|---:|---:|---|
| `ML-DSA-65` *(default)* | Post-Quantum (NIST Cat 3) | 1,952 | 3,309 | **Yes** |
| `Ed25519` | Classical Baseline | 32 | 64 | No |

---

## 4. API Usage Examples

### 4.1 Post-Quantum KEM + HKDF + AES-256-GCM

```python
import os
from crypto import MLKEMProvider, hkdf, aead_encrypt, aead_decrypt

kem = MLKEMProvider("ML-KEM-768")
pk_b, sk_b = kem.keygen()

# Sender (A)
ct, ss_a = kem.encaps(pk_b)

# Receiver (B)
ss_b = kem.decaps(sk_b, ct)
assert ss_a == ss_b

# Derive 32-byte key via HKDF-SHA256
key = hkdf(ikm=ss_a, salt=b"transcript-hash", info=b"QuantumChat v1", length=32)

# Authenticated encryption
nonce = os.urandom(12)
aad = b"session-header"
ct_tag = aead_encrypt(key, nonce, b"hello post-quantum world", aad)
plaintext = aead_decrypt(key, nonce, ct_tag, aad)
```

### 4.2 ML-DSA-65 Signing & Verification

```python
from crypto import MLDSA65

sig_provider = MLDSA65()
vk, sk = sig_provider.keygen()

message = b"QuantumChat handshake transcript"
signature = sig_provider.sign(sk, message)
assert sig_provider.verify(vk, message, signature) is True
```

---

## 5. Dependency Versions

Verified in `.venv` on Windows (`Python 3.12.10`):
- `liboqs`: `0.17.0`
- `liboqs-python`: `0.17.0`
- `cryptography`: `51.0.1`
- `pytest`: `9.2.0`

---

## 6. Test Commands

Run individual suites or the full Phase 1 test suite:

```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_mlkem.py -v
.\.venv\Scripts\python.exe -m pytest tests\test_classical_kem.py -v
.\.venv\Scripts\python.exe -m pytest tests\test_signatures.py -v
.\.venv\Scripts\python.exe -m pytest tests\test_hkdf.py -v
.\.venv\Scripts\python.exe -m pytest tests\test_aead.py -v
.\.venv\Scripts\python.exe -m pytest tests\ -v
```

---

## 7. Known Implementation Limitations

1. **ECDH raw shared secret:** `ECDHKEM` returns the raw ECDH shared secret (`32` bytes), which is not uniformly random and **must** be passed through `hkdf(...)` before symmetric key use (enforced in Phase 2's key schedule).
2. **ML-KEM implicit rejection:** Per FIPS 203, `MLKEMProvider.decaps()` with a tampered ciphertext returns a pseudorandom 32-byte shared secret different from the sender's rather than raising an exception; handshake key confirmation (`HANDSHAKE_ACK` in Phase 2) detects any mismatch.
3. **`liboqs` maturity & memory:** `liboqs` is research-grade and unaudited for side-channel resistance, and Python's managed runtime cannot guarantee immediate zeroization of secret key bytes in memory.
