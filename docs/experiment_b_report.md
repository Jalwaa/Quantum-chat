# Experiment B: Cryptographic Size Comparison Report

Measured byte sizes of keys, ciphertexts, shared secrets, and signatures across standardized post-quantum algorithms (ML-KEM, ML-DSA) and classical baselines (RSA-OAEP, ECDH, Ed25519).

| Algorithm | Component | Size (Bytes) | Size Type | Source / Serialization |
|---|---|---:|---|---|
| `ML-KEM-512` | public_key | 800 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-512` | secret_key | 1632 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-512` | ciphertext | 768 | ciphertext_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-512` | shared_secret | 32 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-768` | public_key | 1184 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-768` | secret_key | 2400 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-768` | ciphertext | 1088 | ciphertext_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-768` | shared_secret | 32 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-1024` | public_key | 1568 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-1024` | secret_key | 3168 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-1024` | ciphertext | 1568 | ciphertext_size | liboqs 0.17.0 (FIPS 203) |
| `ML-KEM-1024` | shared_secret | 32 | standardized_parameter_size | liboqs 0.17.0 (FIPS 203) |
| `RSA-2048` | public_key | 294 | serialized_key_size | DER SubjectPublicKeyInfo |
| `RSA-2048` | private_key | 1217 | serialized_key_size | DER PKCS8 (NoEncryption) |
| `RSA-2048` | ciphertext | 256 | ciphertext_size | RSA-OAEP (SHA-256) |
| `RSA-2048` | shared_secret | 32 | raw_key_size | 32-byte random secret |
| `RSA-3072` | public_key | 422 | serialized_key_size | DER SubjectPublicKeyInfo |
| `RSA-3072` | private_key | 1793 | serialized_key_size | DER PKCS8 (NoEncryption) |
| `RSA-3072` | ciphertext | 384 | ciphertext_size | RSA-OAEP (SHA-256) |
| `RSA-3072` | shared_secret | 32 | raw_key_size | 32-byte random secret |
| `X25519` | public_key | 32 | raw_key_size | Raw 32B point |
| `X25519` | private_key | 48 | serialized_key_size | DER PKCS8 (NoEncryption) |
| `X25519` | ciphertext_ephemeral_pk | 32 | ciphertext_size | Ephemeral Raw 32B point |
| `X25519` | shared_secret | 32 | raw_key_size | Raw ECDH output |
| `P-256` | public_key | 65 | raw_key_size | X9.62 UncompressedPoint (65B) |
| `P-256` | private_key | 138 | serialized_key_size | DER PKCS8 (NoEncryption) |
| `P-256` | ciphertext_ephemeral_pk | 65 | ciphertext_size | Ephemeral X9.62 UncompressedPoint (65B) |
| `P-256` | shared_secret | 32 | raw_key_size | Raw ECDH output |
| `ML-DSA-65` | public_key | 1952 | standardized_parameter_size | liboqs 0.17.0 (FIPS 204) |
| `ML-DSA-65` | secret_key | 4032 | standardized_parameter_size | liboqs 0.17.0 (FIPS 204) |
| `ML-DSA-65` | signature | 3309 | signature_size | liboqs 0.17.0 (FIPS 204) |
| `Ed25519` | public_key | 32 | raw_key_size | Raw 32B Ed25519 |
| `Ed25519` | private_key | 48 | serialized_key_size | DER PKCS8 (NoEncryption) |
| `Ed25519` | signature | 64 | signature_size | Raw 64B Ed25519 |

## Key Observations

1. **KEM Overhead (ML-KEM-768 vs. X25519):** `ML-KEM-768` uses a 1,184 B public key and 1,088 B ciphertext (2,272 B total wire exchange for key encapsulation), compared to 32 B + 32 B = 64 B for `X25519` (~35.5× larger) and 422 B + 384 B = 806 B for `RSA-3072` (~2.8× larger).
2. **Signature Overhead (ML-DSA-65 vs. Ed25519):** `ML-DSA-65` dominates the post-quantum handshake wire budget with a 1,952 B public key and 3,309 B signature, compared to 32 B and 64 B for `Ed25519`.
3. **Shared Secret Uniformity:** Every KEM produces a 32-byte (256-bit) shared secret, keeping the symmetric HKDF-SHA256 + AES-256-GCM layer identical across all providers.
4. **Serialization Distinction:** `ML-KEM` and `ML-DSA` sizes are standardized FIPS 203/204 parameter sizes; `RSA` and `Ed25519`/`ECDH` private keys include ASN.1 DER PKCS#8 framing.
