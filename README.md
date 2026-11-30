# QuantumChat

End-to-end encrypted chat comparing post-quantum (ML-KEM, ML-DSA) and classical (RSA, ECDH) cryptography.

## Stages
1. Crypto module: common KEM interface (ML-KEM, RSA, ECDH) and ML-DSA wrapper
2. Key derivation and encryption: HKDF-SHA256 and AES-256-GCM
3. Server: WebSocket relay (user registry, key directory, forwarder)
4. Client: CLI with full handshake
5. Authentication: signatures, counters, nonces, key confirmation
6. Group chat: group keys, epochs, fan-out
7. Benchmarking: experiments A to G, CSV results
8. Analysis and report
