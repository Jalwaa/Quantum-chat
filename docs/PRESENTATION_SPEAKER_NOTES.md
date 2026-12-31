# QuantumChat — Presentation Speaker Notes

**Presentation:** `submission/QuantumChat_Final_Presentation.pptx` (15 Slides)  
**Target Speaking Time:** ~10–12 minutes (plus 5-minute live demo)

---

### Slide 1: Title Slide
> "Good morning, respected faculty and evaluators. We are presenting our final-year B.Tech project, **QuantumChat: A Post-Quantum Secure Messaging System Using ML-KEM**. Today we will walk through the motivation, our five-layer architecture, the implemented cryptography and protocol, security validation, and benchmark results."  
*Transition:* "Let's start with why classical encrypted messaging faces a future quantum risk."

### Slide 2: Problem Statement & Motivation
> "Most messaging apps today rely on RSA or Elliptic-Curve Diffie-Hellman to exchange keys. While secure against classical computers, a large fault-tolerant quantum computer running Shor's algorithm can break both. That creates an immediate threat called *Harvest Now, Decrypt Later*: attackers can record encrypted chats today and unlock them years from now. In August 2024, NIST standardized ML-KEM and ML-DSA to solve this. Our engineering goal is to test whether these post-quantum algorithms are fast and practical enough for real-time 1:1 and group chat."  
*Transition:* "To answer that, we set five concrete objectives."

### Slide 3: Project Objectives
> "First, we built a working end-to-end encrypted 1:1 and group chat using ML-KEM-768 by default. Second, we authenticate users and handshakes with ML-DSA-65 so an attacker cannot swap keys. Third, we enforce replay protection and automatic rekeying. Fourth, we placed ML-KEM, RSA, and ECDH behind one common software interface so we can compare them fairly inside the exact same chat pipeline. Fifth, we evaluated scalability up to 1,000 simulated users and validated security with automated attack tests."  
*Transition:* "Next, let's look briefly at how quantum computing affects each cryptographic building block."

### Slide 4: Quantum Computing Threat & Post-Quantum Cryptography
> "As shown in the table, RSA and ECDH/Ed25519 are broken by Shor's algorithm. In contrast, ML-KEM and ML-DSA are lattice-based schemes standardized by NIST in FIPS 203 and 204. For symmetric encryption, Grover's algorithm only halves the effective search strength, so AES-256-GCM and HKDF-SHA256 remain strong. Importantly, ML-KEM provides implicit rejection—if someone tampers with a ciphertext, decapsulation returns a pseudorandom secret rather than leaking a padding error."  
*Transition:* "Let's see how these pieces fit into our system architecture."

### Slide 5: Proposed System & Five-Layer Architecture
> "QuantumChat is divided into two trust zones: trusted client endpoints and an untrusted blind relay server. Clients hold all private keys, session keys, and plaintexts. The FastAPI relay server only routes binary `cbor2` WebSocket frames and stores public keys and group membership. Software dependencies flow strictly downward across five layers—from the CLI and benchmarks down to protocol, crypto, transport, and libraries."  
*Transition:* "Here is the exact technology stack powering each layer."

### Slide 6: Technology Stack
> "Everything runs on Python 3.11+ using `liboqs 0.17.0` for standardized ML-KEM and ML-DSA-65, and the Python `cryptography` library for AES-256-GCM, HKDF-SHA256, scrypt, and classical baselines. The relay uses FastAPI, uvicorn, and SQLAlchemy with SQLite. Wire messages use `cbor2` binary frames—avoiding Base64 or JSON inflation so our byte measurements are exact."  
*Transition:* "Let's look closely at the cryptographic algorithms and how we wrapped them."

### Slide 7: Cryptographic Algorithms & Pluggable Interfaces
> "Behind one `KEM` interface—`keygen`, `encaps`, and `decaps`—we support standardized ML-KEM-512, 768, and 1024. For fair benchmarking, we also built project-specific wrappers for RSA-2048/3072 OAEP and X25519/P-256 ECDH; we clearly distinguish those wrappers from standardized KEMs. Notice the size jump: ML-KEM-768 has a 1,184-byte public key and 1,088-byte ciphertext, while ML-DSA-65 has a 1,952-byte public key and 3,309-byte signature."  
*Transition:* "Now let's trace how two users establish a secure session."

### Slide 8: Secure Handshake & Session Establishment
> "When a user connects, the server sends a random nonce and the client signs it with ML-DSA-65 for login. To start a chat, Alice fetches Bob's one-time ML-KEM bundle—which the server atomically marks as consumed—verifies Bob's signature, encapsulates a shared secret, and sends a signed `HANDSHAKE_INIT` with a ±5-minute timestamp. Bob verifies the signature and timestamp, decapsulates the secret, and immediately deletes the one-time private key `sk_B`. Both sides bind the entire transcript using canonical length-prefixed encoding into `HKDF-SHA256` to derive separate directional keys `k_A2B` and `k_B2A`, and Bob sends an encrypted `HANDSHAKE_ACK`."  
*Transition:* "Once the session is active, here is how messages and local keys are protected."

### Slide 9: Client–Server Messaging Workflow & Key Storage
> "Every chat message is sent as a binary CBOR `DATA` frame. The header—including `session_id`, `sender`, `receiver`, `group_id`, and an 8-byte monotonic counter—is passed as Associated Authenticated Data to AES-256-GCM, so any header tampering fails the 16-byte tag check. Receivers reject any counter less than or equal to the last accepted one, and sessions automatically rekey every 1,000 messages or 1 hour. Locally, the client encrypts its private keys and TOFU-pinned contacts using `scrypt` and `AES-256-GCM`."  
*Transition:* "Next, let's see how we extended this to group messaging."

### Slide 10: Group Messaging Architecture
> "For groups of 3 to N users, the group admin signs every `GROUP_CREATE`, `GROUP_ADD`, and `GROUP_REMOVE` operation with ML-DSA-65 using strictly increasing epochs. Both the relay and every client verify the admin's signature, so even a compromised relay cannot inject a member. Messages use pairwise fan-out: the sender encrypts separately over each member's pairwise post-quantum session with `group_id` in the AAD. Optional sender-key mode was skipped per our project decision gate and is left as future work."  
*Transition:* "How did we verify that these defences actually work?"

### Slide 11: Security Validation & Threat Model
> "In Experiment G, we ran 17 automated attack checks against a live relay and a simulated `MaliciousRelay`—covering bit-flip tampering, replay, key substitution, stale timestamps, sender spoofing, and removed group members. All 17 passed. Our Day 25 evidence scan checked 42 unmasked WebSocket frames, the SQLite database, server logs, and keystores, finding zero leaked plaintexts or private keys. Upstream `liboqs 0.17.0` C tests and KATs also passed 20 out of 20 checks. At the bottom, we honestly classify our threat model: first-contact TOFU, Sybil DoS, Python memory retention, and relay metadata visibility remain partial or out-of-scope risks."  
*Transition:* "Now let's review how we benchmarked performance."

### Slide 12: Benchmark Methodology
> "We ran Experiments A through F five times on a Windows 11 laptop using `time.perf_counter_ns()` and multi-process `asyncio` load generators. Experiment C measured 200 full handshakes per suite across 8 configurations; Experiment E scaled up to 1,000 simulated users; and Experiment F sampled server and client CPU and RAM every 50 milliseconds. Note that `exp_f_netem.csv` is unavailable because Linux `tc netem` is not present on native Windows."  
*Transition:* "Let's look at the actual latency and size results."

### Slide 13: Performance Results – Handshake Latency & Wire Overhead
> "On the left, `ML-KEM-768+ML-DSA-65` completes an end-to-end handshake in **19.51 ms** on average—**7 times faster than RSA-3072** at 137.28 ms, and only **8.7 ms** slower than `X25519+Ed25519` at 10.84 ms. On the right, total handshake wire size is **13,463 bytes** compared to 859 bytes for X25519+Ed25519. Interestingly, comparing `ML-KEM-768+Ed25519` (3,109 B, 13.32 ms) with `ML-KEM-768+ML-DSA-65` shows that **ML-DSA-65 signatures—not ML-KEM—cause most of both the bandwidth and latency overhead**."  
*Transition:* "Now let's look at how the system scales up to 1,000 concurrent users."

### Slide 14: Performance Results – Scalability & Resource Usage
> "In Experiment E, all 8,050 simulated handshakes succeeded with **zero failures** up to 1,000 users, reaching roughly **240 handshakes per second** under concurrency. On the right, the blind relay server stays lightweight—averaging 19% CPU and 208 MB RAM at 1,000 users—because asymmetric crypto runs on the clients. Once established, the AES-256-GCM data plane sustains around **2 GB/s** for 10 KB to 1 MB payloads."  
*Transition:* "Let's wrap up with our honest limitations, future work, and conclusion."

### Slide 15: Limitations, Future Scope & Conclusion
> "To be transparent about boundaries: `liboqs` is research-grade and unaudited; forward secrecy is per-session without a Double Ratchet; first-contact trust relies on TOFU; the relay sees routing metadata; and benchmarks ran on loopback without `tc netem`. Future work includes a hybrid `X25519 + ML-KEM-768` combiner, Double Ratchet, sender-key group mode, and formal ProVerif verification. Overall, QuantumChat demonstrates that post-quantum E2EE messaging with ML-KEM-768 and ML-DSA-65 is fast, reliable, and practical today. Thank you—we are happy to take your questions."
