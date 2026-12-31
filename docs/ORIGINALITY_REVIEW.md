# QuantumChat — Originality, Citation, and Technical Consistency Review

**Project:** QuantumChat — A Post-Quantum Secure Messaging System Using ML-KEM  
**Scope:** Phase 8, Day 34 — Manual Originality, Citation, and Code-to-Documentation Consistency Review  
**Reviewed Artifacts:** `docs/FINAL_PROJECT_REPORT.md`, `submission/QuantumChat_Final_Report.docx`, `submission/QuantumChat_Final_Presentation.pptx`, `docs/THREAT_MATRIX.md`, `docs/LIMITATIONS.md`, `docs/PHASE8_ANALYSIS.md`, and `docs/SPEC.md`.

---

## 1. Review Methodology & Scope Limitation

This review was conducted via **manual inspection** of the written report, presentation, supporting documentation, and source code.

- **No external plagiarism detection software** (e.g., Turnitin, iThenticate, or Copyscape) was executed in this environment.
- Accordingly, **no plagiarism similarity percentage is claimed or estimated**, and this manual review **does not certify** that the text is plagiarism-free under institutional automated screening; an institutional similarity check should be run prior to final university submission.

---

## 2. Citation & Reference Verification

All 12 references in `docs/FINAL_PROJECT_REPORT.md` (and `submission/QuantumChat_Final_Report.docx`) were verified against genuine, published standards, RFCs, peer-reviewed literature, and the exact library versions installed in `.venv`:

| Ref # | Standard / Source | Verified Accuracy |
|---|---|---|
| [1] | NIST FIPS PUB 203 (ML-KEM, August 2024) | Verified standard number, title, and publication month |
| [2] | NIST FIPS PUB 204 (ML-DSA, August 2024) | Verified standard number, title, and publication month |
| [3] | NIST SP 800-38D (AES-GCM, November 2007) | Verified standard number and title |
| [4] | IETF RFC 5869 (HKDF, May 2010) | Verified authors (Krawczyk, Eronen), RFC, and year |
| [5] | IETF RFC 7748 (X25519, January 2016) | Verified authors, RFC, and year |
| [6] | IETF RFC 8032 (EdDSA / Ed25519, January 2017) | Verified authors, RFC, and year |
| [7] | P. W. Shor, *SIAM Journal on Computing*, 1997 | Verified author, journal, volume/pages, and year |
| [8] | IETF RFC 8017 (PKCS #1 / RSA, November 2016) | Verified RFC and year |
| [9] | L. K. Grover, *ACM STOC*, 1996 | Verified author, venue, and year |
| [10] | IETF RFC 8949 (CBOR, December 2020) | Verified authors, RFC, and year |
| [11] | Open Quantum Safe (`liboqs` / `liboqs-python` `0.17.0`) | Verified against `.venv` package and `results/*_metadata.json` |
| [12] | PyCA `cryptography` (`51.0.1`) | Verified against `.venv` package and `results/*_metadata.json` |

---

## 3. Terminology & Code-to-Report Consistency Check

1. **Standardized ML-KEM vs. Classical Wrappers:**
   - Both `FINAL_PROJECT_REPORT.md` (Chapter 4) and `QuantumChat_Final_Presentation.pptx` (Slide 7) explicitly distinguish standardized **NIST FIPS 203 ML-KEM** (`MLKEMProvider`) from the project-specific benchmark wrappers **`RSAKEM`** (`RSA-OAEP` + `os.urandom(32)`) and **`ECDHKEM`** (`X25519` / `P-256` ephemeral-static ECDH). Neither wrapper is mislabeled as a standardized KEM.
2. **Algorithm Naming:**
   - Standardized NIST names (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65`) are used consistently across code, specs, charts, slides, and report; legacy `Kyber`/`Dilithium` names appear only when noting they are disallowed.
3. **Protocol & Code Alignment:**
   - Constants (`MAX_MESSAGES_PER_SESSION = 1000`, `MAX_SESSION_AGE_SECONDS = 3600.0`, `DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS = 300`, `DEFAULT_REPLENISH_THRESHOLD = 5`, `AUTH_DOMAIN_SEPARATOR = b"QuantumChat-auth"`, `GROUP_OP_DOMAIN = "QuantumChat-group-v1"`) match `protocol/` and `server/config.py`.
   - Unimplemented optional features (`exp_f_netem.csv` via Linux `tc netem` and Day 23 sender-key `GROUP_DATA`) are consistently marked as unavailable/not implemented rather than claimed as completed.
4. **Statistical & Security Claims:**
   - Benchmark conclusions in Chapter 8 and Slide 13–14 accurately reflect `docs/PHASE8_ANALYSIS.md` (e.g., `ML-KEM-768+ML-DSA-65` at `19.51 ± 1.48 ms` vs. `X25519+Ed25519` at `10.84 ± 0.79 ms` and `RSA-3072+Ed25519` at `137.28 ± 2.71 ms`, and `ML-DSA-65` accounting for the majority of wire/latency overhead).
   - Security claims in Chapter 6, Chapter 9, and `docs/THREAT_MATRIX.md` do not overstate protections (first-contact TOFU, metadata visibility, DoS, Python memory retention, and unaudited `liboqs 0.17.0` are explicitly flagged).
5. **Originality of Prose:**
   - All chapters in `FINAL_PROJECT_REPORT.md`, `THREAT_MATRIX.md`, `LIMITATIONS.md`, and `PRESENTATION_SPEAKER_NOTES.md` were authored directly from QuantumChat's source code and measured experimental artifacts, without copying text from external project reports.
