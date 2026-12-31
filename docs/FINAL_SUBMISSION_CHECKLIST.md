# QuantumChat — Final Submission Checklist

**Project:** QuantumChat — A Post-Quantum Secure Messaging System Using ML-KEM  
**Archive:** `submission/QuantumChat_Final_Submission.zip`

---

## 1. Source Code & Tests
- [x] `crypto/`, `protocol/`, `server/`, `client/`, `bench/`, `analysis/`, `scripts/`, `tests/` complete and clean.
- [x] `pyproject.toml` and `requirements.txt` present.
- [x] Full `pytest -v` suite passes (`209 passed, 0 failed` in `76.48s`).
- [x] `.venv/`, `__pycache__/`, `.pytest_cache/`, `tmp/`, and `quantumchat_server.db` excluded from submission archive.

## 2. Project Documentation & Specification
- [x] `README.md`
- [x] `docs/SPEC.md`
- [x] `docs/PHASE7_RESULTS.md`
- [x] `docs/PHASE8_ANALYSIS.md`
- [x] `analysis/README.md`

## 3. Final Report, Threat Model & Limitations
- [x] `docs/FINAL_PROJECT_REPORT.md` (10 chapters + References)
- [x] `submission/QuantumChat_Final_Report.docx` (formatted, TOC field, page numbers, 8 tables, 8 figures)
- [x] `docs/THREAT_MATRIX.md` (13 threat categories with conservative statuses)
- [x] `docs/LIMITATIONS.md` (16 honest technical, architectural, and experimental limitations)
- [x] `docs/ORIGINALITY_REVIEW.md` (12 verified references + code-to-report consistency review)
- [ ] Institutional plagiarism scan run on `QuantumChat_Final_Report.docx` *(recommended on university portal before upload)*

## 4. Presentation & Live Demo Materials
- [x] `submission/QuantumChat_Final_Presentation.pptx` (15 editable 16:9 slides, 4 charts, 5 tables)
- [x] `docs/PRESENTATION_SPEAKER_NOTES.md`
- [x] `docs/DEMO_SCRIPT.md` (5-minute timed script with fallback commands)
- [x] `docs/DEMO_RECORDING_GUIDE.md`
- [x] `docs/DEMO_REHEARSAL_CHECKLIST.md`
- [ ] Visual projector check of `QuantumChat_Final_Presentation.pptx` in Microsoft PowerPoint
- [ ] Desktop backup screen recording (`QuantumChat_Demo_Backup_2026-12-31.mp4`) captured and stored on laptop + USB + cloud

## 5. Benchmark & Security Evidence
- [x] `analysis/plot_results.py` runs cleanly (`exit code 0`).
- [x] `results/figures/` contains all 32 PNG (300 DPI) + PDF files.
- [x] `results/exp_*_metadata.json` provenance files included.
- [x] `results/experiment_g/` (`attack_results.csv`, `attack_results.md`, `evidence_scan.md`, `capture_frames.txt`, `ctest_output.txt`, `kat_output.txt`, `test_summary.txt`, `environment.txt`) included.

## 6. Verification & Submission Archive
- [x] `docs/FINAL_VERIFICATION_REPORT.md`
- [x] `docs/FINAL_SUBMISSION_CHECKLIST.md`
- [x] `submission/QuantumChat_Final_Submission.zip` created, inspected, and verified secret-free.
