# QuantumChat — Backup Demo Screen Recording Guide

**Project:** QuantumChat — A Post-Quantum Secure Messaging System Using ML-KEM  
**Purpose:** Step-by-step instructions for creating and verifying a backup screen recording of the 5-minute live demo (`docs/DEMO_SCRIPT.md`).

> **Environment Note:** No screen-capture or GUI recording tool was executed in this headless/CLI workspace session; therefore, no recording file was generated automatically. Follow this guide on a Windows desktop before the evaluation to produce and verify the backup video.

---

## 1. Recommended Screen-Recording Software
- **Primary (recommended):** **OBS Studio** (free, open-source, reliable MP4/MKV capture with system + microphone audio).
- **Quick built-in Windows alternative:** **Windows Snipping Tool** (Video mode) or **Xbox Game Bar** (`Win + Alt + R`), though OBS Studio is preferred for multi-window terminal capture.

## 2. Recording Resolution & Display Settings
- **Resolution:** `1920 × 1080` (1080p) at `30 fps` (clean, sharp terminal text, manageable file size).
- **Display scaling:** Set Windows Display Scale to `100%` or `125%` and increase PowerShell font size to **`16–18 pt`** (`Consolas` or `Cascadia Mono`) so every command and output is readable from the back of the evaluation room.
- **Layout:** Arrange **3 PowerShell terminals** cleanly (Relay Server on top/left, Alice and Bob side-by-side) and keep `results/figures/handshake_latency.png` and `results/figures/scalability_users.png` ready in a separate window.

## 3. Audio & Microphone Checks
1. Record a **10-second test clip** speaking at normal presentation volume.
2. Verify in OBS Audio Mixer that microphone peaks sit around **-12 dB to -6 dB** (green/yellow, never clipping into red).
3. Mute desktop notification sounds (enable Windows **Do Not Disturb**) and close unrelated browser tabs/apps.

## 4. Preparation Steps
1. Open PowerShell in `d:\Downloads\Quantum-chat`.
2. Confirm `.venv` works and ports are free:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest tests/test_client_day16.py -q
   ```
3. Clear old demo keystores/DB if doing a fresh registration:
   - Delete `quantumchat_server.db` (if present) and temporary demo keystores in `$HOME\.quantumchat\`.
4. Have `docs/DEMO_SCRIPT.md` visible on a second screen or printed beside you.

## 5. Recording Sequence (Matches `docs/DEMO_SCRIPT.md`)
1. **Start recording** (`OBS` → *Start Recording*). Wait 2 seconds silently.
2. **0:00–0:40:** Show Title Slide, introduce QuantumChat and problem statement.
3. **0:40–1:30:** Start Relay Server in Terminal 1 (`QUANTUMCHAT_RELAY_VIEW=1` + `uvicorn server.main:app --host 127.0.0.1 --port 8000`).
4. **1:30–3:30:** Start Alice & Bob (`client.cli --user alice --register ...` and `--user bob --register ...`), run `/chat bob`, send a message, show Bob receiving plaintext while Terminal 1 shows only encrypted payload, and run `/fingerprint bob`.
5. **3:30–4:30:** Show `results/experiment_g/attack_results.md` (17/17 PASS) and `results/figures/handshake_latency.png` + `scalability_users.png`.
6. **4:30–5:00:** Summarize key finding and honest limitations; stop recording.

## 6. File Naming & Format
- Save as **MP4 (H.264 + AAC)**:
  `QuantumChat_Demo_Backup_2026-12-31.mp4`
- *(If OBS records MKV first for crash safety, remux via **File → Remux Recordings** to `.mp4`.)*

## 7. Playback Verification
- Open `QuantumChat_Demo_Backup_2026-12-31.mp4` in **VLC** or **Windows Media Player**.
- Verify:
  1. Audio is clear, synchronized, and free of background hum.
  2. Terminal text, `/fingerprint` output, and benchmark charts are sharp and legible.
  3. Total duration is between **4:45 and 5:15**.

## 8. Backup Storage Instructions
Keep **at least two independent copies** before the evaluation:
1. Local laptop folder (e.g., `Desktop\QuantumChat_Eval_Backup\`). *(Do not commit large `.mp4` video binaries to Git unless explicitly required.)*
2. USB flash drive **and** cloud drive (Google Drive / OneDrive) accessible from the presentation room.
