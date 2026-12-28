"""Tests for Stage 7: unified Day 30 benchmark runner (bench/run_all.py)."""

from __future__ import annotations

import csv
from pathlib import Path

from bench.run_all import main as run_all_main


def test_run_all_checklist_returns_zero() -> None:
    assert run_all_main(["--checklist", "--repeats", "5"]) == 0


def test_run_all_quick_smoke_creates_all_csvs_and_raw_folders(tmp_path: Path) -> None:
    rc = run_all_main(
        [
            "--repeats",
            "1",
            "--quick",
            "--skip-security",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0

    expected = (
        "exp_a.csv",
        "exp_b.csv",
        "exp_c.csv",
        "exp_d.csv",
        "exp_e.csv",
        "exp_e_group.csv",
        "exp_f.csv",
    )
    for fname in expected:
        p = tmp_path / fname
        assert p.is_file(), f"Missing {fname}"
        with p.open("r", newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) >= 1

    raw_dir = tmp_path / "raw" / "run_1"
    for fname in (*expected, "exp_c_raw.csv", "exp_d_raw.csv", "exp_e_raw.csv", "exp_f_raw.csv"):
        assert (raw_dir / fname).is_file(), f"Missing raw {fname}"
