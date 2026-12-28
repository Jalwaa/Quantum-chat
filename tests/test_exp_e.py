"""Tests for Stage 4: load generator (6-10 users), rate-limit toggle, Exp E, and group fan-out."""

from __future__ import annotations

import csv
from pathlib import Path

from bench.common import METADATA_FIELDNAMES
from bench.group_bench import main as group_main
from bench.load_generator import run_load_experiment
from bench.scalability import check_system_limits, main as exp_e_main
from server.config import ServerConfig


def test_default_server_rate_limit_remains_enabled() -> None:
    cfg = ServerConfig()
    assert cfg.disable_fetch_rate_limit is False
    assert cfg.fetch_rate_limit_max == 30


def test_load_generator_6_users_sequential_and_concurrent() -> None:
    seq = run_load_experiment(num_users=6, mode="sequential", workers=2, handshake_timeout=15.0)
    assert seq.success_count == 3
    assert seq.failure_count == 0
    assert seq.failure_rate == 0.0
    assert seq.handshakes_per_sec > 0.0

    conc = run_load_experiment(num_users=6, mode="concurrent", workers=2, handshake_timeout=15.0)
    assert conc.success_count == 3
    assert conc.failure_count == 0
    assert conc.worker_processes == 2
    assert conc.handshakes_per_sec > 0.0


def test_experiment_e_smoke_and_limit_check(tmp_path: Path) -> None:
    limits = check_system_limits(500)
    assert limits["target_users"] == 500
    assert limits["available_ram_gb"] > 0.0

    out_csv = tmp_path / "exp_e.csv"
    raw_csv = tmp_path / "exp_e_raw.csv"
    rc = exp_e_main(
        [
            "--users",
            "8",
            "--modes",
            "sequential",
            "concurrent",
            "--workers",
            "2",
            "--output",
            str(out_csv),
            "--raw-output",
            str(raw_csv),
            "--overwrite",
        ]
    )
    assert rc == 0
    assert out_csv.is_file()
    assert raw_csv.is_file()

    with out_csv.open("r", newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    for row in rows:
        assert int(row["simulated_users"]) == 8
        assert int(row["success_count"]) == 4
        assert float(row["failure_rate"]) == 0.0
        for col in METADATA_FIELDNAMES:
            assert row[col] != ""


def test_experiment_e_group_fanout_smoke(tmp_path: Path) -> None:
    out_csv = tmp_path / "exp_e_group.csv"
    rc = group_main(
        [
            "--sizes",
            "3",
            "5",
            "--runs",
            "3",
            "--warmup",
            "1",
            "--output",
            str(out_csv),
            "--overwrite",
        ]
    )
    assert rc == 0
    assert out_csv.is_file()

    with out_csv.open("r", newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    assert int(rows[0]["group_size"]) == 3
    assert int(rows[0]["fanout_recipients"]) == 2
    assert int(rows[1]["group_size"]) == 5
    assert int(rows[1]["fanout_recipients"]) == 4
    assert float(rows[1]["wire_bytes_per_message"]) > float(rows[0]["wire_bytes_per_message"])
    for row in rows:
        for col in METADATA_FIELDNAMES:
            assert row[col] != ""
