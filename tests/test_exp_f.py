"""Tests for Stage 5: Experiment F psutil sampling and tc netem helpers."""

from __future__ import annotations

import csv
from pathlib import Path

from bench.common import METADATA_FIELDNAMES
from bench.netem_bench import (
    DEFAULT_NETEM_PROFILES,
    build_tc_apply_command,
    build_tc_cleanup_command,
    check_netem_support,
)
from bench.resource_bench import main as exp_f_main


def test_experiment_f_psutil_sampling_writes_server_and_client_metrics(tmp_path: Path) -> None:
    out_csv = tmp_path / "exp_f.csv"
    raw_csv = tmp_path / "exp_f_raw.csv"

    rc = exp_f_main(
        [
            "--users",
            "8",
            "--modes",
            "concurrent",
            "--workers",
            "2",
            "--sample-interval-ms",
            "30",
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

    assert len(rows) == 1
    row = rows[0]
    assert int(row["simulated_users"]) == 8
    assert int(row["sample_count"]) >= 1
    assert float(row["server_ram_mb_peak"]) > 0.0
    assert float(row["client_ram_mb_total_peak"]) > 0.0
    for col in METADATA_FIELDNAMES:
        assert row[col] != ""


def test_netem_command_builders_and_support_check() -> None:
    support = check_netem_support()
    assert "supported" in support
    assert "os" in support

    profile = DEFAULT_NETEM_PROFILES[2]  # mobile_4g
    apply_cmd = build_tc_apply_command("lo", profile, use_sudo=True)
    cleanup_cmd = build_tc_cleanup_command("lo", use_sudo=True)

    assert apply_cmd == [
        "sudo",
        "tc",
        "qdisc",
        "replace",
        "dev",
        "lo",
        "root",
        "netem",
        "delay",
        "50ms",
        "10ms",
        "loss",
        "0.5%",
    ]
    assert cleanup_cmd == ["sudo", "tc", "qdisc", "del", "dev", "lo", "root"]
