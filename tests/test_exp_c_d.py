"""Smoke and unit tests for Stage 3: wire counters, Experiment C, and Experiment D."""

from __future__ import annotations

import csv
from pathlib import Path

from bench.aead_throughput import main as exp_d_main
from bench.common import METADATA_FIELDNAMES
from bench.handshake_latency import main as exp_c_main
from bench.providers import BENCHMARK_SUITES


def test_experiment_c_smoke_writes_valid_csv_and_wire_bytes(tmp_path: Path) -> None:
    out_csv = tmp_path / "exp_c.csv"
    raw_csv = tmp_path / "exp_c_raw.csv"

    rc = exp_c_main(
        [
            "--runs",
            "2",
            "--warmup",
            "1",
            "--payload-bytes",
            "64",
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

    assert len(rows) == len(BENCHMARK_SUITES)
    for row in rows:
        assert float(row["handshake_to_decrypt_ms_mean"]) > 0.0
        assert float(row["prekey_keygen_ms_mean"]) > 0.0
        assert float(row["handshake_wire_bytes"]) > 0.0
        assert float(row["first_data_wire_bytes"]) > 0.0
        for col in METADATA_FIELDNAMES:
            assert row[col] != ""

    with raw_csv.open("r", newline="", encoding="utf-8") as fh:
        raw_rows = list(csv.DictReader(fh))
    assert len(raw_rows) == 2 * len(BENCHMARK_SUITES)


def test_experiment_d_smoke_writes_valid_csv_for_all_sizes(tmp_path: Path) -> None:
    out_csv = tmp_path / "exp_d.csv"
    raw_csv = tmp_path / "exp_d_raw.csv"

    rc = exp_d_main(
        [
            "--iterations",
            "20",
            "--iterations-1mb",
            "5",
            "--warmup",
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

    assert len(rows) == 6  # encrypt + decrypt at 1KB, 10KB, 1MB
    assert {(r["operation"], r["payload_label"]) for r in rows} == {
        ("encrypt", "1KB"),
        ("decrypt", "1KB"),
        ("encrypt", "10KB"),
        ("decrypt", "10KB"),
        ("encrypt", "1MB"),
        ("decrypt", "1MB"),
    }
    for row in rows:
        assert float(row["mean_us"]) > 0.0
        assert float(row["msgs_per_sec"]) > 0.0
        assert float(row["throughput_mb_s"]) > 0.0
        for col in METADATA_FIELDNAMES:
            assert row[col] != ""
