"""Unit tests for Phase 7 Step 1 shared benchmark helpers (bench/common.py)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from bench.common import (
    METADATA_FIELDNAMES,
    collect_environment_metadata,
    compute_stats,
    nearest_rank_percentile,
    write_benchmark_csv,
)


def test_compute_stats_mean_p50_p95_p99_known_sequence() -> None:
    samples = list(range(1, 101))  # 1..100 inclusive
    stats = compute_stats(samples)

    assert stats.count == 100
    assert stats.min == 1.0
    assert stats.max == 100.0
    assert stats.mean == 50.5
    assert stats.p50 == 50.5
    assert stats.p95 == 95.0
    assert stats.p99 == 99.0
    assert stats.stddev == pytest.approx(29.011491975882016)


def test_compute_stats_single_sample_and_validation() -> None:
    single = compute_stats([42])
    assert single.count == 1
    assert single.mean == 42.0
    assert single.p50 == 42.0
    assert single.p95 == 42.0
    assert single.p99 == 42.0
    assert single.stddev == 0.0

    with pytest.raises(ValueError):
        compute_stats([])

    with pytest.raises(ValueError):
        nearest_rank_percentile([1.0, 2.0], 0.0)


def test_collect_environment_metadata_contains_required_fields() -> None:
    meta = collect_environment_metadata()

    for key in METADATA_FIELDNAMES:
        assert key in meta
        assert meta[key] not in (None, "")

    assert isinstance(meta["physical_cores"], int)
    assert meta["physical_cores"] >= 1
    assert isinstance(meta["logical_processors"], int)
    assert meta["logical_processors"] >= meta["physical_cores"]
    assert float(meta["ram_gb"]) > 0.0


def test_write_benchmark_csv_embeds_metadata_and_creates_backups(tmp_path: Path) -> None:
    csv_path = tmp_path / "exp_test.csv"
    fake_meta = {
        "date_utc": "2026-12-28T00:00:00+00:00",
        "git_commit": "abc1234",
        "os": "TestOS",
        "cpu_model": "TestCPU",
        "physical_cores": 8,
        "logical_processors": 16,
        "ram_gb": 16.0,
        "python_version": "3.11.9",
        "liboqs_version": "0.17.0",
        "liboqs_python_version": "0.17.0",
        "cryptography_version": "51.0.1",
    }

    rows = [
        {"config": "ML-KEM-768", "mean_ms": 1.25},
        {"config": "X25519", "mean_ms": 0.45},
    ]

    write_benchmark_csv(
        csv_path,
        ["config", "mean_ms"],
        rows,
        metadata=fake_meta,
        overwrite=False,
    )

    assert csv_path.exists()
    meta_json = tmp_path / "exp_test_metadata.json"
    assert meta_json.exists()
    assert json.loads(meta_json.read_text(encoding="utf-8"))["git_commit"] == "abc1234"

    with csv_path.open("r", newline="", encoding="utf-8") as fh:
        reader = list(csv.DictReader(fh))

    assert len(reader) == 2
    assert reader[0]["config"] == "ML-KEM-768"
    assert reader[0]["mean_ms"] == "1.25"
    for col in METADATA_FIELDNAMES:
        assert reader[0][col] == str(fake_meta[col])
        assert reader[1][col] == str(fake_meta[col])

    # Second write without overwrite=True must preserve a .bak backup.
    write_benchmark_csv(
        csv_path,
        ["config", "mean_ms"],
        [{"config": "RSA-2048", "mean_ms": 2.0}],
        metadata=fake_meta,
        overwrite=False,
    )
    backups = list(tmp_path.glob("exp_test.*.bak.csv"))
    assert len(backups) == 1
