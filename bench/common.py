"""Shared Phase 7 benchmark helpers: statistics, environment provenance, and CSV output."""

from __future__ import annotations

import csv
import datetime as dt
import json
import math
import platform
import shutil
import ssl
import statistics
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import cryptography
import psutil

from crypto._liboqs import load_oqs

REPO_ROOT = Path(__file__).resolve().parents[1]

METADATA_FIELDNAMES: tuple[str, ...] = (
    "date_utc",
    "git_commit",
    "os",
    "cpu_model",
    "physical_cores",
    "logical_processors",
    "ram_gb",
    "python_version",
    "liboqs_version",
    "liboqs_python_version",
    "cryptography_version",
)


@dataclass(frozen=True, slots=True)
class SummaryStats:
    """Summary distribution metrics over a sequence of numeric benchmark samples."""

    count: int
    min: float
    mean: float
    stddev: float
    p50: float
    p95: float
    p99: float
    max: float

    def to_dict(self, *, prefix: str = "", decimals: int = 4) -> dict[str, int | float]:
        """Return stats as a rounded dict, optionally prefixed (e.g. ``latency_ms_``)."""
        raw = asdict(self)
        out: dict[str, int | float] = {}
        for key, val in raw.items():
            out_key = f"{prefix}{key}"
            if key == "count":
                out[out_key] = int(val)
            else:
                out[out_key] = round(float(val), decimals)
        return out


def nearest_rank_percentile(sorted_samples: Sequence[float], pct: float) -> float:
    """Compute the nearest-rank percentile ``pct`` (0 < pct <= 100) from sorted samples."""
    if not sorted_samples:
        raise ValueError("Cannot compute percentile of an empty sample sequence.")
    if not (0.0 < pct <= 100.0):
        raise ValueError(f"Percentile must be in (0, 100], got {pct!r}.")
    idx = math.ceil((pct / 100.0) * len(sorted_samples)) - 1
    idx = max(0, min(idx, len(sorted_samples) - 1))
    return float(sorted_samples[idx])


def compute_stats(samples: Sequence[float | int]) -> SummaryStats:
    """Compute count, min, mean, stddev, p50, p95, p99, and max for numeric samples."""
    if not samples:
        raise ValueError("samples must contain at least one measurement.")

    values = [float(s) for s in samples]
    sorted_vals = sorted(values)
    count = len(sorted_vals)

    return SummaryStats(
        count=count,
        min=sorted_vals[0],
        mean=statistics.fmean(sorted_vals),
        stddev=statistics.stdev(sorted_vals) if count > 1 else 0.0,
        p50=float(statistics.median(sorted_vals)),
        p95=nearest_rank_percentile(sorted_vals, 95.0),
        p99=nearest_rank_percentile(sorted_vals, 99.0),
        max=sorted_vals[-1],
    )


def get_git_commit(repo_root: Path | None = None) -> str:
    """Return the short HEAD commit hash (plus ``-dirty`` if tracked files are modified)."""
    root = repo_root or REPO_ROOT
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"

    try:
        dirty_check = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        )
        if dirty_check.stdout.strip():
            return f"{commit}-dirty"
    except (OSError, subprocess.CalledProcessError):
        pass

    return commit


def collect_environment_metadata(repo_root: Path | None = None) -> dict[str, Any]:
    """Collect hardware, OS, core count, library versions, UTC timestamp, and git commit."""
    oqs = load_oqs()
    cpu_freq = psutil.cpu_freq()
    vm = psutil.virtual_memory()

    return {
        "date_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_commit": get_git_commit(repo_root=repo_root),
        "os": platform.platform(),
        "architecture": platform.machine(),
        "cpu_model": platform.processor() or platform.machine(),
        "physical_cores": psutil.cpu_count(logical=False),
        "logical_processors": psutil.cpu_count(logical=True),
        "cpu_max_freq_mhz": round(cpu_freq.max, 2) if cpu_freq else None,
        "ram_bytes": vm.total,
        "ram_gb": round(vm.total / (1024**3), 2),
        "python_version": sys.version.split()[0],
        "liboqs_version": oqs.oqs_version(),
        "liboqs_python_version": oqs.oqs_python_version(),
        "cryptography_version": cryptography.__version__,
        "openssl_version": ssl.OPENSSL_VERSION,
    }


def backup_if_exists(path: Path, *, overwrite: bool = False) -> Path | None:
    """Copy ``path`` to a timestamped ``.bak`` file when it exists and ``overwrite`` is False."""
    if not path.exists() or overwrite:
        return None
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = path.with_name(f"{path.stem}.{stamp}.bak{path.suffix}")
    shutil.copy2(path, backup_path)
    return backup_path


def write_benchmark_csv(
    output_path: Path | str,
    experiment_fieldnames: Sequence[str],
    rows: Sequence[Mapping[str, Any]],
    *,
    metadata: Mapping[str, Any] | None = None,
    overwrite: bool = False,
    write_metadata_json: bool = True,
) -> Path:
    """Write benchmark rows to CSV, embedding required provenance columns on every row."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    backup_if_exists(target, overwrite=overwrite)

    env_meta = dict(metadata) if metadata is not None else collect_environment_metadata()

    # Preserve caller-defined columns and append any metadata columns not already listed.
    fieldnames: list[str] = list(experiment_fieldnames)
    for meta_col in METADATA_FIELDNAMES:
        if meta_col not in fieldnames:
            fieldnames.append(meta_col)

    enriched_rows: list[dict[str, Any]] = []
    for row in rows:
        merged = {col: row.get(col, env_meta.get(col, "")) for col in fieldnames}
        enriched_rows.append(merged)

    with target.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(enriched_rows)

    if write_metadata_json:
        meta_path = target.with_name(f"{target.stem}_metadata.json")
        backup_if_exists(meta_path, overwrite=overwrite)
        meta_path.write_text(json.dumps(env_meta, indent=2), encoding="utf-8")

    return target
