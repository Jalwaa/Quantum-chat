"""Phase 6 / Day 24: run the attack suite and write the pass/fail table.

Runs every test marked ``@pytest.mark.attack`` (tests/test_attacks.py plus the group
removal test from Phase 5) and writes:

    results/experiment_g/attack_results.md   (table for the report)
    results/experiment_g/attack_results.csv  (same data, machine readable)

Usage:
    python -m bench.security_validation [--out results/experiment_g]

Exit code is 0 only if every attack was rejected.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import platform
import subprocess
import sys
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [
    "tests/test_attacks.py",
    "tests/test_group_chat.py::test_removed_member_cannot_read_new_messages",
]


@dataclass
class AttackRow:
    attack_id: str
    attack: str
    defence: str
    test: str
    outcome: str = "not run"
    observed: str = ""
    seconds: float = 0.0
    details: list[str] = field(default_factory=list)


class _Collector:
    """pytest plugin that maps each attack-marked test to its outcome."""

    def __init__(self) -> None:
        self.rows: dict[str, AttackRow] = {}

    def pytest_collection_modifyitems(self, items) -> None:
        for item in items:
            marker = item.get_closest_marker("attack")
            if marker is None:
                continue
            attack_id, attack, defence = marker.args
            self.rows[item.nodeid] = AttackRow(attack_id, attack, defence, item.nodeid)

    def pytest_runtest_logreport(self, report) -> None:
        row = self.rows.get(report.nodeid)
        if row is None:
            return
        if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
            row.outcome = "PASS" if report.passed else ("SKIP" if report.skipped else "FAIL")
            row.seconds = report.duration
            for key, value in report.user_properties:
                if key == "observed":
                    row.observed = str(value)
            if report.failed:
                row.details.append(str(report.longrepr).splitlines()[-1][:200])


def _environment() -> dict[str, str]:
    def version(pkg: str) -> str:
        try:
            return metadata.version(pkg)
        except metadata.PackageNotFoundError:
            return "not installed"

    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    return {
        "date (UTC)": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "git commit": commit,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "liboqs-python": version("liboqs-python"),
        "cryptography": version("cryptography"),
    }


def _write(rows: list[AttackRow], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "attack_results.csv"
    md_path = out_dir / "attack_results.md"

    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["id", "attack", "defence", "result", "observed", "seconds", "test"])
        for r in rows:
            writer.writerow([r.attack_id, r.attack, r.defence, r.outcome, r.observed, f"{r.seconds:.2f}", r.test])

    passed = sum(r.outcome == "PASS" for r in rows)
    env = _environment()
    lines = [
        "# Phase 6: Attack Test Results (Day 24)",
        "",
        f"**{passed} of {len(rows)} attacks rejected.** "
        "PASS means the attack was detected and nothing forged was accepted or shown to the user.",
        "",
        "| ID | Attack | Defence that stops it | Observed | Result |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        observed = r.observed or "; ".join(r.details)
        lines.append(f"| {r.attack_id} | {r.attack} | {r.defence} | {observed} | **{r.outcome}** |")
    lines += ["", "Environment:", ""]
    lines += [f"- {k}: {v}" for k, v in env.items()]
    lines += ["", "Regenerate with `python -m bench.security_validation`.", ""]
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, csv_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "experiment_g")
    args = parser.parse_args(argv)

    collector = _Collector()
    pytest.main([*(str(ROOT / t) for t in TARGETS), "-q", "-p", "no:cacheprovider", "-W", "ignore"], plugins=[collector])
    rows = sorted(collector.rows.values(), key=lambda r: (r.attack_id, r.test))
    if not rows:
        print("No attack tests were collected.", file=sys.stderr)
        return 2

    md_path, csv_path = _write(rows, args.out)
    width = max(len(r.attack) for r in rows)
    print()
    for r in rows:
        print(f"{r.attack_id:<3} {r.attack:<{width}}  {r.outcome}")
    print(f"\nWrote {md_path.relative_to(ROOT)} and {csv_path.relative_to(ROOT)}")
    return 0 if all(r.outcome == "PASS" for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
