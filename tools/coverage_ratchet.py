#!/usr/bin/env python3
"""Coverage ratchet gate: measured coverage may never fall below baseline.

Owner decision 2026-12-26 (item 7): a fixed 82% floor was rejected; the
requirement is coverage no lower than the current measured level, enforced
by a ratchet that cannot decrease. The baseline in
``tools/coverage_baseline.json`` is written by this tool from a real
``coverage json`` report (never hand-edited numbers), and:

- ``check`` fails (exit 1) if any of the three metrics -- line+branch
  combined (``percent_covered``), statements
  (``percent_statements_covered``) or branches
  (``percent_branches_covered``) -- is below its baseline floor, so no
  metric can be traded against another. It fails closed on a
  missing/corrupt report or baseline, on a line-only report (branch
  coverage off), and on a report measured outside the ``src/uao`` scope.
- ``update`` rewrites the baseline from a fresh report only when no floor
  would decrease; a lower or mixed report is refused and the baseline
  file is left byte-identical.

Floors are the measured metrics truncated down to 0.1 percentage point,
computed by this tool, because exact-value ratcheting is provably flaky
here: two full-suite runs on the same tree (2026-12-26) measured combined
84.1057% and 84.0840%, trading the timing-dependent worker HTTP-426 lines
against a harness branch. The exact measured totals are recorded in the
baseline as provenance; the floors are the gate, and they never decrease.

Measurement definition (``pyproject.toml``): ``branch = true``,
``source = ["src/uao"]``, no ``omit``/``exclude_lines`` overrides; the only
exclusions are coverage.py defaults plus ``# pragma: no cover`` lines
(21 excluded lines in the 2026-12-26 measurement). The gate applies to a
full-suite run only; partial runs are expected to miss it. Environment
matters: a run without PostgreSQL/bwrap/Chromium skips those tests and
measures lower than CI, so a baseline measured in one environment is a
floor for that environment's full-suite run, declared in the baseline.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCOPE = "src/uao"
METRICS = (
    "percent_covered",
    "percent_statements_covered",
    "percent_branches_covered",
)
COUNT_FIELDS = (
    "covered_lines",
    "num_statements",
    "missing_lines",
    "excluded_lines",
    "covered_branches",
    "num_branches",
    "missing_branches",
)
EPSILON = 1e-9
FLOOR_STEP = 0.1  # percentage points; see module docstring (measured noise)


class RatchetError(Exception):
    """Any condition under which the gate must fail closed."""


def _load_json(path: Path, what: str) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise RatchetError(f"{what} not found: {path}") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RatchetError(f"{what} unreadable ({type(exc).__name__}): {path}") from None
    if not isinstance(data, dict):
        raise RatchetError(f"{what} is not a JSON object: {path}")
    return data


def _totals(data: dict, what: str) -> dict:
    totals = data.get("totals")
    if not isinstance(totals, dict):
        raise RatchetError(f"{what} has no totals object")
    for metric in METRICS:
        value = totals.get(metric)
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise RatchetError(f"{what} totals.{metric} missing or not numeric")
    return totals


def load_coverage(path: Path) -> dict:
    """Validate a coverage.py JSON report against the declared measurement."""
    data = _load_json(path, "coverage report")
    meta = data.get("meta")
    if not isinstance(meta, dict) or meta.get("branch_coverage") is not True:
        raise RatchetError(
            "coverage report is not branch coverage; a line-only number "
            "must not satisfy the ratchet"
        )
    files = data.get("files")
    if not isinstance(files, dict) or not files:
        raise RatchetError("coverage report lists no files")
    outside = sorted(f for f in files if not f.startswith(SCOPE + "/"))
    if outside:
        raise RatchetError(
            f"coverage report measured outside scope {SCOPE}: {outside[:3]}"
        )
    _totals(data, "coverage report")
    return data


def floor_of(value: float) -> float:
    """Measured metric truncated down to the ratchet granularity."""
    return int(value / FLOOR_STEP + EPSILON) * FLOOR_STEP


def floors_of(totals: dict) -> dict:
    return {m: round(floor_of(totals[m]), 1) for m in METRICS}


def load_baseline(path: Path) -> dict:
    data = _load_json(path, "coverage baseline")
    if data.get("scope") != SCOPE or data.get("branch_coverage") is not True:
        raise RatchetError(
            f"baseline scope/branch mismatch (want scope={SCOPE}, branch=true)"
        )
    _totals(data, "coverage baseline")
    floors = data.get("floors")
    if not isinstance(floors, dict) or any(
        not isinstance(floors.get(m), (int, float))
        or isinstance(floors.get(m), bool)
        for m in METRICS
    ):
        raise RatchetError("coverage baseline has no numeric floors")
    # A hand-raised floor above the measured total, or a floor that is not
    # the truncation of the recorded measurement, is not machine-measured.
    if floors != floors_of(data["totals"]):
        raise RatchetError(
            "baseline floors do not match the truncation of its recorded "
            "totals; regenerate with update, do not hand-edit"
        )
    return data


def drops(current_totals: dict, baseline_floors: dict) -> list[str]:
    """Metrics in ``current_totals`` below their baseline floor."""
    found = []
    for metric in METRICS:
        if current_totals[metric] < baseline_floors[metric] - EPSILON:
            found.append(
                f"{metric}: {current_totals[metric]:.4f}% < floor "
                f"{baseline_floors[metric]:.1f}%"
            )
    return found


def baseline_from(coverage: dict) -> dict:
    totals = coverage["totals"]
    meta = coverage["meta"]
    return {
        "schema": 1,
        "scope": SCOPE,
        "branch_coverage": True,
        "coverage_version": meta.get("version"),
        "measured_at": meta.get("timestamp"),
        "files_measured": len(coverage["files"]),
        "totals": {
            **{m: totals[m] for m in METRICS},
            **{f: totals.get(f) for f in COUNT_FIELDS},
        },
        "floors": floors_of(totals),
        "note": (
            "Machine-measured by tools/coverage_ratchet.py update from a "
            "full-suite coverage json report; do not hand-edit. Floors "
            "are the measured metrics truncated to 0.1 point (measured "
            "run-to-run noise); update refuses any report whose floors "
            "would decrease."
        ),
    }


def cmd_check(args: argparse.Namespace) -> int:
    coverage = load_coverage(Path(args.coverage))
    baseline = load_baseline(Path(args.baseline))
    found = drops(coverage["totals"], baseline["floors"])
    for metric in METRICS:
        print(
            f"{metric}: {coverage['totals'][metric]:.4f}% "
            f"(floor {baseline['floors'][metric]:.1f}%, baseline measured "
            f"{baseline['totals'][metric]:.4f}%)"
        )
    if found:
        print("coverage ratchet FAILED, coverage dropped below its floor:")
        for line in found:
            print(f"  {line}")
        return 1
    print("coverage ratchet OK: no metric below its floor")
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    coverage = load_coverage(Path(args.coverage))
    baseline_path = Path(args.baseline)
    if baseline_path.exists():
        baseline = load_baseline(baseline_path)
        found = drops(coverage["totals"], baseline["floors"])
        if found:
            print("coverage ratchet update REFUSED, baseline may not decrease:")
            for line in found:
                print(f"  {line}")
            return 1
    new_baseline = baseline_from(coverage)
    baseline_path.write_text(
        json.dumps(new_baseline, indent=2) + "\n", encoding="utf-8"
    )
    totals = new_baseline["totals"]
    print(
        "coverage baseline written: "
        + ", ".join(
            f"{m}={totals[m]:.4f}% (floor {new_baseline['floors'][m]:.1f}%)"
            for m in METRICS
        )
        + f" -> {baseline_path}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name, func in (("check", cmd_check), ("update", cmd_update)):
        p = sub.add_parser(name)
        p.add_argument("--coverage", default="coverage.json",
                       help="coverage.py JSON report (default: coverage.json)")
        p.add_argument(
            "--baseline",
            default=str(ROOT / "tools" / "coverage_baseline.json"),
            help="ratchet baseline (default: tools/coverage_baseline.json)",
        )
        p.set_defaults(func=func)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RatchetError as exc:
        print(f"coverage ratchet FAILED closed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
