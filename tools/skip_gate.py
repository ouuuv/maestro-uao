"""A121-F-012: fixed ceiling on skipped tests, enforced in the existing CI.

The 14 skipped tests on main (PostgreSQL, bwrap, mTLS, split-brain and
friends) are declared UNTESTED_GATE items: known by name, but until now
nothing failed if their number grew, so a new skip could hide a gate
silently. This module is the gate:

* ``tests/conftest.py`` imports the pytest hooks below, so every pytest
  run counts its skipped tests and announces the count in the log, and
  under CI (the existing jobs already run ``pytest -q``) exits nonzero
  when the count exceeds ``MAX_SKIPPED``. No workflow change is needed
  for this enforcement. The ceiling is calibrated to the CI ``test``
  job (14 skipped there); a local run without PostgreSQL/bwrap/
  Playwright legitimately skips more (18 measured 2026-12-27), so
  locally the gate announces but does not fail -- the directive's
  criterion is that CI fails above 14.
* The same file is a CLI (``python tools/skip_gate.py check --skipped N``
  or ``--junitxml PATH``) so an explicit workflow step can enforce the
  identical ceiling; see the owner workflow patch declared in the PR.

Raising ``MAX_SKIPPED`` is an owner decision, not a fix for a red gate:
a new skip must be justified by name and reason first. There is no
environment override, on purpose -- an override would be a silent way
around the ceiling.
"""

from __future__ import annotations

import argparse
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Fixed ceiling (A121-F-012): CI fails when skipped > 14.
# Owner decision 2026-12-28 raised 13 -> 14 for one named skip:
# test_sandbox_tmpfs_write_over_memory_budget_fails (A1378-H-008),
# a real-bwrap end-to-end test that runs in distributed-postgres
# and skips only where bwrap is absent (the CI test job).
MAX_SKIPPED = 14

_skipped_nodeids: set[str] = set()


def evaluate(skipped: int, cap: int = MAX_SKIPPED) -> tuple[bool, str]:
    """Return (ok, message) for a skipped count against the ceiling.

    Fails closed on nonsense input (negative, non-integer, bool) instead
    of letting it compare as "under the cap".
    """
    if isinstance(skipped, bool) or not isinstance(skipped, int) or skipped < 0:
        return False, f"skip gate FAILED closed: invalid skipped count {skipped!r}"
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
        return False, f"skip gate FAILED closed: invalid cap {cap!r}"
    if skipped > cap:
        return False, (
            f"skip gate FAILED (A121-F-012): skipped={skipped} exceeds "
            f"fixed cap={cap}; a new skip hides an untested gate -- "
            "justify it by name and reason and get an owner decision "
            "before raising the cap"
        )
    return True, f"skip gate OK (A121-F-012): skipped={skipped} cap={cap}"


def skipped_from_junitxml(path: Path) -> int:
    """Sum the ``skipped`` attribute over every testsuite in a junit file."""
    root = ET.parse(path).getroot()
    total = 0
    suites = [root] if root.tag == "testsuite" else root.iter("testsuite")
    for suite in suites:
        total += int(suite.get("skipped", "0"))
    return total


# --- pytest hooks (imported by tests/conftest.py) ---------------------------

def _record(report) -> None:
    # xfail reports also carry outcome "skipped" but are a separate,
    # declared category; they are not hidden untested gates.
    if getattr(report, "wasxfail", None) is not None:
        return
    if report.outcome == "skipped":
        _skipped_nodeids.add(report.nodeid)


def pytest_sessionstart(session) -> None:
    _skipped_nodeids.clear()


def pytest_runtest_logreport(report) -> None:
    _record(report)


def pytest_collectreport(report) -> None:
    # Module-level importorskip / skip at collection time.
    _record(report)


def pytest_sessionfinish(session, exitstatus) -> None:
    ok, _message = evaluate(len(_skipped_nodeids))
    if not ok and os.environ.get("CI") and session.exitstatus == 0:
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter, exitstatus, config) -> None:
    skipped = len(_skipped_nodeids)
    ok, message = evaluate(skipped)
    if not ok and not os.environ.get("CI"):
        message = (
            f"skip gate (A121-F-012): skipped={skipped} cap={MAX_SKIPPED} "
            "-- over cap in this local environment (untested gates such "
            "as PostgreSQL/bwrap/Playwright); enforcement is under CI, "
            "where the cap is calibrated")
    terminalreporter.write_line(message)


# --- CLI ---------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="fail if skipped exceeds the cap")
    group = check.add_mutually_exclusive_group(required=True)
    group.add_argument("--skipped", type=int, help="skipped count to check")
    group.add_argument("--junitxml", type=Path,
                       help="junit XML report to read the skipped count from")
    # No --cap option: the ceiling is fixed. Raising it is an owner
    # decision made by editing MAX_SKIPPED in review, not a CLI flag
    # a workflow step could quietly pass.
    args = parser.parse_args(argv)
    try:
        skipped = (args.skipped if args.skipped is not None
                   else skipped_from_junitxml(args.junitxml))
    except Exception as exc:  # unreadable report must not pass the gate
        print(f"skip gate FAILED closed: {exc}", file=sys.stderr)
        return 1
    ok, message = evaluate(skipped)
    print(message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
