"""A121-H01 + A121-F-013: the declared ruff gate must hold, in CI.

``EXECUTION_STATUS.md`` declares ruff (pinned 0.17.8, rules E9/F/W/B,
scope src/tests/tools/benchmarks/examples) clean. ``B904`` (raise inside
``except`` without ``from``) hides the cause of the original failure from
callers and tracebacks, so it is a correctness lint, not a style
preference; the first test below is its named regression gate.

F-013: there was no ruff step in CI, which is how B904 shipped under a
"clean" declaration. The existing CI ``test`` job already runs
``pytest -q`` after ``pip install -e .[dev]`` (ruff is pinned in the dev
extra), so these tests enforce the gate in CI today with no workflow
change: the second test runs ``ruff check .`` -- the whole tree, at
least the declared scope, never narrower. An explicit workflow step is
still declared in the PR as an owner step (workflow edits are the
owner's), but enforcement does not wait for it.

If ruff is missing the gate must not skip silently in CI (that would
disable it with no signal, e.g. by dropping ruff from the dev extra):
under ``CI`` a missing ruff is a failure. Outside CI it skips, so a
bare local environment without dev deps can still run the suite.
"""
import os
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]


def _ruff(*args):
    proc = subprocess.run(
        [sys.executable, "-m", "ruff", *args],
        capture_output=True, text=True, cwd=REPO)
    if "No module named ruff" in proc.stderr or "No module named 'ruff'" in proc.stderr:
        if os.environ.get("CI"):
            pytest.fail(
                "ruff is not installed under CI: the declared lint gate "
                "must fail, not skip silently (A121-F-013)")
        pytest.skip("ruff is not installed in this environment")
    return proc


def test_no_b904_in_src():
    proc = _ruff("check", "--select", "B904", "--no-cache", str(REPO / "src"))
    assert proc.returncode == 0, f"declared-clean ruff gate is red:\n{proc.stdout}{proc.stderr}"


def test_ruff_check_dot_clean():
    # F-013: whole tree, configured rules (E9/F/W/B in pyproject.toml).
    # This covers the declared src/tests/tools/benchmarks/examples scope
    # and anything else ruff would check; it must never be narrower.
    proc = _ruff("check", "--no-cache", ".")
    assert proc.returncode == 0, f"ruff check . is red:\n{proc.stdout}{proc.stderr}"


class _MissingRuff:
    returncode = 1
    stdout = ""
    stderr = "No module named ruff"


def test_missing_ruff_fails_under_ci(monkeypatch):
    # F-013 hostile case: dropping ruff from the dev extra must turn CI
    # red, not silently disable the gate by skipping it.
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _MissingRuff())
    monkeypatch.setenv("CI", "1")
    with pytest.raises(pytest.fail.Exception):
        _ruff("check", ".")


def test_missing_ruff_skips_only_outside_ci(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _MissingRuff())
    monkeypatch.delenv("CI", raising=False)
    with pytest.raises(pytest.skip.Exception):
        _ruff("check", ".")
