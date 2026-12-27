"""A121-H01: the declared ruff gate must hold on the merged tree.

``EXECUTION_STATUS.md`` declares ruff (pinned 0.17.8, rules E9/F/W/B) clean.
``B904`` (raise inside ``except`` without ``from``) hides the cause of the
original failure from callers and tracebacks, so it is a correctness lint,
not a style preference. This gate fails while any B904 remains.
"""
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]


def test_no_b904_in_src():
    proc = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "--select", "B904",
         "--no-cache", str(REPO / "src")],
        capture_output=True, text=True, cwd=REPO)
    if "No module named ruff" in proc.stderr or "No module named 'ruff'" in proc.stderr:
        pytest.skip("ruff is not installed in this environment")
    assert proc.returncode == 0, f"declared-clean ruff gate is red:\n{proc.stdout}{proc.stderr}"
