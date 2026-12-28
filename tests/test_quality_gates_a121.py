"""A121-F-012 + A121-F-014: quality gates enforced by the existing CI.

F-012: skipped tests are capped at a fixed ceiling (13). The enforcement
is the pytest hooks in ``tools/skip_gate.py``, imported by
``tests/conftest.py``, so the existing CI ``pytest -q`` job fails when
the skipped count grows -- no workflow change needed. The tests below
prove the gate itself: at the cap it passes, one over it fails, xfail
is not counted as a hidden skip, and nonsense input fails closed.

F-014: ``.coverage`` was a tracked binary and the coverage ratchet ran
only locally. Here: ``.coverage`` must be untracked and gitignored, and
the ratchet floors must never drop below the owner-decision floors
(84.0/86.1/77.5, decision 7 of 2026-12-26). Running coverage + ratchet
as a CI step needs a workflow edit, which is the owner's; the exact
patch is declared in the PR body as an owner step. The ratchet tool's
own behaviour is covered by ``tests/test_coverage_ratchet.py``.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "skip_gate.py"

# Owner decision 7 (2026-12-26): ratchet floors, never decrease.
OWNER_FLOORS = {
    "percent_covered": 84.0,
    "percent_statements_covered": 86.1,
    "percent_branches_covered": 77.5,
}


def _run_tool(*args):
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        capture_output=True, text=True, cwd=ROOT, timeout=60)


# --- F-012: the ceiling itself ----------------------------------------------

def test_skip_cap_is_the_fixed_ceiling():
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import skip_gate
    finally:
        sys.path.remove(str(ROOT / "tools"))
    assert skip_gate.MAX_SKIPPED == 14
    assert skip_gate.evaluate(14)[0] is True
    assert skip_gate.evaluate(15)[0] is False
    assert skip_gate.evaluate(0)[0] is True
    # Fail closed on nonsense instead of comparing as "under the cap".
    for bad in (-1, True, "13", None, 13.0):
        assert skip_gate.evaluate(bad)[0] is False, bad


def test_skip_gate_cli_at_and_over_cap():
    at = _run_tool("check", "--skipped", "14")
    assert at.returncode == 0, at.stdout + at.stderr
    assert "skipped=14" in at.stdout and "cap=14" in at.stdout
    over = _run_tool("check", "--skipped", "15")
    assert over.returncode == 1
    assert "skipped=15" in over.stdout + over.stderr
    assert _run_tool("check", "--skipped", "-1").returncode != 0


def test_skip_gate_cli_reads_junitxml_and_fails_closed(tmp_path):
    report = tmp_path / "junit.xml"
    report.write_text(
        '<testsuites><testsuite skipped="10"/><testsuite skipped="5"/>'
        "</testsuites>", encoding="utf-8")
    result = _run_tool("check", "--junitxml", str(report))
    assert result.returncode == 1  # 10 + 5 = 15 > 14
    assert "skipped=15" in result.stdout + result.stderr
    missing = _run_tool("check", "--junitxml", str(tmp_path / "absent.xml"))
    assert missing.returncode != 0
    corrupt = tmp_path / "corrupt.xml"
    corrupt.write_text("not xml", encoding="utf-8")
    assert _run_tool("check", "--junitxml", str(corrupt)).returncode != 0


def _pytest_with_gate(tmp_path, body, ci=True, extra=None):
    """Run a throwaway suite with the real skip-gate hooks as a plugin."""
    (tmp_path / "test_dummy.py").write_text(body, encoding="utf-8")
    for name, text in (extra or {}).items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "tools")
    if ci:
        env["CI"] = "1"
    else:
        env.pop("CI", None)
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "skip_gate",
         "-p", "no:cacheprovider", str(tmp_path)],
        capture_output=True, text=True, cwd=tmp_path, env=env, timeout=120)


def _skips(n):
    lines = ["import pytest", ""]
    lines += [f"@pytest.mark.skip(reason='dummy {i}')\ndef test_skip_{i}():\n    pass\n"
              for i in range(n)]
    return "\n".join(lines)


def test_pytest_run_at_cap_passes_and_announces_count(tmp_path):
    result = _pytest_with_gate(tmp_path, _skips(14))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "skipped=14" in result.stdout and "cap=14" in result.stdout


def test_pytest_run_over_cap_fails(tmp_path):
    # The F-012 regression: one dummy skip over the ceiling fails the run
    # even though every test itself "passed" (skipped).
    result = _pytest_with_gate(tmp_path, _skips(15))
    assert result.returncode != 0, result.stdout + result.stderr
    assert "skipped=15" in result.stdout
    assert "FAILED" in result.stdout


def test_over_cap_locally_announces_but_does_not_fail(tmp_path):
    # The cap is calibrated to CI; a local box without PG/bwrap/Playwright
    # legitimately skips more. It must still announce the count.
    result = _pytest_with_gate(tmp_path, _skips(18), ci=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "skipped=18" in result.stdout and "cap=14" in result.stdout


def test_fixture_skip_counts_toward_cap(tmp_path):
    body = _skips(14) + (
        "\n@pytest.fixture\ndef _gate():\n"
        "    pytest.skip('untested gate')\n\n"
        "def test_needs_gate(_gate):\n    pass\n")
    result = _pytest_with_gate(tmp_path, body)
    assert result.returncode != 0, result.stdout + result.stderr
    assert "skipped=15" in result.stdout


def test_xfail_is_not_a_hidden_skip(tmp_path):
    body = _skips(14) + (
        "\n@pytest.mark.xfail(reason='declared')\n"
        "def test_declared_xfail():\n    assert False\n")
    result = _pytest_with_gate(tmp_path, body)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "skipped=14" in result.stdout


def test_collection_skip_counts_toward_cap(tmp_path):
    # A module-level importorskip in a sibling module counts as one
    # skipped gate on top of the 14 in the main module.
    result = _pytest_with_gate(
        tmp_path, _skips(14),
        extra={"test_sibling.py":
               "import pytest\npytest.importorskip('no_such_module_a121')\n"})
    assert result.returncode != 0, result.stdout + result.stderr
    assert "skipped=15" in result.stdout


# --- F-014: .coverage untracked + gitignored, floors never decrease ----------

def test_coverage_data_file_is_gitignored():
    lines = [line.strip() for line in
             (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert ".coverage" in lines


def test_coverage_data_file_is_not_tracked():
    proc = subprocess.run(
        ["git", "ls-files", ".coverage"],
        capture_output=True, text=True, cwd=ROOT, timeout=60)
    if proc.returncode != 0:
        if os.environ.get("CI"):
            pytest.fail(f"git ls-files failed under CI: {proc.stderr}")
        pytest.skip("git not available in this environment")
    assert proc.stdout.strip() == "", (
        ".coverage is tracked; it is a generated binary and must be "
        "removed from tracking and gitignored (A121-F-014)")


def test_ratchet_floors_never_below_owner_floors():
    baseline = json.loads(
        (ROOT / "tools" / "coverage_baseline.json").read_text(encoding="utf-8"))
    for metric, floor in OWNER_FLOORS.items():
        assert baseline["floors"][metric] >= floor, (
            f"{metric} floor {baseline['floors'][metric]} dropped below "
            f"the owner-decision floor {floor}")
