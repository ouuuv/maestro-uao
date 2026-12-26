"""Coverage ratchet gate (owner decision 2026-12-26, item 7).

The 82 floor was rejected: coverage must not fall below the measured
baseline. The gate compares a fresh ``coverage json`` report against the
machine-measured baseline in ``tools/coverage_baseline.json`` on all three
metrics (line+branch combined, statements, branches) so neither metric can
be traded against the other, and ``update`` may only raise the floors.
Floors are the measured metrics truncated to 0.1 point: two full-suite
runs on the same tree measured 84.1057% and 84.0840% combined (timing-
dependent lines), so an exact-value ratchet would be a flaky gate.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "coverage_ratchet.py"


def _coverage(tmp_path, name="coverage.json", combined=84.08401905586834,
              statements=86.16940099198779, branches=77.59643916913947,
              branch_coverage=True, files=None):
    data = {
        "meta": {"format": 3, "version": "7.18.0",
                 "timestamp": "2026-12-26T00:57:22.335005",
                 "branch_coverage": branch_coverage, "show_contexts": False},
        "files": files if files is not None else {"src/uao/__init__.py": {}},
        "totals": {
            "covered_lines": 9034, "num_statements": 10484,
            "percent_covered": combined, "missing_lines": 1450,
            "excluded_lines": 21,
            "percent_statements_covered": statements,
            "num_branches": 3370, "covered_branches": 2615,
            "missing_branches": 755,
            "percent_branches_covered": branches,
        },
    }
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _run(*args):
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        capture_output=True, text=True, cwd=ROOT, timeout=60,
    )


def _baseline(tmp_path):
    cov = _coverage(tmp_path, "seed.json")
    base = tmp_path / "baseline.json"
    result = _run("update", "--coverage", str(cov), "--baseline", str(base))
    assert result.returncode == 0, result.stdout + result.stderr
    return base


def test_update_writes_machine_measured_baseline(tmp_path):
    base = _baseline(tmp_path)
    data = json.loads(base.read_text(encoding="utf-8"))
    assert data["totals"]["percent_covered"] == 84.08401905586834
    assert data["totals"]["percent_statements_covered"] == 86.16940099198779
    # Floors: measured metrics truncated to 0.1 point. The statement floor
    # 86.1 is above the owner's 86; combined includes branches at 77.6.
    assert data["floors"] == {
        "percent_covered": 84.0,
        "percent_statements_covered": 86.1,
        "percent_branches_covered": 77.5,
    }
    assert data["branch_coverage"] is True
    assert data["scope"] == "src/uao"


def test_check_passes_at_and_above_baseline(tmp_path):
    base = _baseline(tmp_path)
    equal = _coverage(tmp_path, "equal.json")
    assert _run("check", "--coverage", str(equal),
                "--baseline", str(base)).returncode == 0
    above = _coverage(tmp_path, "above.json", combined=85.0,
                      statements=87.0, branches=79.0)
    assert _run("check", "--coverage", str(above),
                "--baseline", str(base)).returncode == 0
    # The other observed same-tree run (84.1057/86.2076/77.5668) also
    # passes: run-to-run noise inside the 0.1 band is not a drop.
    noisy = _coverage(tmp_path, "noisy.json", combined=84.1056734517107,
                      statements=86.20755436856162,
                      branches=77.56676557863501)
    assert _run("check", "--coverage", str(noisy),
                "--baseline", str(base)).returncode == 0


def test_check_fails_on_any_drop(tmp_path):
    base = _baseline(tmp_path)
    # Combined drop (the old main baseline shape).
    dropped = _coverage(tmp_path, "dropped.json", combined=83.78475984109787,
                        statements=85.87112171837708,
                        branches=77.29970326409496)
    result = _run("check", "--coverage", str(dropped), "--baseline", str(base))
    assert result.returncode == 1
    assert "percent_covered" in result.stdout + result.stderr
    # Statements drop below its floor masked by a combined rise fails.
    masked = _coverage(tmp_path, "masked.json", combined=85.0,
                       statements=86.0, branches=90.0)
    assert _run("check", "--coverage", str(masked),
                "--baseline", str(base)).returncode == 1
    # Branch drop below its floor masked by a statement rise fails.
    masked2 = _coverage(tmp_path, "masked2.json", combined=85.0,
                        statements=90.0, branches=77.4)
    assert _run("check", "--coverage", str(masked2),
                "--baseline", str(base)).returncode == 1


def test_update_refuses_to_lower_baseline(tmp_path):
    base = _baseline(tmp_path)
    before = base.read_text(encoding="utf-8")
    lower = _coverage(tmp_path, "lower.json", combined=80.0,
                      statements=82.0, branches=70.0)
    result = _run("update", "--coverage", str(lower), "--baseline", str(base))
    assert result.returncode == 1
    assert base.read_text(encoding="utf-8") == before
    # A mixed move (floors up and down) is also refused: no silent trade.
    mixed = _coverage(tmp_path, "mixed.json", combined=85.0,
                      statements=90.0, branches=77.4)
    assert _run("update", "--coverage", str(mixed),
                "--baseline", str(base)).returncode == 1
    assert base.read_text(encoding="utf-8") == before


def test_update_raises_baseline(tmp_path):
    base = _baseline(tmp_path)
    higher = _coverage(tmp_path, "higher.json", combined=85.0,
                       statements=87.0, branches=79.0)
    assert _run("update", "--coverage", str(higher),
                "--baseline", str(base)).returncode == 0
    data = json.loads(base.read_text(encoding="utf-8"))
    assert data["totals"]["percent_covered"] == 85.0


def test_gate_fails_closed(tmp_path):
    base = _baseline(tmp_path)
    good = _coverage(tmp_path, "good.json")
    # Missing baseline / missing coverage / corrupt JSON: fail, never pass.
    assert _run("check", "--coverage", str(good), "--baseline",
                str(tmp_path / "absent.json")).returncode != 0
    assert _run("check", "--coverage", str(tmp_path / "absent.json"),
                "--baseline", str(base)).returncode != 0
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    assert _run("check", "--coverage", str(corrupt),
                "--baseline", str(base)).returncode != 0
    # A line-only report (branch coverage off) must not satisfy the gate:
    # that is how a statement-only 86 could masquerade as the combined number.
    line_only = _coverage(tmp_path, "line.json", combined=86.16940099198779,
                          branch_coverage=False)
    assert _run("check", "--coverage", str(line_only),
                "--baseline", str(base)).returncode != 0
    # A report measured over a different scope must not satisfy the gate.
    wrong_scope = _coverage(tmp_path, "scope.json",
                            files={"tools/roadmap.py": {}})
    assert _run("check", "--coverage", str(wrong_scope),
                "--baseline", str(base)).returncode != 0
    # A hand-lowered floor in the baseline file fails closed: floors must
    # be the truncation of the recorded measured totals.
    tampered = json.loads(base.read_text(encoding="utf-8"))
    tampered["floors"]["percent_covered"] = 82.0
    bad_base = tmp_path / "tampered-baseline.json"
    bad_base.write_text(json.dumps(tampered), encoding="utf-8")
    assert _run("check", "--coverage", str(good),
                "--baseline", str(bad_base)).returncode != 0
