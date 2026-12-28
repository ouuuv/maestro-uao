"""Doc-claim guards for audit-1378 batch b7 (A1378-H-015/H-020..H-022/H-027..H-030).

These assert that headline documents do not state claims stronger than the
measurement behind them: select latency must name its scan window, the
addressable-agent figure must name how many agents were actually touched,
agent memory must not be claimed proportional to active only (the default
MemoryStore retains every touched agent's state), the 0.733 holdout figure
must carry its sample size and confidence interval, and branch protection
must not be claimed as verified when it was not read live.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
RESULTS = (ROOT / "benchmarks" / "RESULTS.md").read_text(encoding="utf-8")
STATUS = (ROOT / "EXECUTION_STATUS.md").read_text(encoding="utf-8")


def test_select_latency_names_scan_window():
    # A1378-H-027: select was timed over 2,000 queries with scan_limit=2000;
    # the RESULTS table must say so next to the latency figure.
    assert "scan_limit" in RESULTS
    assert "2,000" in RESULTS


def test_agent_figure_names_touched_count():
    # A1378-H-028: 200,000 messages touched 200,000 of 1,000,000 addressable
    # agents; RESULTS must not present 1M as exercised.
    assert "200,000" in RESULTS
    assert "مُلمس" in RESULTS or "لُمست" in RESULTS or "touched" in RESULTS


def test_memory_not_claimed_proportional_to_active_only():
    # A1378-H-029: default MemoryStore retains state per touched agent.
    assert "الذاكرة ∝ النشط فقط" not in README
    assert "MemoryStore" in README


def test_holdout_accuracy_carries_interval():
    # A1378-H-022: 11/15 = 0.733 with Wilson 95% interval [0.480, 0.891].
    for doc in (README, STATUS):
        assert "0.733" in doc
        assert "0.480" in doc and "0.891" in doc


def test_branch_protection_not_claimed_verified():
    # A1378-H-015 (doc slice): protection settings were not read live by the
    # executor; the status file must not assert them as fact.
    assert "حماية main بفحوص مطلوبة" not in STATUS
    assert "غير مُتحقق" in STATUS or "لم تُقرأ" in STATUS
