"""A1378-M-022/M-029..M-033: benchmark honesty, repeats, mutation tool.

Fail-before on ab6215e (probe): bench_registry had a literal k=20_000 spread
regardless of --invocations, rss_delta_mb=-47.3 was published with no warning
field, no methodology/limits in the output, no repeats/CI95, no invoke
percentiles, and no mutation tool existed.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


scale = _load("uao_scale_bench", "benchmarks/scale.py")
mutation = _load("uao_mutation_check", "tools/mutation_check.py")


# --- M-029: negative RSS delta is named, never published bare ----------------

def test_negative_rss_delta_warns():
    warning = scale.rss_delta_warning(-513.2)
    assert warning and "negative rss_delta_mb" in warning
    assert "fresh process" in warning


def test_nonnegative_rss_delta_has_no_warning():
    assert scale.rss_delta_warning(0.0) is None
    assert scale.rss_delta_warning(12.5) is None


async def test_bench_agents_output_names_rss_warning_field(monkeypatch):
    readings = iter([100.0, 90.0])  # forced negative delta: warning must fire
    monkeypatch.setattr(scale, "rss_mb", lambda: next(readings))
    out = await scale.bench_agents(20, 25)
    assert out["rss_delta_mb"] == -10.0
    assert out["rss_delta_warning"] and "negative" in out["rss_delta_warning"]
    assert out["distinct_touched_agents"] == 20
    assert out["rss_before_mb"] == 100.0 and out["rss_after_mb"] == 90.0


# --- M-030: option semantics --------------------------------------------------

async def test_spread_invocations_parameter_controls_count():
    out = await scale.bench_registry(2000, spread=17)
    assert out["spread_invocations"] == 17
    assert out["spread_ok"] == 17
    assert out["distinct_spread_capabilities"] == 17


def test_invocations_is_deprecated_alias_for_messages():
    args = scale.build_parser().parse_args(["--invocations", "200000"])
    assert scale.resolve_messages(args) == 200_000
    assert args.spread_invocations == 20_000  # untouched by the alias
    help_text = scale.build_parser().format_help()
    assert "deprecated alias for --messages" in help_text
    assert "spread" in help_text


def test_messages_and_alias_disagreement_refused():
    args = scale.build_parser().parse_args(["--messages", "10", "--invocations", "11"])
    with pytest.raises(SystemExit):
        scale.resolve_messages(args)


def test_nonpositive_sizes_refused():
    with pytest.raises(SystemExit):
        scale.build_parser().parse_args(["--capabilities", "0"])


# --- M-031: methodology limits declared; production-like removes shortcuts ----

def test_methodology_declares_upper_bound_shortcuts():
    m = scale.methodology(production_like=False)
    assert m["mode"].startswith("upper-bound")
    assert "register_many(activate=True)" in m["registration"]
    assert m["audit_invocations"] is False
    assert m["agent_persist_each"] is False
    assert "shared lambda" in m["handlers"]
    assert any("not a production" in limit for limit in m["limits"])


def test_methodology_production_like_removes_shortcuts():
    m = scale.methodology(production_like=True)
    assert m["audit_invocations"] is True
    assert m["agent_persist_each"] is True
    assert "lifecycle" in m["registration"]
    assert "distinct handler" in m["handlers"]


async def test_production_like_registry_still_invokes():
    out = await scale.bench_registry(2000, spread=9, production_like=True)
    assert out["spread_ok"] == 9


# --- M-032: percentiles, warmup, repeats with CI95 ----------------------------

def test_percentile_nearest_rank():
    values = list(range(1, 101))
    assert scale.percentile(values, 50) == 50
    assert scale.percentile(values, 95) == 95
    assert scale.percentile(values, 99) == 99
    with pytest.raises(ValueError):
        scale.percentile([], 50)


def test_summarize_reports_ci95():
    s = scale.summarize([10.0, 12.0, 14.0])
    assert s["n"] == 3 and s["mean"] == 12.0 and s["stdev"] == 2.0
    assert s["ci95"][0] < 12.0 < s["ci95"][1]


def test_summarize_single_run_has_no_fabricated_interval():
    s = scale.summarize([10.0])
    assert s == {"n": 1, "mean": 10.0, "stdev": None, "ci95": None}


def test_summarize_runs_aggregates_sections():
    runs = [{"registry": {"spread_per_sec": 100, "note": "x"},
             "virtual_agents": {"messages_per_sec": 50}, "workflow": {}},
            {"registry": {"spread_per_sec": 120},
             "virtual_agents": {"messages_per_sec": 70}, "workflow": {}}]
    summary = scale.summarize_runs(runs)
    assert summary["registry"]["spread_per_sec"]["mean"] == 110.0
    assert summary["registry"]["spread_per_sec"]["ci95"][0] < 110.0
    assert "note" not in summary["registry"]


async def test_registry_reports_invoke_and_select_percentiles():
    out = await scale.bench_registry(2000, spread=25, warmup_queries=5)
    for key in ("select_p50_ms", "select_p95_ms", "select_p99_ms",
                "invoke_p50_ms", "invoke_p95_ms", "invoke_p99_ms"):
        assert out[key] >= 0
    assert out["select_warmup_queries"] == 5
    assert out["select_queries"] == 2000 and out["select_scan_limit"] == 2000


def test_repeats_run_in_fresh_subprocesses(monkeypatch, capsys):
    calls = []

    class _Proc:
        returncode = 0
        stderr = ""
        stdout = ('{"runs": [{"registry": {"spread_per_sec": 10},'
                  ' "virtual_agents": {}, "workflow": {}}]}')

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return _Proc()

    monkeypatch.setattr(scale.subprocess, "run", fake_run)
    res = scale.main(["--capabilities", "10", "--agents", "10", "--messages", "10",
                      "--spread-invocations", "5", "--repeats", "3"])
    calls = [c for c in calls if any(str(x).endswith('scale.py') for x in c)]
    assert len(calls) == 3
    assert all("--repeats" in cmd and cmd[cmd.index("--repeats") + 1] == "1" for cmd in calls)
    assert res["repeats"] == 3 and len(res["runs"]) == 3
    assert res["summary"]["registry"]["spread_per_sec"]["n"] == 3
    assert res["methodology"]["mode"].startswith("upper-bound")
    capsys.readouterr()


# --- M-033: documented limit, no invented fix ---------------------------------

def test_distributed_overhead_limit_documented_not_claimed_fixed():
    results = (ROOT / "benchmarks/RESULTS.md").read_text()
    assert "340" in results and "M-033" in results
    assert "لم يُصلح" in results or "لا إصلاح" in results


# --- M-022: mutation catalogue is valid and depth is reported -----------------

def test_mutation_catalogue_anchors_unique_and_tests_exist():
    assert mutation.validate_catalogue(ROOT) == []
    assert len(mutation.CATALOGUE) >= 6
    deep = [m for m in mutation.CATALOGUE if len(m["tests"]) >= 2]
    assert len(deep) >= 4  # most guards carry second-depth tests, by design


def test_mutation_apply_rejects_stale_anchor(tmp_path):
    (tmp_path / "f.py").write_text("x = 1\n")
    with pytest.raises(ValueError):
        mutation.apply_mutant(tmp_path, {"id": "t", "file": "f.py",
                                         "old": "absent", "new": "y", "tests": []})


def test_mutation_list_mode(capsys):
    assert mutation.main(["--list"]) == 0
    assert "principal-uniqueness" in capsys.readouterr().out


async def test_run_all_spread_parameter_reaches_registry(capsys):
    res = await scale.run_all(2000, 20, 25, spread=13)
    assert res["parameters"]["spread_invocations"] == 13
    assert res["registry"]["spread_invocations"] == 13
    assert res["registry"]["spread_ok"] == 13
    assert res["virtual_agents"]["messages"] == 25
    capsys.readouterr()


def test_summarize_ci95_uses_student_t_at_small_n():
    s = scale.summarize([10.0, 12.0])  # n=2: t(1)=12.706, not 1.96
    half = (s["ci95"][1] - s["ci95"][0]) / 2
    assert half > 12.0  # normal approx would give ~1.96


def test_mutation_baseline_failure_is_error_not_kill(tmp_path):
    mutant = {"id": "ghost", "guard": "g", "file": "tools/mutation_check.py",
              "old": "CATALOGUE", "new": "CATALOGUE",  # anchor present, test node absent
              "tests": ["tests/test_a1378_m4_tests_perf.py::test_no_such_node_xyz"]}
    assert mutation.validate_catalogue(ROOT, [mutant])  # node check catches it
    result = mutation.run_mutant(ROOT, mutant)
    assert result["depth"] == "error" and result["killed"] is False


async def test_bench_registry_refuses_tiny_fleet():
    with pytest.raises(ValueError, match=">= 200"):
        await scale.bench_registry(10, spread=5)
