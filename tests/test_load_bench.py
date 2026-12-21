"""UAO-X10-003: the load benchmark computes correct percentiles and produces a complete, error-free
report against real control-plane and worker processes (SQLite; single host)."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("uao_load_bench", ROOT / "benchmarks" / "distributed_load.py")
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)


def test_nearest_rank_percentiles():
    xs = [float(i) for i in range(1, 101)]
    assert (load.pct(xs, 50), load.pct(xs, 95), load.pct(xs, 99), load.pct(xs, 100)) == (50, 95, 99, 100)
    assert load.pct([7.0], 99) == 7.0 and load.pct([], 50) is None
    assert load.pct([3.0, 1.0, 2.0], 50) == 2.0  # input order does not matter
    s = load.summary([0.001, 0.002, 0.003, 0.004])
    assert s["n"] == 4 and s["p50_ms"] == 2.0 and s["p99_ms"] == 4.0 and s["max_ms"] == 4.0


def test_small_load_run_reports_orchestration_separately(tmp_path):
    out = tmp_path / "load.json"
    rc = load.main(["--rates", "3", "--duration", "2", "--work-s", "0.05", "--workers", "1",
                    "--workdir", str(tmp_path / "w"), "--pg-dsn", "", "-o", str(out)])
    doc = json.loads(out.read_text())
    assert rc == 0
    env = doc["environment"]
    assert env["hosts"] == 1 and env["backend"] == "sqlite"
    (step,) = doc["steps"]
    assert step["submitted"] == 6 and step["statuses"] == {"SUCCEEDED": 6}
    assert step["submit_errors"] == 0 and step["not_terminal_after_drain"] == 0
    for key in ("submit", "e2e", "orchestration_overhead", "dispatch_wait", "dependency_handoff"):
        assert step[key]["n"] == 6 and step[key]["p50_ms"] <= step[key]["p95_ms"] <= step[key]["p99_ms"]
    # e2e = known capability time + orchestration overhead, sample by sample
    assert abs(step["e2e"]["p50_ms"] - step["orchestration_overhead"]["p50_ms"] - 50.0) < 0.05
    assert step["e2e"]["p50_ms"] >= 50.0
    assert len(step["samples"]) == 6 and all("dispatch_s" in s for s in step["samples"])
    assert set(step["resources"]) == {"cp-1", "w-0"}


soak_spec = importlib.util.spec_from_file_location("uao_soak_bench", ROOT / "benchmarks" / "distributed_soak.py")
soak = importlib.util.module_from_spec(soak_spec)
soak_spec.loader.exec_module(soak)


def test_soak_slope_and_rss_series():
    assert soak.slope([0.0, 1.0, 2.0], [10.0, 12.0, 14.0]) == 2.0
    assert soak.slope([1.0, 1.0], [10.0, 12.0]) is None and soak.slope([1.0], [10.0]) is None
    samples = [{"t_s": float(t), "rss_mb": {"cp-1": 40.0 + t}} for t in range(30)]
    r = soak.rss_series(samples, "cp-1", warmup_s=0.0)
    assert r["n"] == 30 and r["first_mb"] == 40.0 and r["last_mb"] == 69.0
    assert r["mean_first_third_mb"] < r["mean_middle_third_mb"] < r["mean_last_third_mb"]
    assert r["slope_mb_per_min"] == 60.0


def test_small_soak_run_reports_rss_and_windows(tmp_path):
    out = tmp_path / "soak.json"
    rc = soak.main(["--rate", "5", "--duration", "4", "--work-s", "0.05", "--workers", "1",
                    "--windows", "2", "--warmup-s", "1", "--workdir", str(tmp_path / "w"),
                    "--pg-dsn", "", "-o", str(out)])
    doc = json.loads(out.read_text())
    assert rc == 0 and doc["work_id"] == "UAO-X10-006"
    assert doc["result"]["statuses"] == {"SUCCEEDED": 20}
    assert len(doc["windows"]) == 2 and all(w["n"] == 10 for w in doc["windows"])
    assert set(doc["rss"]) == {"cp-1", "w-0"}
    assert doc["rss"]["cp-1"]["n"] >= 2 and doc["rss_samples"]
    assert doc["result"]["orchestration_overhead"]["p50_ms"] >= 0


def test_worker_crash_recovery_is_bounded_by_lease_timeout(tmp_path):
    out = tmp_path / "load.json"
    rc = load.main(["--rates", "6", "--duration", "3", "--work-s", "1.0", "--workers", "2", "--task-timeout", "2",
                    "--kill-worker-step", "1", "--workdir", str(tmp_path / "w"), "--pg-dsn", "", "-o", str(out)])
    (step,) = json.loads(out.read_text())["steps"]
    assert rc == 0 and step["statuses"] == {"SUCCEEDED": 18}
    rec = step["recovery"]
    assert rec["orphaned_tasks"] >= 1 and rec["recovered_tasks"] == rec["orphaned_tasks"]
    # lease = timeout_s + 1 s grace; allow scheduler/reaper slack on a loaded single host
    assert all(t["completed_after_s"] <= t["timeout_s"] + 1.0 + 4.0 for t in rec["tasks"])
    assert "w-0" not in step["resources"] or step["resources"]["w-0"]["rss_mb"] is None


def test_kill_thread_failure_is_recorded_not_swallowed():
    """If the kill thread dies (e.g. KeyError: worker already gone), the error is
    recorded for the kill-step gate instead of vanishing or crashing on killed["at"]."""
    class FakeDb:
        def query_one(self, sql, params=()):
            return {"n": 1}

    class FakeCluster:
        def kill(self, name):
            raise KeyError(name)

    killed = {}
    load.kill_worker_when_running(FakeDb(), FakeCluster(), "node-1", "w-0", killed)
    assert killed["waited_for_running"] is True
    assert "at" not in killed
    assert killed["error"].startswith("KeyError"), killed

    class OkCluster:
        def __init__(self):
            self.killed = []

        def kill(self, name):
            self.killed.append(name)

    pc, killed = OkCluster(), {}
    load.kill_worker_when_running(FakeDb(), pc, "node-1", "w-0", killed)
    assert pc.killed == ["w-0"] and killed["waited_for_running"] is True and "at" in killed
    assert "error" not in killed
