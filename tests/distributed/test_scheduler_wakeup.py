"""Event-driven scheduler wakeup (UAO-X10-006).

Dependency promotion and workflow finish happen only in ``scheduler_pass``.
Before this change the control-plane loop ran that pass on a fixed tick
(0.25 s in production processes), so every workflow paid up to a tick of
dispatch wait and every dependency hand-off paid ~tick minus the upstream
task's runtime (measured: hand-off mean 250.7/199.9/99.6 ms for upstream
work of 0/50/150 ms). ``submit``/``complete`` now wake the loop immediately;
the tick remains the fallback for retries, deadlines and lease recovery.

With ``tick_s=30`` a 2-task chain can only finish quickly if the wakeups
work: on the old loop the first promotion alone would wait ~30 s.
"""
import time

from uao.distributed.harness import LocalCluster
from uao.distributed.service import Config


def _cfg(**kw):
    base = dict(partitions=4, partition_ttl=2.0, node_ttl=4.0, retry_base_s=0.05,
                allow_private_webhooks=True, outbox_backoff_s=0.02)
    base.update(kw)
    return Config(**base)


def test_submit_and_complete_wake_scheduler_despite_long_tick(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(), tick_s=30.0)
    try:
        c.worker("acme", ["sleep", "echo"], concurrency=2, poll_wait_s=2.0)
        alice = c.token("acme", ["submitter"])
        time.sleep(0.5)  # worker enrolled and long-polling; scheduler loop parked on the tick
        for i in range(3):
            t0 = time.time()
            wid = alice.post("/v1/workflows", {"name": f"wake-{i}", "tasks": [
                {"name": "work", "capability": "sleep", "input": {"seconds": 0.05}},
                {"name": "notify", "capability": "echo", "deps": ["work"]}]})["workflow_id"]
            w = c.wait_workflow(alice, wid, timeout=10)
            dt = time.time() - t0
            assert w["status"] == "SUCCEEDED"
            assert dt < 3.0, f"chain {i} took {dt:.2f}s with tick_s=30: scheduler was not woken"
    finally:
        c.close()


def test_idle_scheduler_does_not_busy_loop(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(), tick_s=0.25)
    try:
        time.sleep(0.5)
        n0 = c.cps[0].svc.metrics["scheduler_passes"]
        time.sleep(2.0)
        passes = c.cps[0].svc.metrics["scheduler_passes"] - n0
        # tick cadence only: ~8 passes in 2 s, not a spin loop
        assert 1 <= passes <= 20, passes
    finally:
        c.close()
