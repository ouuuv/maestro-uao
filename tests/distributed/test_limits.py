"""Resource limits: budgets, per-capability concurrency, backpressure (B-11, THR-EXHAUST)."""
import threading
import time

import pytest

from uao.distributed import limits
from uao.distributed.db import Database
from uao.distributed.harness import LocalCluster, wait_for
from uao.distributed.http import HTTPError
from uao.distributed.migrations import migrate


def test_charge_is_atomic_under_concurrency(dsn):
    db = Database(dsn)
    migrate(db)
    ok, rejected = [], []

    def one():
        d = Database(dsn)
        for _ in range(10):
            try:
                with d.tx(lock=True) as c:
                    limits.charge(c, "acme", "cost", 1.0, 25.0)
                ok.append(1)
            except limits.LimitExceeded:
                rejected.append(1)

    ts = [threading.Thread(target=one) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    with db.tx() as c:
        assert limits.used(c, "acme", "cost") == 25.0
    assert len(ok) == 25 and len(rejected) == 15


def test_cost_budget_and_capability_concurrency(dsn, tmp_path):
    cl = LocalCluster(dsn, str(tmp_path))
    try:
        cl.admin.post("/v1/admin/tenants/acme/quotas", {"max_cost_per_day": 5, "max_running_per_capability":
                                                         {"sleep": 1}, "max_queued_tasks": 50})
        c = cl.token("acme", ["submitter"])
        c.post("/v1/workflows", {"name": "a", "tasks": [{"name": "t", "capability": "echo", "cost": 3}]})
        with pytest.raises(HTTPError) as e:
            c.post("/v1/workflows", {"name": "b", "tasks": [{"name": "t", "capability": "echo", "cost": 3}]})
        assert e.value.status == 429 and e.value.code == "budget_exceeded"
        # per-capability concurrency: 4 sleep tasks, 2 workers x 2 slots, but at most 1 RUNNING at a time
        cl.worker("acme", ["sleep"], concurrency=2)
        cl.worker("acme", ["sleep"], concurrency=2)
        wid = c.post("/v1/workflows", {"name": "s", "tasks": [{"name": f"s{i}", "capability": "sleep",
                                                                 "input": {"seconds": 0.4}} for i in range(4)]}
                     )["workflow_id"]
        peak = 0
        db = Database(cl.dsn)
        t0 = time.time()
        while time.time() - t0 < 20:
            n = db.query_one("SELECT COUNT(*) AS n FROM tasks WHERE workflow_id=? AND status='RUNNING'", (wid,))["n"]
            peak = max(peak, n)
            if c.get(f"/v1/workflows/{wid}")["status"] == "SUCCEEDED":
                break
            time.sleep(0.05)
        assert c.get(f"/v1/workflows/{wid}")["status"] == "SUCCEEDED" and peak == 1
        # backpressure
        with pytest.raises(HTTPError) as e:
            c.post("/v1/workflows", {"name": "big", "tasks": [{"name": f"t{i}", "capability": "nobody"}
                                                              for i in range(60)]})
        assert e.value.status == 429 and e.value.code == "backpressure"
        assert wait_for(lambda: True)
    finally:
        cl.close()
