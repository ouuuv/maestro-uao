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


def test_concurrent_claims_cannot_overshoot_capability_cap(pg_dsn):
    """Deterministic A/B interleaving for the UAO-X10-008 quota race (PostgreSQL).

    Candidate rows are locked FOR UPDATE SKIP LOCKED, so two claims whose
    candidate sets overlap cannot overshoot; the race needs disjoint candidate
    sets, e.g. task 2 is promoted to READY only after claim A already locked
    task 1. Staged exactly that way: claim A is parked inside ``_quotas``
    (called after the per-tenant advisory lock, before the RUNNING count) while
    task 2 is submitted and promoted, then claim B starts. Without the advisory
    lock B counts cap_running == 0 (A has not committed) and grants task 2 --
    peak 2 at limit 1. With it B blocks on the lock until A commits, then counts
    1 and grants nothing. Verified as an A/B: disabling the lock makes this
    test grant 2 (see TEST_EVIDENCE/phase4/load/x10-008/README.md).
    """
    from uao.distributed.auth import Principal
    from uao.distributed.service import Config, Service

    cfg = Config(partitions=4, partition_ttl=2.0, node_ttl=60.0)
    svc = Service(Database(pg_dsn), "cp-a", cfg)
    migrate(svc.db, partitions=4)
    svc.leases.tick()
    admin = Principal("user", "admin", "*", ("platform_admin",))
    tenant_admin = Principal("user", "ta", "acme", ("tenant_admin",))
    alice = Principal("user", "alice", "acme", ("submitter",))
    svc.set_quotas(admin, "acme", {"max_running_per_capability": {"sleep": 1}})
    nodes = []
    for _ in range(2):
        tok = svc.create_enrollment_token(tenant_admin, tenant="acme", pool="default")["token"]
        node = svc.enroll({"enrollment_token": tok, "capabilities": ["sleep"],
                           "max_concurrency": 2, "version": "1"})
        nodes.append(Principal("node", node["node_id"], "acme"))

    def submit_sleep(name):
        svc.submit(alice, {"name": name, "tasks": [
            {"name": "t", "capability": "sleep", "input": {"seconds": 30}, "timeout_s": 60}]})
        svc.scheduler_pass()

    submit_sleep("w0")
    assert svc.db.query_one("SELECT COUNT(*) AS n FROM tasks WHERE status='READY'")["n"] == 1

    replica_a = Service(Database(pg_dsn), "cp-a", cfg)
    replica_b = Service(Database(pg_dsn), "cp-b", cfg)
    entered, release = threading.Event(), threading.Event()
    orig_tx = replica_a.db.tx
    tx_calls = []

    def gated_tx(*args, **kwargs):
        # claim() opens a node-check tx first, then the claim tx; park the claim
        # tx after its body (grant made, advisory lock held) but before commit.
        tx_calls.append(1)
        cm = orig_tx(*args, **kwargs)
        if len(tx_calls) < 2:
            return cm

        class _Parked:
            def __enter__(self):
                return cm.__enter__()

            def __exit__(self, *exc):
                entered.set()
                assert release.wait(timeout=15), "test staging failed to release claim A"
                return cm.__exit__(*exc)

        return _Parked()

    replica_a.db.tx = gated_tx
    granted, errors = [], []

    def claim(replica, node):
        try:
            granted.extend(replica.claim(node, max_tasks=1))
        except Exception as exc:  # surfaced by the assertion below, not swallowed
            errors.append(repr(exc))

    thread_a = threading.Thread(target=claim, args=(replica_a, nodes[0]), name="claim-a")
    thread_a.start()
    assert entered.wait(timeout=15), "claim A never reached its pre-commit park"
    submit_sleep("w1")  # task 2 becomes READY while claim A holds task 1 uncommitted
    thread_b = threading.Thread(target=claim, args=(replica_b, nodes[1]), name="claim-b")
    thread_b.start()
    thread_b.join(timeout=2.0)  # without the lock B grants here; with it B is still blocked
    release.set()
    thread_a.join(timeout=30)
    thread_b.join(timeout=30)
    assert not errors and not thread_a.is_alive() and not thread_b.is_alive(), errors
    running = svc.db.query_one(
        "SELECT COUNT(*) AS n FROM tasks WHERE tenant_id='acme' AND capability='sleep'"
        " AND status='RUNNING'")["n"]
    assert len(granted) == 1 and running == 1, (granted, running)
