"""Lease long-polls sleep until tasks may be claimable instead of re-querying every 50 ms (UAO-X10-007, ADR-0024).

* idle: a waiting worker poll costs a bounded number of claim queries (one per lease_recheck_s), not ~20/s;
* readiness wakes a waiting poll: with lease_recheck_s=30 and wait_s=10, a task made READY is still claimed
  within ~1 s, which only the notification can achieve;
* PostgreSQL, two replicas: a task made READY by the replica that owns its partition wakes a poll that is
  waiting on the other replica (LISTEN/NOTIFY). SQLite is single-replica by design (ADR-0006), so that case is
  PostgreSQL-only.
"""
import time

from uao.distributed.harness import LocalCluster, wait_for
from uao.distributed.service import Config


def _cfg(**kw):
    base = dict(partitions=4, partition_ttl=2.0, node_ttl=4.0, retry_base_s=0.05, allow_private_webhooks=True,
                outbox_backoff_s=0.02)
    base.update(kw)
    return Config(**base)


def _count_claims(cp):
    calls = []
    orig = cp.svc.claim

    def counting(*a, **k):
        calls.append(time.time())
        return orig(*a, **k)
    cp.svc.claim = counting
    return calls


def test_idle_long_poll_does_not_busy_poll(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(lease_recheck_s=0.5))
    try:
        calls = _count_claims(c.cps[0])
        c.worker("acme", ["echo"], concurrency=1, poll_wait_s=2.0)
        time.sleep(1.0)  # enrolled and polling
        n0 = len(calls)
        time.sleep(3.0)
        idle = len(calls) - n0
        # one poller, 3 s: ~6 rechecks + ~2 new polls; the previous 50 ms loop did ~60
        assert 1 <= idle <= 15, idle
    finally:
        c.close()


def test_ready_task_wakes_waiting_poll(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(lease_recheck_s=30.0))
    try:
        c.worker("acme", ["echo"], concurrency=1, poll_wait_s=10.0)
        alice = c.token("acme", ["submitter"])
        time.sleep(1.5)  # the worker's poll is now waiting (deadline ~10 s, recheck 30 s)
        for i in range(3):
            t0 = time.time()
            wid = alice.post("/v1/workflows", {"name": f"wake-{i}", "tasks": [
                {"name": "a", "capability": "echo", "input": {"i": i}}]})["workflow_id"]
            w = c.wait_workflow(alice, wid, timeout=15)
            dt = time.time() - t0
            assert w["status"] == "SUCCEEDED"
            assert dt < 3.0, f"workflow {i} took {dt:.2f}s: the waiting poll was not woken"
            time.sleep(0.5)  # let the worker go back to waiting
    finally:
        c.close()


def test_ready_on_other_replica_wakes_poll_postgresql(pg_dsn, tmp_path):
    c = LocalCluster(pg_dsn, str(tmp_path), replicas=2, config=_cfg(lease_recheck_s=30.0))
    try:
        assert all(cp.listening for cp in c.cps) or wait_for(lambda: all(cp.listening for cp in c.cps), 10)
        polled = c.cps[0]
        calls = _count_claims(polled)
        # the worker talks to replica 0 only
        tok = c.enrollment("acme")
        from uao.distributed.worker import Worker, WorkerConfig
        import tempfile
        w = Worker(WorkerConfig(cp_urls=[polled.url], state_dir=tempfile.mkdtemp(dir=str(tmp_path)),
                                enrollment_token=tok, capabilities=["echo"], max_concurrency=1,
                                poll_wait_s=10.0, heartbeat_s=0.5, forward_s=0.2)).start_background()
        c.workers.append(w)
        alice = c.token("acme", ["submitter"])
        wait_for(lambda: calls, 10, msg="worker polling replica 0")
        time.sleep(1.0)
        other_parts = set(c.cps[1].svc.leases.held)
        assert other_parts, "replica 1 holds no partition"
        cross = 0
        for i in range(12):
            t0 = time.time()
            r = alice.post("/v1/workflows", {"name": f"x-{i}", "tasks": [
                {"name": "a", "capability": "echo", "input": {"i": i}}]})
            wf = c.wait_workflow(alice, r["workflow_id"], timeout=15)
            dt = time.time() - t0
            assert wf["status"] == "SUCCEEDED"
            assert dt < 3.0, f"workflow {i} (part {wf['part']}) took {dt:.2f}s"
            cross += wf["part"] in other_parts
            time.sleep(0.5)
        assert cross >= 1, "no workflow landed on replica 1's partitions; cross-replica path not exercised"
    finally:
        c.close()
