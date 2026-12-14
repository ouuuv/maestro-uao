"""One lease long-poll per worker that asks for all free slots (UAO-X10-007 part 2, ADR-0026).

Before, a worker with max_concurrency=N ran N lease long-polls; every readiness notification woke all of them
and they raced for the same task (115 lease-candidate queries/s for ~10 tasks/s on PostgreSQL). Now a single
dispatcher requests max_tasks = free slots and runs each leased task on its own thread:

* idle: a concurrency-8 worker costs the claim queries of one poll, not eight;
* a burst fills every slot (tasks really run concurrently) and never exceeds max_concurrency;
* draining waits for a task that was leased but whose thread has not registered yet (in-flight counter).
"""
import threading
import time

from uao.distributed.harness import LocalCluster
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
        calls.append(k.get("max_tasks"))
        return orig(*a, **k)
    cp.svc.claim = counting
    return calls


class Probe:
    """Handler that sleeps and records how many invocations overlap."""

    def __init__(self, hold_s: float):
        self.hold_s, self.now, self.peak, self.done = hold_s, 0, 0, 0
        self.lock = threading.Lock()

    def __call__(self, ctx):
        with self.lock:
            self.now += 1
            self.peak = max(self.peak, self.now)
        time.sleep(self.hold_s)
        with self.lock:
            self.now -= 1
            self.done += 1
        return {"ok": True}


def test_idle_worker_keeps_one_lease_poll(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(lease_recheck_s=0.5))
    try:
        calls = _count_claims(c.cps[0])
        w = c.worker("acme", ["echo"], concurrency=8, poll_wait_s=1.0)
        time.sleep(1.0)
        n0, r0 = len(calls), w.stats["lease_requests"]
        time.sleep(3.0)
        idle, requests = len(calls) - n0, w.stats["lease_requests"] - r0
        # one poll at a time: ~3 lease requests and ~2 rechecks each in 3 s. Eight pollers did >= 8x that (~50).
        assert 1 <= requests <= 5, requests
        assert 1 <= idle <= 15, idle
        assert set(calls[n0:]) == {8}, set(calls[n0:])  # the single poll asks for every free slot
    finally:
        c.close()


def test_burst_fills_all_slots_without_exceeding_concurrency(dsn, tmp_path):
    probe = Probe(hold_s=1.0)
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(lease_recheck_s=0.5))
    try:
        c.worker("acme", ["probe"], concurrency=4, poll_wait_s=1.0, handlers={"probe": probe})
        alice = c.token("acme", ["submitter"])
        time.sleep(1.0)
        t0 = time.time()
        wids = [alice.post("/v1/workflows", {"name": f"burst-{i}", "tasks": [
            {"name": "p", "capability": "probe", "input": {"i": i}}]})["workflow_id"] for i in range(8)]
        for wid in wids:
            assert c.wait_workflow(alice, wid, timeout=30)["status"] == "SUCCEEDED"
        dt = time.time() - t0
        assert probe.done == 8
        assert probe.peak == 4, probe.peak  # all slots used, never more than max_concurrency
        # 8 x 1 s tasks on 4 slots: ~2 s of work. Serial execution would take >= 8 s.
        assert dt < 6.0, dt
    finally:
        c.close()


def test_drain_waits_for_leased_task_before_its_thread_registers(dsn, tmp_path):
    probe = Probe(hold_s=0.5)
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(lease_recheck_s=0.5))
    try:
        w = c.worker("acme", ["probe"], concurrency=2, poll_wait_s=1.0, handlers={"probe": probe})
        alice = c.token("acme", ["submitter"])
        time.sleep(1.0)
        started = threading.Event()
        gate = threading.Event()
        orig = w._execute

        def delayed(task):  # the dispatcher has leased the task; its thread has not reached self.running yet
            started.set()
            gate.wait(5)
            orig(task)
        w._execute = delayed
        wid = alice.post("/v1/workflows", {"name": "drain", "tasks": [
            {"name": "p", "capability": "probe", "input": {}}]})["workflow_id"]
        assert started.wait(10)
        assert not w.running and w._inflight == 1
        drainer = threading.Thread(target=w.drain_and_stop, kwargs={"timeout": 20})
        drainer.start()
        time.sleep(0.5)
        assert drainer.is_alive(), "drain returned while a leased task had not run"
        gate.set()
        drainer.join(20)
        assert not drainer.is_alive()
        assert probe.done == 1
        assert c.wait_workflow(alice, wid, timeout=15)["status"] == "SUCCEEDED"
    finally:
        c.close()
