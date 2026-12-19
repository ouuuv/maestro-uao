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

Cross-replica, scheduler wakes travel on the dedicated ``uao_sched`` NOTIFY
channel, separate from ``uao_ready``: ``submit``/``complete`` dirty a workflow
but make nothing claimable, so they must not wake other replicas' lease polls
(empty claim queries -- the CPU regression the first version of this change
shipped, by reusing the ready broadcast). ``_wakes`` calls (fail/decide/
control/reconcile) emit exactly one broadcast, the ready one, whose listeners
wake their scheduler as well. Event-driven passes are light (one query for
dirtied workflows; lease recovery/node expiry/hooks/relay stay at tick
cadence) and coalesced, so a burst of events is one pass, not one per event.
"""
import time

from uao.distributed.auth import Principal
from uao.distributed.db import Database
from uao.distributed.harness import LocalCluster, wait_for
from uao.distributed.migrations import migrate
from uao.distributed.service import Config, Service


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


def _bare_service(dsn):
    db = Database(dsn)
    migrate(db, partitions=4)
    svc = Service(db, "cp-test", _cfg())
    svc.leases.tick()  # sole member: acquires every partition, as a lone replica would
    assert len(svc.leases.held) == 4
    return svc


def test_scheduler_broadcast_is_separate_from_ready_and_wakes_broadcasts_once(dsn):
    svc = _bare_service(dsn)
    counts = {"ready": 0, "sched": 0, "local": 0}
    svc.ready_broadcast = lambda: counts.__setitem__("ready", counts["ready"] + 1)
    svc.scheduler_broadcast = lambda: counts.__setitem__("sched", counts["sched"] + 1)
    svc.scheduler_wake = lambda: counts.__setitem__("local", counts["local"] + 1)
    alice = Principal("user", "alice", "acme", ("submitter", "operator"))

    # submit (_schedules): scheduler-only broadcast, lease polls elsewhere stay asleep
    wid = svc.submit(alice, {"name": "w", "tasks": [{"name": "a", "capability": "echo"}]})["workflow_id"]
    assert counts == {"ready": 0, "sched": 1, "local": 1}, counts

    # control (_wakes): exactly one broadcast in total -- the ready one, whose
    # listeners also wake their scheduler; no second scheduler broadcast
    svc.control(alice, wid, "pause")
    assert counts == {"ready": 1, "sched": 1, "local": 2}, counts
    svc.control(alice, wid, "resume")
    assert counts == {"ready": 2, "sched": 1, "local": 3}, counts


def test_light_pass_promotes_but_leaves_time_based_sweeps_to_full_pass(dsn):
    svc = _bare_service(dsn)
    alice = Principal("user", "alice", "acme", ("submitter",))
    wid = svc.submit(alice, {"name": "w", "tasks": [
        {"name": "a", "capability": "echo"}, {"name": "b", "capability": "echo", "deps": ["a"]}]})["workflow_id"]

    stats = svc.scheduler_pass(light=True)
    assert stats["light"] == 1 and stats["workflows"] == 1
    tasks = {t["name"]: t for t in svc.get_workflow(alice, wid)["tasks"]}
    assert tasks["a"]["status"] == "READY" and tasks["b"]["status"] == "PENDING"

    # an expired lease is a time-based sweep: a light pass must not recover it
    # (that per-partition scan on every event was the CPU cost), a full pass must
    with svc.db.tx(lock=True) as c:
        c.execute("UPDATE tasks SET status='RUNNING', lease_owner='gone', lease_until=? WHERE task_id=?",
                  (time.time() - 10, tasks["a"]["task_id"]))
        c.execute("UPDATE workflows SET dirty=1 WHERE workflow_id=?", (wid,))
    assert svc.scheduler_pass(light=True)["recovered"] == 0
    assert svc.get_task(alice, tasks["a"]["task_id"])["status"] == "RUNNING"
    assert svc.scheduler_pass()["recovered"] == 1
    assert svc.get_task(alice, tasks["a"]["task_id"])["status"] == "READY"
    assert svc.metrics["scheduler_light_passes"] == 2


def test_event_burst_is_coalesced_into_few_light_passes(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(scheduler_coalesce_s=0.5), tick_s=30.0)
    try:
        alice = c.token("acme", ["submitter"])
        n0 = c.cps[0].svc.metrics["scheduler_passes"]
        wids = [alice.post("/v1/workflows", {"name": f"burst-{i}", "tasks": [
            {"name": "a", "capability": "echo"}]})["workflow_id"] for i in range(10)]
        # every workflow is promoted promptly despite the 30 s tick and the coalesce window
        wait_for(lambda: all(alice.get(f"/v1/workflows/{w}")["tasks"][0]["status"] == "READY" for w in wids),
                 10, msg="burst promoted")
        passes = c.cps[0].svc.metrics["scheduler_passes"] - n0
        # one pass for the first wake plus one coalesced pass for the rest of the
        # burst (slack for a pass already in flight); not one pass per submit
        assert passes <= 4, passes
    finally:
        c.close()


def test_scheduler_wake_reaches_partition_owner_on_other_replica_postgresql(pg_dsn, tmp_path):
    # A workflow submitted to replica 0 whose partition replica 1 owns can only be
    # promoted/finished quickly if the uao_sched NOTIFY wakes replica 1's scheduler
    # (and uao_ready then wakes the waiting lease poll) -- provided no tick-cadence
    # pass can do the promotion instead, so tick_s=30 during the measured phase.
    #
    # Setup needs the opposite cadence, and conflating the two is what made this
    # test fail in CI ("replica 1 holds no partition") before it exercised the
    # channel at all: replica 0 starts first and, as the sole live member,
    # acquires all 4 partitions; it releases the surplus only on a later
    # leases.tick(), once replica 1 is a live member and the fair share drops
    # to 2. With tick_s=30 from the start both loops park for ~30 s before that
    # redistribution can happen (partition_ttl=30 does not help: expiry alone
    # moves nothing while both loops sleep). So distribute first on a short
    # tick, wait for actual ownership on both replicas, then raise tick_s to
    # 30 and let both loops re-park -- their last full pass is then recent, so
    # the next full (tick) pass is ~30 s away and only wake-driven light passes
    # can advance the workflows below. lease_recheck_s=30 throughout, so the
    # lease poll likewise cannot be rescued by its recheck fallback.
    cfg = _cfg(partition_ttl=30.0, node_ttl=30.0, lease_recheck_s=30.0)
    c = LocalCluster(pg_dsn, str(tmp_path), replicas=2, config=cfg, tick_s=0.25)
    try:
        assert wait_for(lambda: all(cp.listening for cp in c.cps), 10, msg="both replicas LISTENing")
        try:
            wait_for(lambda: c.cps[0].svc.leases.held and c.cps[1].svc.leases.held, 15,
                     msg="partitions distributed across both replicas")
        except TimeoutError as e:
            raise AssertionError(
                "partitions not distributed across replicas within 15s: "
                f"replica 0 holds {sorted(c.cps[0].svc.leases.held)}, "
                f"replica 1 holds {sorted(c.cps[1].svc.leases.held)} "
                "(cross-replica uao_sched path cannot be exercised)") from e
        for cp in c.cps:
            cp.tick_s = 30.0
        time.sleep(1.0)  # > setup tick: both loops re-park on the long timeout
        other_parts = set(c.cps[1].svc.leases.held)
        assert other_parts, "replica 1 holds no partition after re-parking on tick_s=30"
        c.worker("acme", ["echo"], concurrency=2, poll_wait_s=10.0)
        alice = c.token("acme", ["submitter"])
        time.sleep(1.0)  # worker enrolled and long-polling
        cross = 0
        for i in range(12):
            t0 = time.time()
            wid = alice.post("/v1/workflows", {"name": f"sched-x-{i}", "tasks": [
                {"name": "a", "capability": "echo"}, {"name": "b", "capability": "echo", "deps": ["a"]}]},
                )["workflow_id"]
            w = c.wait_workflow(alice, wid, timeout=15)
            dt = time.time() - t0
            assert w["status"] == "SUCCEEDED" and dt < 5.0, f"workflow {i} took {dt:.2f}s with tick_s=30"
            cross += w["part"] in other_parts
        assert cross >= 1, "no workflow landed on replica 1's partitions; cross-replica path not exercised"
        # the partitions counted as cross-replica must have stayed replica 1's
        # for the whole measured phase, or the count above proves nothing
        assert other_parts <= set(c.cps[1].svc.leases.held), (
            f"replica 1 lost partitions during measurement: had {sorted(other_parts)}, "
            f"now holds {sorted(c.cps[1].svc.leases.held)}")
    finally:
        c.close()
