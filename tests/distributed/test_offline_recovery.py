"""UAO-X10-005: early recovery of tasks leased to a silent node (ADR-0030).

Scaled time: node_ttl=1s while task timeout_s=30s, so lease expiry alone would
take ~31s. Early recovery is bounded by max(node_ttl, 3x5s renewal-silence
floor) + one scheduler tick = ~15s here (the floor, not node_ttl, dominates
when node_ttl <= 5s; see ADR-0030), with fencing unchanged: stale holders
get 409, non-idempotent tasks are never re-dispatched.
"""
import os
import sqlite3
import time

import pytest

from uao.distributed.db import Database
from uao.distributed.harness import LocalCluster, wait_for
from uao.distributed.http import Client, HTTPError
from uao.distributed.service import Config


@pytest.fixture
def fast(dsn, tmp_path):
    cfg = Config(partitions=4, partition_ttl=2.0, node_ttl=1.0, retry_base_s=0.05,
                 allow_private_webhooks=True, outbox_backoff_s=0.02)
    c = LocalCluster(dsn, str(tmp_path), config=cfg)
    yield c
    c.close()


def raw_node(cluster, caps):
    tok = cluster.enrollment("acme")
    node = Client(cluster.urls).post("/v1/nodes/enroll",
                                     {"enrollment_token": tok, "capabilities": caps})
    return node, Client(cluster.urls, node["node_token"])


def submit(client, cap="echo", **kw):
    task = {"name": "a", "capability": cap, "timeout_s": 30.0, "max_attempts": 3, **kw}
    return client.post("/v1/workflows", {"name": "x10-005", "tasks": [task]})["workflow_id"]


def lease(nc):
    return wait_for(lambda: nc.post("/v1/nodes/lease", {"wait_s": 1})["tasks"], 10)[0]


def node_status(cluster, node_id):
    return {n["node_id"]: n for n in cluster.admin.get("/v1/nodes")}[node_id]["status"]


def test_idempotent_task_recovered_early_not_lease_expiry(fast):
    c = fast.token("acme", ["submitter"])
    node, nc = raw_node(fast, ["echo"])
    wid = submit(c)
    leased = lease(nc)
    t0 = time.time()  # crash: no heartbeat, no renew, no report from here on
    good = fast.worker("acme", ["echo"])
    w = fast.wait_workflow(c, wid, timeout=20)
    elapsed = time.time() - t0
    assert w["status"] == "SUCCEEDED" and w["tasks"][0]["lease_owner"] == good.node_id
    assert w["tasks"][0]["attempts"] == 2
    assert elapsed < 20.0, f"recovery took {elapsed:.2f}s; lease expiry would be ~31s"
    assert "recovered early" in w["tasks"][0]["reason"]
    assert node_status(fast, node["node_id"]) == "OFFLINE"
    # fencing: the stale holder can neither renew nor complete over the new epoch
    assert w["tasks"][0]["lease_epoch"] > leased["lease_epoch"]
    for path, body in ((f"/v1/tasks/{leased['task_id']}/renew", {"lease_epoch": leased["lease_epoch"]}),
                       (f"/v1/tasks/{leased['task_id']}/complete",
                        {"lease_epoch": leased["lease_epoch"], "output": {"x": 1}})):
        with pytest.raises(HTTPError) as e:
            nc.post(path, body)
        assert e.value.status == 409


def test_non_idempotent_effect_raw_not_redispatched_after_early_recovery(fast, tmp_path, monkeypatch):
    sink = str(tmp_path / "effects.db")
    monkeypatch.setenv("UAO_EFFECT_SINK", sink)
    c = fast.token("acme", ["submitter", "operator"])
    node, nc = raw_node(fast, ["effect.raw"])
    wid = submit(c, cap="effect.raw", idempotent=False)
    leased = lease(nc)  # effect may or may not have happened; then the node goes silent
    t0 = time.time()
    task = wait_for(lambda: (lambda x: x if x["status"] == "NEEDS_RECONCILIATION" else None)(
        c.get(f"/v1/tasks/{leased['task_id']}")), 20)
    assert time.time() - t0 < 20.0, "reconciliation must not wait out the 30s lease"
    assert "non-idempotent" in task["reason"] and "recovered early" in task["reason"]
    # a replacement worker must never re-execute the raw effect automatically
    fast.worker("acme", ["effect.raw"])
    time.sleep(1.5)
    assert c.get(f"/v1/tasks/{leased['task_id']}")["status"] == "NEEDS_RECONCILIATION"
    assert not os.path.exists(sink) or sqlite3.connect(sink).execute(
        "SELECT COUNT(*) FROM effects").fetchone()[0] == 0
    # the original holder's late report still resolves it exactly once
    nc.post(f"/v1/tasks/{leased['task_id']}/complete",
            {"lease_epoch": leased["lease_epoch"], "output": {"applied": True}})
    dup = nc.post(f"/v1/tasks/{leased['task_id']}/complete",
                  {"lease_epoch": leased["lease_epoch"], "output": {"applied": True}})
    assert dup.get("duplicate") is True
    assert fast.wait_workflow(c, wid)["status"] == "SUCCEEDED"


def test_silent_draining_node_recovered_and_never_revived(fast):
    c = fast.token("acme", ["submitter", "operator"])
    node, nc = raw_node(fast, ["echo"])
    wid = submit(c)
    lease(nc)
    fast.admin.post(f"/v1/admin/nodes/{node['node_id']}/drain")
    t0 = time.time()  # drained node dies silently instead of finishing/deregistering
    good = fast.worker("acme", ["echo"])
    w = fast.wait_workflow(c, wid, timeout=20)
    assert time.time() - t0 < 20.0
    assert w["status"] == "SUCCEEDED" and w["tasks"][0]["lease_owner"] == good.node_id
    # drain intent survives silence: still DRAINING (not OFFLINE), and a heartbeat
    # racing back in does not revive it to ACTIVE or let it lease new work
    assert node_status(fast, node["node_id"]) == "DRAINING"
    assert nc.post("/v1/nodes/heartbeat", {"resources": {}})["status"] == "DRAINING"
    assert nc.post("/v1/nodes/lease", {"wait_s": 0})["tasks"] == []


def test_live_draining_node_with_fresh_heartbeat_keeps_its_lease(fast):
    c = fast.token("acme", ["submitter", "operator"])
    node, nc = raw_node(fast, ["echo"])
    wid = submit(c)
    leased = lease(nc)
    fast.admin.post(f"/v1/admin/nodes/{node['node_id']}/drain")
    # heartbeat keeps flowing past node_ttl while the task runs: no early recovery
    for _ in range(8):
        assert nc.post("/v1/nodes/heartbeat", {"resources": {}})["status"] == "DRAINING"
        time.sleep(0.25)
    task = c.get(f"/v1/tasks/{leased['task_id']}")
    assert task["status"] == "RUNNING" and task["lease_owner"] == node["node_id"]
    nc.post(f"/v1/tasks/{leased['task_id']}/complete",
            {"lease_epoch": leased["lease_epoch"], "output": {"ok": 1}})
    assert fast.wait_workflow(c, wid)["status"] == "SUCCEEDED"


def test_future_heartbeat_timestamp_does_not_trigger_early_recovery(fast):
    """Clock skew guard: an OFFLINE flag with a future last_heartbeat (written by a
    skewed replica) is not proof of silence; recovery waits for a stale timestamp."""
    c = fast.token("acme", ["submitter"])
    node, nc = raw_node(fast, ["echo"])
    wid = submit(c)
    leased = lease(nc)
    db = Database(fast.dsn)
    with db.tx() as cur:
        cur.execute("UPDATE nodes SET status='OFFLINE', last_heartbeat=? WHERE node_id=?",
                    (time.time() + 3600, node["node_id"]))
    time.sleep(1.5)  # several scheduler passes: must not recover on skewed evidence
    assert c.get(f"/v1/tasks/{leased['task_id']}")["status"] == "RUNNING"
    with db.tx() as cur:  # now genuinely stale: early recovery proceeds
        cur.execute("UPDATE nodes SET last_heartbeat=? WHERE node_id=?",
                    (time.time() - 60, node["node_id"]))
    good = fast.worker("acme", ["echo"])
    w = fast.wait_workflow(c, wid, timeout=20)
    assert w["status"] == "SUCCEEDED" and w["tasks"][0]["lease_owner"] == good.node_id


def test_worker_kill_recovers_well_below_timeout(fast):
    c = fast.token("acme", ["submitter"])
    victim = fast.worker("acme", ["sleep", "echo"])
    wid = c.post("/v1/workflows", {"name": "kill", "tasks": [
        {"name": "long", "capability": "sleep", "input": {"seconds": 30}, "timeout_s": 30.0,
         "max_attempts": 3}]})["workflow_id"]
    wait_for(lambda: c.get(f"/v1/workflows/{wid}")["tasks"][0]["status"] == "RUNNING", 10)
    t0 = time.time()
    victim.kill()
    fast.worker("acme", ["sleep", "echo"])
    # replacement re-runs the sleep from the start only if it claims it; give the
    # recovered attempt a short path by checking requeue, not full completion
    task = wait_for(lambda: (lambda x: x if x["attempts"] >= 2 else None)(
        c.get(f"/v1/workflows/{wid}")["tasks"][0]), 20)
    assert time.time() - t0 < 20.0, "requeue after kill must track the renewal floor, not timeout_s"
    assert task["lease_owner"] != victim.node_id


@pytest.mark.parametrize("idempotent", [True, False])
def test_dead_heartbeat_but_live_renewals_keep_lease(fast, idempotent):
    """Dual-silence guard (review 3.6): heartbeat and lease renewal run on
    independent worker threads and renew() does not touch last_heartbeat, so a
    dead/starved heartbeat thread with renewals still flowing is a LIVE task.
    Early recovery must not requeue it (idempotent) or push it into
    NEEDS_RECONCILIATION (non-idempotent) while renewals continue."""
    c = fast.token("acme", ["submitter", "operator"])
    node, nc = raw_node(fast, ["echo"])
    wid = submit(c, idempotent=idempotent)
    leased = lease(nc)
    # heartbeat stops here; renewals keep flowing well past node_ttl=1s
    for _ in range(12):
        nc.post(f"/v1/tasks/{leased['task_id']}/renew", {"lease_epoch": leased["lease_epoch"]})
        time.sleep(0.2)
    assert node_status(fast, node["node_id"]) == "OFFLINE"  # heartbeat silence was seen
    task = c.get(f"/v1/tasks/{leased['task_id']}")
    assert task["status"] == "RUNNING" and task["lease_owner"] == node["node_id"]
    assert task["lease_epoch"] == leased["lease_epoch"] and task["attempts"] == 1
    # the holder is still the holder: its report completes the workflow
    nc.post(f"/v1/tasks/{leased['task_id']}/complete",
            {"lease_epoch": leased["lease_epoch"], "output": {"ok": 1}})
    assert fast.wait_workflow(c, wid)["status"] == "SUCCEEDED"


def test_real_worker_dead_heartbeat_natural_renewal_cadence_keeps_lease(fast):
    """Reviewer reproduction: node_ttl=1s is BELOW the worker's natural renew
    interval clamp(timeout_s/3, 0.2, 5)=5s (timeout_s=30), so a renewal-silence
    threshold of node_ttl is crossed ~1s after claim, long before the first
    scheduled renewal at ~5s. A real Worker whose heartbeat thread is
    effectively dead (heartbeat_s=60: only the initial beat, none during the
    task) but whose _renew_loop runs untouched at its natural cadence is
    ALIVE: its non-idempotent sleep(8) must stay RUNNING (never
    NEEDS_RECONCILIATION) and complete on the original epoch. Before the
    renewal-silence floor max(node_ttl, 2x5s) this entered
    NEEDS_RECONCILIATION after ~1.2s while still executing."""
    c = fast.token("acme", ["submitter", "operator"])
    worker = fast.worker("acme", ["sleep"], heartbeat_s=60.0)
    wid = c.post("/v1/workflows", {"name": "x10-005-renew-floor", "tasks": [
        {"name": "long", "capability": "sleep", "input": {"seconds": 8},
         "timeout_s": 30.0, "max_attempts": 3, "idempotent": False}]})["workflow_id"]
    task = wait_for(lambda: (lambda x: x if x["status"] == "RUNNING" else None)(
        c.get(f"/v1/workflows/{wid}")["tasks"][0]), 10)
    assert task["lease_owner"] == worker.node_id
    lease_until0 = task["lease_until"]
    seen, offline_while_running, renewed = set(), False, False
    deadline = time.time() + 20
    while time.time() < deadline:
        task = c.get(f"/v1/tasks/{task['task_id']}")
        seen.add(task["status"])
        if task["status"] == "RUNNING":
            offline_while_running |= node_status(fast, worker.node_id) == "OFFLINE"
            renewed |= bool(task["lease_until"] and lease_until0
                            and task["lease_until"] > lease_until0 + 1.0)
        if task["status"] in ("SUCCEEDED", "FAILED", "NEEDS_RECONCILIATION"):
            break
        time.sleep(0.2)
    assert "NEEDS_RECONCILIATION" not in seen, f"live renewing task was recovered early: {seen}"
    assert offline_while_running, "heartbeat silence (node OFFLINE) was never observed while RUNNING"
    assert renewed, "natural-cadence renewal (~5s) never extended lease_until"
    assert task["status"] == "SUCCEEDED" and task["attempts"] == 1
    assert task["lease_owner"] == worker.node_id
    assert fast.wait_workflow(c, wid)["status"] == "SUCCEEDED"


def test_dual_silence_still_recovers_early_and_counts_metric(fast):
    """Both signals stale (heartbeat AND last claim/renew) while lease_until is
    still ~10s in the future: early recovery proceeds and is counted in
    /metrics as uao_cp_early_recoveries."""
    import urllib.request
    c = fast.token("acme", ["submitter", "operator"])
    node, nc = raw_node(fast, ["echo"])
    wid = submit(c)
    leased = lease(nc)
    now = time.time()
    db = Database(fast.dsn)
    with db.tx() as cur:
        # heartbeat silent for 60s; lease_until=now+10 with timeout_s=30 and
        # lease_grace=1 (fixture default) means the last claim/renew was at
        # now+10-30-1 = now-21, i.e. renewal silence too -- but the lease
        # itself has not expired, so only the early path can recover it.
        cur.execute("UPDATE nodes SET status='OFFLINE', last_heartbeat=? WHERE node_id=?",
                    (now - 60, node["node_id"]))
        cur.execute("UPDATE tasks SET lease_until=? WHERE task_id=?",
                    (now + 10, leased["task_id"]))
    good = fast.worker("acme", ["echo"])
    w = fast.wait_workflow(c, wid, timeout=10)
    assert w["status"] == "SUCCEEDED" and w["tasks"][0]["lease_owner"] == good.node_id
    assert w["tasks"][0]["attempts"] == 2
    total = 0.0
    for url in fast.urls:
        req = urllib.request.Request(url + "/metrics",
                                     headers={"Authorization": f"Bearer {fast.admin_token}"})
        body = urllib.request.urlopen(req, timeout=5).read().decode()
        for line in body.splitlines():
            if line.startswith("uao_cp_early_recoveries"):
                total += float(line.rsplit(" ", 1)[1])
    assert total >= 1, "early recovery must be exported in /metrics"
