"""Distributed runtime behaviour with an in-process control plane and worker threads (B-6, B-10, B-12.4/6/7)."""
import time

import pytest

from uao.distributed.harness import wait_for
from uao.distributed.http import Client, HTTPError

CAPS = ["echo", "flaky", "fail", "compute", "sleep", "steps"]


def wf(*tasks, **kw):
    return {"name": kw.pop("name", "wf"), "tasks": list(tasks), **kw}


def t(name, cap="echo", deps=(), **kw):
    return {"name": name, "capability": cap, "deps": list(deps), **kw}


def test_dag_parallel_retry_and_result(cluster):
    c = cluster.token("acme", ["submitter"])
    cluster.worker("acme", CAPS, concurrency=3)
    r = c.post("/v1/workflows", wf(t("a"), t("b", "flaky", ["a"], input={"fail_times": 2}),
                                   t("c", "compute", ["a"], input={"values": [1, 2, 3]}), t("d", deps=["b", "c"])))
    w = cluster.wait_workflow(c, r["workflow_id"])
    assert w["status"] == "SUCCEEDED", w
    tasks = {x["name"]: x for x in w["tasks"]}
    assert tasks["b"]["attempts"] == 3 and tasks["c"]["output"]["sum"] == 6.0
    assert w["result"]["c"]["sum"] == 6.0
    detail = c.get(f"/v1/tasks/{tasks['b']['task_id']}")
    assert [a["status"] for a in detail["attempt_log"]] == ["FAILED", "FAILED", "SUCCEEDED"]


def test_partial_failure_skips_dependents_but_not_independent_branch(cluster):
    c = cluster.token("acme", ["submitter"])
    cluster.worker("acme", CAPS)
    r = c.post("/v1/workflows", wf(t("a"), t("bad", "fail", ["a"]), t("after_bad", deps=["bad"]),
                                   t("independent", deps=["a"])))
    w = cluster.wait_workflow(c, r["workflow_id"])
    s = {x["name"]: x["status"] for x in w["tasks"]}
    assert w["status"] == "FAILED"
    assert s == {"a": "SUCCEEDED", "bad": "FAILED", "after_bad": "SKIPPED", "independent": "SUCCEEDED"}
    assert "bad" in w["reason"]


def test_fallback_capability_after_exhausted_retries(cluster):
    c = cluster.token("acme", ["submitter"])
    cluster.worker("acme", CAPS)
    r = c.post("/v1/workflows", wf(t("m", "flaky", input={"fail_times": 99}, max_attempts=2,
                                     fallback={"capability": "echo"})))
    w = cluster.wait_workflow(c, r["workflow_id"])
    task = w["tasks"][0]
    assert w["status"] == "SUCCEEDED" and task["capability"] == "echo"
    assert "fallback" in task["reason"]


def test_saga_compensation_in_reverse_order(cluster):
    c = cluster.token("acme", ["submitter"])
    cluster.worker("acme", CAPS)
    r = c.post("/v1/workflows", wf(t("reserve", compensation={"capability": "echo", "input": {"undo": "reserve"}}),
                                   t("charge", deps=["reserve"], compensation={"capability": "echo",
                                                                               "input": {"undo": "charge"}}),
                                   t("ship", "fail", ["charge"])))
    w = cluster.wait_workflow(c, r["workflow_id"], timeout=30)
    assert w["status"] == "FAILED" and w["reason"] == "compensated"
    comp = [x for x in w["tasks"] if x["kind"] == "compensation"]
    assert {x["name"] for x in comp} == {"compensate:reserve", "compensate:charge"}
    assert all(x["status"] == "SUCCEEDED" for x in comp)
    by = {x["name"]: x for x in comp}
    assert by["compensate:reserve"]["deps"] == ["compensate:charge"]  # reverse order
    assert by["compensate:charge"]["output"]["echo"]["original_task"] == "charge"


def test_pause_resume_and_cancel_running(cluster):
    c = cluster.token("acme", ["submitter", "operator"])
    cluster.worker("acme", CAPS)
    # Deterministic ordering (UAO-X10-006): with the event-driven scheduler task a is
    # claimed within milliseconds, so wait until it is RUNNING before pausing instead
    # of racing the pause against the claim. a then completes while PAUSED, which is
    # what proves pause blocks any new claim: b must stay PENDING, unleased, until resume.
    r = c.post("/v1/workflows", wf(t("a", "sleep", input={"seconds": 2}), t("b", deps=["a"])))
    wait_for(lambda: {x["name"]: x["status"] for x in c.get(f"/v1/workflows/{r['workflow_id']}")["tasks"]}
             .get("a") == "RUNNING", 10)
    c.post(f"/v1/workflows/{r['workflow_id']}/pause")
    w = wait_for(lambda: (lambda w: w if {x["name"]: x["status"] for x in w["tasks"]}.get("a") == "SUCCEEDED"
                          else None)(c.get(f"/v1/workflows/{r['workflow_id']}")), 15)
    assert w["status"] == "PAUSED"
    time.sleep(0.8)  # several scheduler ticks: b would be promoted and claimed if pause did not block it
    w = c.get(f"/v1/workflows/{r['workflow_id']}")
    tasks = {x["name"]: x for x in w["tasks"]}
    assert w["status"] == "PAUSED" and tasks["a"]["status"] == "SUCCEEDED"
    assert tasks["b"]["status"] == "PENDING" and tasks["b"]["lease_owner"] is None, tasks["b"]
    c.post(f"/v1/workflows/{r['workflow_id']}/resume")
    w = cluster.wait_workflow(c, r["workflow_id"])
    assert w["status"] == "SUCCEEDED"
    assert all(x["status"] == "SUCCEEDED" for x in w["tasks"])

    r2 = c.post("/v1/workflows", wf(t("long", "sleep", input={"seconds": 30}, timeout_s=60), t("next", deps=["long"])))
    wait_for(lambda: c.get(f"/v1/workflows/{r2['workflow_id']}")["tasks"][0]["status"] == "RUNNING", 10)
    c.post(f"/v1/workflows/{r2['workflow_id']}/cancel", {"reason": "user request"})
    w2 = wait_for(lambda: (lambda w: w if all(x["status"] == "CANCELED" for x in w["tasks"]) else None)(
        c.get(f"/v1/workflows/{r2['workflow_id']}")), 15)
    assert w2["status"] == "CANCELED"


def test_deadline_fails_workflow(cluster):
    c = cluster.token("acme", ["submitter"])
    cluster.worker("acme", CAPS)
    r = c.post("/v1/workflows", wf(t("slow", "sleep", input={"seconds": 20}, timeout_s=60), t("x", deps=["slow"]),
                                   deadline_s=1.0))
    w = cluster.wait_workflow(c, r["workflow_id"], timeout=15)
    assert w["status"] == "FAILED" and w["reason"] == "deadline exceeded"


def test_approval_required_with_separation_of_duties(cluster):
    sub = cluster.token("acme", ["submitter", "approver"], principal="sam")
    other = cluster.token("acme", ["approver"], principal="olga")
    viewer = cluster.token("acme", ["viewer"], principal="vic")
    cluster.worker("acme", CAPS)
    r = sub.post("/v1/workflows", wf(t("pay", requires_approval=True, input={"amount": 10})))
    a = wait_for(lambda: sub.get("/v1/approvals"), 10)[0]
    with pytest.raises(HTTPError) as e:
        sub.post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})
    assert e.value.code == "separation_of_duties"
    with pytest.raises(HTTPError) as e:
        viewer.post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})
    assert e.value.status == 403
    with pytest.raises(HTTPError) as e:
        other.post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve", "command_hash": "0" * 64})
    assert e.value.code == "command_mismatch"
    other.post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve", "command_hash": a["command_hash"]})
    assert cluster.wait_workflow(sub, r["workflow_id"])["status"] == "SUCCEEDED"


def test_idempotent_submit_and_validation(cluster):
    c = cluster.token("acme", ["submitter"])
    a = c.post("/v1/workflows", wf(t("a"), request_key="order-42"))
    b = c.post("/v1/workflows", wf(t("a"), request_key="order-42"))
    assert a["workflow_id"] == b["workflow_id"] and b["deduplicated"]
    with pytest.raises(HTTPError) as e:
        c.post("/v1/workflows", wf(t("a", deps=["b"]), t("b", deps=["a"])))
    assert e.value.code == "cyclic_workflow"
    with pytest.raises(HTTPError) as e:
        c.post("/v1/workflows", wf(t("a", deps=["missing"])))
    assert e.value.status == 400


def test_backpressure_and_running_quota(cluster):
    c = cluster.token("acme", ["submitter"])
    cluster.admin.post("/v1/admin/tenants/acme/quotas", {"max_queued_tasks": 3, "max_running_tasks": 1})
    c.post("/v1/workflows", wf(t("a", "sleep", input={"seconds": 1.0}), t("b", "sleep", input={"seconds": 1.0})))
    with pytest.raises(HTTPError) as e:
        c.post("/v1/workflows", wf(t("x"), t("y")))
    assert e.value.status == 429 and e.value.code == "backpressure"
    cluster.worker("acme", CAPS, concurrency=4)
    peak = 0
    end = time.time() + 2.5
    while time.time() < end:
        running = sum(1 for w in c.get("/v1/workflows") for x in c.get(f"/v1/workflows/{w['workflow_id']}")["tasks"]
                      if x["status"] == "RUNNING")
        peak = max(peak, running)
        time.sleep(0.05)
    assert peak <= 1


def test_routing_by_pool_site_and_trust(cluster):
    c = cluster.token("acme", ["submitter"])
    gpu = cluster.worker("acme", ["echo"], pool="gpu", labels={"site": "jeddah"})
    cpu = cluster.worker("acme", ["echo"], pool="cpu", labels={"site": "riyadh"}, trust="untrusted")
    r = c.post("/v1/workflows", wf(t("g", constraints={"pool": "gpu"}), t("r", constraints={"site": "riyadh"}),
                                   t("trusted_only", constraints={"min_trust": "standard"})))
    w = cluster.wait_workflow(c, r["workflow_id"])
    owner = {x["name"]: x["lease_owner"] for x in w["tasks"]}
    assert owner["g"] == gpu.node_id and owner["r"] == cpu.node_id and owner["trusted_only"] == gpu.node_id


def test_enrollment_cannot_escalate_labels(cluster):
    w = cluster.worker("acme", ["echo"], pool="edge", trust="untrusted", labels={"site": "s1"},
                       **{})
    nodes = {n["node_id"]: n for n in cluster.admin.get("/v1/nodes")}
    n = nodes[w.node_id]
    assert n["labels"]["trust"] == "untrusted" and n["pool"] == "edge"


def test_stale_lease_report_rejected_and_requeued(cluster):
    """Worker loses its lease (stops renewing); task is requeued to another worker; late report gets 409."""
    c = cluster.token("acme", ["submitter"])
    tok = cluster.enrollment("acme")
    raw = Client(cluster.urls)
    node = raw.post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["echo"], "version": "0.1.0"})
    nc = Client(cluster.urls, node["node_token"])
    r = c.post("/v1/workflows", wf(t("a", timeout_s=0.5, max_attempts=3)))
    leased = wait_for(lambda: nc.post("/v1/nodes/lease", {"wait_s": 1})["tasks"], 10)[0]
    time.sleep(2.0)  # lease (0.5s + 1s grace) expires; partition owner requeues (idempotent)
    good = cluster.worker("acme", ["echo"])
    w = cluster.wait_workflow(c, r["workflow_id"])
    assert w["status"] == "SUCCEEDED" and w["tasks"][0]["lease_owner"] == good.node_id
    with pytest.raises(HTTPError) as e:
        nc.post(f"/v1/tasks/{leased['task_id']}/complete", {"lease_epoch": leased["lease_epoch"], "output": {"x": 1}})
    assert e.value.status == 409
    assert w["tasks"][0]["lease_epoch"] > leased["lease_epoch"]


def test_non_idempotent_lease_expiry_needs_reconciliation(cluster):
    c = cluster.token("acme", ["submitter", "operator"])
    tok = cluster.enrollment("acme")
    node = Client(cluster.urls).post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["echo"]})
    nc = Client(cluster.urls, node["node_token"])
    r = c.post("/v1/workflows", wf(t("pay", idempotent=False, timeout_s=0.3), t("after", deps=["pay"])))
    leased = wait_for(lambda: nc.post("/v1/nodes/lease", {"wait_s": 1})["tasks"], 10)[0]
    task = wait_for(lambda: (lambda x: x if x["status"] == "NEEDS_RECONCILIATION" else None)(
        c.get(f"/v1/tasks/{leased['task_id']}")), 10)
    assert "non-idempotent" in task["reason"]
    dlq = c.get("/v1/dlq")
    assert any(d["source"] == "reconciliation" and d["ref_id"] == leased["task_id"] for d in dlq)
    # not re-dispatched automatically
    other = cluster.worker("acme", ["echo"])
    time.sleep(1.0)
    assert c.get(f"/v1/tasks/{leased['task_id']}")["status"] == "NEEDS_RECONCILIATION"
    # operator verifies the external system and resolves
    c.post(f"/v1/tasks/{leased['task_id']}/reconcile", {"outcome": "succeeded", "note": "verified in ERP",
                                                       "output": {"paid": True}})
    w = cluster.wait_workflow(c, r["workflow_id"])
    assert w["status"] == "SUCCEEDED"
    assert {x["name"]: x["lease_owner"] for x in w["tasks"]}["after"] == other.node_id


def test_late_report_resolves_reconciliation(cluster):
    """Store-and-forward: the original holder reports after its lease expired; no one else ran it."""
    c = cluster.token("acme", ["submitter"])
    tok = cluster.enrollment("acme")
    node = Client(cluster.urls).post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["echo"]})
    nc = Client(cluster.urls, node["node_token"])
    r = c.post("/v1/workflows", wf(t("pay", idempotent=False, timeout_s=0.3)))
    leased = wait_for(lambda: nc.post("/v1/nodes/lease", {"wait_s": 1})["tasks"], 10)[0]
    wait_for(lambda: c.get(f"/v1/tasks/{leased['task_id']}")["status"] == "NEEDS_RECONCILIATION", 10)
    nc.post(f"/v1/tasks/{leased['task_id']}/complete", {"lease_epoch": leased["lease_epoch"], "output": {"ok": 1}})
    w = cluster.wait_workflow(c, r["workflow_id"])
    assert w["status"] == "SUCCEEDED" and "late report" in w["tasks"][0]["reason"]


def test_checkpoint_resume_after_reroute(cluster):
    c = cluster.token("acme", ["submitter"])
    w1 = cluster.worker("acme", ["steps"])
    r = c.post("/v1/workflows", wf(t("job", "steps", input={"steps": 8, "step_s": 0.25}, timeout_s=1.0)))
    wait_for(lambda: (c.get(f"/v1/workflows/{r['workflow_id']}")["tasks"][0]["checkpoint"] or {}).get("done", 0) >= 3,
             15)
    w1.kill()  # worker dies mid-task (stops renewing)
    cluster.worker("acme", ["steps"])
    w = cluster.wait_workflow(c, r["workflow_id"], timeout=30)
    task = w["tasks"][0]
    assert w["status"] == "SUCCEEDED" and task["output"]["resumed_from"] >= 3 and task["attempts"] >= 2


def test_drain_and_min_version(cluster):
    c = cluster.token("acme", ["submitter", "operator"])
    old = cluster.worker("acme", ["echo"], version="0.0.9")
    cluster.admin.post(f"/v1/admin/nodes/{old.node_id}/drain")
    wait_for(lambda: old.draining.is_set(), 10)
    r = c.post("/v1/workflows", wf(t("a")))
    time.sleep(0.8)
    assert c.get(f"/v1/workflows/{r['workflow_id']}")["tasks"][0]["status"] == "READY"
    cluster.worker("acme", ["echo"], version="0.2.0")
    assert cluster.wait_workflow(c, r["workflow_id"])["status"] == "SUCCEEDED"
    for cp in cluster.cps:
        cp.cfg.min_worker_version = "0.2.0"
    with pytest.raises(HTTPError) as e:
        Client(cluster.urls).post("/v1/nodes/enroll", {"enrollment_token": cluster.enrollment("acme"),
                                                       "capabilities": ["echo"], "version": "0.1.5"})
    assert e.value.status == 426


def test_node_goes_offline_without_heartbeat(cluster):
    w = cluster.worker("acme", ["echo"])
    w.kill()
    wait_for(lambda: {n["node_id"]: n for n in cluster.admin.get("/v1/nodes")}[w.node_id]["status"] == "OFFLINE", 15)


def test_events_and_audit(cluster):
    c = cluster.token("acme", ["submitter", "auditor"])
    cluster.worker("acme", ["echo"])
    r = c.post("/v1/workflows", wf(t("a")))
    cluster.wait_workflow(c, r["workflow_id"])
    ev = c.get("/v1/events?after=0")["events"]
    types = [e["type"] for e in ev if e["subject"] in (r["workflow_id"],) or e["data"].get("workflow_id") ==
             r["workflow_id"]]
    assert "uao.workflow.submitted" in types and "uao.task.succeeded" in types and "uao.workflow.succeeded" in types
    assert all(e["specversion"] == "1.0" and e["id"] for e in ev)
    actions = [a["action"] for a in c.get("/v1/audit")]
    assert "workflow.submit" in actions and "workflow.succeeded" in actions
    assert cluster.admin.get("/v1/audit/verify")["ok"]
