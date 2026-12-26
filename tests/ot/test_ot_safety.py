"""OT safety gates (B-8, B-12.12, UAO-X07-001/002): separate gateway, read-only default, allowlist,
interlocks + digital twin, dual approval verified by the gateway, local stop, no OT secrets in logs."""
import json
import logging
import time
import urllib.request

import pytest

from uao.distributed import grants
from uao.distributed.harness import wait_for
from uao.distributed.http import HTTPError
from uao.ot.testbed import SITE, OTTestbed


@pytest.fixture
def bed(dsn, tmp_path):
    b = OTTestbed(dsn, str(tmp_path))
    yield b
    b.close()


def _write_wf(client, value, tag="speed_setpoint", device="line1", **extra):
    task = {"name": "w", "capability": "ot.write", "constraints": {"site": SITE},
            "input": {"device": device, "tag": tag, "value": value}, **extra}
    return client.post("/v1/workflows", {"name": "ot-write", "tasks": [task]})["workflow_id"]


def _approval(client, wid, timeout=10):
    def find():
        for a in client.get("/v1/approvals"):
            if a["subject_type"] == "task" and a["status"] == "PENDING":
                w = client.get(f"/v1/workflows/{wid}")
                if any(t["task_id"] == a["subject_id"] for t in w["tasks"]):
                    return a
        return None
    return wait_for(find, timeout, 0.1, msg="approval")


def _approve_dual(bed, people, wid):
    a = _approval(people["owner"], wid)
    people["owner"].post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve",
                                                                      "command_hash": a["command_hash"]})
    r = people["safety"].post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})
    assert r["status"] == "APPROVED"
    return a


def _task(bed, wid):
    return bed.cluster.wait_workflow(bed.cluster.admin, wid, timeout=20)["tasks"][0]


def test_dual_approval_enforced_by_control_plane_and_gateway(bed):
    ppl = bed.people()
    wid = _write_wf(ppl["operator"], 400)
    a = _approval(ppl["owner"], wid)
    assert a["required"] if isinstance(a["required"], dict) else json.loads(a["required"])
    # requester cannot approve; a single person holding both roles counts once; admins cannot substitute
    with pytest.raises(HTTPError) as e:
        bed.cluster.admin.post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})
    assert e.value.status == 403
    r = ppl["both"].post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})
    assert r["status"] == "PENDING"
    with pytest.raises(HTTPError) as e:
        ppl["both"].post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})
    assert e.value.code == "already_decided"
    with pytest.raises(HTTPError) as e:  # a viewer is not an approver
        ppl["viewer"].post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})
    assert e.value.status == 403
    assert bed.plcs["line1"].writes == []
    role_used = r["decisions"][0]["role"]
    second = ppl["safety"] if role_used == "facility_owner" else ppl["owner"]
    assert second.post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve"})["status"] == "APPROVED"
    t = _task(bed, wid)
    assert t["status"] == "SUCCEEDED", t
    out = t["output"]
    assert out["applied"] and out["readback"] == 400 and len(set(out["approvers"])) == 2
    assert [n for _, n, _ in bed.plcs["line1"].writes] == ["speed_setpoint"]
    assert bed.gateway.verify_journal()


def test_submission_rules_fail_closed(bed, dsn, tmp_path):
    ppl = bed.people()
    c = bed.cluster
    with pytest.raises(HTTPError) as e:  # no site
        ppl["operator"].post("/v1/workflows", {"tasks": [{"name": "w", "capability": "ot.write",
                                                          "input": {"device": "line1"}}]})
    assert e.value.code == "ot_site_required"
    plain = c.token("acme", ["submitter"], "sara.submitter")
    with pytest.raises(HTTPError) as e:  # no ot.request permission
        _write_wf(plain, 100)
    assert e.value.status == 403
    elsewhere = c.token("acme", ["ot_operator", "submitter"], "omar2", {"sites": ["jeddah-2"]})
    with pytest.raises(HTTPError) as e:  # ABAC: operator of another site
        _write_wf(elsewhere, 100)
    assert e.value.status == 403
    with pytest.raises(HTTPError) as e:  # fallback cannot smuggle an OT write past approval
        ppl["operator"].post("/v1/workflows", {"tasks": [{"name": "x", "capability": "echo",
                                                          "fallback": {"capability": "ot.write"}}]})
    assert e.value.code == "ot_not_allowed"
    with pytest.raises(HTTPError) as e:
        ppl["operator"].post("/v1/workflows", {"tasks": [{"name": "x", "capability": "ot.reboot",
                                                          "constraints": {"site": SITE}}]})
    assert e.value.code == "unknown_ot_capability"
    tok = c.enrollment("acme", pool="ot", trust="trusted")
    with pytest.raises(HTTPError) as e:  # only trust=ot enrollments may serve OT capabilities
        c.admin.post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["ot.write"]})
    assert e.value.code == "ot_trust_required"
    # approval required even if the submitter asked for none; physical writes never retried
    wid = _write_wf(ppl["operator"], 100, requires_approval=False, max_attempts=5)
    w = c.admin.get(f"/v1/workflows/{wid}")
    assert w["tasks"][0]["max_attempts"] == 1 and w["tasks"][0]["requires_approval"]


def test_control_plane_without_grant_key_refuses_writes(dsn, tmp_path):
    from uao.distributed.harness import LocalCluster
    cl = LocalCluster(dsn, str(tmp_path))
    try:
        op = cl.token("acme", ["ot_operator", "submitter"], "omar")
        with pytest.raises(HTTPError) as e:
            _write_wf(op, 100)
        assert e.value.code == "ot_writes_disabled"
    finally:
        cl.close()


def test_gateway_is_read_only_by_default(dsn, tmp_path):
    bed = OTTestbed(dsn, str(tmp_path), writes_enabled=False)
    try:
        ppl = bed.people()
        r = ppl["operator"].post("/v1/workflows", {"tasks": [{"name": "r", "capability": "ot.read",
                                                              "constraints": {"site": SITE},
                                                              "input": {"device": "line1", "tags": ["speed"]}}]})
        t = _task(bed, r["workflow_id"])
        assert t["status"] == "SUCCEEDED" and t["output"]["values"] == {"speed": 0.0}
        wid = _write_wf(ppl["operator"], 300)
        _approve_dual(bed, ppl, wid)
        t = _task(bed, wid)
        assert t["status"] == "FAILED" and "read_only" in t["error"]
        assert bed.plcs["line1"].writes == []
    finally:
        bed.close()


@pytest.mark.parametrize("case", ["unknown_tag", "out_of_range", "max_step", "guard_open", "twin_envelope",
                                  "not_allowlisted"])
def test_allowlist_and_interlocks_refuse_without_writing(bed, case):
    ppl = bed.people()
    plc = bed.plcs["line1"]
    tag, value = "speed_setpoint", 500
    if case == "unknown_tag":
        tag = "valve_9"
    elif case == "out_of_range":
        value = 2500
    elif case == "max_step":
        value = 1200
    elif case == "guard_open":
        plc.set_guard(False)
    elif case == "twin_envelope":
        plc.inject_fault("blocked_valve")  # unknown to the twin; estimated from live pressure
        wait_for(lambda: plc.state()["pressure"] >= 2.4, 5, msg="fault visible")
    elif case == "not_allowlisted":
        tag, value = "trip_code", 0
    wid = _write_wf(ppl["operator"], value, tag=tag)
    _approve_dual(bed, ppl, wid)
    t = _task(bed, wid)
    assert t["status"] == "FAILED", t
    expect = {"unknown_tag": "unknown_tag", "out_of_range": "allowlist", "max_step": "rate_limit",
              "guard_open": "guard_closed", "twin_envelope": "twin_envelope", "not_allowlisted": "allowlist"}[case]
    assert expect in t["error"], t["error"]
    assert plc.writes == []


def test_grant_verification_rejects_forgery_replay_and_tampering(bed):
    key = bed.grant_key.encode()
    payload = {"device": "line1", "tag": "speed_setpoint", "value": 300}
    now = time.time()
    body = {"task_id": "t1", "lease_epoch": 2, "node_id": "n1", "site": SITE, "approval_id": "a1",
            "command_hash": grants.command_hash("ot.write", payload), "expires_at": now + 60,
            "decisions": [{"by": "fatima", "person_id": "per-fatima", "role": "facility_owner",
                           "decision": "approve"},
                          {"by": "sami", "person_id": "per-sami", "role": "safety_officer",
                           "decision": "approve"}]}
    ok = grants.sign(key, body)
    kw = dict(task_id="t1", lease_epoch=2, capability="ot.write", payload=payload, node_id="n1", site=SITE)
    assert grants.verify([key], ok, **kw)["approval_id"] == "a1"
    cases = {
        "bad_signature": (grants.sign(b"attacker", body), kw),
        "wrong_task": (ok, {**kw, "lease_epoch": 3}),
        "command_mismatch": (ok, {**kw, "payload": {**payload, "value": 1500}}),
        "wrong_node": (ok, {**kw, "node_id": "n2"}),
        "wrong_site": (ok, {**kw, "site": "jeddah-2"}),
        "expired": (grants.sign(key, {**body, "expires_at": now - 1}), kw),
        # same enrolled person under two different names is still one person
        "same_person": (grants.sign(key, {**body, "decisions": [
            {"by": "x.owner", "person_id": "per-x", "role": "facility_owner", "decision": "approve"},
            {"by": "x.safety", "person_id": "per-x", "role": "safety_officer", "decision": "approve"}]}), kw),
        "person_missing": (grants.sign(key, {**body, "decisions": [
            {"by": "x", "role": "facility_owner", "decision": "approve"},
            {"by": "y", "role": "safety_officer", "decision": "approve"}]}), kw),
        "approval_missing": (grants.sign(key, {**body, "decisions": body["decisions"][:1]}), kw),
        "grant_missing": (None, kw),
    }
    tampered = json.loads(json.dumps(ok))
    tampered["body"]["decisions"][1]["by"] = "mallory"
    cases["bad_signature_tampered"] = (tampered, kw)
    for name, (g, k) in cases.items():
        with pytest.raises(grants.GrantError) as e:
            grants.verify([key], g, **k)
        assert e.value.code == name.replace("_tampered", ""), name


def test_gateway_refuses_grant_replay(bed):
    from uao.distributed.handlers import HandlerError, TaskContext
    captured = []
    orig = bed.gateway.h_write

    def spy(ctx):
        captured.append(json.loads(json.dumps(ctx.task)))
        return orig(ctx)
    bed.gateway.worker.handlers["ot.write"] = spy
    ppl = bed.people()
    wid = _write_wf(ppl["operator"], 300)
    _approve_dual(bed, ppl, wid)
    assert _task(bed, wid)["status"] == "SUCCEEDED"
    n = len(bed.plcs["line1"].writes)
    # replay the exact leased task with its genuine grant: refused by the same gateway ...
    with pytest.raises(HandlerError) as e:
        orig(TaskContext(captured[0]))
    assert "grant_replay" in str(e.value)
    # ... and after a restart (single-use set is rebuilt from the hash-chained journal)
    restarted = bed.restart_gateway()
    with pytest.raises(HandlerError) as e:
        restarted.h_write(TaskContext(captured[0]))
    assert "grant_replay" in str(e.value)
    assert len(bed.plcs["line1"].writes) == n


def _local(bed, path, body=None, key=None):
    req = urllib.request.Request(f"http://127.0.0.1:{bed.local_port}{path}", data=json.dumps(body or {}).encode()
                                 if body is not None else None, method="POST" if body is not None else "GET")
    if key:
        req.add_header("x-operator-key", key)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_local_stop_works_without_control_plane_and_latches(bed):
    ppl = bed.people()
    wid = _write_wf(ppl["operator"], 600)
    _approve_dual(bed, ppl, wid)
    assert _task(bed, wid)["status"] == "SUCCEEDED"
    plc = bed.plcs["line1"]
    wait_for(lambda: plc.state()["speed"] > 100, 15, msg="line running")
    bed.cluster.close()  # control plane gone
    assert _local(bed, "/local/stop", {"reason": "smoke"})[0] == 401  # operator key required
    code, r = _local(bed, "/local/stop", {"reason": "smoke in hall 2", "operator": "night-shift"}, bed.operator_key)
    assert code == 200 and r["devices"] == {"line1": "stopped"} and r["latched"]
    assert plc.state()["estop"] is True
    wait_for(lambda: plc.state()["speed"] < 1, 15, msg="line stopped")
    gw = bed.restart_gateway()
    assert gw.latched and gw.latched["reason"] == "smoke in hall 2"  # latch survives restart
    from uao.distributed.handlers import HandlerError, TaskContext
    ctx = TaskContext({"task_id": "t", "idempotency_key": "k", "lease_epoch": 1,
                       "input": {"device": "line1", "tag": "speed_setpoint", "value": 100}})
    with pytest.raises(HandlerError) as e:
        gw.h_write(ctx)
    assert "local_stop_active" in str(e.value)
    code, r = _local(bed, "/local/reset", {"operator": "night-shift"}, bed.operator_key)
    assert code == 200 and not r["latched"] and plc.state()["estop"] is False
    status = _local(bed, "/local/status")[1]
    assert status["latched"] is None and status["devices"]["line1"]["speed"] == 0.0


def test_local_api_is_loopback_only(bed):
    with pytest.raises(RuntimeError):
        bed.gateway.start_local_api("0.0.0.0")


def test_plant_hardware_trip_is_independent(bed):
    plc = bed.plcs["line1"]
    plc.model.s.speed_setpoint = 400
    wait_for(lambda: plc.state()["speed"] > 50, 10, msg="spin up")
    plc.set_guard(False)
    wait_for(lambda: plc.state()["estop"] and plc.state()["trip_code"] == 3, 5, msg="hardware trip")


def test_no_ot_secrets_in_logs_journal_or_state(bed, caplog):
    caplog.set_level(logging.DEBUG)
    ppl = bed.people()
    wid = _write_wf(ppl["operator"], 300)
    _approve_dual(bed, ppl, wid)
    assert _task(bed, wid)["status"] == "SUCCEEDED"
    wid2 = _write_wf(ppl["operator"], 9999)  # refused path also journals
    _approve_dual(bed, ppl, wid2)
    assert _task(bed, wid2)["status"] == "FAILED"
    # the gateway's log filter must redact a credential even if code formats one into a record
    rec = logging.LogRecord("uao.ot.gateway", logging.INFO, __file__, 0, "device credential is %s",
                            (bed.device_password,), None)
    assert bed.gateway.scrubber.filter(rec) and bed.device_password not in rec.getMessage()
    assert "***" in rec.getMessage()
    _local(bed, "/local/stop", {"reason": "test"}, bed.operator_key)
    texts = [caplog.text, bed.gateway._journal.read_text()]
    db = bed.cluster.cps[0].db
    for table in ("tasks", "audit", "approvals", "outbox", "nodes", "attempts", "effects", "dead_letters"):
        texts.append(json.dumps([dict(r) for r in db.query(f"SELECT * FROM {table}")], default=str))
    blob = "\n".join(texts)
    for secret in (bed.device_password, bed.grant_key, bed.operator_key):
        assert secret not in blob
