"""Enterprise entity model and human tasks (B-7, UAO-X06-001/002)."""
import time

import pytest

from uao.distributed.harness import LocalCluster, wait_for
from uao.distributed.http import HTTPError
from uao.enterprise.api import EnterpriseExtension
from uao.enterprise.seed import people_tokens, seed


@pytest.fixture
def ent(dsn, tmp_path):
    cl = LocalCluster(dsn, str(tmp_path), extensions=[EnterpriseExtension])
    adm = cl.token("acme", ["tenant_admin"], "admin.acme")
    seed(adm)
    yield cl, adm
    cl.close()


def test_entities_schema_refs_versions_abac_and_isolation(ent):
    cl, adm = ent
    types = adm.get("/v1/entity-types")
    assert {"Organization", "Department", "Person", "PurchaseRequest", "ProductionOrder", "Delivery"} <= set(types)
    with pytest.raises(HTTPError) as e:  # typed reference must resolve in the tenant
        adm.put("/v1/entities/Department/dep-x", {"attrs": {"name": "X", "organization": "nope"}})
    assert e.value.code == "invalid_entity" and "organization" in e.value.message
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Machine/m9", {"attrs": {"name": "M9", "site": "riyadh-1", "status": "exploded"}})
    assert "status must be one of" in e.value.message
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Spaceship/s1", {"attrs": {}})
    assert e.value.code == "unknown_entity_type"
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Supplier/s2", {"attrs": {"name": "S", "_api": {"password": "hunter2-secret"}}})
    assert e.value.code == "inline_secret_rejected"
    m = adm.get("/v1/entities/Machine/press-1")
    assert m["version"] == 1
    r = adm.put("/v1/entities/Machine/press-1", {"attrs": {"status": "degraded"}, "merge": True,
                                                 "expected_version": 1})
    assert r["version"] == 2 and r["changed"] == ["status"]
    with pytest.raises(HTTPError) as e:  # optimistic concurrency
        adm.put("/v1/entities/Machine/press-1", {"attrs": {"status": "ok"}, "merge": True, "expected_version": 1})
    assert e.value.code == "version_conflict"
    # ABAC: a submitter restricted to another site cannot see or change site-bound entities
    jed = cl.token("acme", ["submitter"], "jeddah.user", {"sites": ["jeddah-2"]})
    with pytest.raises(HTTPError) as e:
        jed.get("/v1/entities/Machine/press-1")
    assert e.value.status == 403
    assert all(x["attrs"].get("site") in (None, "jeddah-2") for x in jed.get("/v1/entities"))
    # tenant isolation
    other = cl.token("globex", ["tenant_admin"], "admin.globex")
    with pytest.raises(HTTPError) as e:
        other.get("/v1/entities/Machine/press-1")
    assert e.value.status == 404
    # links + filter
    adm.post("/v1/entities/Machine/press-1/links", {"rel": "part_of", "dst": "ProductionLine/line1"})
    assert adm.get("/v1/entities/ProductionLine/line1/links")[0]["src"] == "Machine/press-1"
    with pytest.raises(HTTPError):
        adm.post("/v1/entities/Machine/press-1/links", {"rel": "x", "dst": "ProductionLine/nope"})
    qa = adm.get("/v1/entities?etype=Person&a.department=dep-qa")
    assert {p["ekey"] for p in qa} == {"p-qa1", "p-qa2", "p-qa-lead"}
    # the audit chain records entity changes without their values
    ev = [a for a in adm.get("/v1/audit?limit=1000") if a["action"] == "entity.put"]
    press = [a for a in ev if a["target"] == "Machine/press-1"]
    assert len(press) == 2 and press[-1]["detail"]["changed"] == ["status"]
    assert all("attrs_sha256" in a["detail"] and "attrs" not in a["detail"] for a in ev)
    assert cl.admin.get("/v1/audit/verify")["ok"]


def _human_wf(client, inp, name="h"):
    return client.post("/v1/workflows", {"name": "human", "tasks": [{"name": name, "capability": "human.task",
                                                                       "input": inp}]})["workflow_id"]


def _ht(client, wid, timeout=10, status=None):
    def f():
        for h in client.get("/v1/human-tasks?all=1"):
            if h["workflow_id"] == wid and (status is None or h["status"] == status):
                return h
        return None
    return wait_for(f, timeout, 0.1, msg="human task")


def test_human_task_assignment_refusal_reassignment_and_completion(ent):
    cl, adm = ent
    ppl = people_tokens(cl)
    wid = _human_wf(adm, {"title": "Inspect batch 7", "assign": {"role": "qa_inspector", "skills": ["dimensional"],
                                                                 "site": "riyadh-1"},
                          "form": {"required": ["result"]}, "fail_on": {"field": "result", "equals": "fail"}})
    h = _ht(adm, wid)
    # skill filter: only Lina and Huda have "dimensional"; least loaded + key order -> p-qa-lead or p-qa1
    assert h["assignee"] in ("p-qa1", "p-qa-lead") and h["status"] == "ASSIGNED"
    first = h["assignee"]
    other_ekey = "p-qa-lead" if first == "p-qa1" else "p-qa1"
    with pytest.raises(HTTPError) as e:  # non-assignee cannot act
        ppl["p-qa2"].post(f"/v1/human-tasks/{h['htask_id']}/complete", {"output": {"result": "pass"}})
    assert e.value.code == "not_assignee"
    with pytest.raises(HTTPError) as e:  # refusal requires a reason
        ppl[first].post(f"/v1/human-tasks/{h['htask_id']}/refuse", {"reason": ""})
    assert e.value.code == "reason_required"
    r = ppl[first].post(f"/v1/human-tasks/{h['htask_id']}/refuse", {"reason": "on leave this afternoon"})
    assert r["status"] == "ASSIGNED" and r["person"] == other_ekey
    mine = ppl[other_ekey].get("/v1/human-tasks")
    assert [x["htask_id"] for x in mine] == [h["htask_id"]]
    ppl[other_ekey].post(f"/v1/human-tasks/{h['htask_id']}/accept")
    with pytest.raises(HTTPError) as e:
        ppl[other_ekey].post(f"/v1/human-tasks/{h['htask_id']}/complete", {"output": {}})
    assert e.value.code == "form_incomplete"
    ppl[other_ekey].post(f"/v1/human-tasks/{h['htask_id']}/complete", {"output": {"result": "pass", "notes": "ok"}})
    w = cl.wait_workflow(adm, wid)
    assert w["status"] == "SUCCEEDED" and w["tasks"][0]["output"]["by"] == other_ekey
    hist = [e["event"] for e in adm.get("/v1/human-tasks?all=1")[0]["history"]]
    assert hist == ["assigned", "refused", "assigned", "accepted", "completed"]


def test_human_rejection_fails_task_with_reason(ent):
    cl, adm = ent
    ppl = people_tokens(cl)
    wid = _human_wf(adm, {"title": "QC", "assign": {"person": "p-qa2"}, "form": {"required": ["result"]},
                          "fail_on": {"field": "result", "equals": "fail"}})
    h = _ht(adm, wid)
    ppl["p-qa2"].post(f"/v1/human-tasks/{h['htask_id']}/complete", {"output": {"result": "fail"}})
    w = cl.wait_workflow(adm, wid)
    assert w["status"] == "FAILED" and "rejected by p-qa2" in w["tasks"][0]["error"]


def test_escalation_on_refusal_timeout_and_exhaustion(ent):
    cl, adm = ent
    ppl = people_tokens(cl)
    # all technicians with "bearings" refuse -> escalate to the configured next level (maintenance head)
    wid = _human_wf(adm, {"title": "Replace bearing", "assign": {"role": "technician", "skills": ["bearings"]},
                          "escalation": [{"role": "department_head", "due_s": 0.5}], "due_s": 60})
    h = _ht(adm, wid)
    assert h["assignee"] == "p-tech2"
    r = ppl["p-tech2"].post(f"/v1/human-tasks/{h['htask_id']}/refuse", {"reason": "no spare parts in van"})
    assert r["level"] == 1 and r["person"] in ("p-head1", "p-head2")
    # the head does not respond within due_s -> automatic escalation; no further level -> task FAILS (explicit)
    w = cl.wait_workflow(adm, wid, timeout=15)
    assert w["status"] == "FAILED" and "escalation exhausted" in w["tasks"][0]["error"]
    hist = [e["event"] for e in adm.get("/v1/human-tasks?all=1")[0]["history"]]
    assert hist[:4] == ["assigned", "refused", "no_candidate", "assigned"]
    assert "timeout" in hist and hist[-1] == "exhausted"


def test_default_escalation_follows_manager_chain_and_shift_filter(ent):
    cl, adm = ent
    ppl = people_tokens(cl)
    now = time.gmtime()
    # put Faisal on a shift that is not now -> ineligible; Salem lacks "electrical" -> no candidate at level 0
    off = (now.tm_hour + 6) % 24
    adm.put("/v1/entities/Person/p-tech1", {"attrs": {"shift": {"start": f"{off:02d}:00", "end": f"{off:02d}:30",
                                                              "tz_offset_h": 0}}, "merge": True})
    wid = _human_wf(adm, {"title": "Fix panel", "assign": {"role": "technician", "skills": ["electrical"]}})
    h = _ht(adm, wid)
    events = [e["event"] for e in h["history"]]
    assert events[0] == "no_candidate"
    # with no explicit escalation and no previous assignee, there is no manager chain -> exhausted
    w = cl.wait_workflow(adm, wid, timeout=10)
    assert w["status"] == "FAILED"
    # manager chain: assignee refuses at level 0, next level is the assignee's manager
    wid2 = _human_wf(adm, {"title": "Grease", "assign": {"person": "p-tech2"}})
    h2 = _ht(adm, wid2)
    ppl["p-tech2"].post(f"/v1/human-tasks/{h2['htask_id']}/escalate", {"reason": "needs approval"})
    h2 = _ht(adm, wid2)
    assert h2["assignee"] == "p-head1" and h2["level"] == 1
    # supervisors (tenant admin) may escalate too; canceling the workflow cancels the human task
    adm.post(f"/v1/workflows/{wid2}/cancel", {"reason": "not needed"})
    wait_for(lambda: _ht(adm, wid2)["status"] == "CANCELED", 10, msg="human task canceled")


def test_worker_nodes_cannot_claim_human_or_entity_capabilities(ent):
    cl, adm = ent
    tok = cl.enrollment("acme")
    with pytest.raises(HTTPError) as e:
        cl.admin.post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["human.task"]})
    assert e.value.code == "reserved_capability"
    with pytest.raises(HTTPError) as e:
        adm.post("/v1/workflows", {"tasks": [{"name": "x", "capability": "human.call"}]})
    assert e.value.code == "unknown_human_capability"
    with pytest.raises(HTTPError) as e:
        adm.post("/v1/workflows", {"tasks": [{"name": "x", "capability": "cp.anything"}]})
    assert e.value.code == "no_executor"
    viewer = cl.token("acme", ["viewer"], "v")
    with pytest.raises(HTTPError):
        viewer.post("/v1/workflows", {"tasks": [{"name": "x", "capability": "entity.update", "input": {}}]})
