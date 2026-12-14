"""End-to-end enterprise and factory scenarios (B-12.12/13, UAO-X06-004, UAO-X07-003).

Evidence (JSON timelines) is written to $UAO_EVIDENCE_DIR when set."""
import json
import os
import time

import pytest

from uao.distributed.harness import LocalCluster, wait_for
from uao.enterprise.api import EnterpriseExtension
from uao.enterprise.seed import people_tokens, seed
from uao.ot.testbed import SITE, OTTestbed


def _evidence(name, data):
    d = os.environ.get("UAO_EVIDENCE_DIR")
    if d:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), "a") as f:
            f.write(json.dumps(data, default=str, sort_keys=True) + "\n")


def _next_human(adm, wid, title_part, timeout=15):
    def f():
        for h in adm.get("/v1/human-tasks?all=1"):
            if h["workflow_id"] == wid and h["status"] in ("ASSIGNED", "ACCEPTED") and title_part in h["title"]:
                return h
        return None
    return wait_for(f, timeout, 0.1, msg=f"human task {title_part}")


def _ent(adm, etype, ekey):
    return adm.get(f"/v1/entities/{etype}/{ekey}")["attrs"]


@pytest.fixture
def org(dsn, tmp_path):
    cl = LocalCluster(dsn, str(tmp_path), extensions=[EnterpriseExtension])
    adm = cl.token("acme", ["tenant_admin"], "admin.acme")
    seed(adm)
    yield cl, adm, people_tokens(cl)
    cl.close()


def _new_pr(ppl_client, adm, key, amount, qty):
    adm.put(f"/v1/entities/PurchaseRequest/{key}", {"attrs": {
        "department": "dep-maint", "requester": "p-req", "material": "mat-bearing-6204", "quantity": qty,
        "amount": amount, "status": "draft", "supplier": "sup-bearings", "site": SITE}})


def test_procurement_across_departments_with_refusal_and_finance_approval(org, dsn):
    cl, adm, ppl = org
    t0 = time.time()
    _new_pr(ppl, adm, "PR-1001", 12000.0, 200.0)
    requester = cl.token("acme", ["submitter"], "yousef.eng")
    r = requester.post("/v1/templates/procurement/instantiate", {"params": {
        "request": "PR-1001", "budget": "bud-maint-2026", "inventory_item": "inv-bearing-riyadh",
        "amount": 12000.0, "quantity": 200.0, "supplier": "sup-bearings", "finance_threshold": 10000}})
    wid = r["workflow_id"]
    # budget reserved atomically before any approval
    wait_for(lambda: _ent(adm, "Budget", "bud-maint-2026")["reserved"] == 12000.0, 10, msg="reserved")
    assert _ent(adm, "PurchaseRequest", "PR-1001")["status"] == "submitted"
    # department head: first candidate refuses with a reason, the deputy takes it
    h = _next_human(adm, wid, "Approve purchase")
    first = h["assignee"]
    ppl[first].post(f"/v1/human-tasks/{h['htask_id']}/refuse", {"reason": "conflict of interest with supplier"})
    h = _next_human(adm, wid, "Approve purchase")
    assert h["assignee"] != first and h["assignee"] in ("p-head1", "p-head2")
    ppl[h["assignee"]].post(f"/v1/human-tasks/{h['htask_id']}/complete", {"output": {"decision": "approve"}})
    # over threshold -> finance
    f = _next_human(adm, wid, "Finance approval")
    assert f["assignee"] == "p-fin1"
    ppl["p-fin1"].post(f"/v1/human-tasks/{f['htask_id']}/accept")
    ppl["p-fin1"].post(f"/v1/human-tasks/{f['htask_id']}/complete", {"output": {"decision": "approve"}})
    # PO created by the workflow, warehouse receives
    g = _next_human(adm, wid, "Receive goods")
    assert g["assignee"] == "p-wh"
    ppl["p-wh"].post(f"/v1/human-tasks/{g['htask_id']}/complete", {"output": {"received_quantity": 200}})
    w = cl.wait_workflow(adm, wid, timeout=20)
    assert w["status"] == "SUCCEEDED", [(t["name"], t["status"], t["error"]) for t in w["tasks"]]
    b = _ent(adm, "Budget", "bud-maint-2026")
    assert b["reserved"] == 0.0 and b["spent"] == 12000.0
    assert _ent(adm, "InventoryItem", "inv-bearing-riyadh")["on_hand"] == 240.0
    assert _ent(adm, "PurchaseRequest", "PR-1001")["status"] == "received"
    pos = adm.get("/v1/entities?etype=PurchaseOrder")
    assert len(pos) == 1 and pos[0]["attrs"]["amount"] == 12000.0 and pos[0]["attrs"]["request"] == "PR-1001"
    links = adm.get("/v1/entities/PurchaseRequest/PR-1001/links")
    assert links[0]["dst"] == f"workflow/{wid}"
    people = sorted({h["assignee"] for h in adm.get("/v1/human-tasks?all=1")} | {first})
    _evidence("enterprise_scenarios.jsonl", {
        "scenario": "procurement_multi_department", "backend": dsn.split(":")[0], "workflow": wid,
        "status": w["status"], "duration_s": round(time.time() - t0, 2), "people_involved": people,
        "departments": ["maintenance", "finance", "warehouse"], "budget": b,
        "tasks": [(t["name"], t["status"]) for t in w["tasks"]]})


def test_procurement_rejection_compensates_budget(org, dsn):
    cl, adm, ppl = org
    _new_pr(ppl, adm, "PR-1002", 3000.0, 50.0)
    requester = cl.token("acme", ["submitter"], "yousef.eng")
    wid = requester.post("/v1/templates/procurement/instantiate", {"params": {
        "request": "PR-1002", "budget": "bud-maint-2026", "inventory_item": "inv-bearing-riyadh",
        "amount": 3000.0, "quantity": 50.0, "supplier": "sup-bearings"}})["workflow_id"]
    h = _next_human(adm, wid, "Approve purchase")
    assert _ent(adm, "Budget", "bud-maint-2026")["reserved"] == 3000.0
    ppl[h["assignee"]].post(f"/v1/human-tasks/{h['htask_id']}/complete",
                            {"output": {"decision": "reject", "comment": "use stock from Jeddah"}})
    w = cl.wait_workflow(adm, wid, timeout=20)
    assert w["status"] == "FAILED" and w["reason"] == "compensated"
    assert _ent(adm, "Budget", "bud-maint-2026")["reserved"] == 0.0
    assert _ent(adm, "PurchaseRequest", "PR-1002")["status"] == "rejected"
    assert adm.get("/v1/entities?etype=PurchaseOrder") == []
    _evidence("enterprise_scenarios.jsonl", {"scenario": "procurement_rejected_saga", "backend": dsn.split(":")[0],
                                             "workflow": wid, "status": w["status"], "reason": w["reason"]})


def test_budget_overrun_is_refused_atomically(org):
    cl, adm, ppl = org
    _new_pr(ppl, adm, "PR-1003", 60000.0, 10.0)
    wid = adm.post("/v1/templates/procurement/instantiate", {"params": {
        "request": "PR-1003", "budget": "bud-maint-2026", "inventory_item": "inv-bearing-riyadh",
        "amount": 60000.0, "quantity": 10.0, "supplier": "sup-bearings"}})["workflow_id"]
    w = cl.wait_workflow(adm, wid, timeout=15)
    rb = next(t for t in w["tasks"] if t["name"] == "reserve_budget")
    assert w["status"] == "FAILED" and rb["status"] == "FAILED" and "insufficient" in rb["error"]
    assert _ent(adm, "Budget", "bud-maint-2026")["reserved"] == 0.0
    assert _ent(adm, "PurchaseRequest", "PR-1003")["status"] == "rejected"  # compensated


# ------------------------------------------------------------------------------------------ factory
@pytest.fixture
def factory(dsn, tmp_path):
    bed = OTTestbed(dsn, str(tmp_path))
    adm = bed.cluster.token("acme", ["tenant_admin"], "admin.acme")
    seed(adm)
    yield bed, adm, people_tokens(bed.cluster), bed.people()
    bed.close()


def _order(adm, key, qty=500.0):
    adm.put(f"/v1/entities/SalesOrder/SO-{key}", {"attrs": {"customer": "cust-gulfrail", "product": "prod-bracket",
                                                            "quantity": qty, "status": "planned"}})
    adm.put(f"/v1/entities/ProductionOrder/{key}", {"attrs": {"sales_order": f"SO-{key}", "product": "prod-bracket",
                                                              "line": "line1", "quantity": qty, "site": SITE,
                                                              "status": "planned"}})


def _approve_ot(ot_people, adm, wid):
    def pending():
        for a in ot_people["owner"].get("/v1/approvals"):
            w = adm.get(f"/v1/workflows/{wid}")
            if any(t["task_id"] == a["subject_id"] for t in w["tasks"]):
                return a
        return None
    a = wait_for(pending, 20, 0.1, msg="OT approval")
    ot_people["owner"].post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve",
                                                                         "note": "line staffed"})
    ot_people["safety"].post(f"/v1/approvals/{a['approval_id']}/decide", {"decision": "approve",
                                                                          "note": "guards checked"})
    return a


def _production(ot_people, key, speed=600.0, qty=400.0):
    return ot_people["operator"].post("/v1/templates/production_order/instantiate", {"params": {
        "order": key, "sales_order": f"SO-{key}", "site": SITE, "line": "line1", "device": "line1",
        "inventory_item": "inv-steel-riyadh", "material_qty": qty, "speed": speed,
        "qa_skills": ["dimensional"]}})["workflow_id"]


def test_factory_production_order_end_to_end(factory, dsn):
    bed, adm, ppl, ot = factory
    t0 = time.time()
    _order(adm, "PO-7001")
    wid = _production(ot, "PO-7001")
    wait_for(lambda: _ent(adm, "InventoryItem", "inv-steel-riyadh")["reserved"] == 400.0, 10, msg="material")
    assert bed.plcs["line1"].writes == []  # nothing physical before dual approval
    a = _approve_ot(ot, adm, wid)
    qc = _next_human(adm, wid, "Quality inspection", timeout=30)
    assert qc["assignee"] in ("p-qa1", "p-qa-lead")
    readings = qc["spec"]["data"]["line_readings"]
    assert readings["speed_setpoint"] == 600.0 and readings["speed"] > 0  # upstream OT output bound into the task
    ppl[qc["assignee"]].post(f"/v1/human-tasks/{qc['htask_id']}/complete",
                             {"output": {"result": "pass", "thickness_mm": 2.0}})
    w = bed.cluster.wait_workflow(adm, wid, timeout=30)
    assert w["status"] == "SUCCEEDED", [(t["name"], t["status"], t["error"]) for t in w["tasks"]]
    inv = _ent(adm, "InventoryItem", "inv-steel-riyadh")
    assert inv["on_hand"] == 500.0 and inv["reserved"] == 0.0
    assert _ent(adm, "ProductionOrder", "PO-7001")["status"] == "completed"
    assert _ent(adm, "QualityInspection", "QI-PO-7001")["result"] == "pass"
    assert _ent(adm, "Delivery", "DL-PO-7001")["status"] == "planned"
    st = next(t for t in w["tasks"] if t["name"] == "set_line_speed")
    assert st["output"]["applied"] and st["output"]["approval_id"] == a["approval_id"]
    assert [n for _, n, _ in bed.plcs["line1"].writes] == ["speed_setpoint"]
    assert bed.gateway.verify_journal()
    _evidence("factory_scenarios.jsonl", {
        "scenario": "production_order_e2e", "backend": dsn.split(":")[0], "workflow": wid, "status": w["status"],
        "duration_s": round(time.time() - t0, 2), "approvers": st["output"]["approvers"],
        "interlocks": [i["name"] for i in st["output"]["interlocks"]], "plc_writes": bed.plcs["line1"].writes,
        "tasks": [(t["name"], t["status"]) for t in w["tasks"]]})


def test_factory_qc_failure_stops_line_and_releases_material(factory, dsn):
    bed, adm, ppl, ot = factory
    _order(adm, "PO-7002")
    wid = _production(ot, "PO-7002")
    _approve_ot(ot, adm, wid)
    qc = _next_human(adm, wid, "Quality inspection", timeout=30)
    wait_for(lambda: bed.plcs["line1"].state()["speed"] > 50, 15, msg="line running")
    ppl[qc["assignee"]].post(f"/v1/human-tasks/{qc['htask_id']}/complete",
                             {"output": {"result": "fail", "defect": "burr on edge"}})
    w = bed.cluster.wait_workflow(adm, wid, timeout=30)
    assert w["status"] == "FAILED" and w["reason"] == "compensated", w["reason"]
    names = {t["name"]: t for t in w["tasks"]}
    assert names["compensate:set_line_speed"]["status"] == "SUCCEEDED"
    assert bed.plcs["line1"].state()["estop"] is True  # saga moved the line to the safe state
    assert _ent(adm, "InventoryItem", "inv-steel-riyadh")["reserved"] == 0.0
    assert _ent(adm, "ProductionOrder", "PO-7002")["status"] == "on_hold"
    _evidence("factory_scenarios.jsonl", {"scenario": "production_qc_fail_saga", "backend": dsn.split(":")[0],
                                          "workflow": wid, "status": w["status"], "reason": w["reason"],
                                          "estop": True, "tasks": [(t["name"], t["status"]) for t in w["tasks"]]})


def test_factory_interlock_blocks_unsafe_setpoint_and_order_is_held(factory):
    bed, adm, ppl, ot = factory
    _order(adm, "PO-7003")
    bed.plcs["line1"].inject_fault("blocked_valve")
    wait_for(lambda: bed.plcs["line1"].state()["pressure"] >= 2.4, 5, msg="fault visible")
    wid = _production(ot, "PO-7003", speed=600.0)
    _approve_ot(ot, adm, wid)
    w = bed.cluster.wait_workflow(adm, wid, timeout=30)
    st = {t["name"]: t for t in w["tasks"]}["set_line_speed"]
    assert w["status"] == "FAILED" and "twin_envelope" in st["error"]
    assert bed.plcs["line1"].writes == []
    assert _ent(adm, "ProductionOrder", "PO-7003")["status"] == "on_hold"
    assert _ent(adm, "InventoryItem", "inv-steel-riyadh")["reserved"] == 0.0


def test_maintenance_from_anomaly_to_repair(factory):
    bed, adm, ppl, ot = factory
    bed.plcs["line1"].inject_fault("bearing_wear")
    wait_for(lambda: bed.plcs["line1"].state()["vibration"] >= 2.0, 5, msg="fault visible")
    wid = ot["operator"].post("/v1/templates/maintenance/instantiate", {"params": {
        "machine": "press-1", "site": SITE, "device": "line1", "skills": ["bearings"], "severity": "high",
        "description": "vibration above baseline"}})["workflow_id"]
    h = _next_human(adm, wid, "Repair", timeout=20)
    assert h["assignee"] == "p-tech2" and h["spec"]["data"]["telemetry"]["vibration"] >= 2.0
    ppl["p-tech2"].post(f"/v1/human-tasks/{h['htask_id']}/complete", {"output": {"action_taken": "bearing replaced"}})
    w = bed.cluster.wait_workflow(adm, wid, timeout=20)
    assert w["status"] == "SUCCEEDED"
    tickets = adm.get("/v1/entities?etype=MaintenanceTicket")
    assert len(tickets) == 1 and tickets[0]["attrs"]["status"] == "done"
    assert adm.get("/v1/entities/Machine/press-1/links")[0]["dst"] == f"workflow/{wid}"
