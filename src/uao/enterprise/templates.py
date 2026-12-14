"""Linked enterprise/factory workflow templates (B-7, UAO-X06-004, UAO-X07-003).

A template turns business parameters into an ordinary distributed workflow whose steps are
entity operations (atomic, in the control plane), human tasks (people, with refusal and
escalation), worker capabilities and OT operations (separate gateway, dual approval). Each
instance is linked to the entities it serves (``entity_links``), so a sales order, a
purchase request or a machine shows the workflows acting on it.
"""
from __future__ import annotations

from typing import Any, Callable

from ..distributed.service import ApiError


def _need(params: dict, *keys: str) -> None:
    missing = [k for k in keys if params.get(k) in (None, "")]
    if missing:
        raise ApiError(400, "invalid_template_params", f"missing parameters {missing}")


def procurement(p: dict) -> dict:
    """Purchase request -> budget reservation -> department head -> finance (over threshold) -> PO ->
    warehouse receipt -> stock-in -> budget spend. Rejection anywhere releases the reservation (saga)."""
    _need(p, "request", "budget", "inventory_item", "amount", "quantity", "supplier")
    amount, qty = float(p["amount"]), float(p["quantity"])
    threshold = float(p.get("finance_threshold", 10000))
    pr = p["request"]
    T: list[dict] = [
        {"name": "link_request", "capability": "entity.link",
         "input": {"src": f"PurchaseRequest/{pr}", "rel": "processed_by", "dst": "workflow/self"}},
        {"name": "submit_request", "capability": "entity.update", "deps": ["link_request"],
         "input": {"etype": "PurchaseRequest", "ekey": pr, "set": {"status": "submitted"},
                   "expect": {"status": "draft"}},
         "compensation": {"capability": "entity.update",
                          "input": {"etype": "PurchaseRequest", "ekey": pr, "set": {"status": "rejected"}}}},
        {"name": "reserve_budget", "capability": "entity.adjust", "deps": ["submit_request"],
         "input": {"etype": "Budget", "ekey": p["budget"], "field": "reserved", "delta": amount,
                   "max_from": ["total", "-spent"]},
         "compensation": {"capability": "entity.adjust",
                          "input": {"etype": "Budget", "ekey": p["budget"], "field": "reserved", "delta": -amount}}},
        {"name": "head_approval", "capability": "human.task", "deps": ["reserve_budget"],
         "input": {"title": f"Approve purchase request {pr} ({amount:g})",
                   "assign": {"role": "department_head", **({"site": p["site"]} if p.get("site") else {})},
                   "escalation": p.get("head_escalation", [{"role": "general_manager"}]),
                   "due_s": p.get("approval_due_s", 86400), "form": {"required": ["decision"]},
                   "fail_on": {"field": "decision", "equals": "reject"},
                   "data": {"request": pr, "amount": amount, "supplier": p["supplier"]}}},
    ]
    last = "head_approval"
    if amount > threshold:
        T.append({"name": "finance_approval", "capability": "human.task", "deps": [last],
                  "input": {"title": f"Finance approval for {pr} ({amount:g} > {threshold:g})",
                            "assign": {"role": "finance_approver"},
                            "escalation": p.get("finance_escalation", [{"role": "cfo"}]),
                            "due_s": p.get("approval_due_s", 86400), "form": {"required": ["decision"]},
                            "fail_on": {"field": "decision", "equals": "reject"},
                            "data": {"request": pr, "amount": amount}}})
        last = "finance_approval"
    T += [
        {"name": "create_po", "capability": "entity.create", "deps": [last],
         "input": {"etype": "PurchaseOrder", "ekey": "PO-{wf}",
                   "attrs": {"request": pr, "supplier": p["supplier"], "amount": amount, "status": "open"}}},
        {"name": "mark_ordered", "capability": "entity.update", "deps": ["create_po"],
         "input": {"etype": "PurchaseRequest", "ekey": pr, "set": {"status": "ordered"}}},
        {"name": "receive_goods", "capability": "human.task", "deps": ["mark_ordered"],
         "input": {"title": f"Receive goods for {pr}", "assign": {"role": "warehouse_clerk",
                   **({"site": p["site"]} if p.get("site") else {})}, "due_s": p.get("receive_due_s", 7 * 86400),
                   "form": {"required": ["received_quantity"]}, "data": {"request": pr, "quantity": qty}}},
        {"name": "stock_in", "capability": "entity.adjust", "deps": ["receive_goods"],
         "input": {"etype": "InventoryItem", "ekey": p["inventory_item"], "field": "on_hand",
                   "delta": qty}},
        {"name": "release_reservation", "capability": "entity.adjust", "deps": ["stock_in"],
         "input": {"etype": "Budget", "ekey": p["budget"], "field": "reserved", "delta": -amount, "min": 0}},
        {"name": "spend_budget", "capability": "entity.adjust", "deps": ["release_reservation"],
         "input": {"etype": "Budget", "ekey": p["budget"], "field": "spent", "delta": amount,
                   "max_from": ["total"]}},
        {"name": "close_request", "capability": "entity.update", "deps": ["spend_budget"],
         "input": {"etype": "PurchaseRequest", "ekey": pr, "set": {"status": "received"}}},
    ]
    return {"name": f"procurement:{pr}", "request_key": p.get("request_key") or f"procurement:{pr}", "tasks": T}


def production_order(p: dict) -> dict:
    """Production order -> material reservation -> line check (OT read) -> release -> line speed setpoint
    (OT write, dual approval) -> run confirmation (OT read) -> quality inspection (human) -> completion,
    material consumption and delivery. QC failure puts the order on hold and releases the material."""
    _need(p, "order", "site", "line", "device", "inventory_item", "material_qty", "speed")
    o, site, dev, need = p["order"], p["site"], p["device"], float(p["material_qty"])
    ot = {"site": site}
    return {"name": f"production:{o}", "request_key": p.get("request_key") or f"production:{o}", "tasks": [
        {"name": "link_order", "capability": "entity.link",
         "input": {"src": f"ProductionOrder/{o}", "rel": "executed_by", "dst": "workflow/self"}},
        {"name": "reserve_material", "capability": "entity.adjust", "deps": ["link_order"],
         "input": {"etype": "InventoryItem", "ekey": p["inventory_item"], "field": "reserved", "delta": need,
                   "max_from": ["on_hand"]},
         "compensation": {"capability": "entity.adjust", "input": {"etype": "InventoryItem",
                          "ekey": p["inventory_item"], "field": "reserved", "delta": -need}}},
        {"name": "line_check", "capability": "ot.read", "deps": ["reserve_material"], "constraints": dict(ot),
         "input": {"device": dev, "tags": ["guard_closed", "estop", "temperature", "speed"]}},
        {"name": "release_order", "capability": "entity.update", "deps": ["line_check"],
         "input": {"etype": "ProductionOrder", "ekey": o, "set": {"status": "released"},
                   "expect": {"status": "planned"}},
         "compensation": {"capability": "entity.update",
                          "input": {"etype": "ProductionOrder", "ekey": o, "set": {"status": "on_hold"}}}},
        {"name": "set_line_speed", "capability": "ot.write", "deps": ["release_order"], "constraints": dict(ot),
         "input": {"device": dev, "tag": "speed_setpoint", "value": float(p["speed"]),
                   "reason": f"production order {o}"}, "timeout_s": 30,
         # stopping is the safe direction: if a later step fails the saga brings the line to a stop
         "compensation": {"capability": "ot.stop", "input": {"device": dev, "reason": f"order {o} failed"}}},
        {"name": "confirm_running", "capability": "ot.read", "deps": ["set_line_speed"], "constraints": dict(ot),
         "input": {"device": dev, "tags": ["speed", "speed_setpoint", "temperature"], "settle_s": 0.5}},
        {"name": "quality_inspection", "capability": "human.task", "deps": ["confirm_running"],
         "input": {"title": f"Quality inspection for {o}", "assign": {"role": "qa_inspector", "site": site,
                   "skills": p.get("qa_skills", [])}, "escalation": [{"role": "qa_lead", "site": site}],
                   "due_s": p.get("qa_due_s", 4 * 3600), "form": {"required": ["result"]},
                   "fail_on": {"field": "result", "equals": "fail"},
                   "data": {"order": o, "line_readings": {"$ref": "confirm_running.output.values"}}}},
        {"name": "record_inspection", "capability": "entity.create", "deps": ["quality_inspection"],
         "input": {"etype": "QualityInspection", "ekey": f"QI-{o}", "attrs": {"production_order": o,
                   "result": "pass", "site": site}}},
        {"name": "consume_material", "capability": "entity.adjust", "deps": ["record_inspection"],
         "input": {"etype": "InventoryItem", "ekey": p["inventory_item"], "field": "on_hand", "delta": -need,
                   "min": 0}},
        {"name": "unreserve_material", "capability": "entity.adjust", "deps": ["consume_material"],
         "input": {"etype": "InventoryItem", "ekey": p["inventory_item"], "field": "reserved", "delta": -need,
                   "min": 0}},
        {"name": "complete_order", "capability": "entity.update", "deps": ["unreserve_material"],
         "input": {"etype": "ProductionOrder", "ekey": o, "set": {"status": "completed"}}},
        *([{"name": "plan_delivery", "capability": "entity.create", "deps": ["complete_order"],
            "input": {"etype": "Delivery", "ekey": f"DL-{o}", "attrs": {"sales_order": p["sales_order"],
                      "status": "planned", "site": site}}}] if p.get("sales_order") else []),
    ]}


def maintenance(p: dict) -> dict:
    """Machine anomaly -> telemetry snapshot (OT read) -> ticket -> technician (skills, shift, escalation)
    -> close ticket. The technician may request a stop; stopping is the safe direction (ot.stop)."""
    _need(p, "machine", "site", "device")
    m, site = p["machine"], p["site"]
    return {"name": f"maintenance:{m}", "request_key": p.get("request_key"), "tasks": [
        {"name": "telemetry", "capability": "ot.read", "constraints": {"site": site},
         "input": {"device": p["device"], "tags": ["temperature", "vibration", "speed"]}},
        {"name": "open_ticket", "capability": "entity.create", "deps": ["telemetry"],
         "input": {"etype": "MaintenanceTicket", "ekey": "MT-{wf}", "attrs": {"machine": m, "severity":
                   p.get("severity", "medium"), "status": "open", "site": site,
                   "description": str(p.get("description", "anomaly"))[:500]}}},
        {"name": "link_machine", "capability": "entity.link", "deps": ["open_ticket"],
         "input": {"src": f"Machine/{m}", "rel": "maintained_by", "dst": "workflow/self"}},
        {"name": "repair", "capability": "human.task", "deps": ["link_machine", "telemetry"],
         "input": {"title": f"Repair {m}", "assign": {"role": "technician", "site": site,
                   "skills": p.get("skills", [])}, "escalation": p.get("escalation"),
                   "due_s": p.get("due_s", 8 * 3600), "form": {"required": ["action_taken"]},
                   "data": {"machine": m, "telemetry": {"$ref": "telemetry.output.values"}}}},
        {"name": "close_ticket", "capability": "entity.update", "deps": ["repair"],
         "input": {"etype": "MaintenanceTicket", "ekey": "MT-{wf}", "set": {"status": "done"}}},
    ]}


TEMPLATES: dict[str, Callable[[dict], dict]] = {"procurement": procurement, "production_order": production_order,
                                                "maintenance": maintenance}


def instantiate(name: str, params: Any) -> dict:
    fn = TEMPLATES.get(name)
    if fn is None:
        raise ApiError(404, "not_found", f"unknown template {name}; have {sorted(TEMPLATES)}")
    if not isinstance(params, dict):
        raise ApiError(400, "invalid_template_params", "params must be an object")
    spec = fn(params)
    if spec.get("request_key") is None:
        spec.pop("request_key", None)
    return spec


def describe() -> list[dict]:
    return [{"name": k, "doc": (v.__doc__ or "").strip()} for k, v in TEMPLATES.items()]
