"""Demo/test organisation: departments, people with roles/skills/shifts, budget, materials, a factory line.

All data is fictional. Used by the scenario tests, the evidence runner and the admin UI demo.
"""
from __future__ import annotations

from typing import Any

SITE = "riyadh-1"
ALWAYS = None  # no shift restriction

PEOPLE = [
    # ekey, name, principal, department, roles, skills, manager
    ("p-ceo", "Hala (General Manager)", "hala.gm", "dep-mgmt", ["general_manager"], [], None),
    ("p-cfo", "Majid (CFO)", "majid.cfo", "dep-fin", ["cfo"], [], "p-ceo"),
    ("p-fin1", "Noura (Finance)", "noura.fin", "dep-fin", ["finance_approver"], [], "p-cfo"),
    ("p-head1", "Khalid (Maintenance head)", "khalid.head", "dep-maint", ["department_head"], [], "p-ceo"),
    ("p-head2", "Rana (Maintenance deputy head)", "rana.head", "dep-maint", ["department_head"], [], "p-ceo"),
    ("p-req", "Yousef (Engineer)", "yousef.eng", "dep-maint", ["engineer"], [], "p-head1"),
    ("p-wh", "Tariq (Warehouse)", "tariq.wh", "dep-wh", ["warehouse_clerk"], [], "p-head1"),
    ("p-qa1", "Lina (QA inspector)", "lina.qa", "dep-qa", ["qa_inspector"], ["visual", "dimensional"], "p-qa-lead"),
    ("p-qa2", "Omar (QA inspector)", "omar.qa", "dep-qa", ["qa_inspector"], ["visual"], "p-qa-lead"),
    ("p-qa-lead", "Huda (QA lead)", "huda.qalead", "dep-qa", ["qa_lead", "qa_inspector"], ["visual", "dimensional"],
     "p-ceo"),
    ("p-tech1", "Faisal (Technician)", "faisal.tech", "dep-maint", ["technician"], ["electrical"], "p-head1"),
    ("p-tech2", "Salem (Technician)", "salem.tech", "dep-maint", ["technician"], ["mechanical", "bearings"],
     "p-head1"),
]


def seed(client: Any, tenant: str = "acme") -> dict:
    def put(etype: str, ekey: str, attrs: dict) -> dict:
        return client.put(f"/v1/entities/{etype}/{ekey}", {"attrs": attrs, "tenant_id": tenant})

    put("Organization", "acme", {"name": "Acme Manufacturing (fictional)", "country": "SA"})
    put("Site", SITE, {"name": "Riyadh plant 1", "organization": "acme", "kind": "factory", "timezone": "+03:00"})
    for key, name in (("dep-mgmt", "Management"), ("dep-fin", "Finance"), ("dep-maint", "Maintenance"),
                      ("dep-wh", "Warehouse"), ("dep-qa", "Quality")):
        put("Department", key, {"name": name, "organization": "acme"})
    for ekey, name, principal, dep, roles, skills, _mgr in PEOPLE:
        put("Person", ekey, {"name": name, "principal": principal, "department": dep, "roles": roles,
                             "skills": skills, "site": SITE, "available": True})
    for ekey, *_rest, mgr in PEOPLE:  # managers after everyone exists (typed references must resolve)
        if mgr:
            client.put(f"/v1/entities/Person/{ekey}", {"attrs": {"manager": mgr}, "merge": True, "tenant_id": tenant})
    put("Budget", "bud-maint-2026", {"department": "dep-maint", "currency": "SAR", "total": 50000.0,
                                     "reserved": 0.0, "spent": 0.0, "period": "2026"})
    put("Supplier", "sup-bearings", {"name": "Gulf Bearings (fictional)", "rating": 4.6, "approved": True,
                                     "lead_time_days": 5})
    put("Material", "mat-bearing-6204", {"name": "Bearing 6204", "unit": "pcs", "supplier": "sup-bearings",
                                         "unit_cost": 45.0})
    put("Material", "mat-steel-sheet", {"name": "Steel sheet 2mm", "unit": "kg", "unit_cost": 6.5})
    put("InventoryItem", "inv-bearing-riyadh", {"material": "mat-bearing-6204", "site": SITE, "on_hand": 40.0,
                                                "reserved": 0.0, "reorder_point": 50.0})
    put("InventoryItem", "inv-steel-riyadh", {"material": "mat-steel-sheet", "site": SITE, "on_hand": 900.0,
                                              "reserved": 0.0, "reorder_point": 200.0})
    put("Product", "prod-bracket", {"name": "Mounting bracket", "bom": {"mat-steel-sheet": 0.8},
                                    "quality_spec": {"thickness_mm": [1.9, 2.1]}})
    put("Customer", "cust-gulfrail", {"name": "GulfRail (fictional)", "tier": "gold"})
    put("ProductionLine", "line1", {"name": "Press line 1", "site": SITE, "status": "idle",
                                    "capacity_per_hour": 600.0, "ot_device": "line1"})
    put("Machine", "press-1", {"name": "Hydraulic press 1", "line": "line1", "site": SITE, "status": "ok",
                               "ot_device": "line1"})
    return {"site": SITE, "people": {p[0]: p[2] for p in PEOPLE}}


def people_tokens(cluster: Any, tenant: str = "acme") -> dict:
    """One API token per seeded person (role ``worker`` = may act on own human tasks)."""
    return {ekey: cluster.token(tenant, ["worker"], principal) for ekey, _n, principal, *_ in PEOPLE}
