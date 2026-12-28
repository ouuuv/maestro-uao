"""Enterprise & factory entity model (B-7, UAO-X06-001, ADR-0018).

Typed entities are stored in the shared ``entities`` table, scoped by tenant, with:

* per-type schemas: required fields, field types, enumerations and typed references
  to other entities (references must resolve inside the same tenant);
* optimistic concurrency (``expected_version``) and a monotonically increasing
  ``version``; every change is recorded in the hash-chained audit log with the
  changed field names and a digest of the new attributes (not the values);
* ABAC: entities with a ``site`` attribute can only be written/read by principals
  whose ``sites`` attribute includes that site;
* Person identity fields (H-009): creating a Person, or changing its
  ``principal``/``roles``/``site``/``manager``, requires ``entity.person.write``
  on top of ``entity.write`` (rewriting the current value is not a change), and
  ``principal`` is unique among Persons inside a tenant;
* typed links (``entity_links``) between entities and to workflows.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any

from ..distributed.auth import Principal, require, scope_tenant
from ..distributed.db import Cursor, dumps, loads
from ..distributed.secrets import redact
from ..distributed.service import ApiError

S, N, B, L, O = "string", "number", "boolean", "list", "object"

# type -> {"fields": {name: type | ("ref", etype) | ("enum", [...])}, "required": [...]}
SCHEMAS: dict[str, dict] = {
    "Organization": {"fields": {"name": S, "country": S}, "required": ["name"]},
    "Site": {"fields": {"name": S, "organization": ("ref", "Organization"), "kind": ("enum", ["office", "factory",
             "warehouse"]), "timezone": S}, "required": ["name", "organization"]},
    "Department": {"fields": {"name": S, "organization": ("ref", "Organization"), "site": S,
                   "head": ("ref", "Person"), "budget": ("ref", "Budget")}, "required": ["name", "organization"]},
    "Person": {"fields": {"name": S, "principal": S, "department": ("ref", "Department"), "site": S,
               "roles": L, "skills": L, "shift": O, "manager": ("ref", "Person"), "available": B},
               "required": ["name", "principal"]},
    "Budget": {"fields": {"department": ("ref", "Department"), "currency": S, "total": N, "reserved": N,
               "spent": N, "period": S}, "required": ["currency", "total"]},
    "Supplier": {"fields": {"name": S, "rating": N, "approved": B, "lead_time_days": N}, "required": ["name"]},
    "Customer": {"fields": {"name": S, "tier": S}, "required": ["name"]},
    "Material": {"fields": {"name": S, "unit": S, "supplier": ("ref", "Supplier"), "unit_cost": N},
                 "required": ["name", "unit"]},
    "Product": {"fields": {"name": S, "bom": O, "routing": L, "quality_spec": O}, "required": ["name"]},
    "InventoryItem": {"fields": {"material": ("ref", "Material"), "site": S, "on_hand": N, "reserved": N,
                      "reorder_point": N}, "required": ["material", "site", "on_hand"]},
    "PurchaseRequest": {"fields": {"department": ("ref", "Department"), "requester": ("ref", "Person"),
                        "material": ("ref", "Material"), "quantity": N, "amount": N, "status": ("enum",
                        ["draft", "submitted", "approved", "rejected", "ordered", "received", "canceled"]),
                        "supplier": ("ref", "Supplier"), "site": S}, "required": ["department", "requester",
                        "quantity", "amount", "status"]},
    "PurchaseOrder": {"fields": {"request": ("ref", "PurchaseRequest"), "supplier": ("ref", "Supplier"),
                      "amount": N, "status": ("enum", ["open", "confirmed", "delivered", "canceled"])},
                      "required": ["supplier", "amount", "status"]},
    "SalesOrder": {"fields": {"customer": ("ref", "Customer"), "product": ("ref", "Product"), "quantity": N,
                   "due": S, "status": ("enum", ["new", "planned", "in_production", "ready", "shipped",
                   "canceled"])}, "required": ["customer", "product", "quantity", "status"]},
    "ProductionLine": {"fields": {"name": S, "site": S, "status": ("enum", ["idle", "running", "stopped",
                       "maintenance"]), "capacity_per_hour": N, "ot_device": S}, "required": ["name", "site",
                       "status"]},
    "Machine": {"fields": {"name": S, "line": ("ref", "ProductionLine"), "site": S, "status": ("enum",
                ["ok", "degraded", "failed", "maintenance"]), "ot_device": S}, "required": ["name", "site"]},
    "ProductionOrder": {"fields": {"sales_order": ("ref", "SalesOrder"), "product": ("ref", "Product"),
                        "line": ("ref", "ProductionLine"), "quantity": N, "site": S, "status": ("enum",
                        ["planned", "released", "running", "completed", "on_hold", "canceled"]),
                        "scheduled_start": S}, "required": ["product", "quantity", "site", "status"]},
    "QualityInspection": {"fields": {"production_order": ("ref", "ProductionOrder"), "inspector":
                          ("ref", "Person"), "result": ("enum", ["pending", "pass", "fail"]), "measurements": O,
                          "site": S}, "required": ["production_order", "result"]},
    "MaintenanceTicket": {"fields": {"machine": ("ref", "Machine"), "severity": ("enum", ["low", "medium",
                          "high", "critical"]), "status": ("enum", ["open", "assigned", "in_progress", "done",
                          "canceled"]), "assignee": ("ref", "Person"), "site": S, "description": S},
                          "required": ["machine", "severity", "status"]},
    "Delivery": {"fields": {"sales_order": ("ref", "SalesOrder"), "carrier": S, "status": ("enum",
                 ["planned", "dispatched", "delivered"]), "site": S}, "required": ["sales_order", "status"]},
}

_PY = {S: str, N: (int, float), B: bool, L: list, O: dict}
MAX_ATTRS_BYTES = 64 * 1024
# H-009: fields that bind a Person to an identity, assignment scope or escalation
# chain. Creating a Person or changing one of these needs entity.person.write
# (tenant_admin holds it via entity.*, platform_admin via *; submitter's exact
# entity.write does not cover it -- see Principal.can's prefix rule).
PERSON_SENSITIVE_FIELDS = ("principal", "roles", "site", "manager")


def validate(c: Cursor, tenant: str, etype: str, attrs: Any) -> dict:
    sch = SCHEMAS.get(etype)
    if sch is None:
        raise ApiError(400, "unknown_entity_type", f"unknown entity type {etype}; see /v1/entity-types")
    if not isinstance(attrs, dict):
        raise ApiError(400, "invalid_entity", "attrs must be an object")
    if len(dumps(attrs)) > MAX_ATTRS_BYTES:
        raise ApiError(413, "payload_too_large", "entity attributes too large")
    if redact(attrs) != attrs:
        raise ApiError(422, "inline_secret_rejected", "entity attributes must not contain secrets")
    errors = []
    for f in sch["required"]:
        if attrs.get(f) in (None, ""):
            errors.append(f"{f} is required")
    for k, v in attrs.items():
        if k.startswith("_") or v is None:
            continue  # "_"-prefixed fields are free-form extension/provenance attributes
        ft = sch["fields"].get(k)
        if ft is None:
            errors.append(f"unknown field {k}")
        elif isinstance(ft, tuple) and ft[0] == "ref":
            if not isinstance(v, str) or c.execute("SELECT 1 FROM entities WHERE tenant_id=? AND etype=? AND ekey=?",
                                                   (tenant, ft[1], v)).one() is None:
                errors.append(f"{k} must reference an existing {ft[1]} (got {v!r})")
        elif isinstance(ft, tuple) and ft[0] == "enum":
            if v not in ft[1]:
                errors.append(f"{k} must be one of {ft[1]}")
        elif ft == N and isinstance(v, bool) or not isinstance(v, _PY[ft]):  # type: ignore[index]
            errors.append(f"{k} must be {ft}")
    if errors:
        raise ApiError(400, "invalid_entity", "; ".join(errors))
    return attrs


def _row(r: dict) -> dict:
    out = dict(r)
    out["attrs"] = loads(out["attrs"], {})
    return out


# Expression extracting a Person's principal as text, per dialect. Both forms
# are total: a malformed attrs row (raw backup restore) yields NULL instead of
# raising inside the V5 index build/maintenance or this lookup, where the old
# Python scan raised on loads(). SQLite has json_valid; PostgreSQL has no
# total jsonb cast before 16, so it extracts the JSON-escaped principal text
# with a regex (attrs is only ever written by dumps(), whose escaping the
# parameter reproduces exactly; a numeric legacy principal does not match the
# quoted form, preserving the old type-sensitive comparison).
_PRINCIPAL_EXPR = {
    "sqlite": "(CASE WHEN json_valid(attrs) THEN json_extract(attrs, '$.principal') END)",
    "postgresql": r"""substring(attrs from '"principal"\s*:\s*"((?:[^"\\]|\\.)*)"')""",
}


def _principal_owner(c: Cursor, tenant: str, ekey: str, principal: str, fu: str) -> str | None:
    """Ekey of another Person in this tenant already holding ``principal``.

    Targeted expression query backed by the V5 expression index
    (A1378-M-034): the previous form selected every Person row of the tenant
    and ``loads()``-parsed each attrs blob in Python -- O(persons) per write,
    and on PostgreSQL ``FOR UPDATE`` locked every Person row of the tenant.
    Uniqueness stays per-tenant (the same principal in another tenant is a
    different binding) and the row being written never collides with itself.

    Concurrency: when the principal is free there is no row to lock, so on
    PostgreSQL (Read Committed) two transactions could both see "free" and
    both insert. A transaction-scoped advisory lock on (tenant, principal)
    serializes claimants of the same principal; SQLite already serializes
    writers with BEGIN IMMEDIATE. Residual: one transaction claiming several
    principals in a different order than another can deadlock on PostgreSQL
    and abort (retryable), where the old whole-tenant row lock could not.
    """
    if c.dialect == "postgresql":
        c.execute("SELECT pg_advisory_xact_lock(hashtextextended(? || chr(31) || ?, 0))",
                  (tenant, principal))
        wanted = dumps(principal)[1:-1]  # JSON-escaped form the regex captures
    else:
        wanted = principal
    expr = _PRINCIPAL_EXPR[c.dialect]
    row = c.execute("SELECT ekey FROM entities WHERE tenant_id=? AND etype='Person'"
                    f" AND ekey<>? AND {expr}=? ORDER BY ekey LIMIT 1" + fu,
                    (tenant, ekey, wanted)).one()
    return row["ekey"] if row else None


def _site_check(p: Principal, perm: str, tenant: str, attrs: dict) -> None:
    site = attrs.get("site") if isinstance(attrs, dict) else None
    require(p, perm, tenant, site=site if isinstance(site, str) else None)


def put(svc: Any, p: Principal, etype: str, ekey: str, attrs: dict, *, expected_version: int | None = None,
        tenant_id: str | None = None, merge: bool = False, c: Cursor | None = None) -> dict:
    tenant = scope_tenant(p, tenant_id)
    require(p, "entity.write", tenant)
    if not ekey or len(ekey) > 128 or "/" in ekey:
        raise ApiError(400, "invalid_entity", "ekey must be 1..128 chars without '/'")
    if c is None:
        with svc.db.tx(lock=True) as cur:
            return put(svc, p, etype, ekey, attrs, expected_version=expected_version, tenant_id=tenant, merge=merge,
                       c=cur)
    now = time.time()
    cur_row = c.execute("SELECT * FROM entities WHERE tenant_id=? AND etype=? AND ekey=?" + svc.fu,
                        (tenant, etype, ekey)).one()
    if cur_row is not None:
        _site_check(p, "entity.write", tenant, loads(cur_row["attrs"], {}))  # cannot move an entity out of ABAC
    if expected_version is not None and (cur_row["version"] if cur_row else 0) != int(expected_version):
        raise ApiError(409, "version_conflict", f"entity is at version {cur_row['version'] if cur_row else 0}")
    old = loads(cur_row["attrs"], {}) if cur_row else {}
    new = {**old, **attrs} if merge else dict(attrs)
    if etype == "Person" and (cur_row is None
                              or any(old.get(f) != new.get(f) for f in PERSON_SENSITIVE_FIELDS)):
        # Creation, or an actual change to an identity field (removal counts;
        # rewriting the current value, e.g. seed/merge, does not).
        require(p, "entity.person.write", tenant)
    validate(c, tenant, etype, new)
    _site_check(p, "entity.write", tenant, new)
    if etype == "Person" and (cur_row is None or old.get("principal") != new.get("principal")):
        principal = new.get("principal")
        if principal:  # an empty/absent principal never collides (validate rejects it as required)
            owner = _principal_owner(c, tenant, ekey, principal, svc.fu)
            if owner is not None:
                raise ApiError(409, "duplicate_principal",
                               f"principal {principal!r} already belongs to Person/{owner}"
                               " in this tenant")
    changed = sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))
    if cur_row is None:
        eid = "ent_" + uuid.uuid4().hex[:16]
        c.execute("INSERT INTO entities(entity_id, tenant_id, etype, ekey, attrs, created_at, updated_at, version)"
                  " VALUES (?,?,?,?,?,?,?,1)", (eid, tenant, etype, ekey, dumps(new), now, now))
        version = 1
    else:
        eid = cur_row["entity_id"]
        version = int(cur_row["version"]) + (1 if changed else 0)
        if changed:
            c.execute("UPDATE entities SET attrs=?, updated_at=?, version=? WHERE entity_id=? AND version=?",
                      (dumps(new), now, version, eid, cur_row["version"]))
    if changed or cur_row is None:
        svc._audit(c, p.id, "entity.put", tenant, f"{etype}/{ekey}",
                   {"version": version, "changed": changed,
                    "attrs_sha256": hashlib.sha256(dumps(new).encode()).hexdigest()})
    return {"entity_id": eid, "etype": etype, "ekey": ekey, "version": version, "attrs": new, "changed": changed}


def get(svc: Any, p: Principal, etype: str, ekey: str, tenant_id: str | None = None) -> dict:
    tenant = scope_tenant(p, tenant_id)
    require(p, "entity.read", tenant)
    r = svc.db.query_one("SELECT * FROM entities WHERE tenant_id=? AND etype=? AND ekey=?", (tenant, etype, ekey))
    if r is None:
        raise ApiError(404, "not_found", f"{etype}/{ekey} not found")
    out = _row(r)
    _site_check(p, "entity.read", tenant, out["attrs"])
    return out


def query(svc: Any, p: Principal, etype: str | None = None, where: dict | None = None,
          tenant_id: str | None = None, limit: int = 500) -> list[dict]:
    tenant = scope_tenant(p, tenant_id)
    require(p, "entity.read", tenant)
    if etype:
        rows = svc.db.query("SELECT * FROM entities WHERE tenant_id=? AND etype=? ORDER BY ekey LIMIT ?",
                            (tenant, etype, int(limit)))
    else:
        rows = svc.db.query("SELECT * FROM entities WHERE tenant_id=? ORDER BY etype, ekey LIMIT ?",
                            (tenant, int(limit)))
    sites = p.sites()
    out = []
    for r in rows:
        e = _row(r)
        site = e["attrs"].get("site")
        if sites is not None and site is not None and site not in sites:
            continue
        if where and any(str(e["attrs"].get(k)) != str(v) for k, v in where.items()):
            continue
        out.append(e)
    return out


def link(svc: Any, p: Principal, src: str, rel: str, dst: str, tenant_id: str | None = None,
         c: Cursor | None = None) -> dict:
    """Link ``etype/ekey`` (or ``workflow/<id>``) to another; both ends must exist in the tenant."""
    tenant = scope_tenant(p, tenant_id)
    require(p, "entity.write", tenant)
    if not rel or len(rel) > 64:
        raise ApiError(400, "invalid_link", "rel must be 1..64 chars")
    if c is None:
        with svc.db.tx(lock=True) as cur:
            return link(svc, p, src, rel, dst, tenant, cur)
    for end in (src, dst):
        kind, _, key = end.partition("/")
        if kind == "workflow":
            ok = c.execute("SELECT 1 FROM workflows WHERE tenant_id=? AND workflow_id=?", (tenant, key)).one()
        else:
            ok = c.execute("SELECT 1 FROM entities WHERE tenant_id=? AND etype=? AND ekey=?", (tenant, kind, key)).one()
        if not ok:
            raise ApiError(400, "invalid_link", f"{end} does not exist in tenant")
    if c.execute("SELECT 1 FROM entity_links WHERE tenant_id=? AND src=? AND rel=? AND dst=?",
                 (tenant, src, rel, dst)).one() is None:
        c.execute("INSERT INTO entity_links(tenant_id, src, rel, dst, created_at, created_by) VALUES (?,?,?,?,?,?)",
                  (tenant, src, rel, dst, time.time(), p.id))
        svc._audit(c, p.id, "entity.link", tenant, src, {"rel": rel, "dst": dst})
    return {"src": src, "rel": rel, "dst": dst}


def links(svc: Any, p: Principal, node: str, tenant_id: str | None = None) -> list[dict]:
    tenant = scope_tenant(p, tenant_id)
    require(p, "entity.read", tenant)
    rows = svc.db.query("SELECT src, rel, dst, created_at, created_by FROM entity_links WHERE tenant_id=? AND"
                        " (src=? OR dst=?) ORDER BY created_at", (tenant, node, node))
    return [dict(r) for r in rows]


def schemas() -> dict:
    def fmt(ft: Any) -> Any:
        return {"ref": ft[1]} if isinstance(ft, tuple) and ft[0] == "ref" else \
            {"enum": ft[1]} if isinstance(ft, tuple) else ft
    return {k: {"fields": {f: fmt(t) for f, t in v["fields"].items()}, "required": v["required"]}
            for k, v in SCHEMAS.items()}
