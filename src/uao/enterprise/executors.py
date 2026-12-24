"""Control-plane native ``entity.*`` capabilities (UAO-X06-001/003).

These steps read and change enterprise entities *inside the same fenced transaction*
that records the task outcome, so the state change and the task status are atomic (no
outbox gap and no duplicate effect on lease loss - there is no lease). They are the
reference ERP/WMS/CMMS/QMS back end for the linked enterprise and factory workflows.

Capabilities and inputs:

* ``entity.get``    ``{etype, ekey}`` -> ``{attrs, version}``
* ``entity.create`` ``{etype, ekey, attrs}`` (fails if it exists; ``{wf}`` in ekey -> workflow id)
* ``entity.update`` ``{etype, ekey, set: {...}, expect: {field: value}}`` (merge; ``expect`` is a guard)
* ``entity.adjust`` ``{etype, ekey, field, delta, min?, max?, max_from?: ["total", "-spent", "-reserved"]}``
  atomic numeric change with bounds (inventory reservation, budget reservation)
* ``entity.link``   ``{src, rel, dst}`` (``workflow/self`` -> this workflow)
"""
from __future__ import annotations

from typing import Any

from ..distributed.auth import AuthError, Principal, require
from ..distributed.db import Cursor, loads
from ..distributed.service import ApiError
from . import model

CAPS = ("entity.get", "entity.create", "entity.update", "entity.adjust", "entity.link")


def _actor(t: dict, created_by: str) -> Principal:
    # Permissions were checked against the real submitter at submission (validate_spec); execution acts on
    # behalf of the workflow with entity read/write in the workflow's tenant only.
    return Principal(kind="user", id=f"workflow:{t['workflow_id']}", tenant_id=t["tenant_id"],
                     roles=("submitter",), attrs={"on_behalf_of": created_by})


def validate_spec(p: Principal, tenant: str, t: dict) -> None:
    cap = t["capability"]
    if cap not in CAPS:
        raise ApiError(400, "unknown_entity_capability", f"{cap} not in {CAPS}")
    require(p, "entity.read" if cap == "entity.get" else "entity.write", tenant)
    inp = t.get("input")
    if not isinstance(inp, dict):
        raise ApiError(400, "invalid_entity_task", f"task {t['name']}: input must be an object")
    t["max_attempts"] = 1


def _fmt(s: Any, wid: str) -> Any:
    return s.replace("{wf}", wid[-12:]) if isinstance(s, str) else s


def executor(c: Cursor, svc: Any, t: dict) -> None:
    inp = loads(t["input"], {}) or {}
    w = c.execute("SELECT created_by FROM workflows WHERE workflow_id=?", (t["workflow_id"],)).one()
    actor = _actor(t, w["created_by"] if w else "")
    cap, wid = t["capability"], t["workflow_id"]
    etype, ekey = inp.get("etype"), _fmt(inp.get("ekey"), wid)
    try:
        if cap == "entity.get":
            r = c.execute("SELECT attrs, version FROM entities WHERE tenant_id=? AND etype=? AND ekey=?",
                          (t["tenant_id"], etype, ekey)).one()
            if r is None:
                raise ApiError(404, "not_found", f"{etype}/{ekey} not found")
            out: Any = {"etype": etype, "ekey": ekey, "attrs": loads(r["attrs"], {}), "version": r["version"]}
        elif cap == "entity.create":
            if c.execute("SELECT 1 FROM entities WHERE tenant_id=? AND etype=? AND ekey=?",
                         (t["tenant_id"], etype, ekey)).one():
                raise ApiError(409, "exists", f"{etype}/{ekey} exists")
            attrs = {k: _fmt(v, wid) for k, v in (inp.get("attrs") or {}).items()}
            out = model.put(svc, actor, etype, ekey, attrs, c=c)
        elif cap == "entity.update":
            r = c.execute("SELECT attrs FROM entities WHERE tenant_id=? AND etype=? AND ekey=?" + svc.fu,
                          (t["tenant_id"], etype, ekey)).one()
            if r is None:
                raise ApiError(404, "not_found", f"{etype}/{ekey} not found")
            cur = loads(r["attrs"], {})
            for k, v in (inp.get("expect") or {}).items():
                if cur.get(k) != v:
                    raise ApiError(409, "guard_failed", f"{etype}/{ekey}.{k} is {cur.get(k)!r}, expected {v!r}")
            out = model.put(svc, actor, etype, ekey, dict(inp.get("set") or {}), merge=True, c=c)
        elif cap == "entity.adjust":
            r = c.execute("SELECT attrs FROM entities WHERE tenant_id=? AND etype=? AND ekey=?" + svc.fu,
                          (t["tenant_id"], etype, ekey)).one()
            if r is None:
                raise ApiError(404, "not_found", f"{etype}/{ekey} not found")
            cur = loads(r["attrs"], {})
            field, delta = inp.get("field"), inp.get("delta")
            if not isinstance(delta, (int, float)) or isinstance(delta, bool):
                raise ApiError(400, "invalid_entity_task", "delta must be a number")
            new = float(cur.get(field) or 0) + float(delta)
            hi = inp.get("max")
            if inp.get("max_from"):
                hi = sum((-1 if f.startswith("-") else 1) * float(cur.get(f.lstrip("-")) or 0) for f in inp["max_from"])
            if inp.get("min") is not None and new < float(inp["min"]):
                raise ApiError(409, "insufficient", f"{etype}/{ekey}.{field} would be {new} < {inp['min']}")
            if hi is not None and new > float(hi):
                raise ApiError(409, "insufficient", f"{etype}/{ekey}.{field} would be {new} > {hi}")
            out = model.put(svc, actor, etype, ekey, {field: new}, merge=True, c=c)
        else:
            src = _fmt(inp.get("src"), wid)
            dst = _fmt(inp.get("dst"), wid)
            src = f"workflow/{wid}" if src == "workflow/self" else src
            dst = f"workflow/{wid}" if dst == "workflow/self" else dst
            out = model.link(svc, actor, src, str(inp.get("rel") or ""), dst, c=c)
    except AuthError as e:  # ApiError is an AuthError; require() raises the base
        svc.native_finish(c, t, "FAILED", error=f"{e.code}: {e.message}", reason=f"{cap} failed: {e.code}")
        return
    svc.native_finish(c, t, "SUCCEEDED", output=out, reason=f"{cap} applied")
