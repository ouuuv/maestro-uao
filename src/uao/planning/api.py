"""Planning API: goal -> stored, validated plan -> re-validated execution (B-10, UAO-X08-001/002).

* ``POST /v1/plans`` ``{goal, tenant_id?, site?, proposal?}`` -> plan with status ``ready`` |
  ``needs_clarification`` | ``rejected``. ``proposal`` is an *untrusted* model output supplied by the
  caller (e.g. from an external LLM); it is parsed under the same rules as a server-side proposer.
* ``GET /v1/plans/{id}`` -> stored plan, validation and (once executed) the workflow id.
* ``POST /v1/plans/{id}/execute`` -> verifies the stored plan's hash, re-validates against a fresh
  world snapshot with the *executing* principal's permissions, then submits the derived workflow
  (idempotent through ``request_key = plan:<id>``). The control plane's task policies still apply.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any

from ..distributed import audit, knowledge
from ..distributed.auth import Principal, require, scope_tenant
from ..distributed.db import dumps, loads
from ..distributed.service import ApiError
from . import planner, validator
from .interpreter import Proposer
from .world import World

MAX_GOAL_CHARS = 2000


def _hash(doc: dict) -> str:
    return hashlib.sha256(dumps(doc).encode()).hexdigest()


def _world(svc: Any, p: Principal, tenant: str) -> World:
    # knowledge is read with a read-only internal principal: planning needs context even when the
    # requester cannot browse knowledge; the content only ever reaches the plan as wrapped data
    reader = Principal("user", "planner", tenant, ("viewer",))
    items = knowledge.query(svc.db, reader, tenant_id=tenant)["items"]
    return World.load(svc, tenant, p.id, items)


class PlanningExtension:
    def __init__(self, proposer: Proposer | None = None) -> None:
        self.proposer = proposer

    def install(self, cp: Any) -> None:
        svc, r, P = cp.svc, cp.router.add, cp.principal

        def body(q: Any) -> dict:
            return q.body if isinstance(q.body, dict) else {}

        def create(q: Any) -> Any:
            p = P(q)
            b = body(q)
            tenant = scope_tenant(p, b.get("tenant_id"))
            require(p, "plan.create", tenant)
            goal = b.get("goal")
            if not isinstance(goal, str) or not goal.strip() or len(goal) > MAX_GOAL_CHARS:
                raise ApiError(400, "invalid_goal", f"goal must be a non-empty string up to {MAX_GOAL_CHARS} chars")
            proposal = b.get("proposal")
            if proposal is not None and not isinstance(proposal, dict):
                raise ApiError(400, "invalid_proposal", "proposal must be an object")
            pid = "pl_" + uuid.uuid4().hex
            world = _world(svc, p, tenant)
            doc = planner.plan(goal, world, key=pid[-10:], site=b.get("site"), proposer=self.proposer,
                               proposal=proposal)
            val = validator.validate(doc, world, p.can)
            h = _hash(doc)
            with svc.db.tx(lock=True) as c:
                c.execute("INSERT INTO plans(plan_id, tenant_id, goal, status, plan, validation, created_by,"
                          " created_at, plan_hash) VALUES (?,?,?,?,?,?,?,?,?)",
                          (pid, tenant, goal, val["status"], dumps(doc), dumps(val), p.id, time.time(), h))
            audit.record(svc.db, actor=p.id, action="plan.create", tenant_id=tenant, target=pid,
                         detail={"status": val["status"], "plan_hash": h, "method": doc["method"],
                                 "intent_source": doc["intent"]["source"], "steps": len(doc["steps"]),
                                 "errors": [e["code"] for e in val["errors"]], "flags": doc["flags"]})
            return 201, {"plan_id": pid, "status": val["status"], "plan_hash": h, "plan": doc, "validation": val}

        def load(p: Principal, pid: str, perm: str) -> dict:
            row = svc.db.query_one("SELECT * FROM plans WHERE plan_id=?", (pid,))
            if row is None:
                raise ApiError(404, "not_found", "plan not found")
            require(p, perm, row["tenant_id"])
            return row

        def get(q: Any) -> Any:
            row = load(P(q), q.params["plan_id"], "plan.read")
            return {"plan_id": row["plan_id"], "tenant_id": row["tenant_id"], "goal": row["goal"],
                    "status": row["status"], "plan_hash": row["plan_hash"], "plan": loads(row["plan"]),
                    "validation": loads(row["validation"]), "created_by": row["created_by"],
                    "created_at": row["created_at"], "workflow_id": row["workflow_id"]}

        def execute(q: Any) -> Any:
            p = P(q)
            row = load(p, q.params["plan_id"], "plan.read")
            tenant = row["tenant_id"]
            require(p, "workflow.submit", tenant)
            if row["workflow_id"]:
                raise ApiError(409, "already_executed", f"plan already executed as {row['workflow_id']}")
            if row["status"] != "ready":
                raise ApiError(409, "plan_not_ready", f"plan status is {row['status']}; only ready plans run")
            doc = loads(row["plan"])
            if _hash(doc) != row["plan_hash"]:
                audit.record(svc.db, actor=p.id, action="plan.tamper_detected", tenant_id=tenant,
                             target=row["plan_id"], detail={"stored_hash": row["plan_hash"]})
                raise ApiError(409, "plan_tampered", "stored plan does not match its hash")
            world = _world(svc, p, tenant)
            val = validator.validate(doc, world, p.can)
            if not val["ok"]:
                audit.record(svc.db, actor=p.id, action="plan.revalidation_failed", tenant_id=tenant,
                             target=row["plan_id"], detail={"errors": val["errors"], "questions": val["questions"]})
                raise ApiError(409, "revalidation_failed", "; ".join(
                    [e["detail"] for e in val["errors"]] + val["questions"])[:500])
            spec = planner.workflow_spec(doc, row["plan_id"])
            spec["tenant_id"] = tenant
            out = svc.submit(p, spec, trace_id=cp._traced(q))
            with svc.db.tx(lock=True) as c:
                c.execute("UPDATE plans SET status='executed', workflow_id=? WHERE plan_id=? AND workflow_id IS NULL",
                          (out["workflow_id"], row["plan_id"]))
            audit.record(svc.db, actor=p.id, action="plan.execute", tenant_id=tenant, target=row["plan_id"],
                         detail={"workflow_id": out["workflow_id"], "plan_hash": row["plan_hash"],
                                 "world_changed": world.fingerprint() != doc.get("world_fingerprint")})
            return 201, {**out, "plan_id": row["plan_id"],
                         "world_changed": world.fingerprint() != doc.get("world_fingerprint")}

        r("POST", "/v1/plans", create)
        r("GET", "/v1/plans/{plan_id}", get)
        r("POST", "/v1/plans/{plan_id}/execute", execute)
