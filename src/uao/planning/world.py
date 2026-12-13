"""Read-only snapshot the planner reasons over (entities, active capabilities, knowledge, limits).

Built from the state store by ``World.load`` (one consistent read per plan) or constructed directly
for offline evaluation. The planner never writes; the snapshot's ``fingerprint`` is stored with the
plan so execution can detect that the world changed and re-validate (ADR-0019).
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any

from ..distributed.db import loads

TRUST_ORDER = {"untrusted": 0, "standard": 1, "trusted": 2, "ot": 3}


@dataclass
class World:
    tenant: str
    entities: dict[str, dict[str, dict]] = field(default_factory=dict)   # etype -> ekey -> attrs
    nodes: list[dict] = field(default_factory=list)       # ACTIVE nodes: id, pool, trust, labels, capabilities
    stats: dict[tuple, dict] = field(default_factory=dict)  # (node_id, capability) -> {ok, total, avg_s}
    knowledge: list[dict] = field(default_factory=list)   # items as returned by knowledge.query
    native: set[str] = field(default_factory=set)         # native prefixes installed, e.g. {"entity.", "human."}
    ot_writes_enabled: bool = False                       # control plane holds an OT grant key
    cost_remaining: float | None = None                   # tenant daily cost budget left (None = unlimited)
    requester: str | None = None                          # Person key of the requesting principal
    default_site: str | None = None

    def of(self, etype: str) -> dict[str, dict]:
        return self.entities.get(etype, {})

    def get(self, etype: str, ekey: str | None) -> dict | None:
        return self.of(etype).get(ekey) if ekey else None

    def catalogue(self) -> dict:
        """What a model proposer may see: entity keys and names only (no attributes, no knowledge)."""
        return {et: {k: str(a.get("name", "")) for k, a in ents.items()} for et, ents in self.entities.items()}

    def facts(self, subject: str, *, min_trust: str = "internal") -> list[dict]:
        order = {"untrusted": 0, "external": 1, "internal": 2, "verified": 3}
        return [k for k in self.knowledge if k.get("subject") == subject and k.get("live", True)
                and order.get(k.get("trust", "untrusted"), 0) >= order[min_trust]]

    def notes_about(self, subjects: list[str]) -> list[dict]:
        return [k for k in self.knowledge if k.get("subject") in subjects and k.get("live", True)]

    def fingerprint(self) -> str:
        body = {"e": self.entities, "n": sorted((n["node_id"], tuple(n["capabilities"])) for n in self.nodes),
                "ot": self.ot_writes_enabled}
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()

    @classmethod
    def load(cls, svc: Any, tenant: str, principal_id: str, knowledge_items: list[dict]) -> "World":
        db = svc.db
        w = cls(tenant=tenant, knowledge=knowledge_items)
        for r in db.query("SELECT etype, ekey, attrs FROM entities WHERE tenant_id=?", (tenant,)):
            w.entities.setdefault(r["etype"], {})[r["ekey"]] = loads(r["attrs"], {})
        for n in db.query("SELECT node_id, tenant_id, pool, labels, capabilities, last_heartbeat FROM nodes"
                          " WHERE tenant_id IN (?, '*') AND status='ACTIVE'", (tenant,)):
            labels = loads(n["labels"], {})
            w.nodes.append({"node_id": n["node_id"], "tenant_id": n["tenant_id"], "pool": n["pool"],
                            "labels": labels, "capabilities": loads(n["capabilities"], []),
                            "trust": labels.get("trust", "standard"), "last_heartbeat": n["last_heartbeat"]})
        since = time.time() - 7 * 86400
        for r in db.query("SELECT a.node_id, t.capability, a.status, a.started_at, a.finished_at FROM attempts a"
                          " JOIN tasks t ON t.task_id=a.task_id WHERE t.tenant_id=? AND a.started_at>=?"
                          " AND a.finished_at IS NOT NULL", (tenant, since)):
            s = w.stats.setdefault((r["node_id"], r["capability"]), {"ok": 0, "total": 0, "dur": 0.0})
            s["total"] += 1
            s["ok"] += 1 if r["status"] == "SUCCEEDED" else 0
            s["dur"] += max(0.0, float(r["finished_at"] or 0) - float(r["started_at"] or 0))
        w.native = {k for k in svc.native_executors}
        w.ot_writes_enabled = bool(svc.cfg.ot_grant_key)
        with db.tx(lock=False, readonly=True) as c:
            q = svc._quotas(c, tenant)
            if q.get("max_cost_per_day") is not None:
                from ..distributed import limits
                w.cost_remaining = float(q["max_cost_per_day"]) - limits.used(c, tenant, "cost")
        for ekey, a in w.of("Person").items():
            if a.get("principal") == principal_id:
                w.requester = ekey
        sites = sorted({a.get("site") for ents in w.entities.values() for a in ents.values() if a.get("site")})
        w.default_site = sites[0] if len(sites) == 1 else None
        return w
