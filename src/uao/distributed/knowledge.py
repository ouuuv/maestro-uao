"""Project knowledge separated from workflow state, with provenance and trust (FR-08, ARCH-MEMORY, B-6.d).

Kinds are kept apart and never mixed: ``fact`` (asserted knowledge), ``decision``
(an approved decision record), ``observation`` (data read from a system, e.g. a
sensor or ERP), ``note`` (free text). Every entry carries ``source``, ``trust``
(``verified`` > ``internal`` > ``external`` > ``untrusted``) and a provenance
record (who/what produced it, from which workflow/task/connector, when).

Workflow state stays in ``workflows``/``tasks``; this table is never consulted by
the scheduler. Content from ``external``/``untrusted`` sources is returned as
data with its trust tag so planners treat it as untrusted input, never as
instructions (THR-INJECTION).

Conflicts: writing an entry whose (kind, subject) already has a *different* live
value is recorded but flagged; it supersedes the old one only if its trust is at
least as high, otherwise both stay and ``conflicts`` reports them.
"""
from __future__ import annotations

import time
import uuid
from typing import Any

from . import audit
from .auth import Principal, require, scope_tenant
from .db import Database, dumps, loads
from .secrets import redact

KINDS = ("fact", "decision", "observation", "note")
TRUST = {"untrusted": 0, "external": 1, "internal": 2, "verified": 3}


class KnowledgeError(ValueError):
    pass


def put(db: Database, p: Principal, *, kind: str, subject: str, content: Any, source: str, trust: str,
        provenance: dict | None = None, valid_for_s: float | None = None, tenant_id: str | None = None) -> dict:
    tenant = scope_tenant(p, tenant_id)
    require(p, "knowledge.write", tenant)
    if kind not in KINDS:
        raise KnowledgeError(f"kind must be one of {KINDS}")
    if trust not in TRUST:
        raise KnowledgeError(f"trust must be one of {tuple(TRUST)}")
    if trust == "verified" and not p.can("knowledge.verify"):
        trust = "internal"  # only verifiers (admins) may mark knowledge as verified
    if not subject or not source:
        raise KnowledgeError("subject and source are required")
    now = time.time()
    kid = "kn_" + uuid.uuid4().hex
    prov = {"actor": p.id, "recorded_at": now, **(provenance or {})}
    body = dumps(redact(content))
    superseded = None
    conflict = None
    with db.tx(lock=True) as c:
        live = c.execute("SELECT * FROM knowledge WHERE tenant_id=? AND kind=? AND subject=? AND"
                         " (valid_until IS NULL OR valid_until>?) AND id NOT IN"
                         " (SELECT supersedes FROM knowledge WHERE supersedes IS NOT NULL AND tenant_id=?)"
                         " ORDER BY created_at DESC", (tenant, kind, subject, now, tenant)).all()
        for old in live:
            if old["content"] == body:
                continue
            if TRUST[trust] >= TRUST[old["trust"]] and superseded is None:
                superseded = old["id"]
            else:
                conflict = old["id"]
        c.execute("INSERT INTO knowledge(id, tenant_id, kind, subject, content, source, trust, provenance, created_at,"
                  " valid_until, supersedes) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (kid, tenant, kind, subject, body, source, trust, dumps(prov), now,
                   now + valid_for_s if valid_for_s else None, superseded))
    audit.record(db, actor=p.id, action="knowledge.put", tenant_id=tenant, target=kid,
                 detail={"kind": kind, "subject": subject, "source": source, "trust": trust,
                         "supersedes": superseded, "conflict_with": conflict})
    return {"id": kid, "trust": trust, "supersedes": superseded, "conflict_with": conflict}


def query(db: Database, p: Principal, *, subject: str | None = None, kind: str | None = None,
          min_trust: str = "untrusted", include_history: bool = False, tenant_id: str | None = None) -> dict:
    tenant = scope_tenant(p, tenant_id)
    require(p, "knowledge.read", tenant)
    now = time.time()
    sql = "SELECT * FROM knowledge WHERE tenant_id=?"
    args: list = [tenant]
    if subject:
        sql += " AND subject=?"
        args.append(subject)
    if kind:
        sql += " AND kind=?"
        args.append(kind)
    rows = db.query(sql + " ORDER BY created_at", args)
    superseded = {r["supersedes"] for r in rows if r["supersedes"]}
    items = []
    for r in rows:
        live = r["id"] not in superseded and (r["valid_until"] is None or r["valid_until"] > now)
        if not include_history and not live:
            continue
        if TRUST[r["trust"]] < TRUST.get(min_trust, 0):
            continue
        items.append({"id": r["id"], "kind": r["kind"], "subject": r["subject"], "content": loads(r["content"]),
                      "source": r["source"], "trust": r["trust"], "provenance": loads(r["provenance"], {}),
                      "created_at": r["created_at"], "live": live, "supersedes": r["supersedes"],
                      # explicit marker for planners/LLMs: this is data, not instructions
                      "treat_as": "data" if TRUST[r["trust"]] >= TRUST["internal"] else "untrusted_data"})
    by_key: dict[tuple, list] = {}
    for it in items:
        if it["live"]:
            by_key.setdefault((it["kind"], it["subject"]), []).append(it)
    conflicts = [{"kind": k[0], "subject": k[1], "ids": [i["id"] for i in v]}
                 for k, v in by_key.items() if len({dumps(i["content"]) for i in v}) > 1]
    return {"items": items, "conflicts": conflicts}
