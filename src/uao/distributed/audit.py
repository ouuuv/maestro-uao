"""Protected audit trail (B-11, ADR-0012).

Separate from operational logs. Each record is hash-chained to the previous one;
the chain head is a single locked row so concurrent replicas cannot fork the chain.
UPDATE/DELETE on ``audit`` are rejected by database triggers (see migrations).
Secrets are redacted before they are written.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any

from .secrets import redact, redact_text
from .db import Cursor, Database, dumps

GENESIS = "0" * 64


def _digest(prev: str, at: float, tenant: str | None, actor: str, action: str, target: str | None,
            detail: str) -> str:
    """Chain integrity over the redacted record, not password storage:
    append() redacts every field before it is stored or hashed, so no
    secret reaches this digest (see the redaction test in
    tests/test_audit_remaining_1109_200.py). CodeQL
    py/weak-sensitive-data-hashing does not model redact() as a barrier
    and the query has no model-pack barrier kind, so the alert on this
    line is a declared false positive for the owner/reviewer to dismiss
    in the Security tab -- not a reason to make chain verification
    computationally expensive."""
    material = "|".join([prev, repr(at), tenant or "", actor, action, target or "", detail])
    return hashlib.sha256(material.encode()).hexdigest()


def append(c: Cursor, *, actor: str, action: str, tenant_id: str | None = None, target: str | None = None,
           detail: Any = None, for_update: str = "") -> str:
    """Append inside the caller's transaction (so the audit record commits atomically with the change)."""
    head = c.execute("SELECT hash, seq FROM audit_head WHERE id=1" + for_update).one()
    prev = head["hash"] if head else GENESIS
    at = time.time()
    # Redact every stored/hashed field, not only detail: a secret-shaped
    # actor/target/tenant/action must not enter the record or its hash.
    actor, action = redact_text(actor), redact_text(action)
    tenant_id = redact_text(tenant_id) if tenant_id is not None else None
    target = redact_text(target) if target is not None else None
    body = dumps(redact(detail) if detail is not None else None)
    h = _digest(prev, at, tenant_id, actor, action, target, body)
    c.execute("INSERT INTO audit(at, tenant_id, actor, action, target, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
              (at, tenant_id, actor, action, target, body, prev, h))
    c.execute("UPDATE audit_head SET hash=?, seq=seq+1 WHERE id=1", (h,))
    return h


def record(db: Database, **kw: Any) -> str:
    with db.tx(lock=True) as c:
        return append(c, for_update=db.for_update(), **kw)


def verify(db: Database) -> dict:
    """Recompute the whole chain. Returns {"ok", "records", "broken_at"}."""
    prev = GENESIS
    n = 0
    for row in db.query("SELECT * FROM audit ORDER BY seq"):
        n += 1
        expect = _digest(prev, row["at"], row["tenant_id"], row["actor"], row["action"], row["target"],
                         row["detail"])
        if row["prev_hash"] != prev or row["hash"] != expect:
            return {"ok": False, "records": n, "broken_at": row["seq"]}
        prev = row["hash"]
    head = db.query_one("SELECT hash FROM audit_head WHERE id=1")
    ok = head is None or head["hash"] == prev
    return {"ok": ok, "records": n, "broken_at": None if ok else "head"}
