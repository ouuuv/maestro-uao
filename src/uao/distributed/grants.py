"""Signed OT execution grants (B-8, ADR-0017).

The control plane signs a grant when it leases an approved ``ot.write`` task to an
OT gateway node. The gateway verifies the grant *independently* before touching
any device: valid HMAC, not expired, bound to the exact task, lease epoch, node and
command hash, and carrying approvals from two *different* people holding
``facility_owner`` and ``safety_officer``. A compromised worker channel therefore
cannot forge an approval, and a stale lease holder cannot replay one.

HMAC-SHA256 with a key shared between the control plane and the gateways is used
because no asymmetric crypto library is a hard dependency; key rotation is done by
configuring a list of verification keys on the gateway (``verify(keys=[...])``).
"""
from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Iterable

from .db import dumps

REQUIRED_ROLES = ("facility_owner", "safety_officer")


class GrantError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


def command_hash(capability: str, payload: Any) -> str:
    """The exact hash the control plane binds approvals to (see Service.create_approval)."""
    return hashlib.sha256(dumps({"capability": capability, "input": payload}).encode()).hexdigest()


def _mac(key: bytes, body: dict) -> str:
    return hmac.new(key, dumps(body).encode(), hashlib.sha256).hexdigest()


def sign(key: bytes, body: dict) -> dict:
    return {"body": body, "sig": _mac(key, body), "alg": "HMAC-SHA256"}


def verify(keys: Iterable[bytes], grant: Any, *, task_id: str, lease_epoch: int, capability: str, payload: Any,
           node_id: str | None = None, site: str | None = None, now: float | None = None) -> dict:
    if not isinstance(grant, dict) or not isinstance(grant.get("body"), dict) or not isinstance(grant.get("sig"), str):
        raise GrantError("grant_missing", "no execution grant")
    body = grant["body"]
    if not any(hmac.compare_digest(_mac(k, body), grant["sig"]) for k in keys if k):
        raise GrantError("bad_signature", "grant signature invalid")
    now = time.time() if now is None else now
    if float(body.get("expires_at") or 0) < now:
        raise GrantError("expired", "grant expired")
    if body.get("task_id") != task_id or int(body.get("lease_epoch") or -1) != int(lease_epoch):
        raise GrantError("wrong_task", "grant bound to another task or lease epoch")
    if node_id is not None and body.get("node_id") != node_id:
        raise GrantError("wrong_node", "grant bound to another node")
    if site is not None and body.get("site") != site:
        raise GrantError("wrong_site", "grant bound to another site")
    if body.get("command_hash") != command_hash(capability, payload):
        raise GrantError("command_mismatch", "command differs from the approved command")
    approvals = [d for d in body.get("decisions") or [] if d.get("decision") == "approve"]
    by_role: dict[str, set] = {}
    persons_by_role: dict[str, set] = {}
    for d in approvals:
        by_role.setdefault(str(d.get("role")), set()).add(str(d.get("by")))
        if d.get("person_id"):
            persons_by_role.setdefault(str(d.get("role")), set()).add(str(d["person_id"]))
    for r in REQUIRED_ROLES:
        if not by_role.get(r):
            raise GrantError("approval_missing", f"no {r} approval")
        if not persons_by_role.get(r):
            # A name without an enrolled person behind it is exactly the
            # minted-identity bypass (H-008); legacy grants fail closed.
            raise GrantError("person_missing", f"{r} approval carries no enrolled person_id")
    fo, so = persons_by_role[REQUIRED_ROLES[0]], persons_by_role[REQUIRED_ROLES[1]]
    if not any(a != b for a in fo for b in so):
        raise GrantError("same_person", "facility owner and safety officer must be different people")
    return body
