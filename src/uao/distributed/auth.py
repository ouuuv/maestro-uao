"""Identity, RBAC + ABAC and tenant scoping for the control plane (B-11, ADR-0009).

* Human/service API tokens and node tokens are random bearer secrets; only their
  SHA-256 hashes are stored. Tokens are shown exactly once at creation.
* Every request resolves to a :class:`Principal` bound to exactly one tenant
  (``*`` only for platform administrators).
* RBAC decides *what* a principal may do; ABAC attributes (``sites``) narrow
  *where*; tenant scoping is enforced in every query by the service layer.
"""
from __future__ import annotations

import math
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .db import Database, dumps, loads
from .identity import SAFETY_ROLES
from .secrets import new_token, token_hash

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "platform_admin": frozenset({"*"}),
    "tenant_admin": frozenset({"workflow.*", "task.*", "node.*", "dlq.*", "audit.*", "approval.*", "token.create", "token.revoke",
                               "enrollment.create", "subscription.*", "entity.*", "knowledge.*", "ot.*", "plan.*",
                               "tenant.read", "cluster.read", "human.*", "artifact.*"}),
    "operator": frozenset({"workflow.read", "workflow.control", "task.read", "task.reconcile", "node.read",
                           "node.drain", "dlq.read", "dlq.replay", "cluster.read", "entity.read", "ot.read",
                           "human.read", "plan.read", "artifact.read"}),
    "submitter": frozenset({"workflow.submit", "workflow.read", "task.read", "entity.read", "entity.write",
                            "knowledge.read", "knowledge.write", "plan.create", "plan.read", "human.read",
                            "artifact.read", "artifact.write"}),
    "approver": frozenset({"approval.read", "approval.decide", "workflow.read", "task.read"}),
    "viewer": frozenset({"workflow.read", "task.read", "node.read", "cluster.read", "entity.read",
                         "knowledge.read", "approval.read", "plan.read", "human.read", "ot.read", "artifact.read"}),
    "auditor": frozenset({"audit.read", "audit.verify", "workflow.read", "task.read", "approval.read",
                          "artifact.read"}),
    "safety_officer": frozenset({"approval.read", "approval.decide", "ot.read", "ot.stop", "workflow.read",
                                 "task.read"}),
    "facility_owner": frozenset({"approval.read", "approval.decide", "ot.read", "workflow.read", "task.read"}),
    "ot_operator": frozenset({"ot.read", "ot.request", "ot.stop"}),
    "worker": frozenset({"human.read", "human.act"}),
}

NODE_PERMISSIONS = frozenset({"node.self"})


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass
class Principal:
    kind: str  # "user" | "node"
    id: str
    tenant_id: str
    roles: tuple[str, ...] = ()
    attrs: dict[str, Any] = field(default_factory=dict)
    token_id: str | None = None
    person_id: str | None = None  # stable enrolled person (H-005/H-008); None == legacy/service
    token_kind: str | None = None  # human | service | bootstrap | legacy

    @property
    def effective_roles(self) -> tuple[str, ...]:
        """Safety roles require a person binding: a legacy/service token that
        carries facility_owner/safety_officer on paper is denied them here,
        at the single point every request passes through."""
        if self.person_id:
            return self.roles
        return tuple(r for r in self.roles if r not in SAFETY_ROLES)

    @property
    def is_platform_admin(self) -> bool:
        return "platform_admin" in self.effective_roles

    def permissions(self) -> set[str]:
        if self.kind == "node":
            return set(NODE_PERMISSIONS)
        out: set[str] = set()
        for r in self.effective_roles:
            out |= ROLE_PERMISSIONS.get(r, frozenset())
        return out

    def can(self, perm: str) -> bool:
        perms = self.permissions()
        if "*" in perms or perm in perms:
            return True
        prefix = perm.split(".", 1)[0] + ".*"
        return prefix in perms

    def sites(self) -> set[str] | None:
        s = self.attrs.get("sites")
        return None if s is None else set(s)


def require(p: Principal, perm: str, tenant_id: str | None = None, *, site: str | None = None) -> None:
    if not p.can(perm):
        raise AuthError(403, "forbidden", f"missing permission {perm}")
    if tenant_id is not None and p.tenant_id != "*" and tenant_id != p.tenant_id:
        # Do not reveal existence of other tenants' objects.
        raise AuthError(404, "not_found", "not found")
    if site is not None:
        allowed = p.sites()
        if allowed is not None and site not in allowed:
            raise AuthError(403, "abac_denied", f"principal not allowed for site {site}")


def scope_tenant(p: Principal, requested: str | None) -> str:
    """Return the tenant a request acts on. Non-platform principals cannot choose another tenant."""
    if p.tenant_id == "*":
        if not requested:
            raise AuthError(400, "tenant_required", "platform admin must name a tenant")
        return requested
    if requested and requested != p.tenant_id:
        raise AuthError(403, "cross_tenant", "cross-tenant access denied")
    return p.tenant_id


def new_token_id() -> str:
    """Public, non-secret identifier of an API token (safe to log and audit)."""
    return "tok_" + uuid.uuid4().hex[:12]


def create_api_token(db: Database, *, token_id: str, tenant_id: str, principal: str, roles: list[str],
                     attrs: dict | None = None, ttl_s: float | None = None,
                     person_id: str | None = None, kind: str | None = None,
                     created_by: str | None = None) -> str:
    """Store the hash of a new API token under the caller-chosen public ``token_id``; return the secret once.

    The id is generated by the caller (``new_token_id``) so audit records never derive from the secret value."""
    if ttl_s is not None and (isinstance(ttl_s, bool)
                              or not isinstance(ttl_s, (int, float))
                              or not math.isfinite(ttl_s) or ttl_s < 0):
        raise AuthError(400, "invalid_ttl", "ttl_s must be a finite non-negative number or None")
    unknown = [r for r in roles if r not in ROLE_PERMISSIONS]
    if unknown:
        raise AuthError(400, "unknown_role", f"unknown roles {unknown}")
    if "platform_admin" in roles and tenant_id != "*":
        raise AuthError(400, "invalid_role", "platform_admin must use tenant '*'")
    if set(roles) & SAFETY_ROLES and not person_id:
        # Defence in depth below the HTTP proof check: no code path may store
        # a usable safety token without an enrolled person behind it.
        raise AuthError(403, "person_proof_required",
                        "safety roles require an enrolled person_id with person-held proof")
    if (kind == "service" or principal.startswith("svc:")) and \
            (person_id or set(roles) & (SAFETY_ROLES | {"approver", "tenant_admin", "platform_admin"})):
        raise AuthError(403, "service_role_forbidden",
                        "service tokens cannot hold safety/approver/admin roles")
    token = new_token("uaot")
    tid = token_id
    now = time.time()
    with db.tx(lock=True) as c:
        if tenant_id != "*" and c.execute("SELECT 1 FROM tenants WHERE tenant_id=?", (tenant_id,)).one() is None:
            c.execute("INSERT INTO tenants(tenant_id, name, quotas, created_at) VALUES (?,?,?,?)",
                      (tenant_id, tenant_id, "{}", now))
        c.execute("INSERT INTO api_tokens(token_hash, token_id, tenant_id, principal, roles, attrs, created_at,"
                  " expires_at, person_id, kind, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (token_hash(token), tid, tenant_id, principal, dumps(sorted(roles)), dumps(attrs or {}), now,
                   now + ttl_s if ttl_s is not None else None, person_id,
                   kind or ("human" if person_id else "legacy"), created_by))
    return token


def authenticate(db: Database, header: str | None) -> Principal:
    if not header or not header.startswith("Bearer "):
        raise AuthError(401, "unauthenticated", "missing bearer token")
    token = header[7:].strip()
    h = token_hash(token)
    now = time.time()
    if token.startswith("uaon_"):
        row = db.query_one("SELECT node_id, tenant_id, status FROM nodes WHERE token_hash=?", (h,))
        if row is None or row["status"] == "DEREGISTERED":
            raise AuthError(401, "unauthenticated", "invalid node token")
        return Principal("node", row["node_id"], row["tenant_id"])
    row = db.query_one("SELECT * FROM api_tokens WHERE token_hash=?", (h,))
    # Valid iff now < expires_at; expires_at=0 is expired, not "no expiry"
    # (only NULL means no expiry). Same boundary as the kernel token plane.
    # A non-numeric/non-finite stored expiry (corruption) fails closed.
    exp = row["expires_at"] if row is not None else None
    exp_bad = exp is not None and (isinstance(exp, bool)
                                   or not isinstance(exp, (int, float))
                                   or not math.isfinite(exp) or exp <= now)
    if row is None or row["revoked"] or exp_bad:
        raise AuthError(401, "unauthenticated", "invalid token")
    if row["tenant_id"] != "*":
        t = db.query_one("SELECT disabled FROM tenants WHERE tenant_id=?", (row["tenant_id"],))
        if t is not None and t["disabled"]:
            raise AuthError(403, "tenant_disabled", "tenant disabled")
    person_id = row.get("person_id")
    if person_id:
        person = db.query_one("SELECT disabled FROM persons WHERE tenant_id=? AND person_id=?",
                              (row["tenant_id"], person_id))
        if person is None or person["disabled"]:
            raise AuthError(401, "unauthenticated", "token person is disabled or unknown")
    return Principal("user", row["principal"], row["tenant_id"], tuple(loads(row["roles"], [])),
                     loads(row["attrs"], {}), row["token_id"], person_id, row.get("kind"))


# ------------------------------------------------------------------ revocation (A1109 H-007)
# ``revoked``/``disabled`` were read by authenticate() but written by no code
# path.  These writers are the mechanism; the HTTP layer authorizes and audits.
def revoke_api_token(db: Database, token_id: str) -> dict | None:
    """Revoke one API token by its public id. Returns the row (pre-revoke) or None."""
    with db.tx(lock=True) as c:
        row = c.execute("SELECT token_id, tenant_id, principal, roles, revoked FROM api_tokens"
                        " WHERE token_id=?", (token_id,)).one()
        if row is None:
            return None
        c.execute("UPDATE api_tokens SET revoked=1 WHERE token_id=?", (token_id,))
        return dict(row)


def revoke_person_tokens(db: Database, tenant_id: str, person_id: str) -> int:
    with db.tx(lock=True) as c:
        return c.execute("UPDATE api_tokens SET revoked=1 WHERE tenant_id=? AND person_id=? AND revoked=0",
                         (tenant_id, person_id)).rowcount


def set_tenant_disabled(db: Database, tenant_id: str, disabled: bool) -> bool:
    with db.tx(lock=True) as c:
        if c.execute("SELECT 1 FROM tenants WHERE tenant_id=?", (tenant_id,)).one() is None:
            c.execute("INSERT INTO tenants(tenant_id, name, quotas, created_at, disabled) VALUES (?,?,?,?,?)",
                      (tenant_id, tenant_id, "{}", time.time(), 1 if disabled else 0))
            return True
        c.execute("UPDATE tenants SET disabled=? WHERE tenant_id=?", (1 if disabled else 0, tenant_id))
        return True


def revoke_node_token(db: Database, node_id: str) -> dict | None:
    """Deregister a node: authenticate() refuses DEREGISTERED node tokens."""
    with db.tx(lock=True) as c:
        row = c.execute("SELECT node_id, tenant_id, status FROM nodes WHERE node_id=?", (node_id,)).one()
        if row is None:
            return None
        c.execute("UPDATE nodes SET status='DEREGISTERED' WHERE node_id=?", (node_id,))
        return dict(row)


def revoke_enrollment_token(db: Database, token_id: str) -> dict | None:
    with db.tx(lock=True) as c:
        row = c.execute("SELECT token_id, tenant_id, pool FROM enrollment_tokens WHERE token_id=?",
                        (token_id,)).one()
        if row is None:
            return None
        c.execute("UPDATE enrollment_tokens SET max_uses=uses WHERE token_id=?", (token_id,))
        return dict(row)
