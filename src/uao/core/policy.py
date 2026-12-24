"""Layered policy & approval engine (UAO-DOC-03 §4.6, §5.3).

Decisions are made *outside* the model: no context, tool output or agent
response can override a higher layer. Layers (highest first):

1. PLATFORM  – law / security / privacy rules, non-overridable
2. TENANT    – organisation grants and limits
3. WORKSPACE – project policies
4. TASK      – task-level constraints from authorised users
(5/6 are data layers handled by the context engine, never by policy.)

Evaluation: the highest layer that issues DENY wins; otherwise any
REQUIRE_APPROVAL makes the action wait for a scoped, expiring approval;
otherwise ALLOW. Default is deny-by-default for unassessed risk.
"""
from __future__ import annotations

import enum
import fnmatch
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .scopes import APPROVAL_DECIDE, require_scope
from .types import RISK_ORDER, RiskClass, new_id


class Layer(enum.IntEnum):
    PLATFORM = 1
    TENANT = 2
    WORKSPACE = 3
    TASK = 4


class Effect(str, enum.Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(slots=True)
class PolicyRequest:
    tenant: str
    actor: str
    capability_key: str
    capability_id: str
    operation: str
    risk: RiskClass
    kind: str
    permissions: dict[str, Any] = field(default_factory=dict)
    workspace: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    input_digest: str = ""


@dataclass(slots=True)
class Rule:
    name: str
    layer: Layer
    effect: Effect
    when: Callable[[PolicyRequest], bool]
    reason: str = ""


@dataclass(slots=True)
class Decision:
    effect: Effect
    reasons: list[str]
    policy_version: str
    conflicts: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW


@dataclass(slots=True)
class Approval:
    id: str
    tenant: str
    capability_key: str
    operation: str
    requested_by: str
    reason: str
    status: str = "PENDING"  # PENDING | GRANTED | DENIED | EXPIRED
    approver: str | None = None
    expires_at: float | None = None
    scope_task: str | None = None
    created_at: float = field(default_factory=time.time)
    input_digest: str = ""

    def valid_for(self, req: PolicyRequest, task_id: str | None) -> bool:
        if self.status != "GRANTED":
            return False
        if self.expires_at is not None and time.time() > self.expires_at:
            self.status = "EXPIRED"
            return False
        if self.scope_task and self.scope_task != task_id:
            return False
        if not self.input_digest or self.input_digest != req.input_digest:
            return False  # bound to the exact input; empty digest authorizes nothing (C-007)
        return (self.tenant == req.tenant and self.operation in (req.operation, "*")
                and req.capability_key == self.capability_key)

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}


def _risk_at_least(level: RiskClass) -> Callable[[PolicyRequest], bool]:
    return lambda r: r.risk is not RiskClass.UNASSESSED and RISK_ORDER[r.risk] >= RISK_ORDER[level]


def default_rules() -> list[Rule]:
    return [
        Rule("deny-unassessed-risk", Layer.PLATFORM, Effect.DENY,
             lambda r: r.risk is RiskClass.UNASSESSED,
             "capability risk has not been assessed"),
        Rule("approve-critical", Layer.PLATFORM, Effect.REQUIRE_APPROVAL,
             _risk_at_least(RiskClass.CRITICAL), "critical-risk action requires human approval"),
        Rule("approve-high", Layer.PLATFORM, Effect.REQUIRE_APPROVAL,
             _risk_at_least(RiskClass.HIGH), "high-risk action requires human approval"),
        Rule("deny-host-secrets", Layer.PLATFORM, Effect.DENY,
             lambda r: bool(r.permissions.get("host_credentials")),
             "access to host credentials is never granted"),
    ]


class PolicyEngine:
    def __init__(self, rules: list[Rule] | None = None, version: str = "1"):
        self._rules: list[Rule] = list(rules if rules is not None else default_rules())
        self._grants: dict[str, list[str]] = {}  # tenant -> allowed capability patterns
        self._approvals: dict[str, Approval] = {}
        self._base_version = version
        self._rev = 0

    @property
    def version(self) -> str:
        return f"{self._base_version}.{self._rev}"

    def add_rule(self, rule: Rule) -> None:
        self._rules.append(rule)
        self._rev += 1

    def grant(self, tenant: str, *patterns: str) -> None:
        """Restrict ``tenant`` to capabilities matching these glob patterns."""
        self._grants.setdefault(tenant, []).extend(patterns)
        self._rev += 1

    def evaluate(self, req: PolicyRequest, task_id: str | None = None) -> Decision:
        reasons: list[str] = []
        conflicts: list[str] = []
        grants = self._grants.get(req.tenant)
        if grants is not None and not any(fnmatch.fnmatchcase(req.capability_key, p) or
                                          fnmatch.fnmatchcase(req.capability_id, p) for p in grants):
            return Decision(Effect.DENY, [f"tenant {req.tenant!r} has no grant for {req.capability_key}"],
                            self.version)
        need_approval = False
        deny_layer: Layer | None = None
        allow_layers: list[Layer] = []
        for rule in sorted(self._rules, key=lambda r: r.layer):
            try:
                hit = rule.when(req)
            except Exception:
                hit = rule.effect is Effect.DENY  # fail closed on broken deny rules
            if not hit:
                continue
            if rule.effect is Effect.DENY:
                if deny_layer is None:
                    deny_layer = rule.layer
                    reasons.append(f"{rule.name}: {rule.reason}")
            elif rule.effect is Effect.REQUIRE_APPROVAL:
                need_approval = True
                reasons.append(f"{rule.name}: {rule.reason}")
            else:
                allow_layers.append(rule.layer)
        if deny_layer is not None:
            conflicts = [f"allow at layer {l.name} overridden by deny at {deny_layer.name}"
                         for l in allow_layers if l > deny_layer]
            return Decision(Effect.DENY, reasons, self.version, conflicts)
        if need_approval:
            for a in self._approvals.values():
                if a.valid_for(req, task_id):
                    a.status = "USED"  # single-use: a grant is consumed, not replayed
                    return Decision(Effect.ALLOW, reasons + ["approved"], self.version)
            return Decision(Effect.REQUIRE_APPROVAL, reasons, self.version)
        return Decision(Effect.ALLOW, reasons or ["default allow"], self.version)

    # --------------------------------------------------------------- approvals
    def request_approval(self, req: PolicyRequest, reason: str, task_id: str | None = None) -> Approval:
        for a in self._approvals.values():
            if (a.status == "PENDING" and a.tenant == req.tenant and a.capability_key == req.capability_key
                    and a.operation == req.operation and a.scope_task == task_id
                    and a.input_digest == req.input_digest):
                return a  # no duplicate approval requests
        a = Approval(new_id("apr_"), req.tenant, req.capability_key, req.operation, req.actor, reason,
                     scope_task=task_id, input_digest=req.input_digest)
        self._approvals[a.id] = a
        return a

    def decide_approval(self, approval_id: str, approver: str, grant: bool,
                        ttl: float | None = 3600,
                        scopes: frozenset[str] | None = None) -> Approval:
        # approval:decide is a granted role, not merely a different name
        # (C-003); scopes=None is the trusted host path. Requester/
        # approver separation by actor name still applies below.
        require_scope(scopes, APPROVAL_DECIDE)
        a = self._approvals[approval_id]
        if a.status != "PENDING":
            raise ValueError(f"approval {approval_id} already {a.status}")
        if approver == a.requested_by:
            raise PermissionError("requester cannot approve their own request")
        if ttl is not None and (isinstance(ttl, bool)
                                           or not isinstance(ttl, (int, float))
                                           or not 0 < ttl <= sys.float_info.max):
            raise ValueError("ttl must be a positive finite number of seconds")
        a.status = "GRANTED" if grant else "DENIED"
        a.approver = approver
        a.expires_at = time.time() + ttl if (grant and ttl) else None
        return a

    def approvals(self, status: str | None = None) -> list[Approval]:
        return [a for a in self._approvals.values() if status is None or a.status == status]

    def get_approval(self, approval_id: str) -> Approval:
        return self._approvals[approval_id]
