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
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .scopes import APPROVAL_DECIDE, require_scope
from .types import RISK_ORDER, RiskClass, new_id

log = logging.getLogger("uao.policy")

# A121-F-007: a granted approval always expires. The default grant
# lifetime is 1 hour; no caller may extend it past 24 hours, and
# ``ttl=None`` (previously "never expires") is rejected, not honoured.
APPROVAL_TTL_DEFAULT_S = 3600
APPROVAL_TTL_MAX_S = 24 * 3600


def validate_approval_ttl(ttl: object) -> float:
    """Return ``ttl`` as a float, or raise ``ValueError`` (A121-F-007).

    The comparison form rejects NaN, infinities and huge ints
    (``10**400`` from JSON) without ``math.isfinite`` raising
    ``OverflowError`` on them. Booleans and non-numbers are refused
    even though ``True`` would compare as 1 second.
    """
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) \
            or not 0 < ttl <= APPROVAL_TTL_MAX_S:
        raise ValueError(
            "ttl must be a positive number of seconds no greater than "
            f"{APPROVAL_TTL_MAX_S} (24 hours); an approval grant always expires")
    return float(ttl)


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
    # A200-M-01: the approval consumed / still pending, and a stable
    # machine-readable refusal code (``approval_*`` / ``invalid_input``)
    # when effect is DENY for an approval-handle or input-contract reason.
    approval_id: str | None = None
    error_code: str | None = None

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

    def bound_to(self, req: PolicyRequest, scope: str | None) -> bool:
        """Exact request binding (A200-M-01 A13-A16): tenant, requesting
        actor, capability@version, operation, canonical request digest and
        the qualified approval scope must all match. ``scope`` is the
        length-prefixed workflow/task scope for scoped calls, or ``None``
        for a direct call consumed by presenting this approval's id; the
        two never match each other. An empty digest authorizes nothing
        (C-007)."""
        if not self.input_digest or self.input_digest != req.input_digest:
            return False
        return (self.tenant == req.tenant and self.requested_by == req.actor
                and self.scope_task == scope
                and self.operation in (req.operation, "*")
                and req.capability_key == self.capability_key)

    def valid_for(self, req: PolicyRequest, task_id: str | None) -> bool:
        """``task_id`` is the qualified approval scope (see ``bound_to``),
        not a bare task id."""
        if self.status != "GRANTED":
            return False
        # A121-F-007 fail-closed: a grant with no expiry (pre-fix
        # ttl=None, or a hand-built record) authorizes nothing.
        if self.expires_at is None or time.time() > self.expires_at:
            self.status = "EXPIRED"
            return False
        return self.bound_to(req, task_id)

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

    def evaluate(self, req: PolicyRequest, task_id: str | None = None,
                 approval_id: str | None = None,
                 pre_consume_check: Callable[[], str | None] | None = None) -> Decision:
        """Evaluate policy for one invocation.

        ``task_id`` is the qualified approval scope (``None`` for a direct
        call). ``approval_id`` is the server-issued handle the caller echoes
        back (A200-M-01): a grant is consumed only when it is named, or --
        for a scoped (workflow / explicit-task) call -- when it matches the
        scope exactly. A direct call presenting no handle never consumes a
        grant. ``pre_consume_check`` (the input contract, A18) runs after a
        categorical deny and before any approval is requested or consumed,
        so invalid input neither requests nor burns an approval; it returns
        an error message or ``None``.
        """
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
            except Exception as e:
                # fail closed on broken deny rules; a broken rule is observable, type only
                log.warning("policy rule %s raised (%s); treated as %s", rule.name,
                            type(e).__name__, "hit" if rule.effect is Effect.DENY else "miss")
                hit = rule.effect is Effect.DENY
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
        if pre_consume_check is not None:
            problem = pre_consume_check()
            if problem:
                return Decision(Effect.DENY, [problem], self.version,
                                error_code="invalid_input")
        if not need_approval:
            if approval_id is not None:
                # Explicit refusal, never ignore-and-execute: the caller
                # believes this call is gated by that approval. Checked
                # before any lookup, so it reveals nothing about whether
                # the handle exists.
                return Decision(Effect.DENY,
                                ["approval handle presented for a call that "
                                 "does not require approval"],
                                self.version, error_code="approval_not_required")
            return Decision(Effect.ALLOW, reasons or ["default allow"], self.version)
        if approval_id is not None:
            return self._consume_named(req, task_id, approval_id, reasons)
        if task_id is not None:
            # Scoped call (workflow task / explicit Python task_id): the
            # scope itself is the stable handle, actor- and digest-bound.
            for a in self._approvals.values():
                if a.valid_for(req, task_id):
                    a.status = "USED"  # single-use: a grant is consumed, not replayed
                    return Decision(Effect.ALLOW, reasons + ["approved"], self.version,
                                    approval_id=a.id)
        return Decision(Effect.REQUIRE_APPROVAL, reasons, self.version)

    def _consume_named(self, req: PolicyRequest, scope: str | None,
                       approval_id: str, reasons: list[str]) -> Decision:
        """Consume exactly the named approval, or refuse explicitly.

        Unknown and cross-tenant handles answer identically
        (``approval_not_found``) so existence, requester and digest of
        another tenant's approval are never revealed. A refused attempt
        never consumes the grant and never creates a new pending approval.
        Consumption is synchronous, before any ``await`` in the caller, so
        concurrent retries consume at most once.
        """
        def refuse(code: str, message: str) -> Decision:
            return Decision(Effect.DENY, [message], self.version, error_code=code)

        a = self._approvals.get(approval_id)
        if a is None or a.tenant != req.tenant:
            return refuse("approval_not_found", "approval not found")
        if a.requested_by != req.actor:
            return refuse("approval_actor_mismatch",
                          "approval was not requested by this actor")
        if a.status == "GRANTED" and (a.expires_at is None
                                      or time.time() > a.expires_at):
            a.status = "EXPIRED"
        if a.status == "PENDING":
            if not a.bound_to(req, scope):
                return refuse("approval_mismatch",
                              "approval does not match this request")
            return Decision(Effect.REQUIRE_APPROVAL, reasons, self.version,
                            approval_id=a.id)
        if a.status != "GRANTED":
            return refuse(f"approval_{a.status.lower()}",
                          f"approval is {a.status.lower()}; "
                          "start again without an approval handle")
        if not a.bound_to(req, scope):
            return refuse("approval_mismatch",
                          "approval does not match this request")
        a.status = "USED"  # single-use: a grant is consumed, not replayed
        return Decision(Effect.ALLOW, reasons + ["approved"], self.version,
                        approval_id=a.id)

    # --------------------------------------------------------------- approvals
    def request_approval(self, req: PolicyRequest, reason: str, task_id: str | None = None) -> Approval:
        """Return the pending (or already granted) approval for this exact
        request, creating one only if none is live.

        The dedupe key is tenant + actor + capability@version + operation +
        canonical digest + qualified scope (``None`` for a direct call), so
        identical retries never accumulate pendings (A200-M-01), a retry
        after the grant returns the granted approval as a reminder instead
        of a new pending, and another actor's identical call gets its own
        approval. Denied/used/expired approvals do not block a fresh
        request made without a handle.
        """
        granted: Approval | None = None
        for a in self._approvals.values():
            if a.status not in ("PENDING", "GRANTED") or not a.bound_to(req, task_id):
                continue
            if a.status == "PENDING":
                return a  # no duplicate approval requests
            if a.expires_at is None or time.time() > a.expires_at:
                a.status = "EXPIRED"
                continue
            granted = a
        if granted is not None:
            return granted
        a = Approval(new_id("apr_"), req.tenant, req.capability_key, req.operation, req.actor, reason,
                     scope_task=task_id, input_digest=req.input_digest)
        self._approvals[a.id] = a
        return a

    def decide_approval(self, approval_id: str, approver: str, grant: bool,
                        ttl: float = APPROVAL_TTL_DEFAULT_S,
                        scopes: frozenset[str] | None = None) -> Approval:
        """Grant or deny a pending approval (A121-F-007).

        ``ttl`` is the granted approval's lifetime in seconds: default
        ``APPROVAL_TTL_DEFAULT_S`` (1 hour), hard cap
        ``APPROVAL_TTL_MAX_S`` (24 hours). Zero, negative, over-cap,
        non-finite, non-numeric and ``None`` values are rejected with
        ``ValueError`` before any state change, whether granting or
        denying, so no approval can be made non-expiring.
        """
        # approval:decide is a granted role, not merely a different name
        # (C-003); scopes=None is the trusted host path. Requester/
        # approver separation by actor name still applies below.
        require_scope(scopes, APPROVAL_DECIDE)
        a = self._approvals[approval_id]
        if a.status != "PENDING":
            raise ValueError(f"approval {approval_id} already {a.status}")
        if approver == a.requested_by:
            raise PermissionError("requester cannot approve their own request")
        ttl = validate_approval_ttl(ttl)
        a.status = "GRANTED" if grant else "DENIED"
        a.approver = approver
        a.expires_at = time.time() + ttl if grant else None
        return a

    def approvals(self, status: str | None = None) -> list[Approval]:
        return [a for a in self._approvals.values() if status is None or a.status == status]

    def get_approval(self, approval_id: str) -> Approval:
        return self._approvals[approval_id]
