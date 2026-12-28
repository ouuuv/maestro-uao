"""The logical orchestration core: delegation, admission control and the DAG engine.

Guarantees implemented here (and tested in ``tests/``):

* **Single authority.** Only the orchestrator changes task/workflow state, and
  only through the explicit state machine.
* **Bounded resources.** Global, per-tenant and per-capability bulkheads plus
  token-bucket rate limits; queues are capped and overflow is rejected with
  ``RATE_LIMITED`` (back-pressure) instead of exhausting memory.
* **No duplicate side effects.** Idempotency keys with single-flight; retries
  only for classified, retry-safe errors; non-idempotent operations are never
  blindly re-sent.
* **Failure containment.** Timeouts, circuit breakers, fallbacks to compatible
  candidates, and isolation of every failure to its own task.
* **Auditability.** Every decision and transition is an event in the
  hash-chained log; workflows are checkpointed and resumable.
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import sys
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable

from ..adapters.base import Result, SecretResolver, redact
from ..adapters.pool import ConnectorPool
from .actors import ActorRuntime
from .context import ContextEngine, MemoryResolver
from .events import EventLog
from .idempotency import IdempotencyConflict, IdempotencyStore, request_fingerprint
from .observability import Metrics
from .plan import Plan, TaskSpec, evaluate_when, resolve
from .policy import (APPROVAL_TTL_DEFAULT_S, Effect, PolicyEngine, PolicyRequest,
                     validate_approval_ttl)
from .registry import CapabilityRecord, CapabilityRegistry, Query
from .scopes import APPROVAL_DECIDE, INVOKE, require_scope
from .resilience import Bulkhead, CircuitBreaker, RetryPolicy, TokenBucket
from .schema import validate
from .state_machine import check_task_transition
from .store import MemoryStore, StateStore
from .types import (Envelope, ErrorCategory, ErrorInfo, ExecutionStatus, InvocationContext,
                    TaskStatus, UAOError, Usage, WorkflowStatus, new_id)

#: Errors after which trying a *different* capability is safe (the call provably did not take effect).
FALLBACK_SAFE = frozenset({ErrorCategory.RATE_LIMITED, ErrorCategory.TRANSIENT_UNAVAILABLE,
                           ErrorCategory.UNSUPPORTED_OPERATION, ErrorCategory.AUTHENTICATION})

#: Idempotency keys are stored (tenant-scoped) for the store TTL; cap them.
MAX_IDEMPOTENCY_KEY = 255

#: Server-issued approval handles are ``apr_`` + uuid4 hex; accept that
#: shape (bounded) and nothing else, so a malformed handle is a caller
#: error, never a lookup key (A200-M-01).
APPROVAL_ID_RE = re.compile(r"^apr_[A-Za-z0-9_-]{1,64}$")


def _foreign_actor_id_ref(obj: Any, actor: str) -> bool:
    """True if ``obj`` (task input/for_each/when, workflow inputs)
    carries an ``actor_id`` naming someone other than ``actor`` -- the
    pre-fix smuggling path into another user's agent state. Iterative
    and cycle-safe; only string values count (a ``$ref`` dict was never
    a usable instance id)."""
    stack, seen = [obj], set()
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            ref = cur.get("actor_id")
            if isinstance(ref, str) and ref != actor:
                return True
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            stack.extend(cur)
    return False


def plan_has_foreign_actor_ref(plan: Plan, actor: str,
                               inputs: Any = None) -> bool:
    """True if a plan could have reached an agent instance other than
    ``actor``'s: a foreign ``spec.actor`` or a smuggled
    ``input.actor_id`` (A1378-H-001 legacy/host-run provenance)."""
    if _foreign_actor_id_ref(inputs, actor):
        return True
    return any(
        (spec.actor is not None and spec.actor != actor)
        or _foreign_actor_id_ref(spec.input, actor)
        or _foreign_actor_id_ref(spec.for_each, actor)
        or _foreign_actor_id_ref(spec.when, actor)
        for spec in plan.tasks.values())


def raw_plan_has_foreign_actor_ref(plan: Any, actor: str,
                                   inputs: Any = None) -> bool:
    """``plan_has_foreign_actor_ref`` for a checkpoint's raw plan dict,
    without trusting it enough to build a Plan first."""
    if _foreign_actor_id_ref(inputs, actor):
        return True
    if not isinstance(plan, dict):
        return True  # unparseable provenance: fail closed
    for task in plan.get("tasks") or []:
        if not isinstance(task, dict):
            return True
        named = task.get("actor")
        if named is not None and named != actor:
            return True
        if _foreign_actor_id_ref(task.get("input"), actor) \
                or _foreign_actor_id_ref(task.get("for_each"), actor) \
                or _foreign_actor_id_ref(task.get("when"), actor):
            return True
    return False


def workflow_visible_to(run: WorkflowRun, tenant: str, actor: str) -> bool:
    """API visibility of a run (A1378-H-001): owned by (tenant, actor),
    and a non-principal-bound (trusted-host or legacy) run whose plan
    reached a foreign agent instance is not exposed through the API
    even to its attributed actor -- its derived outputs may carry
    another user's agent state. Host code keeps full access."""
    if run.tenant != tenant or run.actor != actor:
        return False
    return run.principal_bound or not plan_has_foreign_actor_ref(
        run.plan, run.actor, run.inputs)


def _scope_task_component(scope: str | None) -> str | None:
    """Bare task component of a qualified approval scope, for event
    attribution; ``None`` for a direct (unscoped) approval."""
    if not scope:
        return None
    head, sep, rest = scope.partition(":")
    if not sep or not head.isdigit():
        return scope  # legacy/manual scope stored verbatim
    rest = rest[int(head):]
    if not rest.startswith(":"):
        return scope
    head, sep, task = rest[1:].partition(":")
    if not sep or not head.isdigit() or len(task) != int(head):
        return scope
    return task


def _approval_scope(workflow_id: str, task_component: str) -> str:
    """Qualified approval scope (A200-M-01 A14): length-prefixed so no
    workflow/task split can impersonate another boundary -- workflow
    ``"1:x"`` task ``"y"`` and workflow ``"1"`` task ``"x:1:y"`` differ.
    ``task_component`` is the task id, or ``task[index]`` for a for_each
    item, so identical items never share one approval."""
    return (f"{len(workflow_id)}:{workflow_id}:"
            f"{len(task_component)}:{task_component}")


def _require_finite_positive(name: str, value: Any) -> None:
    """Reject NaN/Infinity/non-positive durations from any caller, JSON or
    not (C-008): ``wait_for(inf)`` and ``time.time() + nan`` deadlines would
    silently disable the very bound the caller asked for. The bound is a
    comparison, not ``math.isfinite``: that raises OverflowError on a huge
    int (``10**400`` from JSON), and such a value crashes ``wait_for`` /
    ``time.time() + value`` the same way, so it is refused here too."""
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not 0 < value <= sys.float_info.max:
        raise UAOError(ErrorCategory.INVALID_INPUT,
                       f"{name} must be a positive finite number of seconds",
                       code=f"invalid_{name}", retryable=False)

#: Categories where fallback to a *different* candidate is contained only
#: when the operation is declared idempotent (repeating it is safe even if
#: the first attempt may have taken effect). Audit-238 C-006: UNKNOWN and
#: PERMANENT_FAILURE used to exit containment entirely, so one buggy
#: candidate failed an idempotent operation that a backup could serve.
IDEMPOTENT_FALLBACK = frozenset({ErrorCategory.TIMEOUT, ErrorCategory.OUTPUT_INVALID,
                                 ErrorCategory.UNKNOWN, ErrorCategory.PERMANENT_FAILURE})


def classify_exception(e: Exception, *, idempotent: bool) -> UAOError:
    """Classify a raw capability exception into the taxonomy (C-006).

    Known families get their real category instead of the UNKNOWN bin:
    permission, unsupported, timeout and connection failures, and
    deterministic programming/integration errors (arithmetic, value/type,
    lookup, attribute) as PERMANENT_FAILURE. Anything else stays UNKNOWN.
    Timeout/connection failures on a *non-idempotent* operation may have
    taken effect before failing, so -- like the wait_for timeout path --
    they are UNKNOWN/outcome_unknown and never retryable or fallback-safe;
    on an idempotent operation they keep their category and retry policy
    applies. Retry of UNKNOWN itself is still never blind (resilience).
    """
    msg = redact(f"{type(e).__name__}: {e}")[:300]
    if isinstance(e, PermissionError):
        return UAOError(ErrorCategory.AUTHORIZATION, msg, code="capability_authorization",
                        retryable=False)
    if isinstance(e, NotImplementedError):
        return UAOError(ErrorCategory.UNSUPPORTED_OPERATION, msg,
                        code="capability_unsupported", retryable=False)
    if isinstance(e, (TimeoutError, ConnectionError, EOFError)):
        if not idempotent:
            return UAOError(ErrorCategory.UNKNOWN, f"{msg}; outcome unknown",
                            code="outcome_unknown", retryable=False)
        category = (ErrorCategory.TIMEOUT if isinstance(e, TimeoutError)
                    else ErrorCategory.TRANSIENT_UNAVAILABLE)
        return UAOError(category, msg, code="capability_transient")
    if isinstance(e, (ArithmeticError, ValueError, TypeError, LookupError, AttributeError)):
        return UAOError(ErrorCategory.PERMANENT_FAILURE, msg, code="capability_error",
                        retryable=False)
    return UAOError(ErrorCategory.UNKNOWN, msg, retryable=False)


@dataclass(slots=True)
class OrchestratorConfig:
    max_inflight: int = 10_000
    max_queue: int = 1_000_000
    tenant_max_inflight: int = 5_000
    capability_concurrency: int = 512
    default_timeout: float = 60.0
    retry: RetryPolicy = field(default_factory=RetryPolicy)
    max_fallbacks: int = 2
    breaker_threshold: int = 5
    breaker_cooldown: float = 10.0
    audit_invocations: bool = True
    checkpoint: bool = True
    max_plan_tasks: int = 100_000


@dataclass(slots=True)
class TaskState:
    id: str
    status: TaskStatus = TaskStatus.PLANNED
    attempt: int = 0
    capability_key: str | None = None
    output: Any = None
    error: dict[str, Any] | None = None
    started_at: float | None = None
    ended_at: float | None = None
    approval_id: str | None = None
    items_total: int = 0
    items_done: int = 0
    usage: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = {k: getattr(self, k) for k in self.__slots__}
        d["status"] = self.status.value
        return d


@dataclass(slots=True)
class WorkflowRun:
    id: str
    plan: Plan
    tenant: str
    actor: str
    inputs: dict[str, Any]
    status: WorkflowStatus = WorkflowStatus.PENDING
    tasks: dict[str, TaskState] = field(default_factory=dict)
    trace_id: str = field(default_factory=lambda: new_id("trc_"))
    created_at: float = field(default_factory=time.time)
    ended_at: float | None = None
    deadline: float | None = None
    error: str | None = None
    result: dict[str, Any] = field(default_factory=dict)
    #: True when submitted through the authenticated (scoped) path: the
    #: virtual-agent instance is then bound to ``actor`` at execution
    #: too, so a plan mutated after submit cannot redirect a task to
    #: another user's agent state (A1378-H-001). Trusted host runs
    #: (``scopes=None``) keep named shared agents.
    principal_bound: bool = False
    done: asyncio.Event = field(default_factory=asyncio.Event)
    runner: asyncio.Task[Any] | None = None

    def to_dict(self, *, include_plan: bool = True) -> dict[str, Any]:
        d: dict[str, Any] = {"id": self.id, "tenant": self.tenant, "actor": self.actor,
                             "status": self.status.value, "trace_id": self.trace_id,
                             "created_at": self.created_at, "ended_at": self.ended_at,
                             "deadline": self.deadline, "error": self.error, "inputs": self.inputs,
                             "result": self.result, "principal_bound": self.principal_bound,
                             "tasks": {k: t.to_dict() for k, t in self.tasks.items()}}
        if include_plan:
            d["plan"] = self.plan.to_dict()
        return d


class Orchestrator:
    def __init__(self, registry: CapabilityRegistry | None = None, *, policy: PolicyEngine | None = None,
                 store: StateStore | None = None, config: OrchestratorConfig | None = None,
                 secrets: SecretResolver | None = None, pool: ConnectorPool | None = None,
                 events: EventLog | None = None, metrics: Metrics | None = None):
        self.config = config or OrchestratorConfig()
        _require_finite_positive("timeout", self.config.default_timeout)
        self.store = store or MemoryStore()
        # ``is not None``: an empty EventLog/registry is falsy via __len__;
        # truthiness here would silently swap in a different log/registry
        # and capability events would never reach /events.
        self.events = events if events is not None else (
            registry.events if registry is not None else EventLog(sink=self.store.append_event))
        self.registry = registry if registry is not None else CapabilityRegistry(
            self.events, breaker_threshold=self.config.breaker_threshold)
        self.policy = policy or PolicyEngine()
        self.pool = pool or ConnectorPool(self.registry, secrets=secrets, actors=ActorRuntime(self.store))
        self.metrics = metrics or Metrics()
        self.context = ContextEngine()
        self.memory = MemoryResolver()
        self.idem = IdempotencyStore()
        self._global = Bulkhead(self.config.max_inflight, self.config.max_queue)
        self._tenants: dict[str, Bulkhead] = {}
        self._caps: dict[str, Bulkhead] = {}
        self._breakers: dict[str, CircuitBreaker] = {}
        self._limiters: dict[str, TokenBucket] = {}
        self._runs: dict[str, WorkflowRun] = {}
        self._approval_waiters: dict[str, asyncio.Future[bool]] = {}
        self._diagnostics: dict[str, str] = {}

    # ================================================================ registration sugar
    def register(self, manifest: Any, factory: Callable[..., Any] | None = None, *,
                 activate: bool = True, owner_tenant: str = "default",
                 actor: str = "system") -> CapabilityRecord:
        """Trusted host registration: the capability's lifecycle owner is
        ``owner_tenant`` (``"default"`` for built-ins/local capabilities
        unless the host provisions it for a tenant explicitly)."""
        return self.registry.register(manifest, factory=factory, activate=activate,
                                      owner_tenant=owner_tenant, actor=actor)

    # ================================================================ actor binding
    def _actor_mismatch(self, tenant: str, actor: str, subject: str,
                        action: str, task_id: str | None = None) -> UAOError:
        """A1378-H-001: refuse a caller-declared agent instance that is
        not the authenticated principal's own. The audit event is
        attributed to the attempter and never echoes the foreign name
        into the tenant event plane; the refusal is identical whether
        or not that name exists, so it confirms nothing."""
        data: dict[str, Any] = {"action": action}
        if task_id is not None:
            data["task_id"] = task_id
        self.events.emit("security.actor_denied", "uao.orchestrator", subject,
                         tenant=tenant, actor=actor, task_id=task_id, data=data)
        return UAOError(ErrorCategory.AUTHORIZATION,
                        "actor instance is bound to the authenticated principal",
                        code="actor_mismatch", retryable=False)

    def _check_plan_actor_binding(self, plan: Plan, tenant: str, actor: str,
                                  subject: str) -> None:
        for spec in plan.tasks.values():
            if spec.actor is not None and spec.actor != actor:
                raise self._actor_mismatch(tenant, actor, subject,
                                           "workflow_submit", spec.id)

    # ================================================================ delegation engine
    async def invoke(self, capability: str | None = None, operation: str = "run", input: Any = None, *,
                     query: Query | None = None, tenant: str = "default", actor: str = "user",
                     workflow_id: str | None = None, task_id: str | None = None,
                     idempotency_key: str | None = None, timeout: float | None = None,
                     max_attempts: int | None = None, actor_id: str | None = None,
                     output_schema: dict[str, Any] | bool | None = None, fallback: bool = True,
                     trace_id: str | None = None, context: dict[str, Any] | None = None,
                     approval_id: str | None = None,
                     _scope_suffix: str | None = None,
                     scopes: frozenset[str] | None = None) -> Envelope:
        """Invoke one capability (explicit id or selected by ``query``) and return an Envelope.

        A high-risk call returns ``NEEDS_APPROVAL`` carrying the
        server-issued ``approval_id`` in provenance; after a different
        actor grants it, echo the same request with
        ``approval_id=<that id>`` to consume the grant exactly once
        (A200-M-01). The grant is bound to tenant, requesting actor,
        capability@version, operation and the canonical request digest
        (input, context, output_schema, fallback, actor_id); a mismatched,
        unknown, denied, used or expired handle is a ``failed`` envelope
        with an ``approval_*`` code and never executes. Presenting a
        handle for a call that needs no approval is refused explicitly.
        A scoped call (explicit ``task_id``, as workflow tasks use) may
        also consume by scope alone, under the same binding.

        Never raises for capability failures -- the error is classified inside the Envelope.
        Caller errors raise UAOError instead: a non-finite/non-positive
        ``timeout``, a malformed ``approval_id``, an over-long idempotency
        key, or reusing an idempotency key for a different request
        (``idempotency_conflict``, HTTP 409).
        """
        _require_finite_positive("timeout", timeout)
        if scopes is not None:
            try:
                require_scope(scopes, INVOKE)
            except UAOError:
                self.events.emit(
                    "security.scope_denied", "uao.orchestrator", capability or "?",
                    tenant=tenant, actor=actor,
                    data={"action": "invoke", "required_scope": INVOKE,
                          "operation": operation})
                raise
        if scopes is not None:
            # A1378-H-001: on the authenticated path the agent instance
            # is the principal's own -- a caller-declared actor_id naming
            # someone else is refused, and an omitted one defaults to
            # the principal (never to input.actor_id). The trusted host
            # path (scopes=None) may still address named shared agents.
            if actor_id is None:
                actor_id = actor
            elif actor_id != actor:
                raise self._actor_mismatch(tenant, actor, capability or "?", "invoke")
        if approval_id is not None and (not isinstance(approval_id, str)
                                        or not APPROVAL_ID_RE.match(approval_id)):
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           "approval_id must be a server-issued approval handle",
                           code="invalid_approval_id", retryable=False)
        for _name, _value in (("workflow_id", workflow_id), ("task_id", task_id)):
            if _value is not None and not isinstance(_value, str):
                raise UAOError(ErrorCategory.INVALID_INPUT,
                               f"{_name} must be a string",
                               code=f"invalid_{_name}", retryable=False)
        # Approval scope exists only for a scoped call (explicit task_id);
        # a direct call is consumed by naming the approval, never by a
        # regenerated task id (the A200-M-01 defect).
        approval_scope = (_approval_scope(workflow_id or "", _scope_suffix or task_id)
                          if task_id is not None else None)
        kw = dict(capability=capability, operation=operation, input=input, query=query, tenant=tenant,
                  actor=actor, workflow_id=workflow_id or "adhoc", task_id=task_id or new_id("tsk_"),
                  timeout=timeout, max_attempts=max_attempts, actor_id=actor_id,
                  output_schema=output_schema, fallback=fallback, trace_id=trace_id or new_id("trc_"),
                  context=context or {}, approval_id=approval_id,
                  approval_scope=approval_scope)
        if idempotency_key:
            if not isinstance(idempotency_key, str) or len(idempotency_key) > MAX_IDEMPOTENCY_KEY:
                raise UAOError(ErrorCategory.INVALID_INPUT,
                               f"idempotency_key must be a string of at most "
                               f"{MAX_IDEMPOTENCY_KEY} characters",
                               code="invalid_idempotency_key", retryable=False)
            # Length-prefixed tenant+actor scope: "a:b"+"c" must not
            # collide with "a"+"b:c", and one actor's key must never
            # replay another actor's cached envelope inside a tenant
            # (A1378-H-001). The fingerprint below also binds both
            # identities, so a non-string host actor cannot collide
            # with its string form.
            scoped = (f"{len(tenant)}:{tenant}:{len(str(actor))}:{actor}:"
                      f"{idempotency_key}")
            if query is not None:
                query.tags = list(query.tags or ())
                query.any_tags = list(query.any_tags or ())
                query.exclude = list(query.exclude or ())
            fingerprint = request_fingerprint(
                tenant=tenant, capability=capability, operation=operation, input=input,
                query=None if query is None else {
                    # Selection identity only: limit/scan_limit are tuning
                    # (and _delegate mutates limit), tenant is bound above.
                    "operation": query.operation,
                    "kind": getattr(query.kind, "value", query.kind),
                    "tags": sorted(query.tags or ()),
                    "any_tags": sorted(query.any_tags or ()),
                    "capability_id": query.capability_id,
                    "max_risk": getattr(query.max_risk, "value", query.max_risk),
                    "exclude": sorted(query.exclude or ()),
                    "max_cost": query.max_cost},
                # Request-shaping parameters: replaying under a different
                # output_schema would bypass its validation, and context /
                # fallback change what executes.
                context=context or {}, output_schema=output_schema or None,
                # (actor, actor_id) pair: the scoped key stringifies the
                # actor, so the type-tagged fingerprint must still tell
                # a host actor 123 from "123".
                fallback=fallback, actor_id=[actor, actor_id])
            try:
                return await self.idem.run(
                    scoped, lambda: self._delegate(idempotency_key=scoped, **kw),
                    cache_if=lambda e: e.status is ExecutionStatus.SUCCEEDED,
                    fingerprint=fingerprint)
            except IdempotencyConflict:
                self.events.emit(
                    "security.idempotency_conflict", "uao.orchestrator", capability or "?",
                    tenant=tenant, actor=actor,
                    data={"operation": operation,
                          "key_sha256": hashlib.sha256(scoped.encode()).hexdigest()[:16],
                          "fingerprint": fingerprint[:16]})
                raise UAOError(ErrorCategory.INVALID_INPUT,
                               "idempotency key was already used for a different request",
                               code="idempotency_conflict", retryable=False) from None
        return await self._delegate(idempotency_key=f"{kw['task_id']}:{new_id()}", **kw)

    async def _delegate(self, *, capability: str | None, operation: str, input: Any, query: Query | None,
                        tenant: str, actor: str, workflow_id: str, task_id: str, idempotency_key: str,
                        timeout: float | None, max_attempts: int | None, actor_id: str | None,
                        output_schema: Any, fallback: bool, trace_id: str,
                        context: dict[str, Any], approval_id: str | None = None,
                        approval_scope: str | None = None) -> Envelope:
        q = query or Query(capability_id=capability, operation=operation)
        if q.operation is None:
            q.operation = operation
        # The tenant is the caller's bound identity, never caller-declared:
        # a query carrying another tenant must not widen selection.
        q.tenant = tenant
        q.limit = max(q.limit, 1 + (self.config.max_fallbacks if fallback else 0))
        try:
            candidates = self.registry.select(q)
        except UAOError as e:
            return self._fail_env(capability or "?", "?", e)
        if not candidates:
            return self._fail_env(capability or f"query:{q.operation}", "?",
                                  UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                                           f"no ACTIVE capability offers operation {operation!r}",
                                           code="no_candidate", retryable=False))
        env: Envelope | None = None
        tried: list[str] = []
        for cand in candidates:
            tried.append(cand.record.key)
            env = await self._invoke_one(cand.record, operation, input, tenant=tenant, actor=actor,
                                         workflow_id=workflow_id, task_id=task_id,
                                         idempotency_key=idempotency_key, timeout=timeout,
                                         max_attempts=max_attempts, actor_id=actor_id,
                                         output_schema=output_schema, trace_id=trace_id, context=context,
                                         approval_id=approval_id, approval_scope=approval_scope,
                                         fallback=fallback)
            env.provenance["selection"] = {"candidate": cand.to_dict(), "tried": list(tried)}
            if env.status in (ExecutionStatus.SUCCEEDED, ExecutionStatus.NEEDS_APPROVAL):
                return env
            if not fallback or env.error is None:
                return env
            idempotent = env.provenance.get("idempotent", False)
            if env.error.category not in FALLBACK_SAFE and not (
                    idempotent and env.error.category in IDEMPOTENT_FALLBACK):
                return env
            self.metrics.inc("fallbacks", capability=cand.record.capability_id)
        if env is None:  # candidates is non-empty, so the loop ran (A121-F-011)
            raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                           "no candidate produced an execution envelope",
                           code="no_execution_envelope", retryable=False)
        return env

    def _fail_env(self, key: str, version: str, err: UAOError, **prov: Any) -> Envelope:
        return Envelope(new_id("exe_"), key.split("@")[0], version, ExecutionStatus.FAILED,
                        error=err.info(), provenance=prov)

    def _bulkhead(self, table: dict[str, Bulkhead], key: str, limit: int) -> Bulkhead:
        b = table.get(key)
        if b is None:
            b = table[key] = Bulkhead(limit, self.config.max_queue)
        return b

    async def _invoke_one(self, rec: CapabilityRecord, operation: str, input: Any, *, tenant: str, actor: str,
                          workflow_id: str, task_id: str, idempotency_key: str, timeout: float | None,
                          max_attempts: int | None, actor_id: str | None, output_schema: Any,
                          trace_id: str, context: dict[str, Any],
                          approval_id: str | None = None,
                          approval_scope: str | None = None,
                          fallback: bool = True) -> Envelope:
        exe_id = new_id("exe_")
        manifest = self.registry.manifest(rec.key)
        op = manifest.operations.get(operation)
        prov: dict[str, Any] = {"capability_key": rec.key, "digest": manifest.digest, "trace_id": trace_id,
                                "task_id": task_id, "workflow_id": workflow_id,
                                "idempotent": bool(op and op.idempotent)}

        def fail(err: UAOError) -> Envelope:
            return Envelope(exe_id, rec.capability_id, rec.version, ExecutionStatus.FAILED,
                            error=err.info(), provenance=prov)

        if op is None:
            return fail(UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                                 f"{rec.key} has no operation {operation!r}", retryable=False))
        # A238-C-011 defense in depth: selection filters by tenant, and
        # execution re-checks, so no candidate source can run a capability
        # restricted to other tenants.
        if rec.tenants is not None and tenant not in rec.tenants:
            return fail(UAOError(ErrorCategory.AUTHORIZATION,
                                 "capability is restricted to other tenants",
                                 code="tenant_restricted", retryable=False))
        # ---- policy (outside the model, cannot be overridden by context)
        # Canonical, type-tagged request digest (A200-M-01 A15/A16): the
        # approval binds capability@version, operation, input, context,
        # output_schema, fallback and the effective actor_id -- everything
        # that determines what executes -- via request_fingerprint, so
        # (1, 2) and [1, 2] are different requests. Selection by query is
        # bound by its result (rec.key), not its form. Timeout and retry
        # policy stay outside, as in the idempotency fingerprint.
        try:
            _digest = "sha256:" + request_fingerprint(
                tenant=tenant, capability=rec.key, operation=operation,
                input=input, context=context, output_schema=output_schema,
                fallback=fallback, actor_id=actor_id)
        except RecursionError:
            return fail(UAOError(ErrorCategory.INVALID_INPUT,
                                 "request is nested too deeply",
                                 code="invalid_input", retryable=False))
        preq = PolicyRequest(tenant, actor, rec.key, rec.capability_id, operation, rec.risk, rec.kind.value,
                             manifest.permissions, input_digest=_digest)

        def _input_contract() -> str | None:
            # A18: checked after a categorical policy deny, before any
            # approval is requested or consumed (see PolicyEngine.evaluate).
            errs = validate(input, op.input_schema) if op.input_schema else []
            return "; ".join(errs[:5]) if errs else None

        decision = self.policy.evaluate(preq, approval_scope,
                                        approval_id=approval_id,
                                        pre_consume_check=_input_contract)
        prov["policy_version"] = decision.policy_version
        if decision.effect is Effect.DENY:
            if decision.error_code == "invalid_input":
                return fail(UAOError(ErrorCategory.INVALID_INPUT,
                                     "; ".join(decision.reasons),
                                     code="invalid_input", retryable=False))
            if decision.error_code is not None and decision.error_code.startswith("approval_"):
                # Generic refusal: no requester, digest or existence detail
                # beyond the code (cross-tenant == unknown handle).
                self.events.emit("approval.rejected", "uao.policy", rec.key, tenant=tenant,
                                 workflow_id=workflow_id, task_id=task_id, trace_id=trace_id,
                                 actor=actor, data={"code": decision.error_code})
                return fail(UAOError(ErrorCategory.AUTHORIZATION,
                                     "; ".join(decision.reasons),
                                     code=decision.error_code, retryable=False))
            self.events.emit("policy.denied", "uao.policy", rec.key, tenant=tenant, workflow_id=workflow_id,
                             task_id=task_id, trace_id=trace_id, actor=actor,
                             data={"reasons": decision.reasons, "conflicts": decision.conflicts})
            return fail(UAOError(ErrorCategory.SECURITY_BLOCK, "; ".join(decision.reasons),
                                 code="policy_denied", retryable=False))
        if decision.effect is Effect.REQUIRE_APPROVAL:
            if decision.approval_id is not None:
                appr = self.policy.get_approval(decision.approval_id)
            else:
                appr = self.policy.request_approval(preq, "; ".join(decision.reasons),
                                                    approval_scope)
            if appr.status == "PENDING":
                self._approval_waiters.setdefault(appr.id, asyncio.get_running_loop().create_future())
                self.events.emit("approval.requested", "uao.policy", rec.key, tenant=tenant,
                                 workflow_id=workflow_id, task_id=task_id, trace_id=trace_id, actor=actor,
                                 data={"approval_id": appr.id, "reasons": decision.reasons})
            # A GRANTED appr here is the reminder for a retry that presented
            # no handle: needs_approval with the standing handle, no new
            # pending, and the grant is not consumed (A200-M-01).
            prov["approval_id"] = appr.id
            return Envelope(exe_id, rec.capability_id, rec.version, ExecutionStatus.NEEDS_APPROVAL,
                            provenance=prov)
        if decision.approval_id is not None:
            prov["approval_id"] = decision.approval_id
            self.events.emit("approval.consumed", "uao.policy", rec.key, tenant=tenant,
                             workflow_id=workflow_id, task_id=task_id, trace_id=trace_id,
                             actor=actor, data={"approval_id": decision.approval_id})
        # ---- breaker + rate limit
        br = self._breakers.get(rec.key)
        if br is None:
            br = self._breakers[rec.key] = CircuitBreaker(self.config.breaker_threshold,
                                                          self.config.breaker_cooldown)
        if not br.allow():
            return fail(UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, f"circuit open for {rec.key}",
                                 code="circuit_open"))
        limits = manifest.resource_limits or {}
        rate = limits.get("rate_per_sec")
        if rate:
            lim = self._limiters.get(rec.key)
            if lim is None:
                lim = self._limiters[rec.key] = TokenBucket(float(rate), float(limits.get("burst", rate)))
            await lim.acquire()

        retry = self.config.retry
        attempts_allowed = max_attempts or retry.max_attempts
        timeout = timeout or op.timeout_seconds or self.config.default_timeout
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                or not 0 < timeout <= sys.float_info.max:
            return fail(UAOError(ErrorCategory.INVALID_INPUT,
                                 "operation timeout must be a positive finite number",
                                 code="invalid_timeout", retryable=False))
        cap_bh = self._bulkhead(self._caps, rec.key, int(limits.get("max_concurrency",
                                                                     self.config.capability_concurrency)))
        ten_bh = self._bulkhead(self._tenants, tenant, self.config.tenant_max_inflight)
        attempt = 0
        t_start = time.perf_counter()
        usage = Usage()
        while True:
            attempt += 1
            ctx = InvocationContext(trace_id, workflow_id, task_id, tenant, attempt, idempotency_key,
                                    time.time() + timeout, decision.policy_version,
                                    context, actor_id)
            t0 = time.perf_counter()
            try:
                async with cap_bh, ten_bh, self._global:  # most specific first: no head-of-line blocking
                    conn = await self.pool.get(rec.key)
                    raw = await asyncio.wait_for(conn.invoke(operation, input, ctx), timeout)
                if isinstance(raw, Result):
                    if raw.needs_approval:
                        prov["requested_by_capability"] = True
                    if raw.usage:
                        usage = raw.usage
                    artifact_refs = raw.artifact_refs or []
                    raw = raw.output
                else:
                    artifact_refs = []
                out_errs = (validate(raw, op.output_schema) if op.output_schema else []) + \
                           (validate(raw, output_schema) if output_schema else [])
                if out_errs:
                    raise UAOError(ErrorCategory.OUTPUT_INVALID, "; ".join(out_errs[:5]), retryable=False)
                latency = (time.perf_counter() - t0) * 1000
                br.on_success()
                self.registry.record_outcome(rec.key, True, latency)
                usage.duration_ms = (time.perf_counter() - t_start) * 1000
                self.metrics.inc("invocations", status="succeeded")
                self.metrics.observe("invocation_ms", latency)
                prov["attempts"] = attempt
                env = Envelope(exe_id, rec.capability_id, rec.version, ExecutionStatus.SUCCEEDED, output=raw,
                               artifact_refs=artifact_refs, usage=usage, provenance=prov)
                if self.config.audit_invocations:
                    self.events.emit("invocation.succeeded", "uao.delegator", rec.key, tenant=tenant,
                                     workflow_id=workflow_id, task_id=task_id, trace_id=trace_id, actor=actor,
                                     data={"execution_id": exe_id, "attempts": attempt,
                                           "duration_ms": round(usage.duration_ms, 3)})
                return env
            except asyncio.CancelledError:
                raise
            except UAOError as e:
                err = e
            except asyncio.TimeoutError:
                # wait_for may fire after the request was sent (socket timeouts are
                # per-operation idle, and the worker thread keeps running), so for
                # a non-idempotent operation the outcome is unknown, not retryable.
                if op.idempotent:
                    err = UAOError(ErrorCategory.TIMEOUT, f"{rec.key}.{operation} exceeded {timeout}s")
                else:
                    err = UAOError(ErrorCategory.UNKNOWN,
                                   f"{rec.key}.{operation} exceeded {timeout}s; outcome unknown",
                                   code="outcome_unknown", retryable=False)
            except Exception as e:  # classified by family (C-006), diagnostic kept privately
                ref = new_id("diag_")
                self._diagnostics[ref] = redact("".join(traceback.format_exception(e))[-4000:])
                if len(self._diagnostics) > 10_000:
                    self._diagnostics.pop(next(iter(self._diagnostics)))
                err = classify_exception(e, idempotent=op.idempotent)
                err.diagnostic_ref = ref
            latency = (time.perf_counter() - t0) * 1000
            infra_failure = err.category not in (ErrorCategory.INVALID_INPUT, ErrorCategory.AUTHORIZATION,
                                                 ErrorCategory.UNSUPPORTED_OPERATION, ErrorCategory.CANCELED)
            if infra_failure and err.code != "backpressure":
                br.on_failure()
                self.registry.record_outcome(rec.key, False, latency)
            if retry.should_retry(err, attempt, op.idempotent) and attempt < attempts_allowed:
                self.metrics.inc("retries", category=err.category.value)
                await asyncio.sleep(retry.delay(attempt))
                if not br.allow():
                    break
                continue
            break
        self.metrics.inc("invocations", status="failed")
        prov["attempts"] = attempt
        usage.duration_ms = (time.perf_counter() - t_start) * 1000
        if self.config.audit_invocations:
            self.events.emit("invocation.failed", "uao.delegator", rec.key, tenant=tenant,
                             workflow_id=workflow_id, task_id=task_id, trace_id=trace_id, actor=actor,
                             data={"execution_id": exe_id, "attempts": attempt, "error": err.info().to_dict()})
        return Envelope(exe_id, rec.capability_id, rec.version, ExecutionStatus.FAILED, error=err.info(),
                        usage=usage, provenance=prov)

    def diagnostic(self, ref: str) -> str | None:
        return self._diagnostics.get(ref)

    # ================================================================ approvals
    def approve(self, approval_id: str, approver: str, grant: bool = True,
                ttl: float = APPROVAL_TTL_DEFAULT_S,
                scopes: frozenset[str] | None = None) -> None:
        # A121-F-007: same mandatory cap as the policy engine, classified
        # for API callers; validated before the approval is even loaded,
        # so a rejected ttl changes no state. Default 1 hour, cap 24.
        try:
            ttl = validate_approval_ttl(ttl)
        except ValueError as e:
            raise UAOError(ErrorCategory.INVALID_INPUT, str(e),
                           code="approval_ttl_invalid", retryable=False) from None
        pending = self.policy.get_approval(approval_id)  # KeyError if missing
        try:
            a = self.policy.decide_approval(approval_id, approver, grant, ttl, scopes=scopes)
        except UAOError as e:
            if e.code == "scope_denied":
                self.events.emit(
                    "security.scope_denied", "uao.policy", pending.capability_key,
                    tenant=pending.tenant, actor=approver,
                    data={"action": "approval_decide",
                          "required_scope": APPROVAL_DECIDE,
                          "approval_id": approval_id})
            raise
        self.events.emit("approval.decided", "uao.policy", a.capability_key, tenant=a.tenant,
                         task_id=_scope_task_component(a.scope_task), actor=approver,
                         data={"approval_id": a.id, "status": a.status})
        fut = self._approval_waiters.pop(approval_id, None)
        if fut and not fut.done():
            fut.set_result(grant)

    async def _wait_approval(self, approval_id: str) -> bool:
        fut = self._approval_waiters.get(approval_id)
        if fut is None:
            a = self.policy.get_approval(approval_id)
            return a.status == "GRANTED"
        return await fut

    # ================================================================ workflow engine
    async def submit(self, plan: Plan | dict[str, Any], *, inputs: dict[str, Any] | None = None,
                     tenant: str = "default", actor: str = "user", deadline: float | None = None,
                     workflow_id: str | None = None,
                     scopes: frozenset[str] | None = None) -> WorkflowRun:
        _require_finite_positive("deadline", deadline)
        if scopes is not None:
            try:
                require_scope(scopes, INVOKE)
            except UAOError:
                self.events.emit(
                    "security.scope_denied", "uao.orchestrator", workflow_id or "-",
                    tenant=tenant, actor=actor,
                    data={"action": "workflow_submit", "required_scope": INVOKE})
                raise
        p = plan if isinstance(plan, Plan) else Plan.from_dict(plan, max_tasks=self.config.max_plan_tasks)
        wid = workflow_id or new_id("wf_")
        if scopes is not None:
            # A1378-H-001: refuse a foreign spec.actor before any run,
            # approval or agent state exists -- and before the id
            # collision check, so the refusal reveals nothing about
            # whether the id exists. Trusted host submission
            # (scopes=None) keeps named shared agents.
            self._check_plan_actor_binding(p, tenant, actor, wid)
        existing = self._runs.get(wid)
        if existing is not None:
            if existing.tenant != tenant or (
                    scopes is not None
                    and not workflow_visible_to(existing, tenant, actor)):
                # A238-C-001: ids are one global space and same-owner
                # resubmit is idempotent, but a collision with another
                # tenant's -- or, on the authenticated path, another
                # actor's or a foreign-agent host run's (A1378-H-001)
                # -- run must never return (or reveal) that run.
                raise UAOError(ErrorCategory.PERMANENT_FAILURE, "workflow not found",
                               code="workflow_not_found", retryable=False)
            return existing  # idempotent submit
        if workflow_id:
            snap = self.store.get("workflow", wid)
            if snap is not None and (snap.get("tenant") != tenant or (
                    scopes is not None and (
                        snap.get("actor") != actor
                        or (not snap.get("principal_bound")
                            and raw_plan_has_foreign_actor_ref(
                                snap.get("plan"), actor, snap.get("inputs")))))):
                # Same collision against a checkpoint (post-restart): do
                # not overwrite or read another owner's checkpoint.
                raise UAOError(ErrorCategory.PERMANENT_FAILURE, "workflow not found",
                               code="workflow_not_found", retryable=False)
        run = WorkflowRun(wid, p, tenant, actor, inputs or {},
                          deadline=(time.time() + deadline) if deadline else None,
                          principal_bound=scopes is not None)
        for tid in p.order:
            run.tasks[tid] = TaskState(tid)
        self._runs[wid] = run
        self.events.emit("workflow.submitted", "uao.orchestrator", wid, tenant=tenant, workflow_id=wid,
                         trace_id=run.trace_id, actor=actor,
                         data={"goal": p.goal, "tasks": len(p.tasks)})
        run.runner = asyncio.create_task(self._execute(run))
        return run

    async def run(self, plan: Plan | dict[str, Any], **kw: Any) -> WorkflowRun:
        run = await self.submit(plan, **kw)
        await run.done.wait()
        return run

    async def wait(self, workflow_id: str, timeout: float | None = None) -> WorkflowRun:
        if timeout is not None and (isinstance(timeout, bool)
                                    or not isinstance(timeout, (int, float))
                                    or not 0 <= timeout <= sys.float_info.max):
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           "timeout must be a finite, non-negative number of seconds",
                           code="invalid_timeout", retryable=False)
        run = self._runs[workflow_id]
        await asyncio.wait_for(run.done.wait(), timeout)
        return run

    def get_run(self, workflow_id: str) -> WorkflowRun | None:
        return self._runs.get(workflow_id)

    def runs(self) -> list[WorkflowRun]:
        return list(self._runs.values())

    async def cancel(self, workflow_id: str, actor: str = "user",
                     tenant: str | None = None,
                     scopes: frozenset[str] | None = None) -> bool:
        run = self._runs.get(workflow_id)
        if run is None or run.status in (WorkflowStatus.SUCCEEDED, WorkflowStatus.FAILED, WorkflowStatus.CANCELED):
            return False
        if scopes is not None and (
                tenant is None or not workflow_visible_to(run, tenant, actor)):
            return False  # another owner's run: as missing (A1378-H-001)
        self.events.emit("workflow.cancel_requested", "uao.orchestrator", workflow_id, workflow_id=workflow_id,
                         tenant=run.tenant, actor=actor)
        if run.runner:
            run.runner.cancel()
            try:
                await run.runner
            except asyncio.CancelledError:
                pass
        return True

    async def resume(self, workflow_id: str, actor: str | None = None,
                     tenant: str | None = None,
                     scopes: frozenset[str] | None = None) -> WorkflowRun:
        """Resume a checkpointed workflow: finished tasks keep their outputs, the rest re-run.

        On the authenticated path (``scopes`` given, with the caller's
        ``tenant`` and ``actor``) the checkpoint is owned by
        (tenant, actor): another owner's id answers
        ``workflow_not_found`` exactly as a missing one, and a pre-fix
        or host checkpoint whose plan reached a foreign agent instance
        (``spec.actor`` or smuggled ``input.actor_id``) is refused
        before any task re-executes or any stored output is delivered
        (A1378-H-001)."""
        if workflow_id in self._runs and not self._runs[workflow_id].done.is_set():
            live = self._runs[workflow_id]
            if scopes is not None and (
                    tenant is None or actor is None
                    or not workflow_visible_to(live, tenant, actor)):
                raise UAOError(ErrorCategory.PERMANENT_FAILURE, "workflow not found",
                               code="workflow_not_found", retryable=False)
            return live
        snap = self.store.get("workflow", workflow_id)
        if snap is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, f"no checkpoint for {workflow_id}", retryable=False)
        if scopes is not None and (tenant is None or actor is None
                                   or snap.get("tenant") != tenant
                                   or snap.get("actor") != actor):
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, "workflow not found",
                           code="workflow_not_found", retryable=False)
        if scopes is not None and not snap.get("principal_bound") \
                and raw_plan_has_foreign_actor_ref(
                    snap.get("plan"), snap.get("actor"), snap.get("inputs")):
            # Legacy/host checkpoint: stored SUCCEEDED outputs may
            # already carry another user's agent state; refuse before
            # delivering or reusing any of them.
            raise self._actor_mismatch(snap["tenant"], snap["actor"],
                                       workflow_id, "workflow_resume")
        plan = Plan.from_dict(snap["plan"], max_tasks=self.config.max_plan_tasks)
        principal_bound = bool(snap.get("principal_bound")) or scopes is not None
        if principal_bound:
            self._check_plan_actor_binding(plan, snap["tenant"], snap["actor"],
                                           workflow_id)
        run = WorkflowRun(workflow_id, plan, snap["tenant"], snap["actor"], snap.get("inputs") or {},
                          trace_id=snap["trace_id"], deadline=snap.get("deadline"),
                          principal_bound=principal_bound)
        for tid in plan.order:
            ts = TaskState(tid)
            old = snap["tasks"].get(tid)
            if old and old["status"] in (TaskStatus.SUCCEEDED.value, TaskStatus.SKIPPED.value):
                ts.status = TaskStatus(old["status"])
                ts.output, ts.capability_key, ts.attempt = old["output"], old["capability_key"], old["attempt"]
                ts.started_at, ts.ended_at = old["started_at"], old["ended_at"]
            run.tasks[tid] = ts
        self._runs[workflow_id] = run
        self.events.emit("workflow.resumed", "uao.orchestrator", workflow_id, workflow_id=workflow_id,
                         tenant=run.tenant, trace_id=run.trace_id)
        run.runner = asyncio.create_task(self._execute(run))
        return run

    def _checkpoint(self, run: WorkflowRun) -> None:
        if self.config.checkpoint:
            self.store.put("workflow", run.id, run.to_dict())

    def _set(self, run: WorkflowRun, ts: TaskState, status: TaskStatus, **data: Any) -> None:
        check_task_transition(ts.status, status)
        src = ts.status
        ts.status = status
        self.events.emit("task.state_changed", "uao.orchestrator", ts.id, tenant=run.tenant,
                         workflow_id=run.id, task_id=ts.id, trace_id=run.trace_id,
                         data={"from": src.value, "to": status.value, **data})

    async def _execute(self, run: WorkflowRun) -> None:
        plan = run.plan
        run.status = WorkflowStatus.RUNNING
        scope: dict[str, Any] = {"input": run.inputs}
        for tid, ts in run.tasks.items():
            if ts.status in (TaskStatus.SUCCEEDED, TaskStatus.SKIPPED):
                scope[tid] = {"output": ts.output, "status": ts.status.value}
        children = plan.children()
        pending = {tid: sum(1 for d in plan.tasks[tid].depends_on if not run.tasks[d].status.terminal)
                   for tid in plan.order if not run.tasks[tid].status.terminal}
        sem = asyncio.Semaphore(plan.max_parallel)
        running: dict[asyncio.Task[None], str] = {}

        def launch_ready() -> None:
            for tid in [t for t, n in pending.items() if n == 0]:
                del pending[tid]
                ts = run.tasks[tid]
                deps = [run.tasks[d] for d in plan.tasks[tid].depends_on]
                blocked = [d.id for d in deps if d.status in (TaskStatus.FAILED, TaskStatus.CANCELED)
                           or d.status is TaskStatus.SKIPPED and plan.tasks[d.id].when is None]
                if blocked:
                    self._set(run, ts, TaskStatus.SKIPPED, reason=f"upstream not successful: {blocked}")
                    ts.ended_at = time.time()
                    scope[tid] = {"output": None, "status": TaskStatus.SKIPPED.value}
                    on_done(tid)
                    continue
                self._set(run, ts, TaskStatus.READY)
                t = asyncio.create_task(self._run_task(run, plan.tasks[tid], ts, scope, sem))
                running[t] = tid

        def on_done(tid: str) -> None:
            for c in children[tid]:
                if c in pending:
                    pending[c] -= 1

        try:
            if run.deadline:
                remaining = run.deadline - time.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
            launch_ready()
            while running:
                timeout = (run.deadline - time.time()) if run.deadline else None
                done, _ = await asyncio.wait(running, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    raise asyncio.TimeoutError
                for t in done:
                    tid = running.pop(t)
                    if t.exception() is not None:  # defensive: engine bug must not hang the workflow
                        ts = run.tasks[tid]
                        if not ts.status.terminal:
                            ts.status = TaskStatus.FAILED
                            ts.error = {"category": "UNKNOWN", "safe_message": redact(str(t.exception()))}
                    on_done(tid)
                    self._checkpoint(run)
                launch_ready()
            failed = [tid for tid, ts in run.tasks.items()
                      if ts.status is TaskStatus.FAILED and not plan.tasks[tid].optional]
            run.status = WorkflowStatus.FAILED if failed else WorkflowStatus.SUCCEEDED
            if failed:
                run.error = f"tasks failed: {failed}"
            sinks = [tid for tid, ch in children.items() if not ch]
            run.result = {tid: run.tasks[tid].output for tid in sinks}
        except asyncio.CancelledError:
            await self._abort(run, running, WorkflowStatus.CANCELED, "canceled")
        except asyncio.TimeoutError:
            await self._abort(run, running, WorkflowStatus.FAILED, "workflow deadline exceeded")
        finally:
            run.ended_at = time.time()
            self._checkpoint(run)
            self.store.flush()
            self.events.emit("workflow.finished", "uao.orchestrator", run.id, tenant=run.tenant,
                             workflow_id=run.id, trace_id=run.trace_id,
                             data={"status": run.status.value, "error": run.error})
            self.metrics.inc("workflows", status=run.status.value)
            run.done.set()

    async def _abort(self, run: WorkflowRun, running: dict[asyncio.Task[None], str], status: WorkflowStatus,
                     reason: str) -> None:
        for t in running:
            t.cancel()
        await asyncio.gather(*running, return_exceptions=True)
        for ts in run.tasks.values():
            if not ts.status.terminal:
                if ts.status in (TaskStatus.PLANNED, TaskStatus.WAITING_DEPENDENCY, TaskStatus.READY,
                                 TaskStatus.RUNNING, TaskStatus.RETRY_SCHEDULED, TaskStatus.WAITING_APPROVAL):
                    self._set(run, ts, TaskStatus.CANCELED, reason=reason)
                ts.ended_at = time.time()
        run.status = status
        run.error = reason

    async def _run_task(self, run: WorkflowRun, spec: TaskSpec, ts: TaskState, scope: dict[str, Any],
                        sem: asyncio.Semaphore) -> None:
        async with sem:
            try:
                if not evaluate_when(spec.when, scope):
                    self._set(run, ts, TaskStatus.SKIPPED, reason="condition false")
                    scope[spec.id] = {"output": None, "status": TaskStatus.SKIPPED.value}
                    ts.ended_at = time.time()
                    return
            except UAOError as e:
                self._set(run, ts, TaskStatus.RUNNING)
                self._finish(run, ts, None, e.info(), scope)
                return
            self._set(run, ts, TaskStatus.RUNNING)
            ts.started_at = time.time()
            try:
                if spec.for_each is not None:
                    output, err = await self._fan_out(run, spec, ts, scope)
                else:
                    output, err = await self._call(run, spec, ts, resolve(spec.input, scope), spec.id)
            except UAOError as e:
                output, err = None, e.info()
            self._finish(run, ts, output, err, scope)

    def _finish(self, run: WorkflowRun, ts: TaskState, output: Any, err: ErrorInfo | None,
                scope: dict[str, Any]) -> None:
        ts.ended_at = time.time()
        if err is None:
            ts.output = output
            self._set(run, ts, TaskStatus.SUCCEEDED)
        else:
            ts.error = err.to_dict()
            self._set(run, ts, TaskStatus.FAILED, error=err.category.value)
        scope[ts.id] = {"output": ts.output, "status": ts.status.value}

    async def _call(self, run: WorkflowRun, spec: TaskSpec, ts: TaskState, input: Any,
                    idem_suffix: str) -> tuple[Any, ErrorInfo | None]:
        query = Query(capability_id=spec.capability, operation=spec.operation, kind=spec.kind,
                      tags=spec.tags, tenant=run.tenant)
        remaining = (run.deadline - time.time()) if run.deadline else None
        if remaining is not None and remaining <= 0:
            return None, UAOError(ErrorCategory.TIMEOUT, "workflow deadline exceeded",
                                  retryable=False).info()
        timeout = min(x for x in (spec.timeout, remaining) if x) if (spec.timeout or remaining) else None
        # A1378-H-001 execution gate: a principal-bound run's agent
        # instance is the submitter's own, re-checked here so a plan
        # mutated after submit (or a resumed legacy checkpoint) cannot
        # redirect the task. An omitted spec.actor means the submitter
        # on every path -- never input.actor_id.
        if run.principal_bound and spec.actor is not None and spec.actor != run.actor:
            return None, self._actor_mismatch(run.tenant, run.actor, run.id,
                                              "workflow_execute", ts.id).info()
        effective_actor_id = run.actor if run.principal_bound else (
            spec.actor if spec.actor is not None else run.actor)
        # Local handle: for_each items share ts, so ts.approval_id alone
        # would race; each item echoes its own approval (A200-M-01 A14).
        approval_id: str | None = None
        while True:
            env = await self.invoke(spec.capability, spec.operation, input, query=query, tenant=run.tenant,
                                    actor=run.actor, workflow_id=run.id, task_id=ts.id,
                                    idempotency_key=f"{run.id}:{idem_suffix}", timeout=timeout,
                                    max_attempts=spec.max_attempts, output_schema=spec.output_schema,
                                    fallback=spec.fallback, trace_id=run.trace_id,
                                    actor_id=effective_actor_id,
                                    approval_id=approval_id, _scope_suffix=idem_suffix)
            ts.attempt += int(env.provenance.get("attempts", 1))
            ts.capability_key = env.provenance.get("capability_key", ts.capability_key)
            for k, v in env.usage.to_dict().items():
                ts.usage[k] = ts.usage.get(k, 0) + v
            if env.status is ExecutionStatus.NEEDS_APPROVAL:
                approval_id = env.provenance["approval_id"]
                ts.approval_id = approval_id
                if ts.status is TaskStatus.RUNNING:
                    self._set(run, ts, TaskStatus.WAITING_APPROVAL, approval_id=ts.approval_id)
                    run.status = WorkflowStatus.WAITING_APPROVAL
                    self._checkpoint(run)
                granted = await self._wait_approval(approval_id)
                if ts.status is TaskStatus.WAITING_APPROVAL:
                    if not granted:
                        return None, UAOError(ErrorCategory.AUTHORIZATION, "approval denied",
                                              retryable=False).info()
                    self._set(run, ts, TaskStatus.READY)
                    self._set(run, ts, TaskStatus.RUNNING)
                    run.status = WorkflowStatus.RUNNING
                elif not granted:
                    return None, UAOError(ErrorCategory.AUTHORIZATION, "approval denied", retryable=False).info()
                continue
            return (env.output, None) if env.ok else (None, env.error)

    async def _fan_out(self, run: WorkflowRun, spec: TaskSpec, ts: TaskState,
                       scope: dict[str, Any]) -> tuple[Any, ErrorInfo | None]:
        items = resolve(spec.for_each, scope)
        if not isinstance(items, list):
            raise UAOError(ErrorCategory.INVALID_INPUT, "for_each must resolve to a list", retryable=False)
        n = len(items)
        ts.items_total = n
        results: list[Any] = [None] * n
        first_err: list[ErrorInfo] = []
        cursor = iter(range(n))

        async def worker() -> None:
            for i in cursor:  # shared iterator: O(workers) coroutines, not O(items)
                if first_err:
                    return
                local = {**scope, "item": items[i], "index": i}
                out, err = await self._call(run, spec, ts, resolve(spec.input, local), f"{spec.id}[{i}]")
                if err is not None:
                    first_err.append(err)
                    return
                results[i] = out
                ts.items_done += 1

        await asyncio.gather(*(worker() for _ in range(min(spec.max_parallel, max(n, 1)))))
        return (None, first_err[0]) if first_err else (results, None)

    # ================================================================ planning
    async def plan_goal(self, goal: str, *, planner: str, tenant: str = "default", actor: str = "user",
                        context: dict[str, Any] | None = None) -> Plan:
        """Ask a planning capability (agent/model) for a plan, then *validate* it.

        The planner's output is untrusted data: it must pass the plan schema, DAG
        checks, and every task must resolve to an ACTIVE capability.
        """
        catalog = [{"capability": r.capability_id, "operations": list(r.ops), "kind": r.kind.value,
                    "tags": sorted(r.tags)} for r in self.registry.search(state="ACTIVE", limit=200)
                   if r.tenants is None or tenant in r.tenants]
        env = await self.invoke(planner, "plan", {"goal": goal, "catalog": catalog, "context": context or {}},
                                tenant=tenant, actor=actor)
        if not env.ok:
            raise UAOError(env.error.category if env.error else ErrorCategory.UNKNOWN,
                           f"planner failed: {env.error.safe_message if env.error else '?'}")
        data = env.output if isinstance(env.output, dict) else {}
        data.setdefault("goal", goal)
        plan = Plan.from_dict(data, max_tasks=self.config.max_plan_tasks)
        self.check_plan(plan, tenant)
        return plan

    def check_plan(self, plan: Plan, tenant: str = "default") -> None:
        problems = []
        for t in plan.tasks.values():
            q = Query(capability_id=t.capability, operation=t.operation, kind=t.kind, tags=t.tags,
                      tenant=tenant, limit=1)
            try:
                if not self.registry.select(q):
                    problems.append(f"{t.id}: no ACTIVE capability for operation {t.operation!r}")
            except UAOError as e:
                problems.append(f"{t.id}: {e.safe_message}")
        if problems:
            raise UAOError(ErrorCategory.INVALID_INPUT, "plan not executable: " + "; ".join(problems[:10]),
                           code="plan_unresolvable", retryable=False)

    # ================================================================ lifecycle
    async def maintenance(self) -> dict[str, int]:
        """Periodic housekeeping: evict idle connectors/agents, flush storage."""
        evicted = await self.pool.reap_idle()
        self.store.flush()
        self.metrics.set("live_connectors", len(self.pool))
        self.metrics.set("active_agents", self.pool.actors.active_count())
        self.metrics.set("registered_capabilities", len(self.registry))
        return {"evicted": evicted}

    async def close(self) -> None:
        for run in list(self._runs.values()):
            if run.runner and not run.runner.done():
                run.runner.cancel()
                await asyncio.gather(run.runner, return_exceptions=True)
        await self.pool.close()
        self.store.flush()

    def stats(self) -> dict[str, Any]:
        return {"capabilities": len(self.registry), "by_state": self.registry.count_by_state(),
                "pool": self.pool.stats(), "inflight": self._global.inflight, "queued": self._global.waiting,
                "workflows": len(self._runs), "events": self.events.seq, "idempotency_entries": len(self.idem),
                "pending_approvals": len(self.policy.approvals("PENDING"))}
