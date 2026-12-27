"""Capability Registry -- built to hold millions of agents, models and tools.

Design for scale (see docs/adr/0002-registry-at-scale.md):

* **Compact hot index.** Each capability is a small ``__slots__`` record with
  interned strings; the full manifest is stored *compressed* in a
  :class:`ManifestStore` and parsed on demand through a bounded LRU cache.
* **Inverted indexes** by operation, kind and tag make selection
  ``O(smallest matching set)`` instead of ``O(N)``.
* **Bounded candidate scans** cap the work done per selection, so latency stays
  flat whether 10 or 10,000,000 capabilities are registered.
* **No runtime cost for idle capabilities.** Registration never instantiates a
  connector; connectors are created lazily by :class:`~uao.adapters.pool.ConnectorPool`
  and evicted when idle.
* **Optimistic concurrency.** Every mutation bumps ``revision``; callers may pass
  ``expected_revision`` to get compare-and-set semantics.
* **Lifecycle ownership (A238-C-002, minimal RBAC).** Every capability has an
  authoritative ``owner_tenant`` bound at registration from the registrant's
  identity (for the HTTP API, the token's tenant) -- never from the manifest's
  caller-declared ``owner`` label. Capabilities registered by trusted host
  code (built-ins, fleet loader, importer, bulk registration) belong to
  tenant ``"default"`` unless the host provisions them for a tenant
  explicitly. A lifecycle/state mutation naming a non-owner tenant is
  refused (``AUTHORIZATION`` / HTTP 403) with a ``*_denied`` audit event
  attributed to the owner tenant and one to the attempting tenant --
  except a capability hidden from the attempting tenant by
  ``permissions.tenants``, which answers exactly as a missing key
  (``capability_not_found`` / HTTP 404, audit event to the owner only)
  so the refusal is not an existence/owner oracle;
  registering a key or a new version of a ``capability_id`` owned by another
  tenant is refused the same way. Ownership gates lifecycle writes, not
  invocation: the catalog stays shared for execution (subject to
  ``permissions.tenants``). Documented exception: in-process calls that
  pass no tenant (``tenant=None``) are the trusted host/operator path
  (importer gates, fleet loading, provisioning) -- host code already has
  full process access; the HTTP layer always passes the token's tenant.
"""
from __future__ import annotations

import hashlib
import heapq
import itertools
import os
import json
import re
import secrets
import sys
import threading
import time
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator

from .events import EventLog
from .manifest import Manifest, parse_manifest
from .scopes import (APPROVAL_DECIDE, CAPABILITY_ACTIVATE, CAPABILITY_INSPECT,
                     CAPABILITY_WRITE, require_scope)
from .state_machine import ACTIVATION_PATH, check_capability_transition
from .types import (RISK_ORDER, CapabilityKind, ErrorCategory, LifecycleState, RiskClass,
                    UAOError)

_intern = sys.intern

#: Owner of capabilities registered by trusted host code (built-ins, fleet
#: loader, importer) when no tenant is provisioned explicitly. This is the
#: same single tenant loopback/tokenless access acts as.
DEFAULT_OWNER_TENANT = "default"


def _version_key(v: str) -> tuple:
    parts = re.split(r"[.+-]", v)
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts)


class HealthStats:
    __slots__ = ("calls", "failures", "consecutive_failures", "ewma_latency_ms", "last_failure_at")

    def __init__(self) -> None:
        self.calls = 0
        self.failures = 0
        self.consecutive_failures = 0
        self.ewma_latency_ms = 0.0
        self.last_failure_at = 0.0

    def record(self, ok: bool, latency_ms: float, alpha: float = 0.2) -> None:
        self.calls += 1
        self.ewma_latency_ms = latency_ms if self.calls == 1 else (
            alpha * latency_ms + (1 - alpha) * self.ewma_latency_ms)
        if ok:
            self.consecutive_failures = 0
        else:
            self.failures += 1
            self.consecutive_failures += 1
            self.last_failure_at = time.time()

    @property
    def success_rate(self) -> float:
        # Laplace smoothing so new capabilities are neither punished nor over-trusted.
        return (self.calls - self.failures + 1) / (self.calls + 2)

    def to_dict(self) -> dict[str, Any]:
        return {"calls": self.calls, "failures": self.failures,
                "consecutive_failures": self.consecutive_failures,
                "ewma_latency_ms": round(self.ewma_latency_ms, 3),
                "success_rate": round(self.success_rate, 4)}


class CapabilityRecord:
    """Hot-index record. Deliberately tiny: ~10 pointer-sized fields."""

    __slots__ = ("key", "capability_id", "version", "kind", "state", "risk", "tags", "ops",
                 "revision", "owner", "owner_tenant", "protocol", "cost", "weight", "health",
                 "tenants", "registered_by", "evidence_ref", "approval_ref")

    def __init__(self, m: Manifest, owner_tenant: str = DEFAULT_OWNER_TENANT):
        self.key = _intern(m.key)
        self.capability_id = _intern(m.capability_id)
        self.version = _intern(m.version)
        self.kind = m.kind
        self.state = LifecycleState.DISCOVERED
        self.risk = m.risk_class
        self.tags = tuple(sorted({_intern(t) for t in m.tags}))  # tuple: ~4x smaller than frozenset
        self.ops = tuple(_intern(o) for o in m.operations)
        self.revision = 0
        # ``owner`` is the manifest's caller-declared label (informational);
        # ``owner_tenant`` is the authoritative lifecycle owner, bound from
        # the registrant's identity at registration and never changed after.
        self.owner = _intern(m.owner)
        self.owner_tenant = _intern(owner_tenant)
        self.protocol = _intern(m.protocol)
        self.cost = float(m.cost.get("per_call", 0.0)) if m.cost else 0.0
        self.weight = float(m.config.get("weight", 1.0)) if m.config else 1.0
        self.health: HealthStats | None = None
        tenants = m.permissions.get("tenants") if m.permissions else None
        self.tenants = frozenset(tenants) if tenants else None  # None == all tenants
        self.registered_by = ""
        self.evidence_ref = ""
        self.approval_ref = ""

    def stats(self) -> HealthStats:
        if self.health is None:
            self.health = HealthStats()
        return self.health

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "capability_id": self.capability_id, "version": self.version,
                "kind": self.kind.value, "state": self.state.value, "risk_class": self.risk.value,
                "tags": sorted(self.tags), "operations": list(self.ops), "revision": self.revision,
                "owner": self.owner, "owner_tenant": self.owner_tenant,
                "protocol": self.protocol, "cost_per_call": self.cost,
                "registered_by": self.registered_by, "evidence_ref": self.evidence_ref,
                "approval_ref": self.approval_ref,
                "health": self.health.to_dict() if self.health else None}


class ManifestStore:
    """Compressed manifest storage with a bounded parsed-object LRU cache.

    Large fleets are highly repetitive (same keys, schemas, owners), so after
    ``train_after`` manifests a shared zlib dictionary is built from them and
    every later blob is compressed against it (typically ~300 B -> ~30-60 B).
    Blobs carry a 1-byte header: ``0`` plain zlib, ``1`` shared dictionary.
    """

    def __init__(self, cache_size: int = 10_000, train_after: int = 64):
        self._blobs: dict[str, bytes] = {}
        self._cache: OrderedDict[str, Manifest] = OrderedDict()
        self._cache_size = cache_size
        self._lock = threading.Lock()
        self._train_after = train_after
        self._samples: list[bytes] | None = [] if train_after > 0 else None
        self._zdict: bytes | None = None
        self._primed = None

    def _encode(self, raw: bytes) -> bytes:
        if self._primed is not None:
            c = self._primed.copy()
            return b"\x01" + c.compress(raw) + c.flush()
        if self._samples is not None:
            self._samples.append(raw)
            if len(self._samples) >= self._train_after:
                self._zdict = b"".join(self._samples)[-32768:]
                self._primed = zlib.compressobj(6, zlib.DEFLATED, -15, 9,
                                                zlib.Z_DEFAULT_STRATEGY, self._zdict)
                self._samples = None
        return b"\x00" + zlib.compress(raw, 6)

    def _decode(self, blob: bytes) -> bytes:
        if blob[0] == 1:
            d = zlib.decompressobj(-15, self._zdict)
            return d.decompress(blob[1:]) + d.flush()
        return zlib.decompress(blob[1:])

    def put(self, m: Manifest) -> None:
        raw = json.dumps(m.to_dict(), separators=(",", ":")).encode()
        with self._lock:
            self._blobs[m.key] = self._encode(raw)
            self._remember(m.key, m)

    def get(self, key: str) -> Manifest:
        with self._lock:
            m = self._cache.get(key)
            if m is not None:
                self._cache.move_to_end(key)
                return m
            blob = self._blobs.get(key)
        if blob is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, f"unknown capability {key}",
                           code="capability_not_found", retryable=False)
        m = parse_manifest(json.loads(self._decode(blob)), allow_latest=True)
        with self._lock:
            self._remember(key, m)
        return m

    def _remember(self, key: str, m: Manifest) -> None:
        self._cache[key] = m
        self._cache.move_to_end(key)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

    def __len__(self) -> int:
        return len(self._blobs)

    def bytes_used(self) -> int:
        return sum(len(b) for b in self._blobs.values())


@dataclass(slots=True)
class Query:
    operation: str | None = None
    kind: CapabilityKind | str | None = None
    tags: Iterable[str] = ()
    any_tags: Iterable[str] = ()
    capability_id: str | None = None
    tenant: str | None = None
    max_risk: RiskClass | str | None = None
    exclude: Iterable[str] = ()
    limit: int = 5
    scan_limit: int = 10_000
    max_cost: float | None = None


@dataclass(slots=True)
class Candidate:
    record: CapabilityRecord
    score: float
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.record.key, "score": round(self.score, 6), "reasons": self.reasons}


PROCESS_PROTOCOLS = ("process-json-stdio", "cli-json")
# MCP stdio spawns a host command exactly like process: same lifecycle
# triple, command allow-list/content pin, pass_env and isolation controls.
# The "mcp" alias is served by the same connector and is gated identically.
EXEC_PROTOCOLS = PROCESS_PROTOCOLS + ("mcp-stdio", "mcp")
# Protocols whose activation grants code execution or network reach:
# lifecycle separation applies to all of them, not process alone.
GATED_PROTOCOLS = EXEC_PROTOCOLS + ("http-json", "rest", "openapi",
                                    "openai-chat", "model-openai", "a2a", "a2a-jsonrpc")

#: Minimum declared risk_class by protocol family (C-003, ADR-0032): a
#: capability that executes code may not declare itself below ``high``
#: (so invocation approval cannot be evaded by self-declaration), and a
#: gated network protocol may not declare below ``medium``.
RISK_FLOORS = {**{p: RiskClass.HIGH for p in EXEC_PROTOCOLS},
               **{p: RiskClass.MEDIUM for p in GATED_PROTOCOLS
                  if p not in EXEC_PROTOCOLS}}


def risk_floor(protocol: str) -> RiskClass | None:
    """Declared-risk floor for a protocol, or None when ungated."""
    return RISK_FLOORS.get(protocol)


def _file_sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def process_command_allowed(command: Any, entrypoint: dict[str, Any] | None = None) -> bool:
    """Allow-list for process entrypoints (C-002/C-003), content-bound.

    Default: the platform Python interpreter (``{python}``) running a
    script file whose SHA-256 is pinned in ``entrypoint.script_sha256``
    -- no ``-c``/``-m`` free-form code, no shells, and a script edited
    after approval no longer matches, so approval cannot be reused for
    different content (TOCTOU). Operators may extend the list with exact
    argv[0] paths in ``UAO_PROCESS_COMMAND_ALLOWLIST``; those binaries
    must likewise be pinned via ``entrypoint.command_sha256``.
    """
    if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
        return False
    ep = entrypoint or {}
    extra = {p.strip() for p in os.environ.get("UAO_PROCESS_COMMAND_ALLOWLIST", "").split(",") if p.strip()}
    if command[0] in extra:
        pinned = ep.get("command_sha256")
        return bool(pinned) and _file_sha256(command[0]) == pinned
    if command[0] in ("{python}", sys.executable):
        if len(command) < 2 or command[1].startswith("-"):
            return False
        pinned = ep.get("script_sha256")
        return bool(pinned) and _file_sha256(command[1]) == pinned
    return False


class CapabilityRegistry:
    """Source of truth for capability identity, version, lifecycle and health."""

    def __init__(self, events: EventLog | None = None, manifests: ManifestStore | None = None,
                 *, breaker_threshold: int = 5):
        # ``is not None``, not truthiness: an empty EventLog/ManifestStore
        # is falsy via __len__, and ``events or EventLog()`` silently gave
        # the registry a private log whose events never reached /events.
        self.events = events if events is not None else EventLog()
        self.manifests = manifests if manifests is not None else ManifestStore()
        self._records: dict[str, CapabilityRecord] = {}
        # id -> record (single version, the common case) or {version: record}.
        self._by_id: dict[str, Any] = {}
        self._by_op: dict[str, set[str]] = {}
        self._by_kind: dict[CapabilityKind, set[str]] = {}
        self._by_tag: dict[str, set[str]] = {}
        self._active: set[str] = set()
        # H-003: visibility counters so /stats and unfiltered /capabilities
        # totals are O(1), not a scan of every registered capability.
        # ``tenants is None`` == visible to all; restricted records count
        # only toward their listed tenants.  Records are never removed and
        # ``tenants`` never changes, so counters only grow at registration.
        self._visible_all = 0
        self._visible_by_tenant: dict[str, int] = {}
        self._by_state: dict[str, int] = {}
        self._pinned: dict[str, str] = {}
        # A1378-C-003: server-issued lifecycle evidence records, by id.
        # In-memory like the registry itself (a restart loses both).
        self._evidence: dict[str, dict[str, Any]] = {}
        self._factories: dict[str, Callable[..., Any]] = {}
        self._lock = threading.RLock()
        self.breaker_threshold = breaker_threshold

    # ------------------------------------------------------------------ write path
    def _deny_ownership(self, event_type: str, subject: str, *, owner_tenant: str,
                        tenant: str, actor: str, action: str,
                        data: dict[str, Any] | None = None,
                        hidden: bool = False) -> None:
        """Emit the denied-attempt audit events and raise ``AUTHORIZATION``.

        One copy is attributed to the owner tenant so the victim sees the
        attempt in its ``/events``; one to the attempting tenant so the
        attempt is on its own record. The capability is never touched.

        ``hidden`` (the capability is restricted by ``permissions.tenants``
        away from the attempting tenant): the refusal answers exactly as
        a missing key (``capability_not_found`` / HTTP 404, no owner
        named) and the audit event goes to the owner only, so neither
        the response nor the attempter's ``/events`` confirms that the
        hidden capability exists -- the same hiding as the single GET.
        """
        payload = {"action": action, "owner_tenant": owner_tenant,
                   "attempted_by_tenant": tenant, **(data or {})}
        audiences = (owner_tenant,) if hidden else (owner_tenant, tenant)
        for audience in audiences:
            self.events.emit(event_type, "uao.registry", subject, actor=actor,
                             tenant=audience, data=dict(payload))
        if hidden and action == "register":
            # A collision refusal inherently reveals the id is taken;
            # it must not also name the hidden owner.
            raise UAOError(ErrorCategory.AUTHORIZATION,
                           f"capability {subject} may not be registered by "
                           f"tenant {tenant!r}",
                           code="capability_not_owned", retryable=False)
        if hidden:
            # Generic message: echoing the key would confirm nothing the
            # caller did not supply, but the A-01 matrix forbids the marker.
            raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                           "unknown capability",
                           code="capability_not_found", retryable=False)
        raise UAOError(ErrorCategory.AUTHORIZATION,
                       f"capability {subject} is owned by tenant {owner_tenant!r}; "
                       f"tenant {tenant!r} may not {action} it",
                       code="capability_not_owned", retryable=False)

    def _check_owner(self, rec: CapabilityRecord, tenant: str | None, *,
                     actor: str, action: str,
                     data: dict[str, Any] | None = None) -> None:
        """Refuse a mutation by a non-owner tenant (``tenant=None`` is the
        documented trusted host/operator path). ``owner_tenant`` is
        immutable, so this check needs no lock."""
        if tenant is not None and tenant != rec.owner_tenant:
            event_type = ("capability.state_change_denied" if action == "state_change"
                          else "capability.mutation_denied")
            hidden = rec.tenants is not None and tenant not in rec.tenants
            self._deny_ownership(event_type, rec.key, owner_tenant=rec.owner_tenant,
                                 tenant=tenant, actor=actor, action=action, data=data,
                                 hidden=hidden)

    def register(self, manifest: Manifest | dict[str, Any], *, factory: Callable[..., Any] | None = None,
                 activate: bool = False, actor: str = "system", emit: bool = True,
                 owner_tenant: str = DEFAULT_OWNER_TENANT,
                 scopes: frozenset[str] | None = None) -> CapabilityRecord:
        """Register a capability. It starts ``DISCOVERED`` unless ``activate`` is set.

        ``owner_tenant`` is the authoritative lifecycle owner, bound from
        the registrant's identity (the API passes the token's tenant; host
        code defaults to ``"default"``). Re-registering a key -- or any
        version of a ``capability_id`` -- owned by another tenant is
        refused ``AUTHORIZATION`` with a ``capability.registration_denied``
        audit event to the owner; the manifest's ``owner`` label never
        binds ownership.

        ``activate=True`` walks the full gated path (QUARANTINED → … → ACTIVE),
        recording each step, and is meant for trusted, internally-built
        capabilities. External imports must go through :mod:`uao.importer`.
        """
        if not isinstance(owner_tenant, str) or not owner_tenant:
            raise UAOError(ErrorCategory.INVALID_INPUT, "owner_tenant must be a non-empty string",
                           code="invalid_owner_tenant", retryable=False)
        m = manifest if isinstance(manifest, Manifest) else parse_manifest(manifest)
        if scopes is not None:
            # Untrusted (token) registration: capability:write is required
            # and the declared risk_class must meet the protocol floor, so
            # an execution capability cannot declare itself "low" and
            # evade invocation approval (C-003). scopes=None is the
            # documented trusted host path and is exempt, like tenant=None.
            required = (CAPABILITY_ACTIVATE if activate
                        and CAPABILITY_WRITE in scopes else CAPABILITY_WRITE)
            try:
                require_scope(scopes, CAPABILITY_WRITE)
                if activate:
                    require_scope(scopes, CAPABILITY_ACTIVATE)
            except UAOError:
                self.events.emit(
                    "capability.registration_denied", "uao.registry", m.key,
                    actor=actor, tenant=owner_tenant,
                    data={"action": "register", "reason": "scope_denied",
                          "required_scope": required,
                          "attempted_by_tenant": owner_tenant})
                raise
            floor = risk_floor(m.protocol)
            if m.risk_class is RiskClass.UNASSESSED or (
                    floor is not None and RISK_ORDER[m.risk_class] < RISK_ORDER[floor]):
                self.events.emit(
                    "capability.registration_denied", "uao.registry", m.key,
                    actor=actor, tenant=owner_tenant,
                    data={"action": "register", "reason": "risk_below_floor",
                          "protocol": m.protocol,
                          "declared_risk_class": m.risk_class.value,
                          "risk_floor": floor.value if floor else None,
                          "attempted_by_tenant": owner_tenant})
                raise UAOError(
                    ErrorCategory.INVALID_INPUT,
                    f"risk_class {m.risk_class.value!r} is below the floor for "
                    f"protocol {m.protocol!r}"
                    + (f" (minimum {floor.value!r})" if floor else
                       " (unassessed risk is not registrable)"),
                    code="risk_below_floor", retryable=False)
        denied: CapabilityRecord | None = None
        with self._lock:
            cur = self._by_id.get(m.capability_id)
            siblings = (cur,) if isinstance(cur, CapabilityRecord) else tuple((cur or {}).values())
            foreign = next((r for r in siblings if r.owner_tenant != owner_tenant), None)
            if foreign is not None:
                denied = foreign
            elif m.key in self._records:
                raise UAOError(ErrorCategory.INVALID_INPUT, f"capability {m.key} already registered "
                               "(versions are immutable; publish a new version)",
                               code="duplicate_capability", retryable=False)
            else:
                rec = CapabilityRecord(m, owner_tenant=owner_tenant)
                rec.registered_by = actor
                self.manifests.put(m)
                self._records[rec.key] = rec
                if cur is None:
                    self._by_id[rec.capability_id] = rec
                elif isinstance(cur, CapabilityRecord):
                    self._by_id[rec.capability_id] = {cur.version: cur, rec.version: rec}
                else:
                    cur[rec.version] = rec
                for op in rec.ops:
                    self._by_op.setdefault(op, set()).add(rec.key)
                self._by_kind.setdefault(rec.kind, set()).add(rec.key)
                for t in rec.tags:
                    self._by_tag.setdefault(t, set()).add(rec.key)
                self._by_state[rec.state.value] = self._by_state.get(rec.state.value, 0) + 1
                if rec.tenants is None:
                    self._visible_all += 1
                else:
                    for t in rec.tenants:
                        self._visible_by_tenant[t] = self._visible_by_tenant.get(t, 0) + 1
                if factory is not None:
                    self._factories[rec.key] = factory
        if denied is not None:
            self._deny_ownership(
                "capability.registration_denied", m.key,
                owner_tenant=denied.owner_tenant, tenant=owner_tenant,
                actor=actor, action="register",
                data={"capability_id": m.capability_id, "version": m.version},
                hidden=denied.tenants is not None
                and owner_tenant not in denied.tenants)
        if emit:
            self.events.emit("capability.registered", "uao.registry", rec.key, actor=actor,
                             tenant=rec.owner_tenant,
                             data={"digest": m.digest, "kind": rec.kind.value,
                                   "owner_tenant": rec.owner_tenant})
        if activate:
            for st in ACTIVATION_PATH:
                self.transition(rec.key, st, actor=actor, reason="trusted registration", emit=emit,
                                trusted=True, scopes=scopes)
        return rec

    def register_many(self, manifests: Iterable[Manifest], *, activate: bool = False,
                      factory: Callable[..., Any] | None = None,
                      owner_tenant: str = DEFAULT_OWNER_TENANT,
                      actor: str = "system") -> int:
        """Bulk registration for large fleets (one summary event instead of N*6).

        Trusted host path: ``activate=True`` sets ACTIVE directly, as
        before. Ownership still applies per capability: a manifest whose
        ``capability_id`` is owned by another tenant is refused (and
        audited) exactly as in :meth:`register`; capabilities registered
        before the refusal stay registered.
        """
        n = 0
        for m in manifests:
            rec = self.register(m, factory=factory, emit=False,
                                owner_tenant=owner_tenant, actor=actor)
            if activate:
                with self._lock:
                    self._by_state[rec.state.value] -= 1
                    rec.state = LifecycleState.ACTIVE
                    self._by_state[rec.state.value] = self._by_state.get(rec.state.value, 0) + 1
                    rec.revision += len(ACTIVATION_PATH)
                    self._active.add(rec.key)
                    if rec.protocol in GATED_PROTOCOLS:
                        rec.evidence_ref = self._issue_record(
                            rec, "inspection", actor, "trusted bulk registration",
                            consumed=True)["record_id"]
                        rec.approval_ref = self._issue_record(
                            rec, "approval", actor, "trusted bulk registration",
                            consumed=True)["record_id"]
            n += 1
        self.events.emit("capability.bulk_registered", "uao.registry", "*",
                         actor=actor, tenant=owner_tenant,
                         data={"count": n, "activated": activate,
                               "owner_tenant": owner_tenant})
        return n

    # ------------------------------------------------- evidence records (A1378-C-003)
    def _issue_record(self, rec: CapabilityRecord, kind: str, actor: str,
                      note: str, *, consumed: bool = False) -> dict[str, Any]:
        """Create a server-side evidence record. Caller holds ``_lock`` (or is
        the trusted bulk path inside it). The id is unguessable; the binding
        (key, manifest digest, owner tenant, creator) is what transition()
        verifies -- the note is attestation content, never trusted input."""
        record = {
            "record_id": ("ev_" if kind == "inspection" else "ap_")
                         + secrets.token_hex(16),
            "kind": kind, "key": rec.key,
            "digest": self.manifests.get(rec.key).digest,
            "actor": actor, "tenant": rec.owner_tenant,
            "note": note, "created_at": time.time(), "consumed": consumed,
        }
        self._evidence[record["record_id"]] = record
        return record

    def record_evidence(self, key: str, kind: str, *, actor: str,
                        tenant: str | None = None,
                        scopes: frozenset[str] | None = None,
                        note: str = "") -> dict[str, Any]:
        """Record an inspection/approval attestation for a gated capability.

        A1378-C-003: free-text refs citing the public digest proved nothing.
        The only refs transition() accepts are ids issued here, by an actor
        other than the registrar, holding the kind's scope
        (``capability:inspect`` / ``approval:decide``; ``scopes=None`` is the
        trusted host path), in the lifecycle state the record gates
        (inspection at INSPECTED, approval at TESTED), bound to the exact
        key+digest+owner tenant and single-use. This proves an accountable
        attestation by a distinct scoped actor; it cannot prove an
        inspection physically happened -- that residual is declared.
        """
        if kind not in ("inspection", "approval"):
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           "kind must be 'inspection' or 'approval'",
                           code="invalid_evidence_kind", retryable=False)
        if not isinstance(note, str) or len(note) > 2000:
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           "note must be a string of at most 2000 chars",
                           code="invalid_evidence_note", retryable=False)
        self._check_owner(self.get(key), tenant, actor=actor, action="evidence",
                          data={"kind": kind})
        required = CAPABILITY_INSPECT if kind == "inspection" else APPROVAL_DECIDE
        try:
            require_scope(scopes, required)
        except UAOError:
            rec0 = self.get(key)
            self.events.emit(
                "capability.evidence_denied", "uao.registry", key,
                actor=actor, tenant=rec0.owner_tenant,
                data={"action": "evidence", "reason": "scope_denied",
                      "required_scope": required, "kind": kind,
                      "owner_tenant": rec0.owner_tenant,
                      "attempted_by_tenant": tenant})
            raise
        with self._lock:
            rec = self.get(key)
            if rec.protocol not in GATED_PROTOCOLS:
                raise UAOError(ErrorCategory.INVALID_INPUT,
                               "evidence records gate gated protocols only",
                               code="evidence_not_required", retryable=False)
            want = (LifecycleState.INSPECTED if kind == "inspection"
                    else LifecycleState.TESTED)
            if rec.state is not want:
                raise UAOError(ErrorCategory.SECURITY_BLOCK,
                               f"{kind} evidence requires state {want.value}, "
                               f"found {rec.state.value}",
                               code="evidence_state", retryable=False)
            if actor == rec.registered_by:
                raise UAOError(ErrorCategory.SECURITY_BLOCK,
                               "registrar cannot record evidence for their "
                               "own capability",
                               code="self_approval", retryable=False)
            record = self._issue_record(rec, kind, actor, note)
        self.events.emit("capability.evidence_recorded", "uao.registry", key,
                         actor=actor, tenant=rec.owner_tenant,
                         data={"kind": kind, "record_id": record["record_id"],
                               "digest": record["digest"],
                               "owner_tenant": rec.owner_tenant})
        return {k: record[k] for k in
                ("record_id", "kind", "key", "digest", "actor", "tenant",
                 "created_at")}

    def _check_record(self, rec: CapabilityRecord, ref: Any, kind: str, *,
                      actor: str | None, consumed: bool) -> dict[str, Any]:
        """Verify a presented ref is a server record of ``kind`` bound to
        this capability. ``actor`` (when given) must be its creator;
        ``consumed`` is the expected spend state. Caller holds ``_lock``."""
        code = "evidence_required" if kind == "inspection" else "approval_ref_required"
        record = self._evidence.get(ref) if isinstance(ref, str) else None
        if (record is None or record["kind"] != kind
                or record["key"] != rec.key
                or record["digest"] != self.manifests.get(rec.key).digest
                or record["tenant"] != rec.owner_tenant
                or record["consumed"] is not consumed
                or (actor is not None and record["actor"] != actor)):
            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                           f"{kind} requires a server-issued evidence record "
                           "bound to this capability; free-text refs are refused",
                           code=code, retryable=False)
        return record


    def transition(self, key: str, to: LifecycleState, *, actor: str = "system", reason: str = "",
                   expected_revision: int | None = None, emit: bool = True,
                   evidence_ref: str | None = None, approval_ref: str | None = None,
                   trusted: bool = False, tenant: str | None = None,
                   scopes: frozenset[str] | None = None) -> CapabilityRecord:
        """Move a capability through its lifecycle.

        Ownership is checked before revision/validity so a non-owner
        learns nothing beyond the refusal and the attempt is always
        audited: ``tenant`` naming a non-owner tenant raises
        ``AUTHORIZATION`` (HTTP 403) and emits
        ``capability.state_change_denied`` to the owner and attempting
        tenants -- or, when the capability is hidden from that tenant by
        ``permissions.tenants``, ``capability_not_found`` (HTTP 404, as
        a missing key) with the event to the owner only.
        ``tenant=None`` is the documented trusted host/operator
        path; the HTTP layer always passes the token's tenant. The
        lifecycle triple below still applies within the owner tenant
        (registrar cannot self-approve a gated capability).
        """
        self._check_owner(self.get(key), tenant, actor=actor, action="state_change",
                          data={"to": to.value, "reason": reason[:200]})
        if scopes is not None:
            # Ownership/hiding was checked first, so a hidden capability
            # answered 404 above and this refusal reveals nothing new.
            # Downward/safety transitions take capability:write (turning a
            # capability off must not wait for an activator); upward
            # transitions take capability:activate (C-003).
            required = (CAPABILITY_WRITE if to in (
                LifecycleState.DISABLED, LifecycleState.REVOKED,
                LifecycleState.QUARANTINED, LifecycleState.REJECTED,
                LifecycleState.DEPRECATED, LifecycleState.ARCHIVED)
                else CAPABILITY_ACTIVATE)
            try:
                require_scope(scopes, required)
            except UAOError:
                rec0 = self.get(key)
                self.events.emit(
                    "capability.state_change_denied", "uao.registry", key,
                    actor=actor, tenant=rec0.owner_tenant,
                    data={"action": "state_change", "reason": "scope_denied",
                          "required_scope": required, "to": to.value,
                          "owner_tenant": rec0.owner_tenant,
                          "attempted_by_tenant": tenant})
                raise
        with self._lock:
            rec = self.get(key)
            if expected_revision is not None and rec.revision != expected_revision:
                raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE,
                               f"revision conflict on {key}: expected {expected_revision}, "
                               f"found {rec.revision}", code="revision_conflict")
            src = rec.state
            check_capability_transition(src, to)
            if rec.protocol in GATED_PROTOCOLS and trusted:
                # Trusted host registration walk: issue the records it
                # bypasses (creator == registrar, declared) so a later
                # DISABLED->ACTIVE validates recorded refs uniformly
                # instead of trusting empty ones.
                if to is LifecycleState.TESTED and not rec.evidence_ref:
                    rec.evidence_ref = self._issue_record(
                        rec, "inspection", actor, "trusted registration",
                        consumed=True)["record_id"]
                if to is LifecycleState.APPROVED and not rec.approval_ref:
                    rec.approval_ref = self._issue_record(
                        rec, "approval", actor, "trusted registration",
                        consumed=True)["record_id"]
            if rec.protocol in GATED_PROTOCOLS and not trusted:
                # Lifecycle triple (C-002/C-003, A1378-C-003): TESTED and
                # APPROVED each spend a server-issued evidence record (see
                # record_evidence) created by someone other than the
                # registrar; the transition actor must be the record's
                # creator. A free-text string citing the public digest --
                # the A1378 fabrication -- is refused. Records are spent
                # only after every check for the gate passes.
                manifest = self.manifests.get(key)
                if to is LifecycleState.TESTED:
                    if actor == rec.registered_by:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "registrar cannot mark their own capability TESTED",
                                       code="self_approval", retryable=False)
                    record = self._check_record(rec, evidence_ref, "inspection",
                                                actor=actor, consumed=False)
                    record["consumed"] = True
                    rec.evidence_ref = record["record_id"]
                if to in (LifecycleState.APPROVED, LifecycleState.ACTIVE):
                    if actor == rec.registered_by:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "registrar cannot approve/activate their own capability",
                                       code="self_approval", retryable=False)
                    # Recorded inspection must resolve to a spent record
                    # bound to this capability (not a planted string).
                    self._check_record(rec, rec.evidence_ref, "inspection",
                                       actor=None, consumed=True)
                    if evidence_ref is not None and evidence_ref != rec.evidence_ref:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "evidence_ref does not match the recorded inspection",
                                       code="evidence_required", retryable=False)
                    if to is LifecycleState.APPROVED:
                        record = self._check_record(rec, approval_ref, "approval",
                                                    actor=actor, consumed=False)
                    else:  # ACTIVE spends the approval recorded at APPROVED
                        if approval_ref is not None and approval_ref != rec.approval_ref:
                            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                           "approval_ref does not match the recorded approval",
                                           code="approval_ref_required", retryable=False)
                        record = self._check_record(rec, rec.approval_ref, "approval",
                                                    actor=None, consumed=True)
                    if rec.protocol in EXEC_PROTOCOLS:
                        ep = manifest.entrypoint or {}
                        if not process_command_allowed(ep.get("command"), ep):
                            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                           "entrypoint.command is not allow-listed/content-pinned",
                                           code="command_not_allowlisted", retryable=False)
                    if to is LifecycleState.APPROVED:
                        record["consumed"] = True
                        rec.approval_ref = record["record_id"]
            if src is not to:
                self._by_state[src.value] -= 1
                self._by_state[to.value] = self._by_state.get(to.value, 0) + 1
            rec.state = to
            rec.revision += 1
            if to is LifecycleState.ACTIVE:
                self._active.add(key)
            else:
                self._active.discard(key)
                if self._pinned.get(rec.capability_id) == key:
                    del self._pinned[rec.capability_id]
        if emit:
            # Attributed to the owner tenant: the owner sees lifecycle
            # changes to its capability in its /events whoever (owner
            # tenant or trusted host) performed them.
            self.events.emit("capability.state_changed", "uao.registry", key, actor=actor,
                             tenant=rec.owner_tenant,
                             data={"from": src.value, "to": to.value, "reason": reason,
                                   "revision": rec.revision,
                                   "owner_tenant": rec.owner_tenant})
        return rec

    def disable(self, key: str, *, actor: str = "system", reason: str = "",
                tenant: str | None = None,
                scopes: frozenset[str] | None = None) -> CapabilityRecord:
        return self.transition(key, LifecycleState.DISABLED, actor=actor, reason=reason,
                               tenant=tenant, scopes=scopes)

    def revoke(self, key: str, *, actor: str = "system", reason: str = "",
               tenant: str | None = None,
               scopes: frozenset[str] | None = None) -> CapabilityRecord:
        return self.transition(key, LifecycleState.REVOKED, actor=actor, reason=reason,
                               tenant=tenant, scopes=scopes)

    def pin(self, capability_id: str, version: str, *, tenant: str | None = None,
            actor: str = "system") -> None:
        rec = self.get(f"{capability_id}@{version}")
        self._check_owner(rec, tenant, actor=actor, action="pin")
        if rec.state is not LifecycleState.ACTIVE:
            raise UAOError(ErrorCategory.INVALID_INPUT, "only ACTIVE versions can be pinned")
        self._pinned[capability_id] = rec.key

    def bind_factory(self, key: str, factory: Callable[..., Any], *,
                     tenant: str | None = None, actor: str = "system") -> None:
        rec = self.get(key)
        self._check_owner(rec, tenant, actor=actor, action="bind_factory")
        self._factories[key] = factory

    def factory(self, key: str) -> Callable[..., Any] | None:
        return self._factories.get(key)

    # ------------------------------------------------------------------ read path
    def get(self, key: str) -> CapabilityRecord:
        rec = self._records.get(key)
        if rec is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, f"unknown capability {key}",
                           code="capability_not_found", retryable=False)
        return rec

    def manifest(self, key: str) -> Manifest:
        return self.manifests.get(key)

    def resolve(self, capability_id: str, version: str | None = None) -> CapabilityRecord:
        """Resolve an id (optionally a version) to the ACTIVE record to invoke."""
        if "@" in capability_id and version is None:
            capability_id, version = capability_id.split("@", 1)
        if version:
            rec = self.get(f"{capability_id}@{version}")
        else:
            pinned = self._pinned.get(capability_id)
            if pinned:
                rec = self._records[pinned]
            else:
                cur = self._by_id.get(capability_id)
                pool = (cur,) if isinstance(cur, CapabilityRecord) else (cur or {}).values()
                versions = [r for r in pool if r.state is LifecycleState.ACTIVE]
                if not versions:
                    raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                                   f"no ACTIVE version of {capability_id}",
                                   code="capability_unavailable", retryable=False)
                rec = max(versions, key=lambda r: _version_key(r.version))
        if rec.state is not LifecycleState.ACTIVE:
            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                           f"capability {rec.key} is {rec.state.value}, not ACTIVE",
                           code="capability_not_active", retryable=False)
        return rec

    def __len__(self) -> int:
        return len(self._records)

    def __contains__(self, key: str) -> bool:
        return key in self._records

    def iter_records(self) -> Iterator[CapabilityRecord]:
        return iter(list(self._records.values()))

    def count_by_state(self) -> dict[str, int]:
        with self._lock:
            return {k: v for k, v in self._by_state.items() if v}

    def count_visible(self, tenant: str) -> int:
        """Capabilities visible to ``tenant`` in O(1) (H-003)."""
        return self._visible_all + self._visible_by_tenant.get(tenant, 0)

    def search_visible(self, tenant: str, **kw: Any) -> tuple[list[CapabilityRecord], int, bool]:
        # Hold the lock for the bounded scan: iterating _records/_by_tag
        # while another thread registers raises "dictionary changed size".
        with self._lock:
            return self._search_visible_locked(tenant, **kw)

    def _search_visible_locked(self, tenant: str, *, kind: str | None = None, tag: str | None = None,
                       state: str | None = None, text: str | None = None, offset: int = 0,
                       limit: int = 50, scan_limit: int = 10_000) -> tuple[list[CapabilityRecord], int, bool]:
        """Bounded tenant-visible page: (items, total, truncated).

        Work per call is capped at ``scan_limit`` candidates from the
        smallest available index (tag/kind), never O(registry) (H-003).
        ``total`` is exact when the scan completes (and O(1) via counters
        when unfiltered); when the cap cuts the scan, ``truncated`` is True
        and ``total`` counts only matches seen -- callers must not present
        it as exact.
        """
        if not (kind or tag or state or text):
            total = self.count_visible(tenant)
            items: list[CapabilityRecord] = []
            skipped = 0
            scanned = 0
            for key in self._records:
                if skipped >= offset and len(items) >= limit:
                    break
                if scanned >= scan_limit + offset:
                    return items, total, True  # page incomplete; total stays exact
                scanned += 1
                r = self._records[key]
                if r.tenants is not None and tenant not in r.tenants:
                    continue
                if skipped < offset:
                    skipped += 1
                    continue
                items.append(r)
            return items, total, False
        pool: Iterable[str]
        if tag:
            pool = self._by_tag.get(tag, ())
        elif kind:
            try:
                pool = self._by_kind.get(CapabilityKind(kind), ())
            except ValueError:
                raise UAOError(ErrorCategory.INVALID_INPUT, f"unknown kind {kind!r}",
                               code="invalid_kind", retryable=False) from None
        else:
            pool = self._records.keys()
        items = []
        total = 0
        scanned = 0
        truncated = False
        for key in pool:
            if scanned >= scan_limit:
                truncated = True
                break
            scanned += 1
            r = self._records[key]
            if r.tenants is not None and tenant not in r.tenants:
                continue
            if kind and r.kind.value != kind:
                continue
            if state and r.state.value != state:
                continue
            if text and text.lower() not in key.lower():
                continue
            if total >= offset and len(items) < limit:
                items.append(r)
            total += 1
        return items, total, truncated

    def search(self, *, kind: str | None = None, tag: str | None = None, state: str | None = None,
               text: str | None = None, offset: int = 0, limit: int = 50) -> list[CapabilityRecord]:
        pool: Iterable[str]
        if tag:
            pool = self._by_tag.get(tag, ())
        elif kind:
            pool = self._by_kind.get(CapabilityKind(kind), ())
        else:
            pool = self._records.keys()
        out: list[CapabilityRecord] = []
        skipped = 0
        for key in pool:
            r = self._records[key]
            if kind and r.kind.value != kind:
                continue
            if state and r.state.value != state:
                continue
            if text and text.lower() not in key.lower():
                continue
            if skipped < offset:
                skipped += 1
                continue
            out.append(r)
            if len(out) >= limit:
                break
        return out

    # ------------------------------------------------------------------ selection
    def select(self, q: Query) -> list[Candidate]:
        """Rank ACTIVE capabilities for a request. Explainable and bounded."""
        if q.capability_id:
            rec = self.resolve(q.capability_id)
            # A238-C-011: the explicit path applies the same tenant
            # restriction as search; a restricted capability is simply
            # not a candidate for another tenant (no existence signal
            # beyond the ordinary no-candidate outcome).
            if q.tenant and rec.tenants is not None and q.tenant not in rec.tenants:
                return []
            return [Candidate(rec, 1.0, ["explicit capability"])]
        sets: list[set[str]] = [self._active]
        if q.operation:
            sets.append(self._by_op.get(q.operation, set()))
        if q.kind:
            sets.append(self._by_kind.get(CapabilityKind(q.kind), set()))
        for t in q.tags:
            sets.append(self._by_tag.get(t, set()))
        sets.sort(key=len)
        smallest, rest = sets[0], sets[1:]
        any_tags = frozenset(q.any_tags)
        exclude = frozenset(q.exclude)
        max_risk = RISK_ORDER[RiskClass(q.max_risk)] if q.max_risk else None

        def scored() -> Iterator[Candidate]:
            for key in itertools.islice(smallest, q.scan_limit):
                if key in exclude or any(key not in s for s in rest):
                    continue
                r = self._records[key]
                if q.tenant and r.tenants is not None and q.tenant not in r.tenants:
                    continue
                if max_risk is not None and RISK_ORDER[r.risk] > max_risk:
                    continue
                if q.max_cost is not None and r.cost > q.max_cost:
                    continue
                if any_tags and not any(t in any_tags for t in r.tags):
                    continue
                h = r.health
                if h and h.consecutive_failures >= self.breaker_threshold:
                    continue  # circuit open
                reasons = []
                score = r.weight
                if h:
                    score *= h.success_rate
                    score /= 1.0 + h.ewma_latency_ms / 1000.0
                    reasons.append(f"success={h.success_rate:.3f} latency={h.ewma_latency_ms:.1f}ms")
                if r.cost:
                    score /= 1.0 + r.cost
                    reasons.append(f"cost={r.cost}")
                if any_tags:
                    score *= 1.0 + 0.1 * sum(1 for t in r.tags if t in any_tags)
                yield Candidate(r, score, reasons)

        best = heapq.nlargest(q.limit, scored(), key=lambda c: (c.score, c.record.key))
        return best

    def record_outcome(self, key: str, ok: bool, latency_ms: float) -> None:
        rec = self._records.get(key)
        if rec is not None:
            rec.stats().record(ok, latency_ms)

    def reset_health(self, key: str, *, tenant: str | None = None,
                     actor: str = "system") -> None:
        rec = self.get(key)
        self._check_owner(rec, tenant, actor=actor, action="reset_health")
        rec.health = None

    def memory_estimate(self) -> dict[str, int]:
        return {"records": len(self._records), "manifest_bytes": self.manifests.bytes_used()}
