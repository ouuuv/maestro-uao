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
"""
from __future__ import annotations

import hashlib
import heapq
import itertools
import os
import json
import re
import sys
import threading
import time
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator

from .events import EventLog
from .manifest import Manifest, parse_manifest
from .state_machine import ACTIVATION_PATH, check_capability_transition
from .types import (RISK_ORDER, CapabilityKind, ErrorCategory, LifecycleState, RiskClass,
                    UAOError)

_intern = sys.intern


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
                 "revision", "owner", "protocol", "cost", "weight", "health", "tenants",
                 "registered_by", "evidence_ref", "approval_ref")

    def __init__(self, m: Manifest):
        self.key = _intern(m.key)
        self.capability_id = _intern(m.capability_id)
        self.version = _intern(m.version)
        self.kind = m.kind
        self.state = LifecycleState.DISCOVERED
        self.risk = m.risk_class
        self.tags = tuple(sorted({_intern(t) for t in m.tags}))  # tuple: ~4x smaller than frozenset
        self.ops = tuple(_intern(o) for o in m.operations)
        self.revision = 0
        self.owner = _intern(m.owner)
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
                "owner": self.owner, "protocol": self.protocol, "cost_per_call": self.cost,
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
        self.events = events or EventLog()
        self.manifests = manifests or ManifestStore()
        self._records: dict[str, CapabilityRecord] = {}
        # id -> record (single version, the common case) or {version: record}.
        self._by_id: dict[str, Any] = {}
        self._by_op: dict[str, set[str]] = {}
        self._by_kind: dict[CapabilityKind, set[str]] = {}
        self._by_tag: dict[str, set[str]] = {}
        self._active: set[str] = set()
        self._pinned: dict[str, str] = {}
        self._factories: dict[str, Callable[..., Any]] = {}
        self._lock = threading.RLock()
        self.breaker_threshold = breaker_threshold

    # ------------------------------------------------------------------ write path
    def register(self, manifest: Manifest | dict[str, Any], *, factory: Callable[..., Any] | None = None,
                 activate: bool = False, actor: str = "system", emit: bool = True) -> CapabilityRecord:
        """Register a capability. It starts ``DISCOVERED`` unless ``activate`` is set.

        ``activate=True`` walks the full gated path (QUARANTINED → … → ACTIVE),
        recording each step, and is meant for trusted, internally-built
        capabilities. External imports must go through :mod:`uao.importer`.
        """
        m = manifest if isinstance(manifest, Manifest) else parse_manifest(manifest)
        with self._lock:
            if m.key in self._records:
                raise UAOError(ErrorCategory.INVALID_INPUT, f"capability {m.key} already registered "
                               "(versions are immutable; publish a new version)",
                               code="duplicate_capability", retryable=False)
            rec = CapabilityRecord(m)
            rec.registered_by = actor
            self.manifests.put(m)
            self._records[rec.key] = rec
            cur = self._by_id.get(rec.capability_id)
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
            if factory is not None:
                self._factories[rec.key] = factory
        if emit:
            self.events.emit("capability.registered", "uao.registry", rec.key, actor=actor,
                             data={"digest": m.digest, "kind": rec.kind.value})
        if activate:
            for st in ACTIVATION_PATH:
                self.transition(rec.key, st, actor=actor, reason="trusted registration", emit=emit,
                                trusted=True)
        return rec

    def register_many(self, manifests: Iterable[Manifest], *, activate: bool = False,
                      factory: Callable[..., Any] | None = None) -> int:
        """Bulk registration for large fleets (one summary event instead of N*6)."""
        n = 0
        for m in manifests:
            rec = self.register(m, factory=factory, emit=False)
            if activate:
                rec.state = LifecycleState.ACTIVE
                rec.revision += len(ACTIVATION_PATH)
                self._active.add(rec.key)
            n += 1
        self.events.emit("capability.bulk_registered", "uao.registry", "*",
                         data={"count": n, "activated": activate})
        return n

    def transition(self, key: str, to: LifecycleState, *, actor: str = "system", reason: str = "",
                   expected_revision: int | None = None, emit: bool = True,
                   evidence_ref: str | None = None, approval_ref: str | None = None,
                   trusted: bool = False) -> CapabilityRecord:
        with self._lock:
            rec = self.get(key)
            if expected_revision is not None and rec.revision != expected_revision:
                raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE,
                               f"revision conflict on {key}: expected {expected_revision}, "
                               f"found {rec.revision}", code="revision_conflict")
            src = rec.state
            check_capability_transition(src, to)
            if rec.protocol in GATED_PROTOCOLS and not trusted:
                # Lifecycle triple (C-002/C-003): inspection evidence and
                # approval reference are bound to the exact manifest digest
                # and must be supplied at the gate by someone other than
                # the registrar -- planted or fabricated strings from the
                # registrar never count, and refs are recorded only after
                # every check passes.
                manifest = self.manifests.get(key)
                digest = manifest.digest
                if to is LifecycleState.TESTED:
                    if actor == rec.registered_by:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "registrar cannot mark their own capability TESTED",
                                       code="self_approval", retryable=False)
                    if not evidence_ref or digest not in evidence_ref:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "evidence_ref must cite the manifest digest it inspected",
                                       code="evidence_required", retryable=False)
                if to in (LifecycleState.APPROVED, LifecycleState.ACTIVE):
                    if actor == rec.registered_by:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "registrar cannot approve/activate their own capability",
                                       code="self_approval", retryable=False)
                    if not rec.evidence_ref:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "capability requires recorded inspection evidence",
                                       code="evidence_required", retryable=False)
                    ref = approval_ref or rec.approval_ref
                    if not ref or digest not in ref:
                        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                       "approval_ref must cite the manifest digest approved",
                                       code="approval_ref_required", retryable=False)
                    if rec.protocol in EXEC_PROTOCOLS:
                        ep = manifest.entrypoint or {}
                        if not process_command_allowed(ep.get("command"), ep):
                            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                           "entrypoint.command is not allow-listed/content-pinned",
                                           code="command_not_allowlisted", retryable=False)
                if to is LifecycleState.TESTED:
                    rec.evidence_ref = evidence_ref or ""
                if to in (LifecycleState.APPROVED, LifecycleState.ACTIVE) and approval_ref:
                    rec.approval_ref = approval_ref
            rec.state = to
            rec.revision += 1
            if to is LifecycleState.ACTIVE:
                self._active.add(key)
            else:
                self._active.discard(key)
                if self._pinned.get(rec.capability_id) == key:
                    del self._pinned[rec.capability_id]
        if emit:
            self.events.emit("capability.state_changed", "uao.registry", key, actor=actor,
                             data={"from": src.value, "to": to.value, "reason": reason,
                                   "revision": rec.revision})
        return rec

    def disable(self, key: str, *, actor: str = "system", reason: str = "") -> CapabilityRecord:
        return self.transition(key, LifecycleState.DISABLED, actor=actor, reason=reason)

    def revoke(self, key: str, *, actor: str = "system", reason: str = "") -> CapabilityRecord:
        return self.transition(key, LifecycleState.REVOKED, actor=actor, reason=reason)

    def pin(self, capability_id: str, version: str) -> None:
        rec = self.get(f"{capability_id}@{version}")
        if rec.state is not LifecycleState.ACTIVE:
            raise UAOError(ErrorCategory.INVALID_INPUT, "only ACTIVE versions can be pinned")
        self._pinned[capability_id] = rec.key

    def bind_factory(self, key: str, factory: Callable[..., Any]) -> None:
        self.get(key)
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
        out: dict[str, int] = {}
        for r in self._records.values():
            out[r.state.value] = out.get(r.state.value, 0) + 1
        return out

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

    def reset_health(self, key: str) -> None:
        rec = self.get(key)
        rec.health = None

    def memory_estimate(self) -> dict[str, int]:
        return {"records": len(self._records), "manifest_bytes": self.manifests.bytes_used()}
