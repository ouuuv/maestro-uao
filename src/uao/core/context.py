"""Context engine & memory resolver (UAO-DOC-03 §4.7, §4.10, §9).

Context is *structured input with provenance*, not a long prompt. Layers have
a fixed trust order; untrusted tool output is wrapped as data and can never
carry instructions that alter policy. Each snapshot is frozen and hashed so
decisions can be traced back to exactly what influenced them.
"""
from __future__ import annotations

import enum
import hashlib
import json
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any


class Trust(enum.IntEnum):
    PLATFORM = 1
    TENANT = 2
    WORKSPACE = 3
    TASK = 4
    EVIDENCE = 5
    UNTRUSTED = 6


@dataclass(slots=True)
class ContextItem:
    key: str
    value: Any
    trust: Trust
    source: str
    version: str = "1"
    at: float = field(default_factory=time.time)


@dataclass(slots=True)
class ContextSnapshot:
    items: dict[str, ContextItem]
    conflicts: list[str]
    digest: str

    def view(self, keys: list[str] | None = None) -> dict[str, Any]:
        """Least-context projection handed to a capability."""
        sel = self.items if keys is None else {k: self.items[k] for k in keys if k in self.items}
        out: dict[str, Any] = {}
        for k, it in sel.items():
            if it.trust is Trust.UNTRUSTED:
                out[k] = {"untrusted_data": it.value, "source": it.source}
            else:
                out[k] = it.value
        return out


class ContextEngine:
    #: Keys that only PLATFORM/TENANT layers may set.
    PROTECTED_PREFIXES = ("policy.", "security.", "secrets.", "permissions.")

    def __init__(self) -> None:
        self._layers: dict[Trust, dict[str, ContextItem]] = {t: {} for t in Trust}

    def put(self, key: str, value: Any, trust: Trust, source: str, version: str = "1") -> None:
        if key.startswith(self.PROTECTED_PREFIXES) and trust > Trust.TENANT:
            raise PermissionError(f"layer {trust.name} may not set protected key {key!r}")
        self._layers[trust][key] = ContextItem(key, value, trust, source, version)

    def snapshot(self, task_items: dict[str, Any] | None = None,
                 evidence: dict[str, Any] | None = None,
                 untrusted: dict[str, Any] | None = None) -> ContextSnapshot:
        layers = {t: dict(v) for t, v in self._layers.items()}
        for k, v in (task_items or {}).items():
            if not k.startswith(self.PROTECTED_PREFIXES):
                layers[Trust.TASK][k] = ContextItem(k, v, Trust.TASK, "task")
        for k, v in (evidence or {}).items():
            layers[Trust.EVIDENCE][k] = ContextItem(k, v, Trust.EVIDENCE, "evidence")
        for k, v in (untrusted or {}).items():
            layers[Trust.UNTRUSTED][k] = ContextItem(k, v, Trust.UNTRUSTED, "external")
        merged: dict[str, ContextItem] = {}
        conflicts: list[str] = []
        for t in sorted(Trust):  # highest trust first; first writer wins
            for k, it in layers[t].items():
                if k in merged:
                    if merged[k].value != it.value:
                        conflicts.append(f"{k}: {it.trust.name} value ignored in favour of "
                                         f"{merged[k].trust.name}")
                    continue
                merged[k] = it
        blob = json.dumps({k: [i.value, i.trust, i.source, i.version] for k, i in sorted(merged.items())},
                          sort_keys=True, default=str)
        return ContextSnapshot(merged, conflicts, "sha256:" + hashlib.sha256(blob.encode()).hexdigest())


@dataclass(slots=True)
class Fact:
    key: str
    value: Any
    source: str
    owner: str
    version: int
    scope: str
    at: float = field(default_factory=time.time)


class MemoryResolver:
    """Separates short-term memory, project facts and the decision log."""

    def __init__(self, short_ttl: float = 3600, short_max: int = 100_000):
        self._short: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._short_ttl = short_ttl
        self._short_max = short_max
        self._facts: dict[tuple[str, str], list[Fact]] = {}
        self.decisions: list[dict[str, Any]] = []
        self.conflicts: list[str] = []

    # short-term (session/task scoped, expires)
    def remember(self, key: str, value: Any) -> None:
        self._short[key] = (time.time(), value)
        self._short.move_to_end(key)
        while len(self._short) > self._short_max:
            self._short.popitem(last=False)

    def recall(self, key: str, default: Any = None) -> Any:
        item = self._short.get(key)
        if not item or time.time() - item[0] > self._short_ttl:
            self._short.pop(key, None)
            return default
        return item[1]

    # project facts (versioned, sourced; conflicts are recorded, not auto-resolved)
    def assert_fact(self, scope: str, key: str, value: Any, *, source: str, owner: str) -> Fact:
        hist = self._facts.setdefault((scope, key), [])
        if hist and hist[-1].value != value and hist[-1].owner != owner:
            self.conflicts.append(f"{scope}/{key}: {hist[-1].owner}={hist[-1].value!r} vs "
                                  f"{owner}={value!r}")
        f = Fact(key, value, source, owner, len(hist) + 1, scope)
        hist.append(f)
        return f

    def fact(self, scope: str, key: str) -> Fact | None:
        hist = self._facts.get((scope, key))
        return hist[-1] if hist else None

    def history(self, scope: str, key: str) -> list[Fact]:
        return list(self._facts.get((scope, key), ()))

    def record_decision(self, **decision: Any) -> None:
        decision.setdefault("at", time.time())
        self.decisions.append(decision)
