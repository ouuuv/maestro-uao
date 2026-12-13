"""Append-only, hash-chained event log + in-process pub/sub (CloudEvents-shaped).

* Every state change produces an :class:`Event`.
* Each event carries the hash of its predecessor, so tampering with history
  is detectable via :meth:`EventLog.verify`.
* The in-memory log is a bounded ring (constant memory); durable persistence
  is delegated to a :class:`~uao.core.store.StateStore` sink (outbox pattern).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable

from .types import new_id

Subscriber = Callable[["Event"], Awaitable[None] | None]


@dataclass(slots=True)
class Event:
    type: str
    source: str
    subject: str
    data: dict[str, Any] = field(default_factory=dict)
    tenant: str = "default"
    workflow_id: str | None = None
    task_id: str | None = None
    trace_id: str | None = None
    actor: str = "system"
    id: str = field(default_factory=lambda: new_id("evt_"))
    time: float = field(default_factory=time.time)
    seq: int = 0
    prev_hash: str = ""
    hash: str = ""
    specversion: str = "1.0"
    schema_version: str = "1"

    def body(self) -> dict[str, Any]:
        return {"specversion": self.specversion, "id": self.id, "type": self.type,
                "source": self.source, "subject": self.subject, "time": self.time,
                "tenant": self.tenant, "workflow_id": self.workflow_id, "task_id": self.task_id,
                "trace_id": self.trace_id, "actor": self.actor, "seq": self.seq,
                "schema_version": self.schema_version, "data": self.data,
                "prev_hash": self.prev_hash}

    def compute_hash(self) -> str:
        blob = json.dumps(self.body(), sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(blob.encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        d = self.body()
        d["hash"] = self.hash
        return d


class EventLog:
    """Hash-chained append-only log with bounded in-memory retention."""

    def __init__(self, retention: int = 100_000, sink: Callable[[Event], None] | None = None):
        self._ring: deque[Event] = deque(maxlen=retention)
        self._seq = 0
        self._last_hash = "0" * 64
        self._sink = sink
        self._subs: dict[str, list[Subscriber]] = {}
        self._wild: list[Subscriber] = []
        self._dedup: dict[str, None] = {}
        self._dedup_max = retention

    @property
    def seq(self) -> int:
        return self._seq

    def subscribe(self, fn: Subscriber, *types: str) -> Callable[[], None]:
        targets = [self._subs.setdefault(t, []) for t in types] if types else [self._wild]
        for lst in targets:
            lst.append(fn)

        def _unsub() -> None:
            for lst in targets:
                if fn in lst:
                    lst.remove(fn)
        return _unsub

    def append(self, ev: Event) -> Event:
        if ev.id in self._dedup:  # idempotent append
            return ev
        self._seq += 1
        ev.seq = self._seq
        ev.prev_hash = self._last_hash
        ev.hash = ev.compute_hash()
        self._last_hash = ev.hash
        self._ring.append(ev)
        self._dedup[ev.id] = None
        if len(self._dedup) > self._dedup_max:
            self._dedup.pop(next(iter(self._dedup)))
        if self._sink is not None:
            self._sink(ev)
        self._dispatch(ev)
        return ev

    def emit(self, type: str, source: str, subject: str, **kw: Any) -> Event:
        return self.append(Event(type=type, source=source, subject=subject, **kw))

    def _dispatch(self, ev: Event) -> None:
        for fn in (*self._subs.get(ev.type, ()), *self._wild):
            try:
                res = fn(ev)
                if asyncio.iscoroutine(res):
                    try:
                        asyncio.get_running_loop().create_task(res)
                    except RuntimeError:
                        res.close()
            except Exception:  # a faulty subscriber must never break the log
                pass

    def tail(self, n: int = 100, *, type_prefix: str | None = None,
             workflow_id: str | None = None) -> list[Event]:
        out: list[Event] = []
        for ev in reversed(self._ring):
            if type_prefix and not ev.type.startswith(type_prefix):
                continue
            if workflow_id and ev.workflow_id != workflow_id:
                continue
            out.append(ev)
            if len(out) >= n:
                break
        out.reverse()
        return out

    def __iter__(self) -> Iterable[Event]:
        return iter(list(self._ring))

    def __len__(self) -> int:
        return len(self._ring)

    @staticmethod
    def verify(events: Iterable[Event]) -> bool:
        """Verify the hash chain over a contiguous window of events."""
        prev: str | None = None
        for ev in events:
            if ev.hash != ev.compute_hash():
                return False
            if prev is not None and ev.prev_hash != prev:
                return False
            prev = ev.hash
        return True
