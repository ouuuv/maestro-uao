"""Append-only, hash-chained event log + in-process pub/sub (CloudEvents-shaped).

* Every state change produces an :class:`Event`.
* Each event carries the hash of its predecessor, so naive tampering with
  history is detectable via :meth:`EventLog.verify`. With
  ``UAO_EVENT_HMAC_KEY`` set (key managed outside the database) hashes are
  HMAC-SHA256 and a forged chain with recomputed unkeyed hashes fails
  verification (C-004); without a key this is an internal hash chain,
  not a tamper-proof audit log.
* The in-memory log is a bounded ring (constant memory); durable persistence
  is delegated to a :class:`~uao.core.store.StateStore` sink (outbox pattern).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable

from .types import new_id

Subscriber = Callable[["Event"], Awaitable[None] | None]

log = logging.getLogger("uao.events")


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
    hash_alg: str = "sha256"

    def body(self) -> dict[str, Any]:
        return {"specversion": self.specversion, "id": self.id, "type": self.type,
                "source": self.source, "subject": self.subject, "time": self.time,
                "tenant": self.tenant, "workflow_id": self.workflow_id, "task_id": self.task_id,
                "trace_id": self.trace_id, "actor": self.actor, "seq": self.seq,
                "schema_version": self.schema_version, "data": self.data,
                "prev_hash": self.prev_hash, "hash_alg": self.hash_alg}

    def compute_hash(self, key: bytes | None = None) -> str:
        blob = json.dumps(self.body(), sort_keys=True, separators=(",", ":"), default=str).encode()
        if key:
            return hmac.new(key, blob, hashlib.sha256).hexdigest()
        return hashlib.sha256(blob).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        d = self.body()  # includes hash_alg: persisted, never dropped
        d["hash"] = self.hash
        return d


class EventLog:
    """Hash-chained append-only log with bounded in-memory retention."""

    def __init__(self, retention: int = 100_000, sink: Callable[[Event], None] | None = None,
                 hmac_key: bytes | str | None = None):
        if isinstance(retention, bool) or not isinstance(retention, int) \
                or retention < 0:
            raise ValueError("retention must be a non-negative integer")
        key = hmac_key if hmac_key is not None else os.environ.get("UAO_EVENT_HMAC_KEY", "")
        self._hmac_key = key.encode() if isinstance(key, str) else (key or None)
        self._ring: deque[Event] = deque(maxlen=retention)
        self._seq = 0
        self._last_hash = "0" * 64
        self._sink = sink
        self._subs: dict[str, list[Subscriber]] = {}
        self._wild: list[Subscriber] = []
        self._dedup: dict[str, None] = {}
        self._dedup_max = retention
        # A1378-H-013: eviction from the bounded ring (and from the dedup
        # window, which is exactly the retention window) is counted and
        # declared instead of silent. Retention policy itself is
        # unchanged; HMAC/anchoring remain owner decisions (H-011/H-012).
        self._dropped = 0
        self._dedup_evicted = 0
        self._drop_warned = False

    @property
    def seq(self) -> int:
        return self._seq

    @property
    def dropped(self) -> int:
        """Events evicted from the in-memory ring by retention."""
        return self._dropped

    @property
    def dedup_evicted(self) -> int:
        """Event ids evicted from the dedup window by retention.

        After eviction the same id is accepted again: the idempotency
        window is exactly the retention window.
        """
        return self._dedup_evicted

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
        ev.hash_alg = "hmac-sha256" if self._hmac_key else "sha256"
        ev.hash = ev.compute_hash(self._hmac_key)
        self._last_hash = ev.hash
        if self._ring.maxlen is not None and len(self._ring) >= self._ring.maxlen:
            # this append evicts the oldest retained event (or, at
            # retention=0, the event itself): count it, never silent
            self._dropped += 1
            if not self._drop_warned:
                self._drop_warned = True
                log.warning("event ring retention reached; oldest events "
                            "are being evicted (see events_dropped counter)")
        self._ring.append(ev)
        self._dedup[ev.id] = None
        if len(self._dedup) > self._dedup_max:
            self._dedup.pop(next(iter(self._dedup)))
            self._dedup_evicted += 1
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
            except Exception as e:  # a faulty subscriber must never break the log; type only
                log.warning("event subscriber failed (%s)", type(e).__name__)  # no event fields: untrusted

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

    def iter_reverse(self) -> Iterable[Event]:
        """Newest-first without copying the ring (bounded callers break early)."""
        return reversed(self._ring)

    def __len__(self) -> int:
        return len(self._ring)

    def checkpoint(self) -> tuple[int, str]:
        """Anchor (seq, hash) a later window verification can bind to."""
        return self._seq, self._last_hash

    @staticmethod
    def verify(events: Iterable[Event], hmac_key: bytes | str | None = None, *,
               anchor: tuple[int, str] | None = None) -> bool:
        """Verify the hash chain, anchored at genesis or at ``anchor``.

        Without ``anchor`` the first event must be seq 1 with the zero
        prev_hash: deleting a prefix of history no longer verifies as a
        shorter intact chain (A200-M-04).  A retained ring window verifies
        only against an explicit ``anchor=(seq, hash)`` checkpoint taken
        before the window; the first event must be ``anchor_seq + 1`` with
        ``prev_hash == anchor_hash``.  An empty sequence verifies only
        against an anchor ("nothing after the checkpoint"), never alone.

        The algorithm is not attacker-chosen: when a key is configured
        (explicit or ``UAO_EVENT_HMAC_KEY``) every event must be
        ``hmac-sha256`` -- flipping ``hash_alg`` to ``sha256`` and
        recomputing unkeyed hashes fails. Without a key, only a plain
        ``sha256`` chain verifies, and it proves internal consistency
        only, not authenticity.
        """
        key = hmac_key if hmac_key is not None else os.environ.get("UAO_EVENT_HMAC_KEY", "")
        key_b = key.encode() if isinstance(key, str) else (key or None)
        prev_seq, prev = anchor if anchor is not None else (0, "0" * 64)
        seen = 0
        for ev in events:
            seen += 1
            if key_b:
                if ev.hash_alg != "hmac-sha256":
                    return False
                if not hmac.compare_digest(ev.hash, ev.compute_hash(key_b)):
                    return False
            else:
                if ev.hash_alg != "sha256":
                    return False
                if not hmac.compare_digest(ev.hash, ev.compute_hash()):
                    return False
            if ev.prev_hash != prev:
                return False
            if ev.seq != prev_seq + 1:
                return False
            prev, prev_seq = ev.hash, ev.seq
        return seen > 0 or anchor is not None
