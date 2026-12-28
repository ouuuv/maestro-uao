"""Idempotency store: the same key never produces a second side effect.

Concurrent callers with the same key share a single in-flight future
(single-flight), and completed results are cached for ``ttl`` seconds in a
bounded LRU so memory stays constant under any load.

A key is bound to a *request fingerprint* (see :func:`request_fingerprint`):
reusing the key for a different request raises :class:`IdempotencyConflict`
instead of replaying the first request's result -- replaying would both
leak one operation's outcome to another and silently drop the second
operation. The binding is recorded before execution and kept for ``ttl``
even when the attempt fails or its result is not cached, because a failed
attempt may still have taken effect; the same request may retry with the
key, a different one may not. Callers that pass no fingerprint keep the
legacy unchecked behaviour (the orchestrator always passes one).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable


class IdempotencyConflict(Exception):
    """An idempotency key was reused for a different request."""


def _canonical(value: Any) -> Any:
    """Type-tagged canonical form, so ``1``, ``1.0``, ``True`` and ``"1"``
    are different requests and dict key order does not matter."""
    if value is None or isinstance(value, bool):
        return ["bool" if isinstance(value, bool) else "null", value]
    if isinstance(value, int):
        # json.dumps refuses ints over ~4300 digits; a huge int from a
        # caller must fingerprint (fail closed on mismatch), not crash.
        if value.bit_length() > 8192:
            return ["int-hex", format(value, "x")]
        return ["int", value]
    if isinstance(value, float):
        # repr keeps nan/inf/-inf distinct and deterministic; -0.0 == 0.0.
        return ["float", repr(value + 0.0)]
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, (bytes, bytearray)):
        return ["bytes", bytes(value).hex()]
    if isinstance(value, (list, tuple)):
        return ["list" if isinstance(value, list) else "tuple",
                [_canonical(v) for v in value]]
    if isinstance(value, (set, frozenset)):
        return ["set", sorted((_canonical(v) for v in value),
                               key=lambda c: json.dumps(c, sort_keys=True))]
    if isinstance(value, dict):
        items = [[_canonical(k), _canonical(v)] for k, v in value.items()]
        items.sort(key=lambda kv: json.dumps(kv[0], sort_keys=True))
        return ["dict", items]
    # Non-JSON Python objects: type + repr. An address-bearing repr makes a
    # retry look like a different request and conflict (fail closed) rather
    # than risk replaying or duplicating an effect.
    return ["object", f"{type(value).__module__}.{type(value).__qualname__}", repr(value)]


def request_fingerprint(*, tenant: str, capability: Any, operation: Any,
                        input: Any, query: Any = None, context: Any = None,
                        output_schema: Any = None, fallback: Any = None,
                        actor_id: Any = None) -> str:
    """SHA-256 over the canonical (tenant, capability, operation, input,
    query, context, output_schema, fallback, actor_id) request identity.
    Timeout and retry policy are not part of the identity. The
    idempotency caller passes the effective ``actor_id`` too (its key
    is tenant+actor-scoped, A1378-H-001); the approval digest
    (A200-M-01 A15) binds the
    effective ``actor_id`` the connector will see, so a grant cannot be
    replayed under a different agent identity."""
    blob = json.dumps(
        _canonical({"tenant": tenant, "capability": capability,
                    "operation": operation, "input": input, "query": query,
                    "context": context, "output_schema": output_schema,
                    "fallback": fallback, "actor_id": actor_id}),
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        # A lone surrogate (legal JSON escape) must fingerprint, not crash.
        ).encode("utf-8", "surrogatepass")
    return hashlib.sha256(blob).hexdigest()


class IdempotencyStore:
    def __init__(self, ttl: float = 24 * 3600, max_entries: int = 1_000_000):
        self.ttl = ttl
        self.max_entries = max_entries
        self._done: OrderedDict[str, tuple[float, Any, str | None]] = OrderedDict()
        self._prints: OrderedDict[str, tuple[float, str | None]] = OrderedDict()
        self._inflight: dict[str, tuple[str | None, asyncio.Future[Any]]] = {}
        self.hits = 0

    def _expired(self, ts: float) -> bool:
        return time.time() - ts > self.ttl

    def get(self, key: str) -> tuple[bool, Any]:
        item = self._done.get(key)
        if item is None:
            return False, None
        ts, val, _fp = item
        if self._expired(ts):
            del self._done[key]
            return False, None
        self._done.move_to_end(key)
        return True, val

    def put(self, key: str, value: Any, fingerprint: str | None = None) -> None:
        self._done[key] = (time.time(), value, fingerprint)
        self._done.move_to_end(key)
        while len(self._done) > self.max_entries:
            self._done.popitem(last=False)

    def _check_fingerprint(self, key: str, fingerprint: str | None) -> None:
        if fingerprint is None:
            return
        known: str | None = None
        item = self._done.get(key)
        if item is not None and not self._expired(item[0]):
            known = item[2]
        if known is None:
            printed = self._prints.get(key)
            if printed is not None:
                if self._expired(printed[0]):
                    del self._prints[key]
                else:
                    known = printed[1]
        if known is None and key in self._inflight:
            known = self._inflight[key][0]
        if known is not None and known != fingerprint:
            raise IdempotencyConflict(
                "idempotency key was already used for a different request")

    def _bind(self, key: str, fingerprint: str | None) -> None:
        self._prints[key] = (time.time(), fingerprint)
        self._prints.move_to_end(key)
        while len(self._prints) > self.max_entries:
            self._prints.popitem(last=False)

    async def run(self, key: str, fn: Callable[[], Awaitable[Any]],
                  cache_if: Callable[[Any], bool] = lambda _v: True,
                  fingerprint: str | None = None) -> Any:
        self._check_fingerprint(key, fingerprint)
        found, val = self.get(key)
        if found:
            self.hits += 1
            return val
        inflight = self._inflight.get(key)
        if inflight is not None:
            self.hits += 1
            return await asyncio.shield(inflight[1])
        self._bind(key, fingerprint)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        self._inflight[key] = (fingerprint, fut)
        try:
            val = await fn()
        except BaseException as e:
            fut.set_exception(e)
            fut.exception()  # mark retrieved
            raise
        else:
            if cache_if(val):
                self.put(key, val, fingerprint)
            fut.set_result(val)
            return val
        finally:
            self._inflight.pop(key, None)

    def __len__(self) -> int:
        return len(self._done)
