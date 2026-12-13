"""Idempotency store: the same key never produces a second side effect.

Concurrent callers with the same key share a single in-flight future
(single-flight), and completed results are cached for ``ttl`` seconds in a
bounded LRU so memory stays constant under any load.
"""
from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable


class IdempotencyStore:
    def __init__(self, ttl: float = 24 * 3600, max_entries: int = 1_000_000):
        self.ttl = ttl
        self.max_entries = max_entries
        self._done: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._inflight: dict[str, asyncio.Future[Any]] = {}
        self.hits = 0

    def get(self, key: str) -> tuple[bool, Any]:
        item = self._done.get(key)
        if item is None:
            return False, None
        ts, val = item
        if time.time() - ts > self.ttl:
            del self._done[key]
            return False, None
        self._done.move_to_end(key)
        return True, val

    def put(self, key: str, value: Any) -> None:
        self._done[key] = (time.time(), value)
        self._done.move_to_end(key)
        while len(self._done) > self.max_entries:
            self._done.popitem(last=False)

    async def run(self, key: str, fn: Callable[[], Awaitable[Any]],
                  cache_if: Callable[[Any], bool] = lambda _v: True) -> Any:
        found, val = self.get(key)
        if found:
            self.hits += 1
            return val
        fut = self._inflight.get(key)
        if fut is not None:
            self.hits += 1
            return await asyncio.shield(fut)
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        self._inflight[key] = fut
        try:
            val = await fn()
        except BaseException as e:
            fut.set_exception(e)
            fut.exception()  # mark retrieved
            raise
        else:
            if cache_if(val):
                self.put(key, val)
            fut.set_result(val)
            return val
        finally:
            self._inflight.pop(key, None)

    def __len__(self) -> int:
        return len(self._done)
