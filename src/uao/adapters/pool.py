"""Lazy connector pool: idle capabilities consume no resources.

Connectors are instantiated on first invocation, reused while hot, and closed
when idle longer than ``idle_ttl`` or when the pool exceeds ``max_instances``
(least-recently-used first). Actor-protocol capabilities are routed to the
shared :class:`~uao.core.actors.ActorRuntime`.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from typing import Any

from ..core.actors import ActorRuntime, VirtualAgent
from ..core.manifest import Manifest
from ..core.registry import CapabilityRegistry
from ..core.types import ErrorCategory, InvocationContext, UAOError
from .base import PROTOCOLS, Connector, SecretResolver, register_protocol

log = logging.getLogger("uao.pool")


@register_protocol
class ActorConnector(Connector):
    protocols = ("actor", "virtual-agent")
    runtime: ActorRuntime | None = None

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        if self.runtime is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, "actor runtime not attached", retryable=False)
        actor_id = ctx.actor_id or (input.get("actor_id") if isinstance(input, dict) else None)
        if not actor_id:
            raise UAOError(ErrorCategory.INVALID_INPUT, "actor capability requires an actor id", retryable=False)
        factory = self.factory
        if not (isinstance(factory, type) and issubclass(factory, VirtualAgent)) and not callable(factory):
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, "actor factory missing", retryable=False)
        return await self.runtime.send(self.manifest.key, str(actor_id), factory, operation, input, ctx)


class ConnectorPool:
    def __init__(self, registry: CapabilityRegistry, *, max_instances: int = 5_000, idle_ttl: float = 600.0,
                 secrets: SecretResolver | None = None, actors: ActorRuntime | None = None,
                 operator_network_allow: tuple[str, ...] = ()):
        self.registry = registry
        self.max_instances = max_instances
        self.idle_ttl = idle_ttl
        self.operator_network_allow = tuple(operator_network_allow)
        self.secrets = secrets or SecretResolver()
        self.actors = actors or ActorRuntime()
        self._live: OrderedDict[str, tuple[Connector, float]] = OrderedDict()
        self._creating: dict[str, asyncio.Lock] = {}
        self.created = 0
        self.evicted = 0

    def _build(self, m: Manifest) -> Connector:
        cls = PROTOCOLS.get(m.protocol)
        if cls is None:
            raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION, f"no connector for protocol {m.protocol!r}",
                           retryable=False)
        conn = cls(m, factory=self.registry.factory(m.key), secrets=self.secrets)
        conn.operator_network_allow = self.operator_network_allow
        if isinstance(conn, ActorConnector):
            conn.runtime = self.actors
        return conn

    async def get(self, key: str) -> Connector:
        item = self._live.get(key)
        if item is not None:
            self._live[key] = (item[0], time.monotonic())
            self._live.move_to_end(key)
            return item[0]
        lock = self._creating.setdefault(key, asyncio.Lock())
        async with lock:
            item = self._live.get(key)
            if item is not None:
                return item[0]
            conn = self._build(self.registry.manifest(key))
            self._live[key] = (conn, time.monotonic())
            self.created += 1
        self._creating.pop(key, None)
        await self._evict_overflow()
        return conn

    async def _evict_overflow(self) -> None:
        while len(self._live) > self.max_instances:
            key, (conn, _) = self._live.popitem(last=False)
            self.evicted += 1
            await _safe_close(conn)

    async def evict(self, key: str) -> None:
        item = self._live.pop(key, None)
        if item:
            self.evicted += 1
            await _safe_close(item[0])

    async def reap_idle(self) -> int:
        cutoff = time.monotonic() - self.idle_ttl
        victims = [k for k, (_, t) in self._live.items() if t < cutoff]
        for k in victims:
            await self.evict(k)
        await self.actors.reap_idle()
        return len(victims)

    async def close(self) -> None:
        for k in list(self._live):
            await self.evict(k)
        await self.actors.shutdown()

    def __len__(self) -> int:
        return len(self._live)

    def stats(self) -> dict[str, Any]:
        return {"live": len(self._live), "max_instances": self.max_instances, "created": self.created,
                "evicted": self.evicted, "actors": self.actors.stats()}


async def _safe_close(conn: Connector) -> None:
    try:
        await asyncio.wait_for(conn.close(), 5)
    except Exception as e:  # eviction must not fail on a broken close; type only, text untrusted
        log.warning("connector close failed during eviction (%s)", type(e).__name__)
