"""Virtual agents (actor model) -- how UAO addresses *millions* of agents.

An agent *type* is one registered capability; each agent *instance* is just an
id (``"support-agent/customer-42"``). Instances:

* exist logically forever, but are **activated on demand** when a message
  arrives and **deactivated** after ``idle_ttl`` or when the active set exceeds
  ``max_active`` (LRU) -- their state is persisted to the :class:`StateStore`;
* process messages **one at a time** (per-instance lock), so an agent's state
  can never be corrupted by concurrent writers;
* cost no live object while inactive -- but their persisted state is
  retained by the :class:`StateStore`. With the default ``MemoryStore``
  that state stays in process RAM, linear in the number of agents ever
  touched (measured 2026-12-28: ~135 bytes/entry for ``{"n": 1}`` state,
  no eviction; A1378-H-029). Only a disk-backed store (``SQLiteStore``)
  moves retained state off RAM; even then RSS is not zero.

So 10,000,000 addressable agents with 10,000 concurrently hot ones need the
live-object memory of 10,000 small objects, plus retained state for every
agent ever touched, wherever the store keeps it. Addressable is not
exercised: the published scale run touched 200,000 of 1,000,000
(A1378-H-028, see ``benchmarks/RESULTS.md``).
"""
from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any, Callable

from .store import MemoryStore, StateStore
from .types import ErrorCategory, InvocationContext, UAOError


class VirtualAgent:
    """Base class for stateful virtual agents. ``self.state`` is persisted."""

    agent_id: str
    state: dict[str, Any]

    def __init__(self) -> None:
        self.state = {}

    async def on_activate(self) -> None:
        return None

    async def on_deactivate(self) -> None:
        return None

    async def handle(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        fn = getattr(self, f"op_{operation}", None)
        if fn is None:
            raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION, f"operation {operation!r} not supported",
                           retryable=False)
        res = fn(input, ctx)
        return await res if asyncio.iscoroutine(res) else res


class _Slot:
    __slots__ = ("agent", "lock", "last_used", "dirty", "tenant", "type_key", "agent_id")

    def __init__(self, agent: VirtualAgent, tenant: str, type_key: str, agent_id: str):
        self.agent = agent
        self.tenant = tenant
        self.type_key = type_key
        self.agent_id = agent_id
        self.lock = asyncio.Lock()
        self.last_used = time.monotonic()
        self.dirty = False


class ActorRuntime:
    def __init__(self, store: StateStore | None = None, *, max_active: int = 10_000,
                 idle_ttl: float = 300.0, persist_each: bool = True):
        self.store = store or MemoryStore()
        self.max_active = max_active
        self.idle_ttl = idle_ttl
        self.persist_each = persist_each
        # Active-slot key is the (tenant, type_key, agent_id) tuple itself:
        # no string encoding, so no separator in any component can collide
        # two tenants (or types/actors) into one live instance.
        self._active: OrderedDict[tuple[str, str, str], _Slot] = OrderedDict()
        self._activating: dict[tuple[str, str, str], asyncio.Future[_Slot]] = {}
        self.activations = 0
        self.deactivations = 0

    def _ns(self, tenant: str, type_key: str) -> str:
        # Length-prefixed components make the encoding injective for any
        # tenant/type_key (including '/' and ':'). The v2 prefix abandons
        # the pre-isolation "actor:{type_key}" namespace: state written
        # there has no provable tenant attribution and is never read back.
        return f"actor:v2:{len(tenant)}:{tenant}:{len(type_key)}:{type_key}"

    async def _activate(self, tenant: str, type_key: str, agent_id: str,
                        factory: Callable[[], VirtualAgent]) -> _Slot:
        k = (tenant, type_key, agent_id)
        slot = self._active.get(k)
        if slot is not None:
            self._active.move_to_end(k)
            return slot
        pending = self._activating.get(k)
        if pending is not None:
            return await pending
        fut: asyncio.Future[_Slot] = asyncio.get_running_loop().create_future()
        self._activating[k] = fut
        try:
            agent = factory()
            agent.agent_id = agent_id
            saved = self.store.get(self._ns(tenant, type_key), agent_id)
            if saved is not None:
                agent.state = saved
            await agent.on_activate()
            slot = _Slot(agent, tenant, type_key, agent_id)
            self._active[k] = slot
            self.activations += 1
            fut.set_result(slot)
        except BaseException as e:
            fut.set_exception(e)
            fut.exception()
            raise
        finally:
            self._activating.pop(k, None)
        await self._evict_overflow()
        return slot

    async def _deactivate(self, k: tuple[str, str, str], slot: _Slot) -> None:
        async with slot.lock:
            try:
                await slot.agent.on_deactivate()
            finally:
                if slot.dirty or not self.persist_each:
                    self.store.put(self._ns(slot.tenant, slot.type_key), slot.agent_id, slot.agent.state)
                self._active.pop(k, None)
                self.deactivations += 1

    async def _evict_overflow(self) -> None:
        while len(self._active) > self.max_active:
            k, slot = next(iter(self._active.items()))
            if slot.lock.locked():  # busy -> move to back, try the next oldest
                self._active.move_to_end(k)
                if all(s.lock.locked() for s in self._active.values()):
                    return
                continue
            await self._deactivate(k, slot)

    async def send(self, type_key: str, agent_id: str, factory: Callable[[], VirtualAgent],
                   operation: str, input: Any, ctx: InvocationContext) -> Any:
        if not agent_id or "/" in agent_id:
            raise UAOError(ErrorCategory.INVALID_INPUT, "actor id must be non-empty and contain no '/'",
                           retryable=False)
        # Tenant comes from the bound context only (token-bound in the API,
        # host-supplied via Orchestrator.invoke) -- never from the request
        # input. Reject empty/non-string explicitly instead of silently
        # falling into a shared namespace.
        tenant = ctx.tenant
        if type(tenant) is not str or not tenant:  # exact str: a subclass could lie in __eq__/__len__
            raise UAOError(ErrorCategory.INVALID_INPUT, "tenant must be a non-empty string",
                           retryable=False)
        slot = await self._activate(tenant, type_key, agent_id, factory)
        async with slot.lock:  # one message at a time per agent
            slot.last_used = time.monotonic()
            before = repr(slot.agent.state) if self.persist_each else None
            result = await slot.agent.handle(operation, input, ctx)
            if self.persist_each:
                if repr(slot.agent.state) != before:
                    self.store.put(self._ns(tenant, type_key), agent_id, slot.agent.state)
            else:
                slot.dirty = True
            return result

    async def reap_idle(self) -> int:
        cutoff = time.monotonic() - self.idle_ttl
        victims = [(k, s) for k, s in self._active.items() if s.last_used < cutoff and not s.lock.locked()]
        for k, s in victims:
            await self._deactivate(k, s)
        return len(victims)

    async def shutdown(self) -> None:
        for k, s in list(self._active.items()):
            await self._deactivate(k, s)
        self.store.flush()

    def active_count(self) -> int:
        return len(self._active)

    def stats(self) -> dict[str, int]:
        return {"active": len(self._active), "max_active": self.max_active,
                "activations": self.activations, "deactivations": self.deactivations}
