"""A1109-H-001 -- VirtualAgent tenant isolation.

Two tenants using the same actor_id on the same capability must never share
a live instance or persisted state. The tenant is taken from the bound
InvocationContext only (never request input); persisted state lives in the
length-prefixed ``actor:v2:...`` namespace and the pre-isolation
``actor:{type_key}`` namespace is abandoned, never read back.
"""
from __future__ import annotations

import asyncio

import pytest

from uao import Orchestrator, OrchestratorConfig, RetryPolicy, VirtualAgent, quick_manifest
from uao.core.actors import ActorRuntime
from uao.core.store import MemoryStore, SQLiteStore
from uao.core.types import ErrorCategory, InvocationContext, UAOError

CAP = "vault"
ACTOR = "customer-42"  # same actor_id for every tenant: the collision under test


class Vault(VirtualAgent):
    """Stateful agent: remembers one secret per instance."""

    async def op_put(self, inp, ctx):
        self.state["secret"] = inp["secret"]
        return "stored"

    async def op_get(self, inp, ctx):
        return self.state.get("secret")  # None when this instance never stored


def make_orch(store=None, *, max_active=None, persist_each=None) -> Orchestrator:
    cfg = OrchestratorConfig(retry=RetryPolicy(max_attempts=1, base_delay=0.001, max_delay=0.01))
    orch = Orchestrator(store=store, config=cfg) if store is not None else Orchestrator(config=cfg)
    if max_active is not None:
        orch.pool.actors.max_active = max_active
    if persist_each is not None:
        orch.pool.actors.persist_each = persist_each
    orch.register(
        quick_manifest(CAP, kind="agent", protocol="actor",
                       operations=[{"name": "put"}, {"name": "get"}]),
        Vault, shared=True,  # operator-shared agent; state stays tenant-bound
    )
    return orch


async def put(orch, tenant, secret, actor_id=ACTOR, extra_input=None):
    inp = {"secret": secret, **(extra_input or {})}
    env = await orch.invoke(CAP, "put", inp, tenant=tenant, actor_id=actor_id)
    assert env.ok, env.error
    return env.output


async def get(orch, tenant, actor_id=ACTOR, extra_input=None):
    env = await orch.invoke(CAP, "get", dict(extra_input or {}), tenant=tenant, actor_id=actor_id)
    assert env.ok, env.error
    return env.output


def run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------------- controls
def test_control_same_tenant_same_actor_keeps_state():
    """Control: continuity within one tenant."""
    async def main():
        orch = make_orch()
        await put(orch, "tenant-a", "alpha-secret")
        assert await get(orch, "tenant-a") == "alpha-secret"
        await orch.close()
    run(main())


def test_control_same_tenant_different_actor_is_isolated():
    """Control: actor_id already separates instances."""
    async def main():
        orch = make_orch()
        await put(orch, "tenant-a", "alpha-secret", actor_id="customer-42")
        assert await get(orch, "tenant-a", actor_id="customer-43") is None
        await orch.close()
    run(main())


# ------------------------------------------------------------------ H-001 core
def test_two_tenants_same_actor_id_do_not_share_state():
    """B reads A's secret; B's write clobbers A's."""
    async def main():
        orch = make_orch()
        await put(orch, "tenant-a", "alpha-secret")
        # B never stored anything under this actor_id: must see empty state.
        assert await get(orch, "tenant-b") is None
        # B stores its own secret; A must still see only its own.
        await put(orch, "tenant-b", "bravo-secret")
        assert await get(orch, "tenant-a") == "alpha-secret"
        assert await get(orch, "tenant-b") == "bravo-secret"
        await orch.close()
    run(main())


def test_body_tenant_cannot_redirect_to_victim_state():
    """Tenant source is the bound ctx.tenant only:
    naming the victim tenant inside the request input must not reach it."""
    async def main():
        orch = make_orch()
        await put(orch, "tenant-a", "alpha-secret")
        assert await get(orch, "tenant-b", extra_input={"tenant": "tenant-a"}) is None
        await orch.close()
    run(main())


def test_isolation_survives_eviction_and_reactivation():
    """With max_active=2, filler actors evict both
    tenants' instances; reactivation from the store must restore each
    tenant's own state, not a shared one."""
    async def main():
        orch = make_orch(max_active=2)
        await put(orch, "tenant-a", "alpha-secret")
        await put(orch, "tenant-b", "bravo-secret")
        # Evict customer-42 (both tenants) by activating other actors.
        for i in range(4):
            await put(orch, "tenant-a", f"filler-{i}", actor_id=f"filler-{i}")
        assert orch.pool.actors.stats()["deactivations"] >= 2
        assert await get(orch, "tenant-a") == "alpha-secret"
        assert await get(orch, "tenant-b") == "bravo-secret"
        await orch.close()
    run(main())


def test_isolation_survives_shutdown_and_reopen_sqlite(tmp_path):
    """State persisted to SQLiteStore, runtime shut
    down, a fresh Orchestrator on the same DB: B must not inherit A's state,
    and A must still find its own."""
    db = str(tmp_path / "actors.db")

    async def first():
        orch = make_orch(store=SQLiteStore(db))
        await put(orch, "tenant-a", "alpha-secret")
        await orch.close()  # actor shutdown + store flush

    async def second():
        orch = make_orch(store=SQLiteStore(db))
        assert await get(orch, "tenant-b") is None
        assert await get(orch, "tenant-a") == "alpha-secret"
        await orch.close()

    run(first())
    run(second())


# ------------------------------------------------------- hostile tenant names
def test_separator_tenants_do_not_collide():
    """Tenant names containing the separators a naive
    f"{tenant}:{type}:{agent}" / f"{tenant}/{type}/{agent}" encoding would
    use must still be distinct tenants. Includes the genuine naive-key
    collision pair: tenant "a:b" + actor "c" vs tenant "a" + actor "b:c"
    (actor_id may contain ':'; only '/' is banned today)."""
    async def main():
        orch = make_orch()
        tenants = ["a/b", "a:b", "a", "a/b/c", "a::b", "a/"]
        for t in tenants:
            await put(orch, t, f"secret-of-{t!r}")
        for t in tenants:
            assert await get(orch, t) == f"secret-of-{t!r}", t
        # The colon-shift collision pair, same capability:
        await put(orch, "a:b", "colon-tenant", actor_id="c")
        assert await get(orch, "a", actor_id="b:c") is None
        assert await get(orch, "a:b", actor_id="c") == "colon-tenant"
        await orch.close()
    run(main())


def test_slash_tenant_state_survives_deactivation_persist(tmp_path):
    """Guards against a naive fix that embeds the tenant in the slot key
    string and recovers type_key by rsplit('/', 1): a '/' in the tenant
    would misfile persisted state at deactivation.
    persist_each=False forces the deactivate-time write path; after shutdown
    and reopen the slash-tenant must find its own secret and tenant "a"
    must not."""
    db = str(tmp_path / "slash.db")

    async def first():
        orch = make_orch(store=SQLiteStore(db), persist_each=False)
        await put(orch, "a/b", "slash-secret")
        await orch.close()

    async def second():
        orch = make_orch(store=SQLiteStore(db), persist_each=False)
        assert await get(orch, "a") is None
        assert await get(orch, "a/b") == "slash-secret"
        await orch.close()

    run(first())
    run(second())


# ------------------------------------------------- tenant validation / legacy
def test_empty_or_non_string_tenant_is_rejected():
    """send() refuses an empty/non-string ctx.tenant with INVALID_INPUT
    instead of silently falling into a shared namespace."""
    def ctx(tenant):
        return InvocationContext(trace_id="t", workflow_id="w", task_id="k",
                                 tenant=tenant, attempt=1, idempotency_key="i",
                                 deadline=None, policy_version="v1")

    async def main():
        runtime = ActorRuntime(MemoryStore())
        for bad in ("", None, 42):
            with pytest.raises(UAOError) as excinfo:
                await runtime.send(CAP, ACTOR, Vault, "get", {}, ctx(bad))
            assert excinfo.value.category is ErrorCategory.INVALID_INPUT
            assert excinfo.value.retryable is False
        assert runtime.active_count() == 0
        await runtime.shutdown()
    run(main())


def test_legacy_actor_namespace_is_never_read():
    """State planted in the pre-isolation ``actor:{type_key}`` namespace has
    no provable tenant attribution: it is abandoned, so no tenant (not even
    ``default``) inherits it on activation."""
    async def main():
        store = MemoryStore()
        store.put(f"actor:{CAP}", ACTOR, {"secret": "legacy-secret"})
        orch = make_orch(store=store)
        assert await get(orch, "tenant-a") is None
        assert await get(orch, "default") is None
        await orch.close()
    run(main())
