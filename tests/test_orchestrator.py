import asyncio

import pytest

from uao import (Agent, ErrorCategory, ExecutionStatus, Orchestrator, OrchestratorConfig,
                 Query, RetryPolicy, TaskStatus, UAOError, VirtualAgent, WorkflowStatus, quick_manifest)
from uao.core.store import SQLiteStore


def fast_cfg(**kw):
    return OrchestratorConfig(retry=RetryPolicy(max_attempts=3, base_delay=0.001, max_delay=0.01), **kw)


@pytest.fixture
def orch():
    return Orchestrator(config=fast_cfg())


async def test_invoke_function_and_envelope(orch):
    orch.register(quick_manifest("upper", operations=[{"name": "run", "idempotent": True}]), lambda s: s.upper())
    env = await orch.invoke("upper", "run", "hi")
    assert env.ok and env.output == "HI"
    d = env.to_dict()
    assert d["status"] == "succeeded" and d["provenance"]["digest"].startswith("sha256:")


async def test_input_and_output_contracts(orch):
    orch.register(quick_manifest("adder", operations=[{
        "name": "run", "input_schema": {"type": "object", "required": ["a", "b"]},
        "output_schema": {"type": "integer"}}]), lambda x: x["a"] + x["b"])
    assert (await orch.invoke("adder", "run", {"a": 1, "b": 2})).output == 3
    bad = await orch.invoke("adder", "run", {"a": 1})
    assert bad.error.category is ErrorCategory.INVALID_INPUT
    orch.register(quick_manifest("liar", operations=[{"name": "run", "output_schema": {"type": "integer"}}]),
                  lambda x: "not-int")
    assert (await orch.invoke("liar", "run", {})).error.category is ErrorCategory.OUTPUT_INVALID


async def test_inactive_and_unknown_capabilities_are_blocked(orch):
    orch.register(quick_manifest("draft"), lambda x: x, activate=False)
    env = await orch.invoke("draft", "run", 1)
    assert not env.ok and env.error.code == "capability_unavailable"
    env = await orch.invoke("draft@1.0.0", "run", 1)  # explicit version of a non-ACTIVE capability
    assert env.error.category is ErrorCategory.SECURITY_BLOCK
    env = await orch.invoke("nope", "run", 1)
    assert env.error.category is ErrorCategory.PERMANENT_FAILURE


async def test_unknown_exceptions_are_classified_and_redacted(orch):
    def boom(x):
        raise RuntimeError("db password=hunter2 failed")
    orch.register(quick_manifest("boom"), boom)
    env = await orch.invoke("boom", "run", {})
    assert env.error.category is ErrorCategory.UNKNOWN and "hunter2" not in env.error.safe_message
    assert env.provenance["attempts"] == 1  # UNKNOWN is never blindly retried
    assert orch.diagnostic(env.error.diagnostic_ref)


async def test_retry_transient_then_succeed(orch):
    calls = {"n": 0}

    def flaky(x):
        calls["n"] += 1
        if calls["n"] < 3:
            raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, "try again")
        return "ok"
    orch.register(quick_manifest("flaky"), flaky)
    env = await orch.invoke("flaky", "run", {})
    assert env.ok and env.provenance["attempts"] == 3


async def test_non_idempotent_timeout_not_retried(orch):
    calls = {"n": 0}

    async def slow(x):
        calls["n"] += 1
        await asyncio.sleep(1)
    orch.register(quick_manifest("slow", operations=[{"name": "run", "timeout_seconds": 0.05}]), slow)
    env = await orch.invoke("slow", "run", {})
    # non-idempotent wait_for timeout: outcome unknown, never retryable (M-3)
    assert env.error.category is ErrorCategory.UNKNOWN and env.error.retryable is False
    assert calls["n"] == 1


async def test_fallback_to_next_candidate(orch):
    def down(x):
        raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, "down")
    orch.register(quick_manifest("a.primary", operations=[{"name": "translate"}], config={"weight": 10}), down)
    orch.register(quick_manifest("b.backup", operations=[{"name": "translate"}]), lambda x: "ترجمة")
    env = await orch.invoke(None, "translate", "hello")
    assert env.ok and env.output == "ترجمة"
    assert env.provenance["selection"]["tried"] == ["a.primary@1.0.0", "b.backup@1.0.0"]


async def test_no_fallback_after_permanent_failure(orch):
    def bad(x):
        raise UAOError(ErrorCategory.PERMANENT_FAILURE, "bad config", retryable=False)
    orch.register(quick_manifest("a.p", operations=[{"name": "op"}], config={"weight": 10}), bad)
    orch.register(quick_manifest("b.p", operations=[{"name": "op"}]), lambda x: 1)
    env = await orch.invoke(None, "op", {})
    assert not env.ok and env.provenance["selection"]["tried"] == ["a.p@1.0.0"]


async def test_idempotency_prevents_duplicate_side_effects(orch):
    effects = []
    orch.register(quick_manifest("pay"), lambda x: effects.append(x) or len(effects), shared=True)
    envs = await asyncio.gather(*(orch.invoke("pay", "run", 100, idempotency_key="order-1") for _ in range(20)))
    again = await orch.invoke("pay", "run", 100, idempotency_key="order-1")
    assert effects == [100] and {e.output for e in envs} == {1} and again.output == 1
    other_tenant = await orch.invoke("pay", "run", 100, idempotency_key="order-1", tenant="t2")
    assert other_tenant.output == 2  # keys are tenant-scoped


async def test_policy_deny_and_approval_flow(orch):
    orch.register(quick_manifest("danger", risk_class="high"), lambda x: "done")
    env = await orch.invoke("danger", "run", {}, actor="alice", task_id="t-1")
    assert env.status is ExecutionStatus.NEEDS_APPROVAL
    orch.approve(env.provenance["approval_id"], "bob")
    env2 = await orch.invoke("danger", "run", {}, actor="alice", task_id="t-1")
    assert env2.ok
    orch.register(quick_manifest("unknown-risk", risk_class="unassessed"), lambda x: 1)
    assert (await orch.invoke("unknown-risk", "run", {})).error.category is ErrorCategory.SECURITY_BLOCK


async def test_disable_takes_effect_immediately(orch):
    rec = orch.register(quick_manifest("svc"), lambda x: 1)
    assert (await orch.invoke("svc", "run", {})).ok
    orch.registry.disable(rec.key, reason="vuln")
    assert not (await orch.invoke("svc", "run", {})).ok


async def test_backpressure_bounds_queue():
    orch = Orchestrator(config=fast_cfg(max_inflight=2, max_queue=3))
    gate = asyncio.Event()

    async def hold(x):
        await gate.wait()
        return x
    orch.register(quick_manifest("hold"), hold)
    tasks = [asyncio.create_task(orch.invoke("hold", "run", i, max_attempts=1)) for i in range(10)]
    await asyncio.sleep(0.05)
    gate.set()
    envs = await asyncio.gather(*tasks)
    ok = [e for e in envs if e.ok]
    limited = [e for e in envs if not e.ok and e.error.category is ErrorCategory.RATE_LIMITED]
    assert len(ok) + len(limited) == 10 and limited and len(ok) >= 2


async def test_per_capability_concurrency_limit(orch):
    live = {"now": 0, "max": 0}

    async def work(x):
        live["now"] += 1
        live["max"] = max(live["max"], live["now"])
        await asyncio.sleep(0.005)
        live["now"] -= 1
    orch.register(quick_manifest("limited", resource_limits={"max_concurrency": 3}), work)
    await asyncio.gather(*(orch.invoke("limited", "run", i) for i in range(30)))
    assert live["max"] <= 3


# ---------------------------------------------------------------- workflows
def _register_math(orch):
    orch.register(quick_manifest("nums", operations=[{"name": "range"}]), lambda x: list(range(x["n"])))
    orch.register(quick_manifest("squarer", operations=[{"name": "square", "idempotent": True}]), lambda x: x * x)
    orch.register(quick_manifest("sum", operations=[{"name": "sum"}]), lambda xs: sum(xs))


async def test_dag_workflow_with_fan_out(orch):
    _register_math(orch)
    run = await orch.run({"goal": "sum of squares", "tasks": [
        {"id": "gen", "operation": "range", "input": {"n": "${input.n}"}},
        {"id": "sq", "operation": "square", "for_each": {"$ref": "gen.output"}, "input": "${item}",
         "max_parallel": 8},
        {"id": "total", "operation": "sum", "input": {"$ref": "sq.output"}},
    ]}, inputs={"n": 100})
    assert run.status is WorkflowStatus.SUCCEEDED
    assert run.result == {"total": sum(i * i for i in range(100))}
    assert run.tasks["sq"].items_done == 100


async def test_parallel_branches_run_concurrently(orch):
    async def nap(x):
        await asyncio.sleep(0.1)
        return x
    orch.register(quick_manifest("nap"), nap)
    import time
    t = time.perf_counter()
    run = await orch.run({"tasks": [{"id": f"b{i}", "capability": "nap", "input": i} for i in range(20)]})
    assert run.status is WorkflowStatus.SUCCEEDED and time.perf_counter() - t < 0.5


async def test_failure_isolation_and_skip_propagation(orch):
    def bad(x):
        raise UAOError(ErrorCategory.PERMANENT_FAILURE, "nope", retryable=False)
    orch.register(quick_manifest("bad"), bad)
    orch.register(quick_manifest("good"), lambda x: "ok")
    run = await orch.run({"tasks": [
        {"id": "a", "capability": "bad"},
        {"id": "b", "capability": "good", "depends_on": ["a"]},
        {"id": "c", "capability": "good"},
        {"id": "d", "capability": "bad", "optional": True},
    ]})
    assert run.status is WorkflowStatus.FAILED
    st = {k: v.status for k, v in run.tasks.items()}
    assert st == {"a": TaskStatus.FAILED, "b": TaskStatus.SKIPPED, "c": TaskStatus.SUCCEEDED, "d": TaskStatus.FAILED}
    assert run.error == "tasks failed: ['a']"  # optional task d does not fail the workflow


async def test_conditional_branch(orch):
    orch.register(quick_manifest("score"), lambda x: 0.9)
    orch.register(quick_manifest("ship"), lambda x: "shipped")
    orch.register(quick_manifest("review"), lambda x: "reviewed")
    run = await orch.run({"tasks": [
        {"id": "s", "capability": "score"},
        {"id": "ship", "capability": "ship", "when": {"gt": [{"$ref": "s.output"}, 0.8]}},
        {"id": "rev", "capability": "review", "when": {"le": [{"$ref": "s.output"}, 0.8]}},
    ]})
    assert run.tasks["ship"].status is TaskStatus.SUCCEEDED and run.tasks["rev"].status is TaskStatus.SKIPPED
    assert run.status is WorkflowStatus.SUCCEEDED


async def test_workflow_waits_for_approval(orch):
    orch.register(quick_manifest("deploy", risk_class="critical"), lambda x: "deployed")
    run = await orch.submit({"tasks": [{"id": "d", "capability": "deploy"}]}, actor="alice")
    for _ in range(50):
        await asyncio.sleep(0.01)
        if run.tasks["d"].status is TaskStatus.WAITING_APPROVAL:
            break
    assert run.status is WorkflowStatus.WAITING_APPROVAL
    orch.approve(run.tasks["d"].approval_id, "security-officer")
    await orch.wait(run.id, 2)
    assert run.status is WorkflowStatus.SUCCEEDED and run.result == {"d": "deployed"}


async def test_workflow_approval_denied(orch):
    orch.register(quick_manifest("wipe", risk_class="critical"), lambda x: "wiped")
    run = await orch.submit({"tasks": [{"id": "w", "capability": "wipe"}]}, actor="alice")
    while run.tasks["w"].status is not TaskStatus.WAITING_APPROVAL:
        await asyncio.sleep(0.005)
    orch.approve(run.tasks["w"].approval_id, "bob", grant=False)
    await orch.wait(run.id, 2)
    assert run.status is WorkflowStatus.FAILED and run.tasks["w"].error["category"] == "AUTHORIZATION"


async def test_cancel_and_deadline(orch):
    async def forever(x):
        await asyncio.sleep(10)
    orch.register(quick_manifest("forever", operations=[{"name": "run", "timeout_seconds": 60}]), forever)
    run = await orch.submit({"tasks": [{"id": "f", "capability": "forever"}]})
    await asyncio.sleep(0.02)
    assert await orch.cancel(run.id)
    assert run.status is WorkflowStatus.CANCELED and run.tasks["f"].status is TaskStatus.CANCELED
    run2 = await orch.run({"tasks": [{"id": "f", "capability": "forever"}]}, deadline=0.1)
    assert run2.status is WorkflowStatus.FAILED and "deadline" in run2.error


async def test_checkpoint_and_resume_without_redoing_work(tmp_path):
    store = SQLiteStore(str(tmp_path / "wf.db"))
    orch = Orchestrator(store=store, config=fast_cfg())
    effects = []
    state = {"fail": True}

    def step1(x):
        effects.append("step1")
        return 41

    def step2(x):
        if state["fail"]:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, "dependency down", retryable=False)
        return x + 1
    orch.register(quick_manifest("step1"), step1)
    orch.register(quick_manifest("step2"), step2)
    plan = {"tasks": [{"id": "a", "capability": "step1"}, {"id": "b", "capability": "step2", "input": {"$ref": "a.output"}}]}
    run = await orch.run(plan, workflow_id="wf-resume")
    assert run.status is WorkflowStatus.FAILED
    await orch.close()
    store.close()
    # new process: fresh orchestrator over the same database
    store2 = SQLiteStore(str(tmp_path / "wf.db"))
    orch2 = Orchestrator(store=store2, config=fast_cfg())
    orch2.register(quick_manifest("step1"), step1)
    orch2.register(quick_manifest("step2"), step2)
    state["fail"] = False
    run2 = await orch2.resume("wf-resume")
    await orch2.wait(run2.id, 2)
    assert run2.status is WorkflowStatus.SUCCEEDED and run2.result == {"b": 42}
    assert effects == ["step1"]  # step1 was not executed twice


async def test_submit_is_idempotent(orch):
    orch.register(quick_manifest("xxx"), lambda v: 1)
    r1 = await orch.submit({"tasks": [{"id": "a", "capability": "xxx"}]}, workflow_id="same")
    r2 = await orch.submit({"tasks": [{"id": "a", "capability": "xxx"}]}, workflow_id="same")
    assert r1 is r2


async def test_plan_from_planner_agent_is_validated(orch):
    _register_math(orch)

    class Planner(Agent):
        async def op_plan(self, inp, ctx):
            assert any(c["capability"] == "squarer" for c in inp["catalog"])
            return {"tasks": [{"id": "g", "operation": "range", "input": {"n": 4}},
                              {"id": "s", "operation": "square", "for_each": {"$ref": "g.output"}, "input": "${item}"}]}

    class BadPlanner(Agent):
        async def op_plan(self, inp, ctx):
            return {"tasks": [{"id": "x", "operation": "launch_missiles"}]}
    orch.register(quick_manifest("planner", kind="agent", operations=[{"name": "plan"}]), Planner)
    orch.register(quick_manifest("bad-planner", kind="agent", operations=[{"name": "plan"}]), BadPlanner)
    plan = await orch.plan_goal("squares", planner="planner")
    run = await orch.run(plan)
    assert run.result == {"s": [0, 1, 4, 9]}
    with pytest.raises(UAOError) as e:
        await orch.plan_goal("x", planner="bad-planner")
    assert e.value.code == "plan_unresolvable"


async def test_events_cover_full_trace(orch):
    orch.register(quick_manifest("evt"), lambda x: 1)
    run = await orch.run({"tasks": [{"id": "a", "capability": "evt"}]})
    types = [e.type for e in orch.events.tail(100, workflow_id=run.id)]
    assert types[0] == "workflow.submitted" and types[-1] == "workflow.finished"
    assert "invocation.succeeded" in types and types.count("task.state_changed") == 3
    from uao import EventLog
    assert EventLog.verify(list(orch.events))


# ---------------------------------------------------------------- virtual agents
class Counter(VirtualAgent):
    async def op_add(self, inp, ctx):
        await asyncio.sleep(0)  # yield to provoke races if locking were broken
        self.state["n"] = self.state.get("n", 0) + inp["by"]
        return self.state["n"]


async def test_virtual_agents_activate_on_demand_and_serialize(tmp_path):
    orch = Orchestrator(store=SQLiteStore(str(tmp_path / "a.db")), config=fast_cfg())
    orch.pool.actors.max_active = 50
    orch.register(quick_manifest("counter", kind="agent", protocol="actor", operations=[{"name": "add"}]), Counter)
    # 500 distinct agents, 4 concurrent messages each
    await asyncio.gather(*(orch.invoke("counter", "add", {"by": 1}, actor_id=f"u{i % 500}") for i in range(2000)))
    stats = orch.pool.actors.stats()
    assert stats["active"] <= 50 and stats["deactivations"] >= 450
    env = await orch.invoke("counter", "add", {"by": 0}, actor_id="u7")
    assert env.output == 4  # no lost updates despite eviction + concurrency


async def test_lazy_connector_pool_evicts(orch):
    orch.pool.max_instances = 10
    for i in range(100):
        orch.register(quick_manifest(f"tool.{i}"), lambda x, i=i: i)
    assert len(orch.pool) == 0  # registration costs no runtime
    for i in range(100):
        assert (await orch.invoke(f"tool.{i}", "run", None)).output == i
    assert len(orch.pool) <= 10 and orch.pool.evicted >= 90


async def test_query_selection_by_tags(orch):
    orch.register(quick_manifest("en.sum", kind="model", tags=["en"], operations=[{"name": "summarize"}]), lambda x: "en")
    orch.register(quick_manifest("ar.sum", kind="model", tags=["ar"], operations=[{"name": "summarize"}]), lambda x: "ar")
    env = await orch.invoke(None, "summarize", "نص", query=Query(operation="summarize", tags=["ar"]))
    assert env.output == "ar"
