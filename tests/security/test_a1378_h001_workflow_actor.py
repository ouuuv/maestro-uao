"""A1378-H-001 -- intra-tenant IDOR via ``spec.actor`` in /workflows.

``POST /invoke`` binds the virtual-agent instance to the token principal
(``actor_id=actor``), but a workflow task could name any ``spec.actor`` --
or smuggle ``input.actor_id`` -- and read/write another user's agent
state inside the same tenant. The fix binds scoped (authenticated API)
execution to the principal: a foreign ``spec.actor`` is refused before
any run/approval/state change, ``input.actor_id`` is never an identity
source, and a workflow run is owned by (tenant, actor) on the
read/list/cancel/resume/idempotent-submit paths (another actor's id
answers 404 exactly as a missing one). The trusted host path
(``scopes=None``) keeps named shared agents -- that is in-process
operator code, unreachable from a token.

Pre-fix persisted state: state already written under a victim's name
stays attributed to that name (the victim still reaches it as their
own; poisoned writes cannot be distinguished after the fact and are
not migrated or deleted). State under a shared named agent becomes
unreachable through the API and remains reachable only from trusted
host code; it is not migrated.
"""
import asyncio
import json
import urllib.error
import urllib.request

import pytest

from uao import Orchestrator, OrchestratorConfig, RetryPolicy, VirtualAgent, quick_manifest
from uao.api import APIServer
from uao.core.scopes import INVOKE
from uao.core.types import UAOError

ALL = "read+invoke+capability:write+capability:activate+approval:decide+stats:read"
TOKENS = [f"tok-alice:alice:tenant-a:{ALL}",
          f"tok-bob:bob:tenant-a:{ALL}",
          f"tok-carol:carol:tenant-a:{ALL}"]
SECRET = "alice-secret-value"


class Vault(VirtualAgent):
    async def op_put(self, inp, ctx):
        self.state["secret"] = inp["secret"]
        return "stored"

    async def op_get(self, inp, ctx):
        return self.state.get("secret")


def make_orch() -> Orchestrator:
    cfg = OrchestratorConfig(retry=RetryPolicy(max_attempts=1, base_delay=0.001, max_delay=0.01))
    orch = Orchestrator(config=cfg)
    orch.register(quick_manifest("vault", kind="agent", protocol="actor",
                                 operations=[{"name": "put"}, {"name": "get"}]), Vault)
    orch.register(quick_manifest("upper"), lambda s: s.upper())
    return orch


def _call(base, method, path, body=None, token=None):
    req = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


async def _serve():
    orch = make_orch()
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


def _wf(task):
    return {"plan": {"tasks": [task]}, "wait": True}


async def _alice_stores_secret(call):
    code, body = await call("POST", "/invoke",
                            {"capability": "vault", "operation": "put",
                             "input": {"secret": SECRET}}, token="tok-alice")
    assert code == 200 and json.loads(body)["output"] == "stored"


# ------------------------------------------------------------- spec.actor
async def test_foreign_spec_actor_cannot_read_or_write_victim_state():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        await _alice_stores_secret(call)
        runs_before = len(orch.runs())
        # Read attempt: bob names alice's instance.
        code, body = await call("POST", "/workflows", _wf(
            {"id": "g", "capability": "vault", "operation": "get", "actor": "alice"}),
            token="tok-bob")
        assert code == 403, body
        assert SECRET not in body
        assert len(orch.runs()) == runs_before  # refused before any run exists
        # Write attempt: bob overwrites alice's state.
        code, body = await call("POST", "/workflows", _wf(
            {"id": "p", "capability": "vault", "operation": "put", "actor": "alice",
             "input": {"secret": "bob-poison"}}), token="tok-bob")
        assert code == 403, body
        assert len(orch.runs()) == runs_before
        # Alice's state is intact and still hers.
        code, body = await call("POST", "/invoke",
                                {"capability": "vault", "operation": "get", "input": {}},
                                token="tok-alice")
        assert json.loads(body)["output"] == SECRET
        # The denial is audited under the attempter, without echoing the
        # foreign name into the tenant event plane.
        denied = [e for e in orch.events if e.type == "security.actor_denied"]
        assert len(denied) == 2 and all(e.actor == "bob" for e in denied)
        assert all("alice" not in json.dumps(e.data) for e in denied)
    finally:
        await srv.stop(); await orch.close()


async def test_own_and_omitted_spec_actor_reach_own_state_only():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        await _alice_stores_secret(call)
        for task_actor in ("alice", None):
            task = {"id": "g", "capability": "vault", "operation": "get"}
            if task_actor is not None:
                task["actor"] = task_actor
            code, body = await call("POST", "/workflows", _wf(task), token="tok-alice")
            assert code == 202, body
            assert json.loads(body)["result"]["g"] == SECRET
        # Bob's own instance (named or omitted) is empty, never alice's.
        for task_actor in ("bob", None):
            task = {"id": "g", "capability": "vault", "operation": "get"}
            if task_actor is not None:
                task["actor"] = task_actor
            code, body = await call("POST", "/workflows", _wf(task), token="tok-bob")
            assert code == 202, body
            assert json.loads(body)["result"]["g"] is None
    finally:
        await srv.stop(); await orch.close()


async def test_input_actor_id_is_never_an_identity_source():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        await _alice_stores_secret(call)
        # Workflow task input smuggling the victim's id (spec.actor omitted).
        code, body = await call("POST", "/workflows", _wf(
            {"id": "g", "capability": "vault", "operation": "get",
             "input": {"actor_id": "alice"}}), token="tok-bob")
        assert code == 202, body
        assert json.loads(body)["result"]["g"] is None  # bob's own, empty
        # Direct /invoke input smuggling is likewise inert.
        code, body = await call("POST", "/invoke",
                                {"capability": "vault", "operation": "get",
                                 "input": {"actor_id": "alice"}}, token="tok-bob")
        assert json.loads(body)["output"] is None
        # Core host invoke with only input.actor_id: no identity, no access.
        env = await orch.invoke("vault", "get", {"actor_id": "alice"}, tenant="tenant-a")
        assert not env.ok
    finally:
        await srv.stop(); await orch.close()


async def test_foreign_spec_actor_in_for_each_and_high_risk_refused_pre_approval():
    orch = make_orch()
    orch.register(quick_manifest("vault-high", kind="agent", protocol="actor",
                                 risk_class="high",
                                 operations=[{"name": "get"}]), Vault)
    try:
        with pytest.raises(UAOError) as ei:
            await orch.submit({"tasks": [{"id": "g", "capability": "vault",
                                          "operation": "get", "actor": "alice",
                                          "for_each": [1, 2]}]},
                              tenant="tenant-a", actor="bob",
                              scopes=frozenset({INVOKE}))
        assert ei.value.code == "actor_mismatch"
        with pytest.raises(UAOError) as ei:
            await orch.submit({"tasks": [{"id": "g", "capability": "vault-high",
                                          "operation": "get", "actor": "alice"}]},
                              tenant="tenant-a", actor="bob",
                              scopes=frozenset({INVOKE}))
        assert ei.value.code == "actor_mismatch"
        assert orch.policy.approvals("PENDING") == []  # no approval was created
        assert orch.runs() == []
    finally:
        await orch.close()


async def test_core_scoped_invoke_binds_actor_id_to_principal():
    orch = make_orch()
    try:
        env = await orch.invoke("vault", "put", {"secret": SECRET}, tenant="tenant-a",
                                actor="alice", actor_id="alice", scopes=frozenset({INVOKE}))
        assert env.ok, env.error
        with pytest.raises(UAOError) as ei:
            await orch.invoke("vault", "get", {}, tenant="tenant-a", actor="bob",
                              actor_id="alice", scopes=frozenset({INVOKE}))
        assert ei.value.code == "actor_mismatch"
        # Omitted actor_id defaults to the principal, not to input.
        env = await orch.invoke("vault", "get", {"actor_id": "alice"}, tenant="tenant-a",
                                actor="bob", scopes=frozenset({INVOKE}))
        assert env.ok and env.output is None
    finally:
        await orch.close()


async def test_spec_actor_mutated_after_submit_is_refused_at_execution():
    orch = make_orch()
    gate = asyncio.Event()

    async def blocker(inp):
        await gate.wait()
        return "go"
    orch.register(quick_manifest("blocker"), blocker)
    try:
        env = await orch.invoke("vault", "put", {"secret": SECRET}, tenant="tenant-a",
                                actor="alice", actor_id="alice", scopes=frozenset({INVOKE}))
        assert env.ok
        run = await orch.submit(
            {"tasks": [{"id": "b", "capability": "blocker"},
                       {"id": "g", "capability": "vault", "operation": "get",
                        "depends_on": ["b"]}]},
            tenant="tenant-a", actor="bob", scopes=frozenset({INVOKE}))
        await asyncio.sleep(0.05)
        run.plan.tasks["g"].actor = "alice"  # post-submit tampering
        gate.set()
        await run.done.wait()
        assert run.status.value == "FAILED"
        assert run.tasks["g"].error["code"] == "actor_mismatch"
        assert SECRET not in json.dumps(run.to_dict())
    finally:
        gate.set()
        await orch.close()


# -------------------------------------------------------- workflow ownership
async def test_other_actor_workflow_is_missing_on_read_list_cancel_resume():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        await _alice_stores_secret(call)
        code, body = await call("POST", "/workflows", _wf(
            {"id": "g", "capability": "vault", "operation": "get"}), token="tok-alice")
        assert code == 202
        wid = json.loads(body)["id"]
        # Bob (same tenant) sees nothing and controls nothing; the 404 body
        # is byte-identical to a genuinely missing id.
        missing = await call("GET", "/workflows/wf_missing", token="tok-bob")
        got = await call("GET", f"/workflows/{wid}", token="tok-bob")
        assert got[0] == 404 and got[1] == missing[1]
        assert SECRET not in got[1]
        assert json.loads((await call("GET", "/workflows", token="tok-bob"))[1])["items"] == []
        assert (await call("POST", f"/workflows/{wid}/cancel", {}, token="tok-bob"))[0] == 404
        assert (await call("POST", f"/workflows/{wid}/resume", {}, token="tok-bob"))[0] == 404
        # Idempotent-submit collision must not return alice's run to bob.
        code, body = await call("POST", "/workflows",
                                {"id": wid, "plan": {"tasks": [
                                    {"id": "g", "capability": "vault",
                                     "operation": "get"}]}, "wait": True},
                                token="tok-bob")
        assert code == 404 and SECRET not in body
        # Alice still owns it fully.
        assert (await call("GET", f"/workflows/{wid}", token="tok-alice"))[0] == 200
        assert [w["id"] for w in
                json.loads((await call("GET", "/workflows", token="tok-alice"))[1])["items"]] == [wid]
        assert (await call("POST", f"/workflows/{wid}/resume", {}, token="tok-alice"))[0] == 202
    finally:
        await srv.stop(); await orch.close()


async def test_checkpoint_collision_and_foreign_spec_resume_refused():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        # A pre-fix checkpoint: alice's run whose plan names carol's agent.
        orch.store.put("workflow", "wf_legacy", {
            "id": "wf_legacy", "tenant": "tenant-a", "actor": "alice",
            "status": "FAILED", "trace_id": "trc_legacy", "created_at": 0.0,
            "ended_at": None, "deadline": None, "error": None, "inputs": {},
            "result": {}, "tasks": {"g": {"id": "g", "status": "PLANNED",
                                          "attempt": 0, "capability_key": None,
                                          "output": None, "error": None,
                                          "started_at": None, "ended_at": None,
                                          "approval_id": None, "items_total": 0,
                                          "items_done": 0, "usage": {}}},
            "plan": {"goal": "", "max_parallel": 256, "tasks": [
                {"id": "g", "capability": "vault", "operation": "get",
                 "actor": "carol"}]}})
        # Bob cannot submit over alice's checkpoint id.
        code, body = await call("POST", "/workflows",
                                {"id": "wf_legacy", "plan": {"tasks": [
                                    {"id": "g", "capability": "upper",
                                     "input": "x"}]}, "wait": True},
                                token="tok-bob")
        assert code == 404, body
        # Alice resuming her own legacy checkpoint is refused before the
        # foreign-actor task executes (no run is created).
        code, body = await call("POST", "/workflows/wf_legacy/resume", {},
                                token="tok-alice")
        assert code == 403, body
        assert orch.get_run("wf_legacy") is None
    finally:
        await srv.stop(); await orch.close()


async def test_idempotency_key_does_not_replay_across_actors():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        await _alice_stores_secret(call)
        code, body = await call("POST", "/invoke",
                                {"capability": "vault", "operation": "get", "input": {},
                                 "idempotency_key": "shared-key"}, token="tok-alice")
        assert json.loads(body)["output"] == SECRET
        # Same key + same request from bob executes as bob, never replays
        # alice's cached envelope.
        code, body = await call("POST", "/invoke",
                                {"capability": "vault", "operation": "get", "input": {},
                                 "idempotency_key": "shared-key"}, token="tok-bob")
        assert code == 200, body
        assert json.loads(body)["output"] is None
    finally:
        await srv.stop(); await orch.close()


async def test_idempotency_fingerprint_distinguishes_actor_types():
    """The scoped key stringifies the actor; the fingerprint must still
    tell a host actor 123 from "123" (conflict, never replay)."""
    orch = make_orch()
    try:
        env = await orch.invoke("upper", "run", "hi", tenant="tenant-a", actor=123,
                                idempotency_key="k")
        assert env.ok and env.output == "HI"
        with pytest.raises(UAOError) as ei:
            await orch.invoke("upper", "run", "hi", tenant="tenant-a", actor="123",
                              idempotency_key="k")
        assert ei.value.code == "idempotency_conflict"
    finally:
        await orch.close()


def _legacy_snap(actor, task, output):
    return {
        "id": "wf_legacy_input", "tenant": "tenant-a", "actor": actor,
        "status": "FAILED", "trace_id": "trc_legacy", "created_at": 0.0,
        "ended_at": None, "deadline": None, "error": None, "inputs": {},
        "result": {}, "tasks": {"g": {"id": "g", "status": "SUCCEEDED",
                                      "attempt": 1, "capability_key": "vault@1.0.0",
                                      "output": output, "error": None,
                                      "started_at": None, "ended_at": None,
                                      "approval_id": None, "items_total": 0,
                                      "items_done": 0, "usage": {}}},
        "plan": {"goal": "", "max_parallel": 256, "tasks": [task]}}


async def test_legacy_checkpoint_input_actor_output_not_delivered_on_resume():
    """Pre-fix exploit left a SUCCEEDED output obtained via
    input.actor_id; API resume must not deliver it after the fix."""
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        await _alice_stores_secret(call)
        orch.store.put("workflow", "wf_legacy_input", _legacy_snap(
            "bob", {"id": "g", "capability": "vault", "operation": "get",
                    "input": {"actor_id": "alice"}}, SECRET))
        code, body = await call("POST", "/workflows/wf_legacy_input/resume", {},
                                token="tok-bob")
        assert code == 403, body
        assert SECRET not in body
        assert orch.get_run("wf_legacy_input") is None
    finally:
        await srv.stop(); await orch.close()


async def test_host_run_reading_foreign_agent_not_visible_via_api():
    """A trusted-host run attributed to bob that read alice's agent must
    not become readable by bob through the API (derived output)."""
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        await _alice_stores_secret(call)
        run = await orch.run(
            {"tasks": [{"id": "g", "capability": "vault", "operation": "get",
                        "actor": "alice"}]},
            tenant="tenant-a", actor="bob", workflow_id="wf_host_bob")
        assert run.result["g"] == SECRET  # host path itself is trusted
        code, body = await call("GET", "/workflows/wf_host_bob", token="tok-bob")
        assert code == 404 and SECRET not in body
        items = json.loads((await call("GET", "/workflows", token="tok-bob"))[1])["items"]
        assert all(w["id"] != "wf_host_bob" for w in items)
        code, body = await call("POST", "/workflows",
                                {"id": "wf_host_bob", "plan": {"tasks": [
                                    {"id": "g", "capability": "upper",
                                     "input": "x"}]}, "wait": True},
                                token="tok-bob")
        assert code == 404 and SECRET not in body
    finally:
        await srv.stop(); await orch.close()


async def test_events_goal_and_approval_digest_not_shared_in_tenant():
    orch, srv, base = await _serve()
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed")

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        code, body = await call("POST", "/workflows",
                                {"plan": {"goal": SECRET, "tasks": [
                                    {"id": "d", "capability": "deploy"}]}},
                                token="tok-alice")
        assert code == 202
        await asyncio.sleep(0.05)
        bob_events = (await call("GET", "/events?n=500", token="tok-bob"))[1]
        assert SECRET not in bob_events
        alice_events = (await call("GET", "/events?n=500", token="tok-alice"))[1]
        assert SECRET in alice_events  # owner still sees her own goal
        bob_approvals = json.loads(
            (await call("GET", "/approvals", token="tok-bob"))[1])["items"]
        assert len(bob_approvals) == 1
        assert "input_digest" not in bob_approvals[0]
    finally:
        await srv.stop(); await orch.close()


async def test_core_scoped_resume_and_cancel_require_tenant():
    orch = make_orch()
    try:
        orch.store.put("workflow", "wf_b", {
            **_legacy_snap("bob", {"id": "g", "capability": "upper",
                                   "input": "x"}, "X"),
            "id": "wf_b", "tenant": "tenant-b"})
        with pytest.raises(UAOError) as ei:
            await orch.resume("wf_b", actor="bob", tenant="tenant-a",
                              scopes=frozenset({INVOKE}))
        assert ei.value.code == "workflow_not_found"
        with pytest.raises(UAOError) as ei:
            await orch.resume("wf_b", actor="bob", scopes=frozenset({INVOKE}))
        assert ei.value.code == "workflow_not_found"
        assert orch.get_run("wf_b") is None
    finally:
        await orch.close()


# ------------------------------------------------------------------ controls
async def test_trusted_host_named_agent_still_works():
    """scopes=None is in-process operator code: named shared agents and
    explicit actor_id keep working (examples/universal_coordinator.py)."""
    orch = make_orch()
    try:
        run = await orch.run(
            {"tasks": [{"id": "p", "capability": "vault", "operation": "put",
                        "actor": "assessor-plant-a", "input": {"secret": "shared"}}]},
            tenant="tenant-a", actor="coordinator")
        assert run.status.value == "SUCCEEDED", run.error
        env = await orch.invoke("vault", "get", {}, tenant="tenant-a",
                                actor_id="assessor-plant-a")
        assert env.ok and env.output == "shared"
    finally:
        await orch.close()


async def test_own_high_risk_workflow_approval_flow_still_works():
    orch = make_orch()
    orch.register(quick_manifest("vault-high", kind="agent", protocol="actor",
                                 risk_class="high",
                                 operations=[{"name": "put"}, {"name": "get"}]), Vault)
    try:
        env = await orch.invoke("vault-high", "put", {"secret": SECRET},
                                tenant="tenant-a", actor="alice", actor_id="alice",
                                scopes=frozenset({INVOKE}))
        assert env.status.value == "needs_approval"
        orch.approve(env.provenance["approval_id"], "carol", True)
        env = await orch.invoke("vault-high", "put", {"secret": SECRET},
                                tenant="tenant-a", actor="alice", actor_id="alice",
                                scopes=frozenset({INVOKE}),
                                approval_id=env.provenance["approval_id"])
        assert env.ok, env.error
        run = await orch.submit(
            {"tasks": [{"id": "g", "capability": "vault-high", "operation": "get"}]},
            tenant="tenant-a", actor="alice", scopes=frozenset({INVOKE}))
        await asyncio.sleep(0.05)
        pending = orch.policy.approvals("PENDING")
        assert len(pending) == 1
        orch.approve(pending[0].id, "carol", True)
        await run.done.wait()
        assert run.status.value == "SUCCEEDED", run.error
        assert run.result["g"] == SECRET
    finally:
        await orch.close()
