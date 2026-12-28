"""A200-M-01 hostile pass: every bypass around the approval handle gets a
test that refuses it, plus the flipped repro scenarios.

Covered: handle presented where no approval is required, malformed handle
types at both boundaries, ``task_id`` in the HTTP body (cannot consume),
altered context / actor_id / output_schema / fallback / capability /
operation under a granted handle, scope separator collisions, identical
for_each items, idempotency conflicts, invalid input under a granted
handle, cross-tenant probing indistinguishability, restart-after-denied /
used / expired, grant TTL, and hostile input shapes (huge int, deep
nesting) failing as envelopes, never crashes.
"""
import asyncio
import json
import time
import urllib.error
import urllib.request

import pytest

from uao import ExecutionStatus, Orchestrator, quick_manifest
from uao.api import APIServer
from uao.core.types import UAOError

# Fake test tokens, assembled so no credential-shaped literal sits in source.
ALICE = "tok-" + "alice"
BOB = "tok-" + "bob"
CAROL = "tok-" + "carol"
DAVE = "tok-" + "dave"  # tenant "other"

BODY = {"capability": "deploy", "input": {"target": "prod"}}


def _call(base, method, path, body=None, token=None):
    req = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


class Harness:
    def __init__(self, effects):
        self.effects = effects
        self.orch = Orchestrator()
        self.orch.register(quick_manifest("deploy", risk_class="high"),
                           lambda x: effects.append(x) or {"deployed": x}, shared=True)
        self.orch.register(quick_manifest("echo", risk_class="low"),
                           lambda x: effects.append(("echo", x)) or x, shared=True)
        # ADR-0032 (A238-C-003) tokens carry explicit role scopes; these
        # tests exercise invoke plus the approval decide/read routes.
        _scopes = "invoke+approval:decide+read"
        self.srv = APIServer(self.orch, port=0, tokens=[
            f"{ALICE}:alice:default:{_scopes}", f"{BOB}:bob:default:{_scopes}",
            f"{CAROL}:carol:default:{_scopes}", f"{DAVE}:dave:other:{_scopes}"])

    async def __aenter__(self):
        await self.srv.start()
        self.base = f"http://127.0.0.1:{self.srv.port}"
        return self

    async def __aexit__(self, *exc):
        await self.srv.stop()
        await self.orch.close()

    def call(self, method, path, body=None, token=ALICE):
        return asyncio.to_thread(_call, self.base, method, path, body, token)

    async def invoke(self, body=None, token=ALICE):
        return await self.call("POST", "/invoke", body or dict(BODY), token)

    async def request_and_grant(self, body=None, token=ALICE):
        _, env = await self.invoke(body, token)
        assert env["status"] == "needs_approval", env
        approval_id = env["provenance"]["approval_id"]
        code, decided = await self.call(
            "POST", f"/approvals/{approval_id}", {"grant": True}, BOB)
        assert code == 200 and decided["status"] == "GRANTED", decided
        return approval_id


def run(coro_fn):
    asyncio.run(coro_fn())


def code_of(env):
    return (env.get("error") or {}).get("code")


# ------------------------------------------------------- flipped repro
def test_flipped_repro_grant_consumed_and_no_accumulation():
    """Was: grant + 3 identical retries = needs_approval forever, 4 task
    ids, 4 approval ids, 3 pendings, 0 executions. Now: retries without
    the handle return the standing handle; echoing it executes once."""
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            for _ in range(3):
                _, env = await h.invoke()
                assert env["status"] == "needs_approval"
                assert env["provenance"]["approval_id"] == approval_id
            assert h.orch.policy.approvals("PENDING") == []
            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] == "succeeded" and effects == [{"target": "prod"}]
    run(scenario)


def test_flipped_repro_task_id_in_body_cannot_consume():
    """Was: echoing task_id/approval_id was ignored. Now approval_id is
    the handle and task_id alone still cannot consume anything."""
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            _, env = await h.invoke()
            approval_id = env["provenance"]["approval_id"]
            task_id = env["provenance"]["task_id"]
            await h.call("POST", f"/approvals/{approval_id}",
                         {"grant": True}, BOB)
            _, env = await h.invoke({**BODY, "task_id": task_id})
            assert env["status"] == "needs_approval", env
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []
            _, env = await h.invoke({**BODY, "task_id": "anything",
                                     "approval_id": approval_id})
            assert env["status"] == "succeeded" and effects == [{"target": "prod"}]
    run(scenario)


# ------------------------------------------------- handle where not needed
def test_handle_for_low_risk_call_is_explicit_refusal():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            # A real granted handle, presented to a low-risk call.
            code, env = await h.invoke(
                {"capability": "echo", "input": 1, "approval_id": approval_id})
            assert code == 200 and env["status"] == "failed", env
            assert code_of(env) == "approval_not_required"
            assert effects == []
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            # An unknown handle on a low-risk call: same refusal, so the
            # answer reveals nothing about whether the handle exists.
            _, env = await h.invoke(
                {"capability": "echo", "input": 1,
                 "approval_id": "apr_" + "0" * 32})
            assert code_of(env) == "approval_not_required" and effects == []
            # The grant still works for its own call.
            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] == "succeeded"
    run(scenario)


# ------------------------------------------------------- malformed handles
def test_malformed_approval_id_types_http_are_400():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            for bad in (123, True, None, ["apr_x"], {"id": "apr_x"}, "",
                        "apr_", "x" * 200, "apr_" + "a" * 100,
                        "task-1", "apr_has space", "apr_\ud800"):
                code, env = await h.invoke({**BODY, "approval_id": bad})
                assert code == 400, (bad, code, env)
            assert effects == []
            assert h.orch.policy.approvals() == []
    run(scenario)


def test_malformed_approval_id_types_python_raise():
    async def scenario():
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: "done")
        try:
            for bad in (123, True, ["apr_x"], {"id": 1}, b"apr_x", "",
                        "apr_" + "a" * 100):
                with pytest.raises(UAOError) as ei:
                    await orch.invoke("deploy", "run", {}, actor="alice",
                                      approval_id=bad)
                assert ei.value.code == "invalid_approval_id"
            assert orch.policy.approvals() == []
        finally:
            await orch.close()
    run(scenario)


# ------------------------------------------------- altered request binding
def test_altered_context_actor_schema_fallback_capability_operation_refused():
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high", operations=[
            {"name": "run"}, {"name": "rollback"}]),
            lambda x: effects.append(x) or "done")
        orch.register(quick_manifest("wipe", risk_class="high"),
                      lambda x: effects.append(("wipe", x)) or "wiped")
        try:
            base = dict(actor="alice", context={"mode": "safe"},
                        actor_id="agent-1")
            env = await orch.invoke("deploy", "run", {"t": 1}, **base)
            approval_id = env.provenance["approval_id"]
            orch.approve(approval_id, "bob")
            variants = [
                ("deploy", "run", {"t": 1}, {**base, "context": {"mode": "danger"}}),
                ("deploy", "run", {"t": 1}, {**base, "actor_id": "agent-2"}),
                ("deploy", "run", {"t": 1}, {**base, "actor_id": None}),
                ("deploy", "run", {"t": 1}, {**base, "output_schema": {"type": "string"}}),
                ("deploy", "run", {"t": 1}, {**base, "fallback": False}),
                ("deploy", "rollback", {"t": 1}, base),
                ("wipe", "run", {"t": 1}, base),
                ("deploy", "run", {"t": True}, base),   # 1 is not True
                ("deploy", "run", {"t": "1"}, base),    # 1 is not "1"
            ]
            for cap, op, inp, kw in variants:
                env = await orch.invoke(cap, op, inp, approval_id=approval_id, **kw)
                assert env.status is ExecutionStatus.FAILED, (cap, op, kw, env)
                assert env.error.code == "approval_mismatch", (cap, op, kw, env)
                assert effects == []
                assert orch.policy.get_approval(approval_id).status == "GRANTED"
            env = await orch.invoke("deploy", "run", {"t": 1},
                                    approval_id=approval_id, **base)
            assert env.ok and effects == [{"t": 1}]
            # Consumed event is auditable; rejected attempts leaked no
            # requester/digest into their events.
            types = [e.type for e in orch.events]
            assert "approval.consumed" in types and "approval.rejected" in types
            for e in orch.events:
                if e.type == "approval.rejected":
                    assert set(e.data) == {"code"}
        finally:
            await orch.close()
    run(scenario)


def test_other_actor_pending_handle_and_cross_tenant_indistinguishable():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            _, env = await h.invoke()
            approval_id = env["provenance"]["approval_id"]
            # Carol presents alice's *pending* handle: refused, pending kept.
            _, env = await h.invoke({**BODY, "approval_id": approval_id},
                                    token=CAROL)
            assert env["status"] == "failed"
            assert code_of(env) == "approval_actor_mismatch"
            assert h.orch.policy.get_approval(approval_id).status == "PENDING"
            await h.call("POST", f"/approvals/{approval_id}",
                         {"grant": True}, BOB)
            # Cross-tenant handle vs unknown handle: identical refusal.
            _, cross = await h.invoke({**BODY, "approval_id": approval_id},
                                      token=DAVE)
            _, unknown = await h.invoke(
                {**BODY, "approval_id": "apr_" + "f" * 32}, token=DAVE)
            assert cross["error"] == unknown["error"]
            assert code_of(cross) == "approval_not_found"
            assert "alice" not in json.dumps(cross)
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []
    run(scenario)


# ------------------------------------------------------------- scope games
def test_scope_separator_collision_cannot_steal_grant():
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    workflow_id="1:x", task_id="y")
            orch.approve(env.provenance["approval_id"], "bob")
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    workflow_id="1", task_id="x:1:y")
            assert env.status is ExecutionStatus.NEEDS_APPROVAL, env
            assert effects == []
            # The scoped owner still consumes by scope alone.
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    workflow_id="1:x", task_id="y")
            assert env.ok and effects == [{"t": 1}]
        finally:
            await orch.close()
    run(scenario)


def test_for_each_identical_items_each_need_their_own_approval():
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            orch.register(quick_manifest("gen", risk_class="low"),
                          lambda x: [7, 7])
            run_ = await orch.submit(
                {"tasks": [
                    {"id": "g", "capability": "gen"},
                    {"id": "d", "capability": "deploy", "depends_on": ["g"],
                     "for_each": {"$ref": "g.output"}, "input": {"t": 1}},
                ]}, actor="alice")
            approved = 0
            for _ in range(500):
                for a in orch.policy.approvals("PENDING"):
                    orch.approve(a.id, "bob")
                    approved += 1
                if run_.done.is_set():
                    break
                await asyncio.sleep(0.01)
            await orch.wait(run_.id, 5)
            assert run_.status.value == "SUCCEEDED", run_.to_dict()
            # Two identical items: two distinct approvals, two effects --
            # one grant never covers both items.
            assert approved == 2, approved
            assert effects == [{"t": 1}, {"t": 1}]
        finally:
            await orch.close()
    run(scenario)


# ------------------------------------------------------------ idempotency
def test_idempotency_conflict_with_handle_keeps_grant():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant(
                {**BODY, "idempotency_key": "k-1"})
            # Same key, different request, presenting the handle: 409 and
            # the grant is untouched.
            code, _ = await h.invoke(
                {"capability": "deploy", "input": {"target": "staging"},
                 "idempotency_key": "k-1", "approval_id": approval_id})
            assert code == 409
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []
            _, env = await h.invoke({**BODY, "idempotency_key": "k-1",
                                     "approval_id": approval_id})
            assert env["status"] == "succeeded" and effects == [{"target": "prod"}]
    run(scenario)


# ----------------------------------------------------------- invalid input
def test_invalid_input_under_granted_handle_does_not_burn_it():
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high", operations=[{
            "name": "run",
            "input_schema": {"type": "object", "required": ["target"]}}]),
            lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {"target": "prod"},
                                    actor="alice")
            approval_id = env.provenance["approval_id"]
            orch.approve(approval_id, "bob")
            env = await orch.invoke("deploy", "run", {}, actor="alice",
                                    approval_id=approval_id)
            assert env.status is ExecutionStatus.FAILED
            assert env.error.code == "invalid_input"
            assert orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []
            env = await orch.invoke("deploy", "run", {"target": "prod"},
                                    actor="alice", approval_id=approval_id)
            assert env.ok and effects == [{"target": "prod"}]
        finally:
            await orch.close()
    run(scenario)


def test_hostile_input_shapes_fail_as_envelopes_not_crashes():
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            # Huge int fingerprints instead of crashing the digest.
            env = await orch.invoke("deploy", "run", {"n": 10 ** 5000},
                                    actor="alice")
            assert env.status is ExecutionStatus.NEEDS_APPROVAL, env
            orch.approve(env.provenance["approval_id"], "bob")
            env = await orch.invoke("deploy", "run", {"n": 10 ** 5000},
                                    actor="alice",
                                    approval_id=env.provenance["approval_id"])
            assert env.ok
            # Deep nesting: failed envelope, no pending, no exception.
            deep: list = []
            cur = deep
            for _ in range(5000):
                nxt: list = []
                cur.append(nxt)
                cur = nxt
            env = await orch.invoke("deploy", "run", deep, actor="alice")
            assert env.status is ExecutionStatus.FAILED, env
            assert env.error.code == "invalid_input"
            assert orch.policy.approvals("PENDING") == []
        finally:
            await orch.close()
    run(scenario)


# ------------------------------------------------------- lifecycle restarts
def test_restart_without_handle_after_denied_used_expired():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            # Denied -> fresh pending without a handle.
            _, env = await h.invoke()
            denied = env["provenance"]["approval_id"]
            await h.call("POST", f"/approvals/{denied}", {"grant": False}, BOB)
            _, env = await h.invoke({**BODY, "approval_id": denied})
            assert code_of(env) == "approval_denied"
            _, env = await h.invoke()
            assert env["status"] == "needs_approval"
            second = env["provenance"]["approval_id"]
            assert second != denied
            # Used -> fresh pending without a handle.
            await h.call("POST", f"/approvals/{second}", {"grant": True}, BOB)
            _, env = await h.invoke({**BODY, "approval_id": second})
            assert env["status"] == "succeeded"
            _, env = await h.invoke({**BODY, "approval_id": second})
            assert code_of(env) == "approval_used"
            _, env = await h.invoke()
            assert env["status"] == "needs_approval"
            third = env["provenance"]["approval_id"]
            assert third not in (denied, second)
            # Expired grant -> no-handle retry creates a fresh pending,
            # it does not remind about the dead handle.
            await h.call("POST", f"/approvals/{third}", {"grant": True}, BOB)
            h.orch.policy.get_approval(third).expires_at = 0.0
            _, env = await h.invoke()
            assert env["status"] == "needs_approval"
            assert env["provenance"]["approval_id"] != third
            assert h.orch.policy.get_approval(third).status == "EXPIRED"
            assert effects == [{"target": "prod"}]
    run(scenario)


def test_grant_ttl_default_is_3600():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            before = time.time()
            approval_id = await h.request_and_grant()
            expires = h.orch.policy.get_approval(approval_id).expires_at
            assert expires is not None
            assert 3500 < expires - before <= 3601
    run(scenario)


def test_direct_pending_scope_is_none_and_workflow_scope_qualified():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            _, env = await h.invoke()
            appr = h.orch.policy.get_approval(env["provenance"]["approval_id"])
            assert appr.scope_task is None  # direct: handle is the scope
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: "done")
        try:
            run_ = await orch.submit(
                {"tasks": [{"id": "d", "capability": "deploy",
                            "input": {"t": 1}}]}, actor="alice")
            for _ in range(100):
                if orch.policy.approvals("PENDING"):
                    break
                await asyncio.sleep(0.01)
            appr = orch.policy.approvals("PENDING")[0]
            assert appr.scope_task != "d"  # qualified, not the bare task id
            assert run_.id in appr.scope_task
            orch.approve(appr.id, "bob", grant=False)
            await orch.wait(run_.id, 5)
        finally:
            await orch.close()
    run(scenario)
