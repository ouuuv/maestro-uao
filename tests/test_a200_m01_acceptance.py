"""A200-M-01 acceptance: high-risk approval over HTTP /invoke is usable.

Design option C with the full binding bundle, as approved: the client
echoes the server-issued ``approval_id`` (HTTP body field /
``invoke(..., approval_id=...)``) and the grant is consumed only by the
same tenant+actor presenting the exact approved request
(capability@version, operation, canonical input+context digest), exactly
once. A retry without the handle never consumes and never accumulates
pendings; unknown/denied/used/expired handles fail explicitly with an
``approval_*`` code. A13-A16/A18 pin the adjacent hardening (actor
binding, workflow-qualified scope, context/type-canonical digest, input
contract before approval). The former repro scenarios (grant could never
be consumed; echoing ids was ignored; idempotency key did not stabilise
the task) are flipped in test_a200_m01_hostile.py.
"""
import asyncio
import json
import urllib.error
import urllib.request

from uao import ExecutionStatus, Orchestrator, quick_manifest
from uao.api import APIServer

# Fake test tokens, assembled so no credential-shaped literal sits in source.
ALICE = "tok-" + "alice"    # requester, tenant default
BOB = "tok-" + "bob"        # approver,  tenant default
CAROL = "tok-" + "carol"    # other actor, tenant default
DAVE = "tok-" + "dave"      # actor in tenant "other"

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
                           lambda x: effects.append(x) or {"deployed": x})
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


# --------------------------------------------------------------------- A1-A3
def test_a1_echoed_approval_id_consumes_grant_exactly_once():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            code, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert code == 200 and env["status"] == "succeeded", env
            assert effects == [{"target": "prod"}]
            assert h.orch.policy.get_approval(approval_id).status == "USED"
    run(scenario)


def test_a2_replaying_a_used_approval_id_does_not_run_again():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] == "succeeded"
            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] != "succeeded", env
            assert effects == [{"target": "prod"}]
    run(scenario)


def test_a3_retry_without_approval_id_dedupes_pending_and_never_consumes():
    """Option C semantics: identical retries before a decision return the same
    pending approval (no accumulation); after the grant, a retry that does
    not present the approval_id must not consume it (that would be option B)."""
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            _, env1 = await h.invoke()
            _, env2 = await h.invoke()
            assert env1["status"] == env2["status"] == "needs_approval"
            approval_id = env1["provenance"]["approval_id"]
            assert env2["provenance"]["approval_id"] == approval_id
            assert len(h.orch.policy.approvals("PENDING")) == 1

            await h.call("POST", f"/approvals/{approval_id}",
                         {"grant": True}, BOB)
            _, env = await h.invoke()  # no approval_id presented
            assert env["status"] == "needs_approval", env
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []

            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] == "succeeded" and effects == [{"target": "prod"}]
    run(scenario)


# --------------------------------------------------------------------- A4-A6
def test_a4_other_actor_same_tenant_cannot_consume_the_grant():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            _, env = await h.invoke({**BODY, "approval_id": approval_id},
                                    token=CAROL)
            assert env["status"] != "succeeded", env
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []
            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] == "succeeded"
    run(scenario)


def test_a5_other_tenant_cannot_consume_or_probe_the_grant():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            code, env = await h.invoke({**BODY, "approval_id": approval_id},
                                       token=DAVE)
            assert env.get("status") != "succeeded", env
            # Existence/ownership of another tenant's approval is not revealed
            # beyond a generic refusal (no requester/digest echo).
            assert "alice" not in json.dumps(env)
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []
    run(scenario)


def test_a6_altered_input_with_approval_id_is_refused_and_grant_kept():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            altered = {"capability": "deploy", "input": {"target": "staging"},
                       "approval_id": approval_id}
            _, env = await h.invoke(altered)
            assert env["status"] != "succeeded", env
            assert h.orch.policy.get_approval(approval_id).status == "GRANTED"
            assert effects == []
            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] == "succeeded"
    run(scenario)


# --------------------------------------------------------------------- A7-A9
def test_a7_unknown_approval_id_is_an_explicit_failure_not_a_new_pending():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            code, env = await h.invoke({**BODY, "approval_id": "apr_" + "0" * 32})
            assert env.get("status") == "failed" or code >= 400, (code, env)
            assert h.orch.policy.approvals("PENDING") == []
            assert effects == []
    run(scenario)


def test_a8_presenting_a_pending_approval_id_returns_the_same_pending():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            _, env = await h.invoke()
            approval_id = env["provenance"]["approval_id"]
            _, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env["status"] == "needs_approval", env
            assert env["provenance"]["approval_id"] == approval_id
            assert len(h.orch.policy.approvals("PENDING")) == 1
            assert effects == []
    run(scenario)


def test_a9_presenting_a_denied_approval_id_fails_explicitly():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            _, env = await h.invoke()
            approval_id = env["provenance"]["approval_id"]
            await h.call("POST", f"/approvals/{approval_id}",
                         {"grant": False}, BOB)
            code, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env.get("status") == "failed" or code >= 400, (code, env)
            assert h.orch.policy.approvals("PENDING") == []
            assert effects == []
    run(scenario)


def test_a17_presenting_an_expired_grant_fails_explicitly():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            h.orch.policy.get_approval(approval_id).expires_at = 0.0
            code, env = await h.invoke({**BODY, "approval_id": approval_id})
            assert env.get("status") == "failed" or code >= 400, (code, env)
            assert effects == []
    run(scenario)


# ------------------------------------------------------------------ A10-A12
def test_a10_concurrent_retries_consume_the_grant_once():
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            approval_id = await h.request_and_grant()
            body = {**BODY, "approval_id": approval_id}
            results = await asyncio.gather(h.invoke(body), h.invoke(body))
            statuses = sorted(env["status"] for _, env in results)
            assert statuses.count("succeeded") == 1, statuses
            assert effects == [{"target": "prod"}]
    run(scenario)


def test_a11_idempotency_key_and_approval_id_compose():
    """First call needs approval (not cached); retry with approval_id runs;
    replaying the idempotency key returns the cached result with no second
    effect and no second approval."""
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            body = {**BODY, "idempotency_key": "deploy-prod-1"}
            _, env = await h.invoke(body)
            assert env["status"] == "needs_approval"
            approval_id = env["provenance"]["approval_id"]
            await h.call("POST", f"/approvals/{approval_id}",
                         {"grant": True}, BOB)
            _, env = await h.invoke({**body, "approval_id": approval_id})
            assert env["status"] == "succeeded", env
            _, env = await h.invoke(body)  # replay: cached, no approval needed
            assert env["status"] == "succeeded", env
            assert effects == [{"target": "prod"}]
    run(scenario)


def test_a12_python_invoke_accepts_approval_id():
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice")
            assert env.status is ExecutionStatus.NEEDS_APPROVAL
            approval_id = env.provenance["approval_id"]
            orch.approve(approval_id, "bob")
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    approval_id=approval_id)
            assert env.ok and effects == [{"t": 1}]
        finally:
            await orch.close()
    run(scenario)


# ------------------------------------------------- A13-A16 adjacent hardening
def test_a13_legacy_task_id_path_is_actor_bound():
    """Today any actor in the tenant who knows/guesses the task_id consumes
    alice's grant. The fix must bind consumption to the requester."""
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {"t": 1},
                                    actor="alice", task_id="t-1")
            orch.approve(env.provenance["approval_id"], "bob")
            env = await orch.invoke("deploy", "run", {"t": 1},
                                    actor="carol", task_id="t-1")
            assert env.status is ExecutionStatus.NEEDS_APPROVAL, env
            assert effects == []
        finally:
            await orch.close()
    run(scenario)


def test_a14_scope_is_workflow_qualified_not_bare_task_id():
    """Today scope_task is the bare plan task id, so workflow wf2's task "d"
    consumes the grant issued for wf1's task "d" (same tenant/actor/input)."""
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    workflow_id="wf1", task_id="d")
            orch.approve(env.provenance["approval_id"], "bob")
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    workflow_id="wf2", task_id="d")
            assert env.status is ExecutionStatus.NEEDS_APPROVAL, env
            assert effects == []
        finally:
            await orch.close()
    run(scenario)


def test_a15_context_is_bound_into_the_approved_digest():
    """Context reaches the connector (ctx.context_snapshot) but is not in
    input_digest today, so an approved call can be replayed under a different
    context."""
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    task_id="t-1", context={"mode": "safe"})
            orch.approve(env.provenance["approval_id"], "bob")
            env = await orch.invoke("deploy", "run", {"t": 1}, actor="alice",
                                    task_id="t-1", context={"mode": "danger"})
            assert env.status is ExecutionStatus.NEEDS_APPROVAL, env
            assert effects == []
        finally:
            await orch.close()
    run(scenario)


def test_a16_digest_is_type_canonical():
    """input_digest uses json.dumps(default=str): {"x": (1, 2)} and
    {"x": [1, 2]} hash identically today. Reuse request_fingerprint's
    type-tagged canonical form."""
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {"x": (1, 2)},
                                    actor="alice", task_id="t-1")
            orch.approve(env.provenance["approval_id"], "bob")
            env = await orch.invoke("deploy", "run", {"x": [1, 2]},
                                    actor="alice", task_id="t-1")
            assert env.status is ExecutionStatus.NEEDS_APPROVAL, env
            assert effects == []
        finally:
            await orch.close()
    run(scenario)


def test_a18_invalid_input_never_requests_or_burns_an_approval():
    """Adjacent lifecycle flaw: input-contract validation runs after policy,
    so today an invalid high-risk call requests approval, and consuming the
    grant then fails validation with the grant already USED. Validation must
    precede approval request/consumption."""
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high", operations=[{
            "name": "run",
            "input_schema": {"type": "object", "required": ["target"]}}]),
            lambda x: effects.append(x) or "done")
        try:
            env = await orch.invoke("deploy", "run", {}, actor="alice",
                                    task_id="t-1")
            assert env.status is ExecutionStatus.FAILED, env
            assert orch.policy.approvals("PENDING") == []
            assert effects == []
        finally:
            await orch.close()
    run(scenario)


# ------------------------------------------------------- regression guards
def test_guard_workflow_approval_still_works():
    """Passes today; must keep passing (workflow waiter + re-invoke)."""
    async def scenario():
        effects = []
        orch = Orchestrator()
        orch.register(quick_manifest("deploy", risk_class="high"),
                      lambda x: effects.append(x) or "done")
        try:
            run_ = await orch.submit(
                {"tasks": [{"id": "d", "capability": "deploy",
                            "input": {"t": 1}}]}, actor="alice")
            for _ in range(100):
                if orch.policy.approvals("PENDING"):
                    break
                await asyncio.sleep(0.01)
            orch.approve(orch.policy.approvals("PENDING")[0].id, "bob")
            await orch.wait(run_.id, 5)
            assert run_.tasks["d"].output == "done" and effects == [{"t": 1}]
        finally:
            await orch.close()
    run(scenario)


def test_guard_requester_cannot_self_approve_over_http():
    """Passes today; must keep passing."""
    async def scenario():
        effects = []
        async with Harness(effects) as h:
            _, env = await h.invoke()
            approval_id = env["provenance"]["approval_id"]
            code, _ = await h.call("POST", f"/approvals/{approval_id}",
                                   {"grant": True}, ALICE)
            assert code == 403
            assert effects == []
    run(scenario)
