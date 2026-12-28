"""A238-C-011 + A238-C-001: tenant isolation at execution/creation.

C-011: a capability restricted by ``permissions.tenants`` was hidden from
tenant B in the catalog but still executable by B through the explicit
``Registry.select`` path. The restriction must hold at selection/execution,
not only in listing -- including a caller-supplied ``query.tenant`` spoof
and workflow tasks naming the capability explicitly.

C-001: ``POST /workflows`` with a client ``id`` colliding with another
tenant's run returned that run in full (inputs, result, task outputs).
Decision: workflow ids stay in one global space (same-tenant resubmit is
idempotent), and a cross-tenant collision -- live run or checkpoint --
answers 404 ``workflow not found`` with no field of the other tenant's run.
C-002 (capability lifecycle ownership) is deliberately not covered here;
it stays with the RBAC branch of the audit-45 plan.
"""
import asyncio
import json
import urllib.error
import urllib.request

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.core.types import UAOError
from uao.core.registry import Query

TOKENS = ["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-b:bob:tenant-b:read+invoke+capability:write+capability:activate+approval:decide+stats:read"]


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
    orch = Orchestrator()
    orch.register(quick_manifest("upper", tags=["text"]), lambda s: s.upper(), shared=True)
    orch.register(quick_manifest("a-only", permissions={"tenants": ["tenant-a"]}),
                  lambda s: f"secret-for-{s}")
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


async def test_explicit_capability_respects_tenant_restriction():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        # Core selection: explicit id is tenant-filtered like search is.
        assert orch.registry.select(
            Query(capability_id="a-only", operation="run", tenant="tenant-b")) == []
        assert len(orch.registry.select(
            Query(capability_id="a-only", operation="run", tenant="tenant-a"))) == 1

        # B cannot execute A's restricted capability by explicit id...
        code, body = await call("POST", "/invoke",
                                {"capability": "a-only", "input": "x"}, token="tok-b")
        env = json.loads(body)
        assert env["status"] == "failed" and env["output"] is None
        assert "secret-for" not in body
        # ...nor by spoofing query.tenant in the request body...
        code, body = await call(
            "POST", "/invoke",
            {"input": "x",
             "query": {"capability_id": "a-only", "operation": "run",
                       "tenant": "tenant-a"}},
            token="tok-b")
        env = json.loads(body)
        assert env["status"] == "failed" and "secret-for" not in body
        # ...nor from a workflow task naming it explicitly.
        code, body = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "t", "capability": "a-only", "input": "x"}]},
             "wait": True},
            token="tok-b")
        assert code == 202
        run = json.loads(body)
        assert run["tenant"] == "tenant-b" and run["status"] == "FAILED"
        assert "secret-for" not in body

        # A still executes its own restricted capability every way.
        code, body = await call("POST", "/invoke",
                                {"capability": "a-only", "input": "x"}, token="tok-a")
        env = json.loads(body)
        assert env["status"] == "succeeded" and env["output"] == "secret-for-x"
        # Unrestricted capabilities stay shared.
        code, body = await call("POST", "/invoke",
                                {"capability": "upper", "input": "hi"}, token="tok-b")
        assert json.loads(body)["output"] == "HI"
    finally:
        await srv.stop()
        await orch.close()


async def test_cross_tenant_workflow_id_collision_denied():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        code, body = await call(
            "POST", "/workflows",
            {"id": "wf-shared", "inputs": {"text": "SECRET-A"}, "wait": True,
             "plan": {"tasks": [{"id": "a", "capability": "upper",
                                 "input": "SECRET-A"}]}},
            token="tok-a")
        assert code == 202
        a_run = json.loads(body)
        assert a_run["id"] == "wf-shared" and a_run["tenant"] == "tenant-a"
        assert a_run["result"] == {"a": "SECRET-A"}

        # B reusing A's id gets 404 and no field of A's run.
        code, body = await call(
            "POST", "/workflows",
            {"id": "wf-shared", "wait": True,
             "plan": {"tasks": [{"id": "b", "capability": "upper", "input": "hi"}]}},
            token="tok-b")
        assert code == 404
        assert "SECRET-A" not in body and "tenant-a" not in body
        assert "inputs" not in body and "result" not in body and "tasks" not in body

        # Same-tenant resubmit stays idempotent; B's own ids still work.
        code, body = await call(
            "POST", "/workflows",
            {"id": "wf-shared", "wait": True,
             "plan": {"tasks": [{"id": "a", "capability": "upper",
                                 "input": "SECRET-A"}]}},
            token="tok-a")
        assert code == 202 and json.loads(body)["id"] == "wf-shared"
        code, body = await call(
            "POST", "/workflows",
            {"id": "wf-b-own", "wait": True,
             "plan": {"tasks": [{"id": "b", "capability": "upper", "input": "hi"}]}},
            token="tok-b")
        assert code == 202
        b_run = json.loads(body)
        assert b_run["tenant"] == "tenant-b" and b_run["result"] == {"b": "HI"}
    finally:
        await srv.stop()
        await orch.close()


async def test_cross_tenant_checkpoint_id_collision_denied():
    # After a restart only the checkpoint remains; submitting its id as
    # another tenant must not overwrite (or read) the checkpoint.
    orch = Orchestrator()
    orch.register(quick_manifest("upper"), lambda s: s.upper(), shared=True)
    orch.store.put("workflow", "wf-ckpt", {"tenant": "tenant-a", "inputs": {"x": 1}})
    with pytest.raises(UAOError) as exc:
        await orch.submit({"tasks": [{"id": "b", "capability": "upper", "input": "hi"}]},
                          tenant="tenant-b", actor="bob", workflow_id="wf-ckpt")
    assert exc.value.code == "workflow_not_found"
    assert orch.store.get("workflow", "wf-ckpt")["tenant"] == "tenant-a"
    await orch.close()
