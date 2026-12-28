"""A23-H-003: tenant filtering on read/control paths after creation.

#53 bound the token to a tenant on the write path (/invoke, /workflows
creation). This covers everything after creation in api/server.py: a token
for tenant B must not see or control tenant A's workflows, events or
approvals -- cross-tenant ids answer 404, never 403, so existence is not
revealed. Capabilities are a shared catalog filtered by their manifest
``permissions.tenants`` restriction; /stats counts attributable to a tenant
are tenant-scoped; /metrics is a global aggregate with no tenant labels.
"""
import asyncio
import json
import urllib.error
import urllib.request

from uao import Orchestrator, quick_manifest
from uao.api import APIServer

TOKENS = ["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-a2:carol:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-b:bob:tenant-b:read+invoke+capability:write+capability:activate+approval:decide+stats:read"]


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
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed", shared=True)
    orch.register(quick_manifest("a-only", permissions={"tenants": ["tenant-a"]}),
                  lambda s: "secret")
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


async def test_cross_tenant_read_and_control_paths_are_404_or_empty():
    orch, srv, base = await _serve()

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        # Tenant A creates a workflow that parks on a pending approval.
        code, body = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]}}, token="tok-a")
        assert code == 202
        wid = json.loads(body)["id"]
        await asyncio.sleep(0.05)
        approvals = json.loads((await call("GET", "/approvals", token="tok-a"))[1])["items"]
        assert len(approvals) == 1 and approvals[0]["tenant"] == "tenant-a"
        aid = approvals[0]["id"]

        # B sees nothing of A's: lists empty, ids 404 (not 403).
        assert json.loads((await call("GET", "/workflows", token="tok-b"))[1])["items"] == []
        assert (await call("GET", f"/workflows/{wid}", token="tok-b"))[0] == 404
        assert (await call("POST", f"/workflows/{wid}/cancel", {}, token="tok-b"))[0] == 404
        assert (await call("POST", f"/workflows/{wid}/resume", {}, token="tok-b"))[0] == 404
        assert json.loads((await call("GET", "/approvals", token="tok-b"))[1])["items"] == []
        assert (await call("POST", f"/approvals/{aid}", {"grant": True}, token="tok-b"))[0] == 404
        b_events = json.loads((await call("GET", "/events?n=500", token="tok-b"))[1])["items"]
        assert b_events == []
        b_wf_events = json.loads(
            (await call("GET", f"/events?workflow={wid}", token="tok-b"))[1])["items"]
        assert b_wf_events == []
        # B's attempts changed nothing: approval still pending, run not canceled.
        assert orch.policy.get_approval(aid).status == "PENDING"
        assert orch.get_run(wid).status.value not in ("CANCELED", "SUCCEEDED", "FAILED")

        # Tenant-scoped stats: B counts none of A's workflows/approvals.
        b_stats = json.loads((await call("GET", "/stats", token="tok-b"))[1])
        assert b_stats["workflows"] == 0 and b_stats["pending_approvals"] == 0
        a_stats = json.loads((await call("GET", "/stats", token="tok-a"))[1])
        assert a_stats["workflows"] == 1 and a_stats["pending_approvals"] == 1

        # Capabilities: shared catalog, tenant-restricted entries hidden from B.
        b_caps = [c["capability_id"] for c in
                  json.loads((await call("GET", "/capabilities?limit=100", token="tok-b"))[1])["items"]]
        assert "upper" in b_caps and "a-only" not in b_caps
        assert (await call("GET", "/capabilities/a-only@1.0.0", token="tok-b"))[0] == 404
        a_caps = [c["capability_id"] for c in
                  json.loads((await call("GET", "/capabilities?limit=100", token="tok-a"))[1])["items"]]
        assert "a-only" in a_caps
        assert (await call("GET", "/capabilities/a-only@1.0.0", token="tok-a"))[0] == 200

        # A sees and controls everything of its own.
        a_list = json.loads((await call("GET", "/workflows", token="tok-a"))[1])["items"]
        assert [w["id"] for w in a_list] == [wid]
        assert (await call("GET", f"/workflows/{wid}", token="tok-a"))[0] == 200
        a_events = json.loads((await call("GET", f"/events?workflow={wid}", token="tok-a"))[1])["items"]
        assert a_events and all(e["tenant"] == "tenant-a" for e in a_events)
        # Same-tenant second actor decides; the workflow then completes.
        assert (await call("POST", f"/approvals/{aid}", {"grant": True}, token="tok-a2"))[0] == 200
        await orch.wait(wid, 2)
        wf = json.loads((await call("GET", f"/workflows/{wid}", token="tok-a"))[1])
        assert wf["status"] == "SUCCEEDED"
        # Resume of A's own finished run is not a 404.
        assert (await call("POST", f"/workflows/{wid}/resume", {}, token="tok-a"))[0] == 202
        assert (await call("POST", f"/workflows/{wid}/resume", {}, token="tok-b"))[0] == 404
        # Lifecycle events are attributed to the run's tenant, not "default":
        # A sees its own resume event, B still sees nothing.
        a_events = json.loads((await call("GET", f"/events?workflow={wid}", token="tok-a"))[1])["items"]
        assert any(e["type"] == "workflow.resumed" for e in a_events)
        assert json.loads((await call("GET", "/events?n=500", token="tok-b"))[1])["items"] == []
    finally:
        await srv.stop()
        await orch.close()
