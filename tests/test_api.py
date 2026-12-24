import asyncio
import json
import urllib.request

from uao import Orchestrator, quick_manifest
from uao.api import APIServer


def _call(base, method, path, body=None, token=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


async def test_api_end_to_end():
    orch = Orchestrator()
    orch.register(quick_manifest("upper", tags=["text"]), lambda s: s.upper())
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed")
    srv = APIServer(orch, port=0, tokens=["tok-alice:alice:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-bob:bob:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read"])
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    try:
        assert (await call("GET", "/health"))[0] == 200
        assert (await call("GET", "/stats"))[0] == 401  # auth required
        code, body = await call("POST", "/invoke", {"capability": "upper", "input": "hi"}, token="tok-alice")
        assert code == 200 and json.loads(body)["output"] == "HI"
        code, body = await call("GET", "/capabilities?tag=text", token="tok-alice")
        assert [c["capability_id"] for c in json.loads(body)["items"]] == ["upper"]
        code, body = await call("POST", "/workflows", {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]}},
                                token="tok-alice")
        wid = json.loads(body)["id"]
        await asyncio.sleep(0.05)
        approvals = json.loads((await call("GET", "/approvals", token="tok-bob"))[1])["items"]
        assert len(approvals) == 1
        assert (await call("POST", f"/approvals/{approvals[0]['id']}", {"grant": True}, token="tok-alice"))[0] == 403
        assert (await call("POST", f"/approvals/{approvals[0]['id']}", {"grant": True}, token="tok-bob"))[0] == 200
        await orch.wait(wid, 2)
        wf = json.loads((await call("GET", f"/workflows/{wid}", token="tok-alice"))[1])
        assert wf["status"] == "SUCCEEDED" and wf["result"] == {"d": "deployed"}
        code, _ = await call("POST", "/capabilities/upper@1.0.0/state", {"to": "DISABLED", "reason": "test"},
                             token="tok-bob")
        assert code == 200
        body = json.loads((await call("POST", "/invoke", {"capability": "upper", "input": "x"}, token="tok-alice"))[1])
        assert body["status"] == "failed"
        metrics = (await call("GET", "/metrics", token="tok-alice"))[1]
        assert "uao_invocations_total" in metrics
        events = json.loads((await call("GET", f"/events?workflow={wid}", token="tok-alice"))[1])["items"]
        assert events[0]["type"] == "workflow.submitted"
    finally:
        await srv.stop()
        await orch.close()
