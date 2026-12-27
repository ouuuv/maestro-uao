"""A-01 (audit-238 executor directive): comprehensive tenant-leak matrix.

One matrix over *every* route in ``api/server.py``: tenant A creates a
workflow, a pending approval and tenant-restricted capabilities; tenant B
probes each read/control/execution route and must get 404 / an empty list /
a denial, with no field of A's data in any response. A must still see and
control everything of its own.

New-route guard: the route inventory is derived from the code, not from
this file -- the module docstring's endpoint list, the set of path segments
compared against ``parts`` in ``_route`` (AST), and the number of
``parts``-comparison branches are all pinned against the covered set below.
Adding a route (documented or not) without adding a B-probe here fails
``test_route_inventory_is_fully_covered``.

Role scopes (C-003, ADR-0032): B's token carries only ``read+invoke``,
so registration and /stats//metrics answer B 403 with a scope-denied
audit event on B's own record, and the flipped test below pins that a
token without ``capability:write`` cannot register. A tenant-*restricted*
capability is hidden from B on every path including lifecycle state
(404 + audit event visible to A), hiding before scope. Declared
residuals: the anonymous loopback principal carries every scope
(ق-2(ب)), and /metrics aggregates stay global for ``stats:read``
holders.
"""
import ast
import asyncio
import json
import pathlib
import re
import urllib.error
import urllib.request


from uao import Orchestrator, quick_manifest
from uao.api import APIServer

TOKENS = ["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read",
          "tok-a2:carol:tenant-a:read+approval:decide",
          "tok-b:bob:tenant-b:read+invoke"]
SERVER_PY = pathlib.Path(__file__).resolve().parents[2] / "src" / "uao" / "api" / "server.py"

#: Every route the matrix probes with tenant B's token. The inventory test
#: proves this equals the routes actually implemented in server.py.
COVERED_ROUTES = {
    ("GET", "/health"), ("GET", "/stats"), ("GET", "/metrics"),
    ("GET", "/capabilities"), ("GET", "/capabilities/{key}"),
    ("POST", "/capabilities"), ("POST", "/capabilities/{key}/state"),
    ("POST", "/capabilities/{key}/evidence"),
    ("POST", "/invoke"), ("POST", "/workflows"), ("GET", "/workflows"),
    ("GET", "/workflows/{id}"), ("POST", "/workflows/{id}/cancel"),
    ("POST", "/workflows/{id}/resume"), ("GET", "/approvals"),
    ("POST", "/approvals/{id}"), ("GET", "/events"),
}
KNOWN_SEGMENTS = {"approvals", "cancel", "capabilities", "events", "evidence",
                  "health", "invoke", "metrics", "resume", "state", "stats",
                  "workflows"}
# AST count of `parts`-comparison branches in _route at audit-238 A-01
# introduction. A new branch changes it and forces a coverage decision.
KNOWN_PARTS_BRANCHES = 23


def test_route_inventory_is_fully_covered():
    src = SERVER_PY.read_text()
    tree = ast.parse(src)
    doc_routes = {(m, p.split("?")[0]) for m, p in
                  re.findall(r"^(GET|POST)\s+(/\S+)", ast.get_docstring(tree), re.M)}
    assert doc_routes == COVERED_ROUTES, (
        f"documented routes {sorted(doc_routes)} != covered {sorted(COVERED_ROUTES)}: "
        "add a tenant-B probe for the new route (A-01)")
    route_fn = next(n for n in ast.walk(tree)
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == "_route")
    segments, branches = set(), 0
    for node in ast.walk(route_fn):
        if isinstance(node, ast.Compare) and "id='parts'" in ast.dump(node):
            branches += 1
            segments |= {c.value for c in ast.walk(node)
                         if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    assert segments == KNOWN_SEGMENTS, (
        f"path segments in _route {sorted(segments)} != known {sorted(KNOWN_SEGMENTS)}: "
        "a new route segment needs a tenant-B probe (A-01)")
    assert branches == KNOWN_PARTS_BRANCHES, (
        f"_route has {branches} parts-comparison branches, expected "
        f"{KNOWN_PARTS_BRANCHES}: a route branch was added/removed -- "
        "extend the A-01 matrix and update this pin deliberately")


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
    orch.register(quick_manifest("upper"), lambda s: s.upper())
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed")
    orch.register(quick_manifest("a-only", permissions={"tenants": ["tenant-a"]}),
                  lambda s: f"SECRET-A-OUTPUT-{s}", owner_tenant="tenant-a")
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


async def test_tenant_b_leaks_nothing_on_any_route():
    orch, srv, base = await _serve()
    probed: set[tuple[str, str]] = set()

    async def call(method, path, body=None, token="tok-b", route=None, forbid=()):
        code, text = await asyncio.to_thread(_call, base, method, path, body, token)
        if token == "tok-b" and route is not None:
            probed.add(route)
            for marker in forbid:
                assert marker not in text, f"{route} leaked {marker!r} to tenant B: {text[:300]}"
        return code, text

    try:
        # ---- tenant A creates: workflow + pending approval + restricted caps
        code, body = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]},
             "inputs": {"note": "SECRET-A-INPUT"}}, token="tok-a")
        assert code == 202
        wid = json.loads(body)["id"]
        await asyncio.sleep(0.05)
        aid = json.loads((await call("GET", "/approvals", token="tok-a"))[1])["items"][0]["id"]
        man = quick_manifest("a-reg", permissions={"tenants": ["tenant-a"]}).to_dict()
        assert (await call("POST", "/capabilities", {"manifest": man}, token="tok-a"))[0] == 201
        code, body = await call("POST", "/invoke",
                                {"capability": "a-only", "input": "x"}, token="tok-a")
        assert json.loads(body)["output"] == "SECRET-A-OUTPUT-x"
        markers = (wid, aid, "a-only", "a-reg", "SECRET-A", "tenant-a")

        # ---- B read paths: 404 / empty / no A fields
        code, body = await call("GET", "/health", route=("GET", "/health"), forbid=markers)
        assert code == 200 and json.loads(body) == {"status": "ok"}
        code, body = await call("GET", "/stats", route=("GET", "/stats"), forbid=markers)
        assert code == 403  # B has no stats:read scope (C-003)
        code, body = await call("GET", "/metrics", route=("GET", "/metrics"), forbid=markers)
        assert code == 403  # global aggregates still need stats:read
        code, body = await call("GET", "/capabilities?limit=100",
                                route=("GET", "/capabilities"), forbid=markers)
        assert {c["capability_id"] for c in json.loads(body)["items"]} == {"upper", "deploy"}
        for key in ("a-only@1.0.0", "a-reg@1.0.0"):
            code, _ = await call("GET", f"/capabilities/{key}",
                                 route=("GET", "/capabilities/{key}"), forbid=markers)
            assert code == 404
        code, body = await call("GET", "/workflows", route=("GET", "/workflows"), forbid=markers)
        assert json.loads(body)["items"] == []
        code, _ = await call("GET", f"/workflows/{wid}",
                             route=("GET", "/workflows/{id}"), forbid=markers)
        assert code == 404
        code, body = await call("GET", "/approvals", route=("GET", "/approvals"), forbid=markers)
        assert json.loads(body)["items"] == []
        code, body = await call("GET", "/events?n=500", route=("GET", "/events"), forbid=markers)
        b_events = json.loads(body)["items"]
        assert b_events and all(e["tenant"] == "tenant-b" for e in b_events)
        assert {e["type"] for e in b_events} == {"security.scope_denied"}
        code, body = await call("GET", f"/events?workflow={wid}", forbid=markers)
        assert json.loads(body)["items"] == []

        # ---- B control paths on A's ids: 404, nothing changes
        code, _ = await call("POST", f"/workflows/{wid}/cancel", {},
                             route=("POST", "/workflows/{id}/cancel"), forbid=markers)
        assert code == 404
        code, _ = await call("POST", f"/workflows/{wid}/resume", {},
                             route=("POST", "/workflows/{id}/resume"), forbid=markers)
        assert code == 404
        code, _ = await call("POST", f"/approvals/{aid}", {"grant": True},
                             route=("POST", "/approvals/{id}"), forbid=markers)
        assert code == 404
        assert orch.policy.get_approval(aid).status == "PENDING"
        code, _ = await call("POST", "/capabilities/a-only@1.0.0/state",
                             {"to": "DISABLED", "reason": "b-attack"},
                             route=("POST", "/capabilities/{key}/state"), forbid=markers)
        assert code == 404
        assert orch.registry.get("a-only@1.0.0").state.value == "ACTIVE"
        code, _ = await call("POST", "/capabilities/a-only@1.0.0/evidence",
                             {"kind": "inspection", "note": "b-attack"},
                             route=("POST", "/capabilities/{key}/evidence"),
                             forbid=markers)
        assert code == 404  # hidden capability: evidence route hides too
        assert orch.registry._evidence == {}
        # The denied attempt is audited to A (victim-visible), not to B.
        code, body = await call("GET", "/events?type=capability.state_change_denied", token="tok-a")
        denied = json.loads(body)["items"]
        assert len(denied) == 1 and denied[0]["actor"] == "bob"
        assert denied[0]["data"]["attempted_by_tenant"] == "tenant-b"
        code, body = await call("GET", "/events?n=500", forbid=markers)
        # Only B's own scope-denied events; the hidden-capability denial
        # above is audited to A only and never appears here.
        assert all(e["tenant"] == "tenant-b" for e in json.loads(body)["items"])

        # ---- B execution paths: restricted capability never runs for B
        for payload in ({"capability": "a-only", "input": "x"},
                        {"input": "x", "query": {"capability_id": "a-only",
                                                  "operation": "run", "tenant": "tenant-a"}}):
            code, body = await call("POST", "/invoke", payload,
                                    route=("POST", "/invoke"), forbid=("SECRET-A", wid, aid))
            env = json.loads(body)
            assert env["status"] == "failed" and env["output"] is None
        code, _ = await call("POST", "/invoke",
                             {"capability": "upper", "input": "x", "tenant": "tenant-a"},
                             forbid=markers)
        assert code == 403  # body tenant cannot override the token's
        code, body = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "t", "capability": "a-only", "input": "x"}]},
             "wait": True},
            route=("POST", "/workflows"), forbid=("SECRET-A", wid, aid))
        assert code == 202 and json.loads(body)["status"] == "FAILED"
        code, body = await call(
            "POST", "/workflows",
            {"id": wid, "plan": {"tasks": [{"id": "t", "capability": "upper",
                                             "input": "x"}]}, "wait": True},
            forbid=("SECRET-A", aid, "tenant-a"))
        assert code == 404  # id collision reveals nothing of A's run
        # B's own work still works (isolation, not a broken API for B).
        code, body = await call("POST", "/invoke", {"capability": "upper", "input": "hi"})
        assert json.loads(body)["output"] == "HI"

        # ---- B write path (C-003): read+invoke cannot register.
        b_man = quick_manifest("b-reg").to_dict()
        code, body = await call("POST", "/capabilities", {"manifest": b_man},
                                route=("POST", "/capabilities"), forbid=markers)
        assert code == 403
        assert "b-reg@1.0.0" not in {r.key for r in orch.registry.search(limit=100)}

        assert probed == COVERED_ROUTES, (
            f"routes not probed by B: {sorted(COVERED_ROUTES - probed)}")

        # ---- A still sees and controls everything of its own
        code, body = await call("GET", "/workflows", token="tok-a")
        assert wid in [w["id"] for w in json.loads(body)["items"]]
        assert (await call("GET", f"/workflows/{wid}", token="tok-a"))[0] == 200
        code, body = await call("GET", "/capabilities?limit=100", token="tok-a")
        assert {"a-only", "a-reg"} <= {c["capability_id"]
                                        for c in json.loads(body)["items"]}
        assert (await call("GET", "/capabilities/a-only@1.0.0", token="tok-a"))[0] == 200
        code, body = await call("GET", "/stats", token="tok-a")
        st = json.loads(body)
        assert st["workflows"] == 1 and st["pending_approvals"] == 1
        code, body = await call("GET", f"/events?workflow={wid}", token="tok-a")
        events = json.loads(body)["items"]
        assert events and all(e["tenant"] == "tenant-a" for e in events)
        # Same-tenant second actor decides the approval; workflow completes.
        assert (await call("POST", f"/approvals/{aid}", {"grant": True},
                           token="tok-a2"))[0] == 200
        await orch.wait(wid, 2)
        assert orch.get_run(wid).status.value == "SUCCEEDED"
    finally:
        await srv.stop()
        await orch.close()


async def test_b_token_without_write_scope_cannot_register():
    # Flipped from strict-xfail when C-003 landed (ADR-0032): B carries
    # read+invoke only, so registration is 403, nothing is registered,
    # and the denial is audited on B's own /events.
    orch, srv, base = await _serve()
    try:
        man = quick_manifest("b-reg").to_dict()
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities", {"manifest": man}, "tok-b")
        assert code == 403
        assert "b-reg@1.0.0" not in {r.key for r in orch.registry.search(limit=100)}
        code, body = await asyncio.to_thread(
            _call, base, "GET", "/events?type=security.scope_denied", None, "tok-b")
        denied = json.loads(body)["items"]
        assert denied and denied[-1]["data"]["required_scope"] == "capability:write"
    finally:
        await srv.stop()
        await orch.close()


async def test_b_cannot_disable_unrestricted_capability_it_does_not_own():
    orch, srv, base = await _serve()
    try:
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/upper@1.0.0/state",
            {"to": "DISABLED"}, "tok-b")
        assert code in (403, 404)
        assert orch.registry.get("upper@1.0.0").state.value == "ACTIVE"
    finally:
        await srv.stop()
        await orch.close()
