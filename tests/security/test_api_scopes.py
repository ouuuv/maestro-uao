"""A238-C-003: core API role scopes (ADR-0032).

Tokens carry explicit scopes (``token:actor:tenant:scope+scope``); every
route except /health requires exactly one, a missing scope is 403 with a
``security.scope_denied`` (or ``capability.*_denied``) audit event and no
state change, and the core re-checks scopes at registration, transition,
approval decision, invoke and submit. Registration by token enforces the
protocol risk floor. The anonymous loopback principal keeps every scope
(declared ق-2(ب) residual); there is no admin/wildcard/cross-tenant token.
"""
import asyncio
import json
import urllib.error
import urllib.request

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.api.server import ROUTE_SCOPES, required_scope
from uao.core.scopes import ALL_SCOPES
from uao.core.types import LifecycleState, UAOError

ALL = "read+invoke+capability:write+capability:activate+capability:inspect+approval:decide+stats:read"
TOKENS = [
    f"tok-admin:alice:tenant-a:{ALL}",
    "tok-reader:reader:tenant-a:read",
    "tok-invoker:invoker:tenant-a:invoke",
    "tok-writer:writer:tenant-a:read+capability:write",
    "tok-activator:activator:tenant-a:read+capability:activate+capability:inspect",
    "tok-approver:approver:tenant-a:read+approval:decide",
    "tok-stats:stats:tenant-a:stats:read",
    "tok-b:bob:tenant-b:read+invoke",
]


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


async def _serve(tokens=TOKENS):
    orch = Orchestrator()
    orch.register(quick_manifest("upper"), lambda s: s.upper())
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed")
    srv = APIServer(orch, port=0, tokens=tokens)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


async def _denied_events(base, token="tok-admin"):
    code, body = await asyncio.to_thread(
        _call, base, "GET", "/events?n=500", None, token)
    assert code == 200
    return [e for e in json.loads(body)["items"] if e["type"].endswith("_denied")]


# ------------------------------------------------------------------ parser
@pytest.mark.parametrize("entry", [
    "tok:alice:tenant-a",                    # old three-part form
    "tok:alice:tenant-a:",                   # empty scope field
    "tok:alice:tenant-a:read+",              # empty scope
    "tok:alice:tenant-a:+read",              # empty scope
    "tok:alice:tenant-a:read+read",          # duplicate scope
    "tok:alice:tenant-a:*",                  # wildcard scope
    "tok:alice:tenant-a:admin",              # admin scope does not exist
    "tok:alice:tenant-a:write",              # unknown scope
    "tok:alice:tenant-a:read:invoke",        # scopes are '+'-joined
    "tok:alice:*:read",                      # wildcard tenant
    "tok::tenant-a:read",                    # empty actor
    ":alice:tenant-a:read",                  # empty token
])
def test_scope_entry_refuses_startup(entry, monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    with pytest.raises(ValueError, match=r"token:actor:tenant:scope"):
        APIServer(Orchestrator(), port=0, tokens=[entry])


def test_duplicate_token_refuses_startup(monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    with pytest.raises(ValueError, match="duplicate"):
        APIServer(Orchestrator(), port=0,
                  tokens=["tok:alice:tenant-a:read", "tok:bob:tenant-a:invoke"])


def test_route_scope_table_is_complete():
    # Every documented route except /health maps to a real scope, and
    # required_scope agrees with the table on a concrete path per route.
    examples = {
        ("GET", "/stats"): ["stats"], ("GET", "/metrics"): ["metrics"],
        ("GET", "/capabilities"): ["capabilities"],
        ("GET", "/capabilities/{key}"): ["capabilities", "upper@1.0.0"],
        ("POST", "/capabilities"): ["capabilities"],
        ("POST", "/invoke"): ["invoke"],
        ("POST", "/workflows"): ["workflows"],
        ("GET", "/workflows"): ["workflows"],
        ("GET", "/workflows/{id}"): ["workflows", "wf_1"],
        ("POST", "/workflows/{id}/cancel"): ["workflows", "wf_1", "cancel"],
        ("POST", "/workflows/{id}/resume"): ["workflows", "wf_1", "resume"],
        ("GET", "/approvals"): ["approvals"],
        ("POST", "/approvals/{id}"): ["approvals", "apr_1"],
        ("GET", "/events"): ["events"],
    }
    assert set(ROUTE_SCOPES) == set(examples) | {
        ("POST", "/capabilities/{key}/state"),
        ("POST", "/capabilities/{key}/evidence")}
    for (method, route), parts in examples.items():
        assert required_scope(method, parts) == ROUTE_SCOPES[(method, route)]
        assert ROUTE_SCOPES[(method, route)] in ALL_SCOPES
    state = ["capabilities", "upper@1.0.0", "state"]
    assert required_scope("POST", state, {"to": "DISABLED"}) == "capability:write"
    assert required_scope("POST", state, {"to": "REVOKED"}) == "capability:write"
    assert required_scope("POST", state, {"to": "ACTIVE"}) == "capability:activate"
    assert required_scope("POST", state, {"to": "TESTED"}) == "capability:activate"
    evidence = ["capabilities", "upper@1.0.0", "evidence"]
    assert required_scope("POST", evidence, {"kind": "inspection"}) == "capability:inspect"
    assert required_scope("POST", evidence, {"kind": "approval"}) == "approval:decide"
    assert required_scope("POST", evidence, {"kind": "bogus"}) is None
    assert required_scope("GET", ["health"]) is None
    assert required_scope("GET", ["nope"]) is None


# ------------------------------------------------------------- route gates
async def test_read_scope_required_for_reads():
    orch, srv, base = await _serve()
    try:
        for path in ("/capabilities", "/capabilities/upper@1.0.0",
                     "/workflows", "/approvals", "/events"):
            code, _ = await asyncio.to_thread(_call, base, "GET", path, None, "tok-invoker")
            assert code == 403, path
        denied = await _denied_events(base)
        assert len(denied) == 5
        assert all(e["data"]["required_scope"] == "read" for e in denied)
        code, _ = await asyncio.to_thread(_call, base, "GET", "/capabilities", None, "tok-reader")
        assert code == 200
    finally:
        await srv.stop(); await orch.close()


async def test_invoke_scope_required_for_invoke_and_workflows():
    orch, srv, base = await _serve()
    try:
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/invoke",
            {"capability": "upper", "input": "hi"}, "tok-reader")
        assert code == 403
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "upper"}]}}, "tok-reader")
        assert code == 403
        assert orch.runs() == []  # no state changed
        # Own workflow: cancel/resume also need invoke.
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]}}, "tok-admin")
        wid = json.loads(body)["id"]
        for action in ("cancel", "resume"):
            code, _ = await asyncio.to_thread(
                _call, base, "POST", f"/workflows/{wid}/{action}", {}, "tok-reader")
            assert code == 403, action
        denied = await _denied_events(base)
        assert denied and all(e["data"]["required_scope"] == "invoke" for e in denied)
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/invoke",
            {"capability": "upper", "input": "hi"}, "tok-invoker")
        assert code == 200 and json.loads(body)["output"] == "HI"
    finally:
        await srv.stop(); await orch.close()


async def test_write_and_activate_scopes_are_separate():
    orch, srv, base = await _serve()
    try:
        man = quick_manifest("w-reg").to_dict()
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities", {"manifest": man}, "tok-activator")
        assert code == 403  # activate does not imply write
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities", {"manifest": man}, "tok-writer")
        assert code == 201
        # Upward transition needs activate, not write.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/w-reg@1.0.0/state",
            {"to": "QUARANTINED"}, "tok-writer")
        assert code == 200  # downward/safety: write suffices
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/w-reg@1.0.0/state",
            {"to": "INSPECTED"}, "tok-writer")
        assert code == 403
        assert orch.registry.get("w-reg@1.0.0").state is LifecycleState.QUARANTINED
        # Turning off needs write, not activate.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/upper@1.0.0/state",
            {"to": "DISABLED"}, "tok-activator")
        assert code == 403
        assert orch.registry.get("upper@1.0.0").state is LifecycleState.ACTIVE
        denied = await _denied_events(base)
        scopes = {e["data"].get("required_scope") for e in denied}
        assert {"capability:write", "capability:activate"} <= scopes
    finally:
        await srv.stop(); await orch.close()


async def test_approval_decide_scope_and_requester_separation():
    orch, srv, base = await _serve()
    try:
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]}}, "tok-admin")
        wid = json.loads(body)["id"]
        await asyncio.sleep(0.05)
        aid = orch.policy.approvals("PENDING")[0].id
        # Reader cannot decide; approval stays pending; denial audited.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/approvals/{aid}", {"grant": True}, "tok-reader")
        assert code == 403
        assert orch.policy.get_approval(aid).status == "PENDING"
        # Requester (alice) cannot decide her own request even with scope.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/approvals/{aid}", {"grant": True}, "tok-admin")
        assert code == 403
        assert orch.policy.get_approval(aid).status == "PENDING"
        # Another tenant's approval id is 404 even without the scope
        # (hiding before scope).
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/approvals/{aid}", {"grant": True}, "tok-b")
        assert code == 404
        denied = await _denied_events(base)
        assert any(e["data"].get("required_scope") == "approval:decide" for e in denied)
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/approvals/{aid}", {"grant": True}, "tok-approver")
        assert code == 200
        await orch.wait(wid, 2)
        assert orch.get_run(wid).status.value == "SUCCEEDED"
    finally:
        await srv.stop(); await orch.close()


async def test_stats_scope_required():
    orch, srv, base = await _serve()
    try:
        for path in ("/stats", "/metrics"):
            code, _ = await asyncio.to_thread(_call, base, "GET", path, None, "tok-reader")
            assert code == 403, path
            code, _ = await asyncio.to_thread(_call, base, "GET", path, None, "tok-stats")
            assert code == 200, path
        denied = await _denied_events(base)
        assert len(denied) == 2
        assert all(e["data"]["required_scope"] == "stats:read" for e in denied)
    finally:
        await srv.stop(); await orch.close()


async def test_hidden_capability_state_is_404_before_scope():
    orch, srv, base = await _serve()
    try:
        orch.register(quick_manifest("a-only", permissions={"tenants": ["tenant-a"]}),
                      lambda s: s, owner_tenant="tenant-a")
        # tok-b has read+invoke only: hiding answers 404, not scope 403,
        # and the audit event goes to the owner tenant only.
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/a-only@1.0.0/state",
            {"to": "DISABLED"}, "tok-b")
        assert code == 404 and "a-only" not in body
        denied = await _denied_events(base, token="tok-admin")
        assert any(e["actor"] == "bob" for e in denied)
        code, body = await asyncio.to_thread(
            _call, base, "GET", "/events?n=500", None, "tok-b")
        assert all(e["actor"] != "bob" or "a-only" not in json.dumps(e)
                   for e in json.loads(body)["items"])
    finally:
        await srv.stop(); await orch.close()


# --------------------------------------------------------------- risk floor
def _manifest(cap_id, protocol, risk):
    return quick_manifest(cap_id, protocol=protocol, risk_class=risk).to_dict()


async def test_risk_floor_rejects_self_declared_low_execution():
    orch, srv, base = await _serve()
    try:
        cases = [
            ("exec-low", "process-json-stdio", "low", 400),
            ("exec-med", "process-json-stdio", "medium", 400),
            ("exec-unassessed", "mcp-stdio", "unassessed", 400),
            ("net-low", "http-json", "low", 400),
            ("net-unassessed", "http-json", "unassessed", 400),
            ("py-unassessed", "python", "unassessed", 400),
            ("net-med", "http-json", "medium", 201),
            ("exec-high", "process-json-stdio", "high", 201),
            ("py-low", "python", "low", 201),
        ]
        for cap_id, protocol, risk, expected in cases:
            code, body = await asyncio.to_thread(
                _call, base, "POST", "/capabilities",
                {"manifest": _manifest(cap_id, protocol, risk)}, "tok-writer")
            assert code == expected, (cap_id, code, body)
            registered = f"{cap_id}@1.0.0" in {
                r.key for r in orch.registry.search(limit=100)}
            assert registered is (expected == 201), cap_id
        denied = await _denied_events(base)
        floor_denials = [e for e in denied if e["data"].get("reason") == "risk_below_floor"]
        assert len(floor_denials) == 6
    finally:
        await srv.stop(); await orch.close()


async def test_registrar_cannot_activate_own_gated_capability():
    orch, srv, base = await _serve()
    try:
        man = _manifest("gated-net", "http-json", "medium")
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/capabilities", {"manifest": man}, "tok-admin")
        assert code == 201
        manifest = orch.registry.manifest("gated-net@1.0.0")
        evidence = f"inspected [{manifest.digest}]"
        # Alice registered it; her activate scope does not let her mark
        # her own gated capability TESTED (separation by actor name).
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/gated-net@1.0.0/state",
            {"to": "QUARANTINED"}, "tok-admin")
        assert code == 200
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/gated-net@1.0.0/state",
            {"to": "INSPECTED"}, "tok-admin")
        assert code == 200
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/gated-net@1.0.0/state",
            {"to": "TESTED", "evidence_ref": evidence}, "tok-admin")
        assert code == 403
        # A fabricated digest-citing string from a second actor cannot
        # (A1378-C-003); a server-issued record by that actor can.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/gated-net@1.0.0/state",
            {"to": "TESTED", "evidence_ref": evidence}, "tok-activator")
        assert code == 403
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/gated-net@1.0.0/evidence",
            {"kind": "inspection", "note": "inspected"}, "tok-activator")
        assert code == 201
        record_id = json.loads(body)["record_id"]
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities/gated-net@1.0.0/state",
            {"to": "TESTED", "evidence_ref": record_id}, "tok-activator")
        assert code == 200
    finally:
        await srv.stop(); await orch.close()


# ---------------------------------------------------------------- core gate
async def test_core_rechecks_scopes_below_http():
    orch = Orchestrator()
    orch.register(quick_manifest("upper"), lambda s: s.upper())
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed")
    read_only = frozenset({"read"})
    with pytest.raises(UAOError) as e:
        orch.registry.register(quick_manifest("nope"), actor="alice",
                               owner_tenant="tenant-a", scopes=read_only)
    assert e.value.code == "scope_denied"
    with pytest.raises(UAOError) as e:
        orch.registry.transition("upper@1.0.0", LifecycleState.DISABLED,
                                 actor="alice", tenant="default", scopes=read_only)
    assert e.value.code == "scope_denied"
    with pytest.raises(UAOError) as e:
        await orch.invoke("upper", "run", "hi", scopes=read_only)
    assert e.value.code == "scope_denied"
    with pytest.raises(UAOError) as e:
        await orch.submit({"tasks": [{"id": "d", "capability": "upper"}]},
                          scopes=read_only)
    assert e.value.code == "scope_denied"
    run = await orch.submit({"tasks": [{"id": "d", "capability": "deploy"}]},
                            tenant="tenant-a", actor="alice",
                            scopes=frozenset({"invoke"}))
    await asyncio.sleep(0.05)
    aid = orch.policy.approvals("PENDING")[0].id
    with pytest.raises(UAOError) as e:
        orch.approve(aid, "approver", True, scopes=read_only)
    assert e.value.code == "scope_denied"
    assert orch.policy.get_approval(aid).status == "PENDING"
    orch.approve(aid, "approver", True, scopes=frozenset({"approval:decide"}))
    await orch.wait(run.id, 2)
    await orch.close()


async def test_anonymous_loopback_keeps_every_scope(monkeypatch):
    # Declared ق-2(ب) residual: local principal is fully scoped; C-003
    # closes in token mode, not absolutely.
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    orch, srv, base = await _serve(tokens=[])
    try:
        code, _ = await asyncio.to_thread(_call, base, "GET", "/stats")
        assert code == 200
        man = quick_manifest("local-reg").to_dict()
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/capabilities", {"manifest": man})
        assert code == 201
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/invoke", {"capability": "upper", "input": "hi"})
        assert code == 200 and json.loads(body)["output"] == "HI"
    finally:
        await srv.stop(); await orch.close()
