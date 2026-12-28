"""A1378-C-001/C-002: fail-closed tenant visibility + operator SSRF policy.

C-001: absent ``permissions.tenants`` used to mean *all* tenants, so any
read+invoke tenant could list, read and invoke another tenant's
capability. Now visibility is owner-or-explicitly-listed (plus an
operator-only ``shared`` flag host code sets at registration; a manifest
cannot self-share). ``default``-owned built-ins are NOT auto-shared.

C-002: ``permissions.network.allow_private`` in the registrar's own
manifest used to grant private-network access. Now it is a request: a
private target also needs an explicit operator ``host:port`` entry
(``OrchestratorConfig.operator_network_allow``). Metadata/link-local
stay blocked even with an operator entry. Manifest ``allow_ports``
likewise no longer widens public ports by itself.
"""
import asyncio
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from uao import Orchestrator, OrchestratorConfig, parse_manifest, quick_manifest
from uao.adapters.http import guard_url
from uao.api import APIServer
from uao.core import registry as _registry
from uao.core.registry import CapabilityRegistry, Query

visible_to = getattr(_registry, "visible_to", lambda rec, tenant: True)
from uao.core.types import ErrorCategory, UAOError

TOKENS = [
    "tok-a:alice:acme:read+invoke+capability:write+capability:activate+stats:read",
    "tok-c:carol:other:read+invoke+stats:read",
]


def _orch_with_acme_cap(**manifest_kw):
    orch = Orchestrator()
    orch.register(quick_manifest("acme-tool", **manifest_kw),
                  lambda s: str(s).upper(), owner_tenant="acme", actor="alice")
    return orch


# ------------------------------------------------------------------- C-001
async def test_cross_tenant_invoke_of_unshared_capability_is_denied():
    orch = _orch_with_acme_cap()
    env = await orch.invoke("acme-tool", "run", "hi", tenant="other", actor="carol")
    assert not env.ok
    assert env.output is None
    # Owner still invokes.
    env = await orch.invoke("acme-tool", "run", "hi", tenant="acme", actor="alice")
    assert env.ok and env.output == "HI"


async def test_unshared_capability_hidden_from_list_count_and_select():
    orch = _orch_with_acme_cap()
    reg = orch.registry
    items, total, _ = reg.search_visible("other")
    assert items == [] and total == 0
    assert reg.count_visible("other") == 0
    assert reg.count_visible("acme") == 1
    # Explicit selection and query selection both refuse.
    assert reg.select(Query(capability_id="acme-tool", tenant="other")) == []
    assert reg.select(Query(operation="run", tenant="other")) == []
    assert len(reg.select(Query(capability_id="acme-tool", tenant="acme"))) == 1
    # Filtered search path too.
    items, total, _ = reg.search_visible("other", text="acme")
    assert items == [] and total == 0


async def test_explicit_tenants_share_still_works():
    orch = _orch_with_acme_cap(permissions={"tenants": ["other"]})
    env = await orch.invoke("acme-tool", "run", "hi", tenant="other", actor="carol")
    assert env.ok and env.output == "HI"
    assert orch.registry.count_visible("other") == 1
    assert orch.registry.count_visible("third") == 0
    env = await orch.invoke("acme-tool", "run", "hi", tenant="third", actor="x")
    assert not env.ok


async def test_default_owned_builtin_not_auto_shared_but_operator_shared_is():
    orch = Orchestrator()
    orch.register(quick_manifest("builtin-tool"), lambda s: "ok")  # owner default
    env = await orch.invoke("builtin-tool", "run", None, tenant="acme", actor="alice")
    assert not env.ok
    env = await orch.invoke("builtin-tool", "run", None, tenant="default", actor="local")
    assert env.ok
    # Operator (host code) explicitly shares: visible to every tenant.
    orch.register(quick_manifest("shared-tool"), lambda s: "ok", shared=True)
    env = await orch.invoke("shared-tool", "run", None, tenant="acme", actor="alice")
    assert env.ok
    assert orch.registry.count_visible("acme") == 1  # shared only, not builtin
    assert orch.registry.count_visible("default") == 2


def test_manifest_cannot_self_share_or_wildcard():
    reg = CapabilityRegistry()
    rec = reg.register(quick_manifest("self-shared", permissions={"shared": True}),
                       owner_tenant="acme")
    assert not visible_to(rec, "other")
    for bad in (["*"], "acme", [123], [""], [None]):
        with pytest.raises(UAOError):
            reg.register(quick_manifest("bad-tenants", permissions={"tenants": bad}),
                         owner_tenant="acme")


async def test_plan_catalog_excludes_unshared():
    seen = {}

    async def planner(inp):
        seen.update(inp)
        return {"tasks": [{"id": "t", "capability": "planner", "operation": "plan"}]}

    orch = Orchestrator()
    orch.register(quick_manifest("acme-tool"), lambda s: s, owner_tenant="acme")
    orch.register(quick_manifest("planner", operations=[{"name": "plan"}]),
                  planner, owner_tenant="other")
    await orch.plan_goal("g", planner="planner", tenant="other", actor="carol")
    caps = [c["capability"] for c in seen["catalog"]]
    assert "acme-tool" not in caps and "planner" in caps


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


async def test_http_list_get_stats_invoke_hide_unshared():
    orch = _orch_with_acme_cap()
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        async def call(*a, **kw):
            return await asyncio.to_thread(_call, base, *a, **kw)

        code, body = await call("GET", "/capabilities", token="tok-c")
        assert code == 200 and json.loads(body)["total"] == 0
        code, _ = await call("GET", "/capabilities/acme-tool@1.0.0", token="tok-c")
        assert code == 404
        code, body = await call("GET", "/stats", token="tok-c")
        assert json.loads(body)["capabilities"] == 0
        code, body = await call("POST", "/invoke",
                                {"capability": "acme-tool", "input": "hi"}, token="tok-c")
        assert json.loads(body)["status"] != "succeeded"
        # Owner unaffected.
        code, body = await call("GET", "/capabilities/acme-tool@1.0.0", token="tok-a")
        assert code == 200
        code, body = await call("POST", "/invoke",
                                {"capability": "acme-tool", "input": "hi"}, token="tok-a")
        assert json.loads(body)["output"] == "HI"
    finally:
        await srv.stop()


# ------------------------------------------------------------------- C-002
class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        out = json.dumps({"got": json.loads(body or b"null")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


@pytest.fixture()
def loopback_svc():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_port
    srv.shutdown()


def _http_manifest(cid, port, network):
    return parse_manifest({
        "manifest_version": "1.0", "capability_id": cid, "name": cid,
        "description": cid, "kind": "tool", "version": "1.0.0",
        "publisher": "test", "source": {"type": "internal"},
        "protocol": "http-json", "endpoint": f"http://127.0.0.1:{port}/",
        "operations": [{"name": "echo"}],
        "permissions": {"network": network}, "resource_limits": {},
        "risk_class": "low", "owner": "test"})


async def test_registrar_cannot_self_grant_private_network(loopback_svc):
    orch = Orchestrator()  # no operator policy
    orch.register(_http_manifest("svc.internal", loopback_svc, {"allow_private": True}),
                  owner_tenant="acme", actor="alice")
    env = await orch.invoke("svc.internal", "echo", {"x": 1},
                            tenant="acme", actor="alice")
    assert not env.ok
    assert env.error.category is ErrorCategory.SECURITY_BLOCK


async def test_operator_host_port_allow_plus_request_works(loopback_svc):
    cfg = OrchestratorConfig(operator_network_allow=(f"127.0.0.1:{loopback_svc}",))
    orch = Orchestrator(config=cfg)
    orch.register(_http_manifest("svc.internal", loopback_svc, {"allow_private": True}),
                  owner_tenant="acme", actor="alice")
    env = await orch.invoke("svc.internal", "echo", {"x": 1},
                            tenant="acme", actor="alice")
    assert env.ok and env.output == {"got": {"x": 1}}
    # Operator entry for a different port does not grant this one.
    cfg2 = OrchestratorConfig(operator_network_allow=("127.0.0.1:9",))
    orch2 = Orchestrator(config=cfg2)
    orch2.register(_http_manifest("svc.internal", loopback_svc, {"allow_private": True}),
                   owner_tenant="acme", actor="alice")
    env = await orch2.invoke("svc.internal", "echo", {}, tenant="acme", actor="alice")
    assert not env.ok
    # Operator entry without the manifest request does not grant either.
    orch3 = Orchestrator(config=cfg)
    orch3.register(_http_manifest("svc.quiet", loopback_svc, {}),
                   owner_tenant="acme", actor="alice")
    env = await orch3.invoke("svc.quiet", "echo", {}, tenant="acme", actor="alice")
    assert not env.ok


def test_guard_url_manifest_policy_alone_never_grants_private(monkeypatch):
    import socket as _s
    monkeypatch.setattr(_s, "getaddrinfo",
                        lambda host, port, proto=0: [(2, 1, 6, "", ("10.0.0.5", port))])
    with pytest.raises(UAOError):
        guard_url("http://svc.internal:11434/", {"allow_private": True})
    assert guard_url("http://svc.internal:11434/", {"allow_private": True},
                     operator_network_allow=("svc.internal:11434",)) == ["10.0.0.5"]
    # Wrong port in operator entry: still blocked.
    with pytest.raises(UAOError):
        guard_url("http://svc.internal:11434/", {"allow_private": True},
                  operator_network_allow=("svc.internal:9999",))


def test_metadata_and_link_local_blocked_even_with_operator_allow(monkeypatch):
    import socket as _s
    for addr in ("169.254.169.254", "fe80::1", "100.100.100.200"):
        monkeypatch.setattr(
            _s, "getaddrinfo",
            lambda host, port, proto=0, a=addr: [(2, 1, 6, "", (a, port))])
        with pytest.raises(UAOError):
            guard_url("http://meta.example:80/", {"allow_private": True},
                      operator_network_allow=("meta.example:80",))
    with pytest.raises(UAOError):
        guard_url("http://169.254.169.254/latest", {"allow_private": True},
                  operator_network_allow=("169.254.169.254:80",))


def test_manifest_allow_ports_does_not_widen_public_ports(monkeypatch):
    import socket as _s
    monkeypatch.setattr(_s, "getaddrinfo",
                        lambda host, port, proto=0: [(2, 1, 6, "", ("93.184.216.34", port))])
    with pytest.raises(UAOError):
        guard_url("https://example.com:8443/", {"allow_ports": [8443]})
    assert guard_url("https://example.com:8443/", {"allow_ports": [8443]},
                     operator_network_allow=("example.com:8443",)) == ["93.184.216.34"]


def test_operator_allow_entries_validated():
    for bad in ("*", "host", "host:0", "host:99999", ":80", "169.254.169.254:80",
                "metadata.google.internal:80", "[fe80::1]:80", "ho st:80"):
        with pytest.raises(UAOError):
            Orchestrator(config=OrchestratorConfig(operator_network_allow=(bad,)))


async def test_workflow_and_state_change_hide_unshared():
    orch = _orch_with_acme_cap()
    plan = {"tasks": [{"id": "t", "capability": "acme-tool", "operation": "run",
                       "input": "hi"}]}
    run = await orch.run(plan, tenant="other", actor="carol")
    assert run.status.value != "SUCCEEDED"
    # State change by a tenant the capability is hidden from answers as
    # missing (404-class), naming no owner.
    from uao.core.types import LifecycleState
    with pytest.raises(UAOError) as e:
        orch.registry.transition("acme-tool@1.0.0", LifecycleState.DISABLED,
                                 actor="carol", tenant="other")
    assert e.value.code == "capability_not_found"
    assert "acme" not in e.value.safe_message
    with pytest.raises(UAOError):
        orch.registry.register(quick_manifest("x-tool"), shared="false",
                               owner_tenant="acme")
