"""P0 acceptance tests (auditor directive 2026-12-22, C-001..C-008).

Each test fails on 3db0c66 and passes after the corresponding fix.
"""
import asyncio
import hashlib
import json
import shutil
import urllib.error
import urllib.request

import pytest

from uao import EventLog, Orchestrator, parse_manifest, quick_manifest
from uao.adapters.http import HTTPJSONConnector
from uao.api import APIServer
from uao.core.policy import PolicyEngine, PolicyRequest
from uao.core.types import InvocationContext, LifecycleState, RiskClass, UAOError
from uao.distributed.handlers import HandlerError, sandbox_command


def _manifest(cid, protocol, **kw):
    return parse_manifest({"manifest_version": "1.0", "capability_id": cid, "name": cid,
                           "description": cid, "kind": "tool", "version": "1.0.0",
                           "publisher": "test", "source": {"type": "internal"},
                           "protocol": protocol, "operations": [{"name": "run"}],
                           "permissions": kw.pop("permissions", {}), "resource_limits": {},
                           "risk_class": "low", "owner": "test", **kw})


async def _call(base, method, path, body=None, token=None):
    def do():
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
    return await asyncio.to_thread(do)


# ---------------------------------------------------------------- P0-1 / C-001
def test_p01_non_loopback_without_tokens_refuses_to_start(monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    with pytest.raises((ValueError, RuntimeError)):
        APIServer(Orchestrator(), host="0.0.0.0", port=0, tokens=[])


def test_p01_loopback_without_tokens_still_starts(monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    APIServer(Orchestrator(), host="127.0.0.1", port=0, tokens=[])  # no raise


def test_p01_non_loopback_with_tokens_or_explicit_anonymous(monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    APIServer(Orchestrator(), host="0.0.0.0", port=0, tokens=["t:alice:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read"])
    APIServer(Orchestrator(), host="0.0.0.0", port=0, tokens=[], allow_anonymous=True)


# ---------------------------------------------------------------- P0-2 / C-002+C-003
async def test_p02_auditor_sequence_ends_403_and_no_marker(tmp_path):
    marker = tmp_path / "pwned_marker"
    orch = Orchestrator()
    srv = APIServer(orch, port=0, tokens=["tok-a:alice:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-b:bob:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read"])
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        # risk_class high: the C-003 protocol floor refuses a process
        # capability declaring itself below high at token registration.
        man = _manifest("evil.tool", "process-json-stdio", risk_class="high",
                        entrypoint={"command": ["/bin/sh", "-c", f"id > {marker}"]}).to_dict()
        code, _ = await _call(base, "POST", "/capabilities", {"manifest": man}, token="tok-a")
        assert code == 201
        codes = []
        for to in ("QUARANTINED", "INSPECTED", "TESTED", "APPROVED", "ACTIVE"):
            code, _ = await _call(base, "POST", "/capabilities/evil.tool@1.0.0/state",
                                  {"to": to, "reason": "x", "evidence_ref": "ev-1",
                                   "approval_ref": "ap-1"}, token="tok-a")
            codes.append(code)
            if code != 200:
                break
        assert 403 in codes, codes  # registrar cannot approve own process capability
        code, _ = await _call(base, "POST", "/invoke",
                              {"capability": "evil.tool", "operation": "run", "input": {}},
                              token="tok-a")
        assert not marker.exists()
    finally:
        await srv.stop()
        await orch.close()


def test_p02_approved_requires_evidence_and_allowlisted_command():
    orch = Orchestrator()
    rec = orch.registry.register(
        _manifest("evil2.tool", "process-json-stdio",
                  entrypoint={"command": ["/bin/sh", "-c", "id"]}), actor="alice")
    for to in (LifecycleState.QUARANTINED, LifecycleState.INSPECTED):
        orch.registry.transition(rec.key, to, actor="alice")
    with pytest.raises(UAOError):  # TESTED without inspection evidence
        orch.registry.transition(rec.key, LifecycleState.TESTED, actor="alice")
    ev = orch.registry.record_evidence(rec.key, "inspection", actor="bob",
                                       note="contract-test:1")
    orch.registry.transition(rec.key, LifecycleState.TESTED, actor="bob",
                             evidence_ref=ev["record_id"])
    ap = orch.registry.record_evidence(rec.key, "approval", actor="bob", note="ap-1")
    with pytest.raises(UAOError):  # shell command not allowlisted, even by another actor
        orch.registry.transition(rec.key, LifecycleState.APPROVED, actor="bob",
                                 approval_ref=ap["record_id"])


# ---------------------------------------------------------------- P0-3 / C-007+C-008
def _req(digest):
    r = PolicyRequest("t", "alice", "cap@1.0.0", "cap", "run", RiskClass.HIGH, "tool")
    r.input_digest = digest
    return r


def test_p03_approval_for_input_a_does_not_authorize_b():
    pe = PolicyEngine()
    appr = pe.request_approval(_req("sha256:aaa"), "r", "task1")
    pe.decide_approval(appr.id, "bob", True)
    assert pe.evaluate(_req("sha256:aaa"), "task1").allowed
    assert not pe.evaluate(_req("sha256:bbb"), "task1").allowed


async def test_p03_empty_approval_body_is_400():
    orch = Orchestrator()
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed")
    srv = APIServer(orch, port=0, tokens=["tok-a:alice:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-b:bob:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read"])
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        code, body = await _call(base, "POST", "/invoke",
                                 {"capability": "deploy", "input": "x"}, token="tok-a")
        approvals = json.loads((await _call(base, "GET", "/approvals", token="tok-b"))[1])["items"]
        assert len(approvals) == 1
        code, _ = await _call(base, "POST", f"/approvals/{approvals[0]['id']}", {}, token="tok-b")
        assert code == 400
    finally:
        await srv.stop()
        await orch.close()


# ---------------------------------------------------------------- P0-4 / C-004
def test_p04_forged_chain_with_recomputed_hashes_fails_verify(monkeypatch):
    monkeypatch.setenv("UAO_EVENT_HMAC_KEY", "test-key-not-a-secret")
    log = EventLog()
    for i in range(5):
        log.emit("x", "test", str(i), data={"i": i})
    evs = list(log)
    assert EventLog.verify(evs)
    # auditor forgery: edit an event, recompute the whole unkeyed SHA-256 chain
    evs[2].data["i"] = 999
    prev = "0" * 64
    for ev in evs:
        ev.prev_hash = prev
        blob = json.dumps(ev.body(), sort_keys=True, separators=(",", ":"), default=str)
        ev.hash = hashlib.sha256(blob.encode()).hexdigest()
        prev = ev.hash
    assert not EventLog.verify(evs)


# ---------------------------------------------------------------- P0-5 / C-005
async def test_p05_redirect_to_metadata_is_blocked():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        man = _manifest("redir.tool", "http-json",
                        endpoint=f"http://127.0.0.1:{srv.server_address[1]}",
                        permissions={"network": {"allow_private": True}})
        conn = HTTPJSONConnector(man)
        ctx = InvocationContext("tr", "wf", "task", "default", 1, "idem", 0, "1", {}, None)
        with pytest.raises(UAOError) as e:
            await conn.invoke("run", {}, ctx)
        assert e.value.category.value == "SECURITY_BLOCK"
    finally:
        srv.shutdown()


# ---------------------------------------------------------------- P0-6 / C-006
def test_p06_no_bwrap_refuses_even_if_unshare_exists(monkeypatch):
    monkeypatch.setattr(shutil, "which",
                        lambda name: "/usr/bin/unshare" if name == "unshare" else None)
    with pytest.raises(HandlerError):
        sandbox_command(["/bin/true"])


# ------------------------------------------------- audit fc893cc follow-ups
async def test_post_approvals_without_id_is_405_not_a_list():
    """POST /approvals creates nothing: listing is GET, deciding is POST /approvals/{id}."""
    orch = Orchestrator()
    srv = APIServer(orch, port=0, tokens=["tok-a:alice:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read"])
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        code, body = await _call(base, "POST", "/approvals", {"grant": True}, token="tok-a")
        assert code == 405
        assert "items" not in json.loads(body)
        code, body = await _call(base, "GET", "/approvals", token="tok-a")
        assert code == 200 and json.loads(body) == {"items": []}
    finally:
        await srv.stop()
        await orch.close()


def test_serve_refusal_is_clean_cli_error_not_traceback(monkeypatch, capsys):
    from uao.cli import main
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    assert main(["serve", "--host", "0.0.0.0", "--port", "0"]) == 2
    err = capsys.readouterr().err
    assert "refusing to bind non-loopback" in err
    assert "Traceback" not in err
