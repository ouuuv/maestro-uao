"""A23-H-001: a kernel API token is bound to exactly one tenant.

Token entries are ``token:actor:tenant:scope+scope`` in ``UAO_API_TOKENS`` and in the
``APIServer(tokens=...)`` parameter. The request tenant comes from the token
alone: a body ``tenant`` naming another tenant is 403 on /invoke and
/workflows, and omitting it acts on the token's tenant. Malformed entries
refuse startup instead of being silently dropped. Loopback without tokens
stays actor ``local`` on the single ``default`` tenant. There is no
wildcard/cross-tenant token.
"""
import asyncio
import json
import urllib.error
import urllib.request

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer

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


async def _serve(tokens):
    orch = Orchestrator()
    orch.register(quick_manifest("upper", tags=["text"]), lambda s: s.upper(), shared=True)
    srv = APIServer(orch, port=0, tokens=tokens)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


async def test_cross_tenant_body_is_403_on_invoke_and_workflows():
    orch, srv, base = await _serve(TOKENS)
    try:
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/invoke",
            {"capability": "upper", "input": "hi", "tenant": "tenant-b"}, "tok-a")
        assert code == 403
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "upper"}]},
             "tenant": "tenant-b"}, "tok-a")
        assert code == 403
        # Nothing ran under tenant-b (or at all) for the rejected requests.
        assert orch.runs() == []
        assert not [e for e in orch.events.tail(50)
                    if e.type == "invocation.succeeded"]
    finally:
        await srv.stop()
        await orch.close()


async def test_omitted_tenant_acts_on_token_tenant():
    orch, srv, base = await _serve(TOKENS)
    try:
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/invoke",
            {"capability": "upper", "input": "hi"}, "tok-a")
        assert code == 200 and json.loads(body)["output"] == "HI"
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "upper"}]}}, "tok-a")
        assert code == 202
        assert json.loads(body)["tenant"] == "tenant-a"
        # Naming its own tenant explicitly is fine.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/invoke",
            {"capability": "upper", "input": "hi", "tenant": "tenant-a"}, "tok-a")
        assert code == 200
    finally:
        await srv.stop()
        await orch.close()


@pytest.mark.parametrize("entry", [
    "tok:alice",            # no tenant
    "tok:alice:",           # empty tenant
    "tok:alice:tenant-a",   # old three-part form: no scopes (C-003)
    "tok:alice:tenant-a:x",  # unknown scope
    "tok::tenant-a:read",   # empty actor
    ":alice:tenant-a:read",  # empty token
    "tok:alice:*:read",     # no wildcard/cross-tenant token
    "tok:alice:tenant-a:*",  # no wildcard scope
    "tok:alice:tenant-a:admin",  # no admin scope
    "tok:alice:tenant-a:read+read",  # duplicate scope
    "tok:alice:tenant-a:read+",  # empty scope
    "garbage",              # no parts at all
])
def test_malformed_token_entry_refuses_startup(entry, monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    with pytest.raises(ValueError, match=r"token:actor:tenant"):
        APIServer(Orchestrator(), port=0, tokens=[entry])


@pytest.mark.parametrize("env", [
    "tok:alice",
    "tok:alice:",
    "tok:alice:tenant-a:x",
    "tok-a:alice:tenant-a:read,broken-entry",
])
def test_malformed_env_entry_refuses_startup(env, monkeypatch):
    monkeypatch.setenv("UAO_API_TOKENS", env)
    with pytest.raises(ValueError, match=r"token:actor:tenant"):
        APIServer(Orchestrator(), port=0)


async def test_loopback_without_tokens_is_local_on_default_tenant(monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    orch, srv, base = await _serve([])
    try:
        code, body = await asyncio.to_thread(
            _call, base, "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "upper"}]}})
        assert code == 202
        run = json.loads(body)
        assert run["tenant"] == "default" and run["actor"] == "local"
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/invoke",
            {"capability": "upper", "input": "hi", "tenant": "tenant-b"})
        assert code == 403
    finally:
        await srv.stop()
        await orch.close()
