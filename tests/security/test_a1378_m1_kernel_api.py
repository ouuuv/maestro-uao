"""Audit-1378 medium batch m1 (kernel API): M-001/M-004/M-006/M-007/
M-008/M-009/M-019/M-020.

Each test is fail-before on ab6215e / pass-after:

* M-001 token-mode ``/stats`` carried global aggregates (pool, events,
  idempotency_entries, by_state, inflight, queued) to any tenant holding
  ``stats:read``. After: token mode returns only tenant-scoped counts;
  the anonymous loopback operator still sees the global figures.
  ``/metrics`` stays global per the H-007 owner decision (not touched).
* M-004 ``POST /workflows`` with ``wait: true`` waited unboundedly.
  After: a bounded wait (server cap, per-request ``wait_timeout``)
  returns 202 with the current status and ``wait_timed_out``.
* M-006 ``/events?n=-5`` / ``n=0`` returned one event; non-numeric was a
  generic 400. After: ``n < 1`` and non-numeric are an explicit 400.
* M-007 wrong methods on read routes answered as reads (DELETE
  /workflows listed, POST /stats answered). After: 405 + Allow on every
  known route shape, 404 only for unknown shapes.
* M-008 ``/capabilities?limit=0`` answered 200 empty. After: limit < 1
  is 400 (negative already was), consistent with ``n``.
* M-009 the Authorization scheme was case-sensitive in the kernel and
  the distributed control plane. After: scheme case-insensitive
  (RFC 9110), token value still exact / constant-time compared.
* M-019 a remote HTTP error body landed in ``safe_message`` (and A2A /
  MCP error text likewise). After: status/code only in safe_message;
  the redacted body goes to the operator log.
* M-020 README (and ADR-0032) showed a deployable ``change-me`` token
  with every scope. After: explicit placeholder plus warning.
"""
import asyncio
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.core.types import ErrorCategory

ALL_SCOPES = "read+invoke+capability:write+capability:activate+approval:decide+stats:read"
TOKENS = [f"tok-a:alice:tenant-a:{ALL_SCOPES}",
          f"tok-b:bob:tenant-b:{ALL_SCOPES}"]
ROOT = Path(__file__).resolve().parents[2]
MARKER = "remote-body-marker-7f3a"


def _call(base, method, path, body=None, token=None, scheme="Bearer"):
    req = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"{scheme} {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


async def _serve(**kw):
    orch = Orchestrator()
    orch.register(quick_manifest("upper", tags=["text"]), lambda s: s.upper())
    orch.register(quick_manifest("deploy", risk_class="high"), lambda s: "deployed")
    orch.register(quick_manifest("a-only", permissions={"tenants": ["tenant-a"]}),
                  lambda s: "secret")
    srv = APIServer(orch, port=0, tokens=TOKENS, **kw)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


def _caller(base):
    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    return call


# ------------------------------------------------------------------- M-001
async def test_m001_token_stats_carry_no_global_aggregates():
    orch, srv, base = await _serve()
    call = _caller(base)
    try:
        # Tenant A creates work + a pending approval; B must not see any
        # aggregate move because of it.
        before = json.loads((await call("GET", "/stats", token="tok-b"))[1])
        code, _body, _h = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]}}, token="tok-a")
        assert code == 202
        await asyncio.sleep(0.05)
        await call("POST", "/invoke", {"capability": "upper", "input": "x",
                                       "idempotency_key": "k-a-1"}, token="tok-a")
        b_stats = json.loads((await call("GET", "/stats", token="tok-b"))[1])
        a_stats = json.loads((await call("GET", "/stats", token="tok-a"))[1])
        # Exact key set: re-adding any global field fails here (mutant guard).
        assert set(b_stats) == {"capabilities", "workflows", "pending_approvals"}
        for global_field in ("pool", "events", "idempotency_entries",
                             "by_state", "inflight", "queued"):
            assert global_field not in b_stats and global_field not in a_stats
        assert b_stats == before  # A's activity moved nothing B can see
        assert b_stats["workflows"] == 0 and b_stats["pending_approvals"] == 0
        assert a_stats["workflows"] == 1 and a_stats["pending_approvals"] == 1
        # a-only is visible to A, hidden from B: capability counts differ.
        assert a_stats["capabilities"] == b_stats["capabilities"] + 1
    finally:
        await srv.stop()
        await orch.close()


async def test_m001_anonymous_operator_stats_keep_global_figures():
    orch = Orchestrator()
    orch.register(quick_manifest("upper"), lambda s: s.upper())
    srv = APIServer(orch, port=0)  # loopback anonymous: the operator
    await srv.start()
    try:
        code, body, _h = await asyncio.to_thread(
            _call, f"http://127.0.0.1:{srv.port}", "GET", "/stats")
        assert code == 200
        stats = json.loads(body)
        for field in ("pool", "events", "idempotency_entries", "by_state",
                      "inflight", "queued", "capabilities", "workflows",
                      "pending_approvals"):
            assert field in stats
    finally:
        await srv.stop()
        await orch.close()


# ------------------------------------------------------------------- M-004
async def test_m004_wait_is_bounded_and_returns_current_status():
    orch, srv, base = await _serve()
    call = _caller(base)
    try:
        # deploy parks on a pending approval: unbounded wait would hang.
        start = time.monotonic()
        code, body, _h = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]},
             "wait": True, "wait_timeout": 0.2}, token="tok-a")
        elapsed = time.monotonic() - start
        assert code == 202 and elapsed < 5
        run = json.loads(body)
        assert run["wait_timed_out"] is True
        assert run["status"] not in ("SUCCEEDED", "FAILED", "CANCELED")
        # The run itself is untouched: still readable, still pending.
        code, body, _h = await call("GET", f"/workflows/{run['id']}", token="tok-a")
        assert code == 200 and json.loads(body)["id"] == run["id"]
        # A fast workflow still waits to completion as before.
        code, body, _h = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "u", "capability": "upper", "input": "hi"}]},
             "wait": True}, token="tok-a")
        run = json.loads(body)
        assert code == 202 and run["status"] == "SUCCEEDED"
        assert run["wait_timed_out"] is False
        # No wait: no wait_timed_out key (additive only for waiters).
        code, body, _h = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "u", "capability": "upper", "input": "hi"}]}},
            token="tok-a")
        assert code == 202 and "wait_timed_out" not in json.loads(body)
        # wait must be a bool; wait_timeout positive finite.
        for bad in ({"wait": "yes"}, {"wait": True, "wait_timeout": 0},
                    {"wait": True, "wait_timeout": -1},
                    {"wait": True, "wait_timeout": "soon"}):
            code, _b, _h = await call(
                "POST", "/workflows",
                {"plan": {"tasks": [{"id": "u", "capability": "upper"}]}, **bad},
                token="tok-a")
            assert code == 400, bad
    finally:
        await srv.stop()
        await orch.close()


async def test_m004_server_cap_bounds_client_wait_timeout():
    orch, srv, base = await _serve(workflow_wait_timeout=0.2)
    call = _caller(base)
    try:
        assert srv.workflow_wait_timeout == 0.2
        start = time.monotonic()
        code, body, _h = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "d", "capability": "deploy"}]},
             "wait": True, "wait_timeout": 30}, token="tok-a")
        assert code == 202 and time.monotonic() - start < 5
        assert json.loads(body)["wait_timed_out"] is True
    finally:
        await srv.stop()
        await orch.close()
    with pytest.raises(ValueError):
        APIServer(Orchestrator(), port=0, tokens=TOKENS, workflow_wait_timeout=0)


# ------------------------------------------------------------- M-006/M-008
async def test_m006_events_n_must_be_positive_integer():
    orch, srv, base = await _serve()
    call = _caller(base)
    try:
        await call("POST", "/invoke", {"capability": "upper", "input": "x"},
                   token="tok-a")
        for bad in ("-5", "0", "abc", "1.5", ""):
            code, _b, _h = await call("GET", f"/events?n={bad}", token="tok-a")
            assert code == 400, bad
        code, body, _h = await call("GET", "/events?n=1", token="tok-a")
        assert code == 200 and len(json.loads(body)["items"]) == 1
        code, _b, _h = await call("GET", "/events?n=999999", token="tok-a")
        assert code == 200  # capped, as before
        code, _b, _h = await call("GET", "/events", token="tok-a")
        assert code == 200
    finally:
        await srv.stop()
        await orch.close()


async def test_m008_capabilities_limit_must_be_positive():
    orch, srv, base = await _serve()
    call = _caller(base)
    try:
        for bad in ("limit=0", "limit=-1", "limit=abc", "limit=", "offset=-1",
                    "offset=abc", "offset=10001"):
            code, _b, _h = await call("GET", f"/capabilities?{bad}", token="tok-a")
            assert code == 400, bad
        code, body, _h = await call("GET", "/capabilities?limit=1&offset=0",
                                    token="tok-a")
        page = json.loads(body)
        assert code == 200 and len(page["items"]) == 1 and page["total"] >= 2
        # truncated means the bounded scan cut off (H-003), not page size:
        # total is exact here, so a full page short of total is honest.
        assert page["truncated"] is False
        code, _b, _h = await call("GET", "/capabilities?limit=999999", token="tok-a")
        assert code == 200  # capped at 1000, as before
    finally:
        await srv.stop()
        await orch.close()


# ------------------------------------------------------------------- M-007
async def test_m007_wrong_method_on_known_route_is_405_with_allow():
    orch, srv, base = await _serve()
    call = _caller(base)
    try:
        code, body, _h = await call(
            "POST", "/workflows",
            {"plan": {"tasks": [{"id": "u", "capability": "upper", "input": "x"}]}},
            token="tok-a")
        wid = json.loads(body)["id"]
        wrong = [
            ("POST", "/health", "GET"), ("DELETE", "/stats", "GET"),
            ("POST", "/metrics", "GET"), ("DELETE", "/capabilities", None),
            ("PUT", "/capabilities/upper@1.0.0", "GET"),
            ("GET", "/capabilities/upper@1.0.0/state", "POST"),
            ("GET", "/invoke", "POST"), ("DELETE", "/workflows", None),
            ("PUT", "/workflows", None),
            ("DELETE", f"/workflows/{wid}", "GET"),
            ("POST", f"/workflows/{wid}", "GET"),
            ("GET", f"/workflows/{wid}/cancel", "POST"),
            ("GET", f"/workflows/{wid}/resume", "POST"),
            ("POST", "/approvals", "GET"), ("DELETE", "/approvals", "GET"),
            ("GET", "/approvals/apr_1", "POST"),
            ("POST", "/events", "GET"), ("HEAD", "/stats", "GET"),
            ("OPTIONS", "/workflows", None),
        ]
        for method, path, allow in wrong:
            code, _b, headers = await call(method, path, {}, token="tok-a")
            assert code == 405, (method, path, code)
            assert "Allow" in headers, (method, path)
            if allow:
                assert headers["Allow"] == allow, (method, path, headers)
        # Wrong method reveals nothing about another tenant's id: same
        # 405 for B on A's workflow as for a missing id.
        for path in (f"/workflows/{wid}", "/workflows/wf_missing"):
            code, _b, _h = await call("DELETE", path, {}, token="tok-b")
            assert code == 405
        # Unknown shapes stay 404; legitimate methods still work.
        for method, path in (("GET", "/nope"), ("POST", "/workflows/x/bogus"),
                             ("GET", "/capabilities/upper@1.0.0/bogus")):
            code, _b, _h = await call(method, path, {}, token="tok-a")
            assert code == 404, (method, path)
        assert (await call("GET", "/workflows", token="tok-a"))[0] == 200
        assert (await call("GET", f"/workflows/{wid}", token="tok-a"))[0] == 200
        assert (await call("POST", f"/workflows/{wid}/cancel", {},
                           token="tok-a"))[0] == 200
        # Unauthenticated wrong method is 401, not a route-table leak.
        assert (await call("DELETE", "/workflows", {}))[0] == 401
    finally:
        await srv.stop()
        await orch.close()


# ------------------------------------------------------------------- M-009
async def test_m009_kernel_bearer_scheme_case_insensitive():
    orch, srv, base = await _serve()
    call = _caller(base)
    try:
        for scheme in ("Bearer", "bearer", "BEARER", "BeArEr"):
            code, _b, _h = await call("GET", "/stats", token="tok-a", scheme=scheme)
            assert code == 200, scheme
        # Token value stays case-sensitive; scheme must be bearer + space.
        assert (await call("GET", "/stats", token="TOK-A", scheme="bearer"))[0] == 401
        assert (await call("GET", "/stats", token="tok-a", scheme="Basic"))[0] == 401
        code, _b, _h = await asyncio.to_thread(
            _call, base, "GET", "/stats", None, "tok-a", "Bearerx")
        assert code == 401
    finally:
        await srv.stop()
        await orch.close()


def test_m009_distributed_bearer_scheme_case_insensitive(tmp_path):
    from uao.distributed.auth import AuthError, authenticate, create_api_token, new_token_id
    from uao.distributed.db import Database
    from uao.distributed.harness import fresh_database
    from uao.distributed.migrations import migrate

    db = Database(fresh_database(None, str(tmp_path)))
    migrate(db, partitions=2)
    token = create_api_token(db, token_id=new_token_id(), tenant_id="acme",
                             principal="alice", roles=["viewer"])
    for scheme in ("Bearer", "bearer", "BEARER", "BeArEr"):
        assert authenticate(db, f"{scheme} {token}").id == "alice"
    with pytest.raises(AuthError):
        authenticate(db, f"bearer {token.upper()}")
    with pytest.raises(AuthError):
        authenticate(db, f"Basic {token}")
    with pytest.raises(AuthError):
        authenticate(db, f"Bearer{token}")


# ------------------------------------------------------------------- M-019
class _RemoteHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep test output clean
        pass

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"null")
        if self.path == "/broken":
            return self._json(500, {"error": MARKER, "detail": "internal db host db-7"})
        if self.path == "/a2a":
            return self._json(200, {"jsonrpc": "2.0", "id": body["id"], "error": {
                "code": -32000, "message": MARKER}})
        self._json(404, {"error": MARKER})


@pytest.fixture(scope="module")
def remote_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _RemoteHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _manifest(capability_id, protocol, operations, **kw):
    return quick_manifest(capability_id, protocol=protocol,
                          operations=[{"name": op} for op in operations], **kw)


async def test_m019_remote_error_body_not_in_safe_message(remote_server, caplog):
    orch = Orchestrator()
    local = {"network": {"allow_private": True}}
    orch.register(_manifest("svc.http", "http-json", ["broken"],
                            endpoint=remote_server, permissions=local))
    orch.register(_manifest("svc.a2a", "a2a", ["chat"],
                            endpoint=remote_server + "/a2a", permissions=local))
    try:
        with caplog.at_level("WARNING"):
            env = await orch.invoke("svc.http", "broken", {})
        assert env.error.category is ErrorCategory.TRANSIENT_UNAVAILABLE
        assert env.error.code == "http_500"
        assert MARKER not in env.error.safe_message
        assert "db-7" not in env.error.safe_message
        assert "500" in env.error.safe_message  # status only
        # Operator diagnostics survive in the log (redacted), not the reply.
        assert MARKER in caplog.text
        env = await orch.invoke("svc.a2a", "chat", {"text": "hi"})
        assert MARKER not in env.error.safe_message
        assert "-32000" in env.error.safe_message  # code only
    finally:
        await orch.close()


async def test_m019_mcp_error_text_not_in_safe_message(caplog):
    from uao.adapters.mcp import MCPStdioConnector

    conn = MCPStdioConnector(_manifest("svc.mcp", "mcp", ["tool"]))
    try:
        async def fake_call(method, params, timeout=30):
            return {"isError": True,
                    "content": [{"type": "text", "text": MARKER}]}

        async def fake_ensure():
            return None

        conn._call = fake_call  # type: ignore[method-assign]
        conn._ensure = fake_ensure  # type: ignore[method-assign]
        from uao.core.types import InvocationContext
        ctx = InvocationContext(trace_id="t", workflow_id="w", task_id="k",
                                tenant="default", attempt=1,
                                idempotency_key="i", deadline=None,
                                policy_version="1")
        with caplog.at_level("WARNING"):
            with pytest.raises(Exception) as exc:
                await conn.invoke("tool", {}, ctx)
        assert MARKER not in exc.value.safe_message
        assert MARKER in caplog.text
    finally:
        await conn.close()


def test_m019_redact_covers_lowercase_bearer():
    from uao.adapters.base import redact
    out = redact(f"authorization: bearer abcdefgh12345678 {MARKER}")
    assert "abcdefgh12345678" not in out


# ------------------------------------------------------------------- M-020
def test_m020_no_deployable_change_me_token_in_docs():
    offenders = []
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md")),
                 *sorted((ROOT / "ARCHITECTURE_DECISIONS").rglob("*.md"))]:
        if "change-me" in path.read_text(encoding="utf-8", errors="ignore"):
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "<generate-a-random-token>" in readme


# ------------------------------------------- hostile-review round 2 fixes
async def test_m006_m008_query_ints_have_one_spelling():
    orch, srv, base = await _serve()
    call = _caller(base)
    try:
        for path in ("/events?n=+5", "/events?n=1_0", "/events?n=%D9%A5",
                     "/capabilities?limit=+5", "/capabilities?limit=1_0",
                     "/capabilities?offset=+1"):
            code, _b, _h = await call("GET", path, token="tok-a")
            assert code == 400, path
    finally:
        await srv.stop()
        await orch.close()


async def test_m007_head_response_has_no_body_and_keepalive_survives():
    orch, srv, base = await _serve()
    try:
        def raw() -> bytes:
            import socket
            with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
                sock.sendall(b"HEAD /stats HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                             b"Authorization: Bearer tok-a\r\n\r\n")
                sock.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                             b"Connection: close\r\n\r\n")
                chunks = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                return b"".join(chunks)

        wire = await asyncio.to_thread(raw)
        head, _, rest = wire.partition(b"\r\n\r\n")
        assert b"405" in head.splitlines()[0]
        # No body bytes between the HEAD headers and the next response.
        assert rest.startswith(b"HTTP/1.1 200"), wire
    finally:
        await srv.stop()
        await orch.close()


def test_m020_example_token_values_refuse_startup():
    for value in ("<generate-a-random-token>", "change-me"):
        with pytest.raises(ValueError, match="example API token"):
            APIServer(Orchestrator(), port=0,
                      tokens=[f"{value}:admin:default:{ALL_SCOPES}"])


async def test_m004_sibling_invoke_caller_timeout_is_capped():
    orch = Orchestrator()

    async def slow(_input):
        await asyncio.sleep(30)
        return "done"

    orch.register(quick_manifest("slow"), slow)
    srv = APIServer(orch, port=0, tokens=TOKENS, max_invoke_timeout=0.2)
    await srv.start()
    call = _caller(f"http://127.0.0.1:{srv.port}")
    try:
        start = time.monotonic()
        code, body, _h = await call(
            "POST", "/invoke",
            {"capability": "slow", "input": None, "timeout": 3600}, token="tok-a")
        assert code == 200 and time.monotonic() - start < 5
        assert json.loads(body)["status"] == "failed"
    finally:
        await srv.stop()
        await orch.close()


async def test_m019_openai_usage_value_not_in_safe_message(remote_server):
    # Reuse the remote fixture's /broken shape via a model connector whose
    # endpoint answers a chat completion with a string usage count.
    orch = Orchestrator()
    local = {"network": {"allow_private": True}}

    class _ModelHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            data = json.dumps({
                "model": "m", "choices": [{"message": {"content": "hi"},
                                           "finish_reason": "stop"}],
                "usage": {"prompt_tokens": MARKER, "completion_tokens": 1},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    model_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ModelHandler)
    threading.Thread(target=model_srv.serve_forever, daemon=True).start()
    try:
        orch.register(_manifest(
            "model.local", "openai-chat", ["chat"], kind="model",
            endpoint=f"http://127.0.0.1:{model_srv.server_port}/v1",
            permissions=local, config={"model": "tiny"}))
        env = await orch.invoke("model.local", "chat", {"prompt": "hi"})
        assert env.error is not None
        assert MARKER not in env.error.safe_message
    finally:
        model_srv.shutdown()
        await orch.close()


def test_m019_redact_matrix_for_operator_log():
    from uao.adapters.base import redact
    secrets = ["dXNlcjpwYXNz", "MARKERPASS", "abc123xyz", "tok123456"]
    samples = [
        "Authorization: Basic dXNlcjpwYXNz",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
        "postgres://user:MARKERPASS@db-7/x",
        "Cookie: session=abc123xyz",
        "bearer: tok123456",
        "x-api-key abc123xyz",
        "aws_secret_access_key=abc123xyz",
        "bearer abc+def/ghi=",
    ]
    for sample in samples:
        out = redact(sample)
        for secret in secrets:
            assert secret not in out, sample
    assert "+def" not in redact("bearer abc+def/ghi=")
    # A credential *reference* is not a credential: untouched, as before.
    assert redact("api_key_ref: vault://k") == "api_key_ref: vault://k"


async def test_m009_kernel_bearer_allows_multiple_spaces():
    orch, srv, base = await _serve()
    try:
        def raw() -> bytes:
            import socket
            with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
                sock.sendall(b"GET /stats HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                             b"Authorization: bearer  tok-a\r\n"
                             b"Connection: close\r\n\r\n")
                return sock.recv(4096)

        assert b"200" in (await asyncio.to_thread(raw)).splitlines()[0]
    finally:
        await srv.stop()
        await orch.close()


# ------------------------------------------- hostile-review round 3 fixes
def test_m019_redact_leaves_prose_and_catches_more_shapes():
    from uao.adapters.base import redact
    for prose in ("basic authentication failed", "the bearer of this note",
                  "session: started", "x-api-key header missing"):
        assert redact(prose) == prose
    for text, secret in [
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic: dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("bearer\ttokSECRET123", "tokSECRET123"),
            ("bearer abc~SECRETpart", "SECRETpart"),
            ("bearer abc:SECRETpart", "SECRETpart"),
            ("session_id=abc123xyz", "abc123xyz"),
            ("passwd=hunter2x", "hunter2x")]:
        assert secret not in redact(text), text


async def test_m019_model_usage_absurd_values_rejected_cleanly():
    orch = Orchestrator()
    local = {"network": {"allow_private": True}}
    replies = iter([
        {"prompt_tokens": 10**400, "completion_tokens": 1},
        {"prompt_tokens": 1e308, "completion_tokens": 1e308},
        {"prompt_tokens": -5, "completion_tokens": 1},
        {"prompt_tokens": True, "completion_tokens": 1},
    ])

    class _ModelHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            data = json.dumps({
                "model": "m", "choices": [{"message": {"content": "hi"},
                                           "finish_reason": "stop"}],
                "usage": next(replies),
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    model_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ModelHandler)
    threading.Thread(target=model_srv.serve_forever, daemon=True).start()
    try:
        orch.register(_manifest(
            "model.local", "openai-chat", ["chat"], kind="model",
            endpoint=f"http://127.0.0.1:{model_srv.server_port}/v1",
            permissions=local, config={"model": "tiny"},
            cost={"per_1k_in": 1.0, "per_1k_out": 1.0}))
        for _ in range(4):
            env = await orch.invoke("model.local", "chat", {"prompt": "hi"})
            assert env.error is not None
            assert env.error.category is ErrorCategory.OUTPUT_INVALID
    finally:
        model_srv.shutdown()
        await orch.close()


async def test_m019_nonfinite_capability_output_answers_clean_500():
    orch = Orchestrator()
    orch.register(quick_manifest("inf"), lambda _s: float("inf"))
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    call = _caller(f"http://127.0.0.1:{srv.port}")
    try:
        code, body, _h = await call("POST", "/invoke",
                                    {"capability": "inf", "input": None},
                                    token="tok-a")
        assert code == 500 and json.loads(body) == {"error": "internal error"}
    finally:
        await srv.stop()
        await orch.close()


def test_m020_example_token_case_variants_refuse_startup():
    for value in ("CHANGE-ME", "Change-Me"):
        with pytest.raises(ValueError, match="example API token"):
            APIServer(Orchestrator(), port=0,
                      tokens=[f"{value}:admin:default:{ALL_SCOPES}"])
    # A merely similar legitimate token still starts.
    APIServer(Orchestrator(), port=0,
              tokens=[f"change-me-9f3ac71bd204:admin:default:{ALL_SCOPES}"])
