"""Core HTTP hardening: C-005 (Transfer-Encoding), C-008 (non-finite JSON /
numeric fields), C-009 (pre-auth header caps), read timeouts + connection
cap (A51-H02), CSRF in anonymous loopback mode (A51-H03), and idempotency
request fingerprints.

Raw sockets throughout: several of these requests cannot be expressed with
a conforming HTTP client, which is exactly why they matter.
"""
from __future__ import annotations

import asyncio
import json
import math
from contextlib import asynccontextmanager

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.core.types import UAOError

TOKENS = ["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-b:bob:tenant-b:read+invoke+capability:write+capability:activate+approval:decide+stats:read"]


@asynccontextmanager
async def serve(orch=None, **kw):
    orch = orch or Orchestrator()
    srv = APIServer(orch, port=0, **kw)
    await srv.start()
    try:
        yield orch, srv
    finally:
        await srv.stop()
        await orch.close()


def echo_orch(effects=None):
    orch = Orchestrator()
    effects = effects if effects is not None else []
    orch.register(quick_manifest("echo"), lambda x: effects.append(x) or x, shared=True)
    orch.register(quick_manifest("other"), lambda x: effects.append(("other", x)) or x, shared=True)
    return orch, effects


async def raw(port, payload: bytes, *, wait=3.0, read_all=False) -> bytes:
    """Send bytes, read one response (headers + Content-Length body)."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(payload)
        await writer.drain()
        buf = b""
        async def _read():
            nonlocal buf
            while b"\r\n\r\n" not in buf:
                chunk = await reader.read(65536)
                if not chunk:
                    return
                buf += chunk
            head, _, body = buf.partition(b"\r\n\r\n")
            n = 0
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    n = int(line.split(b":", 1)[1])
            while len(body) < n:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                body += chunk
            buf = head + b"\r\n\r\n" + body
        try:
            await asyncio.wait_for(_read(), wait)
        except asyncio.TimeoutError:
            pass
        return buf
    finally:
        writer.close()


def status(resp: bytes) -> int:
    return int(resp.split(b" ", 2)[1]) if resp.startswith(b"HTTP/") else 0


def req(method="POST", path="/invoke", body=b"", headers=(), host=None, port=None):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host or f'127.0.0.1:{port}'}"]
    lines += [f"{k}: {v}" for k, v in headers]
    if body and not any(k.lower() == "content-length" for k, _ in headers):
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def invoke_body(**kw):
    return json.dumps({"capability": "echo", "input": "hi", **kw}).encode()


AUTH = ("Authorization", "Bearer tok-a")


# --------------------------------------------------------------------- C-005
@pytest.mark.parametrize("value", ["chunked", "identity", "gzip", "chunked, identity", ""])
async def test_transfer_encoding_any_value_rejected(value):
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        body = invoke_body()
        resp = await raw(srv.port, req(body=body, port=srv.port,
                                       headers=[AUTH, ("Transfer-Encoding", value)]))
        assert status(resp) == 400
        assert effects == []


async def test_transfer_encoding_rejected_before_auth_and_no_smuggled_request():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        # No Authorization at all: still 400 (framing), not 401, and the
        # pipelined second request must never be processed.
        smuggled = req(body=invoke_body(), port=srv.port, headers=[AUTH])
        resp = await raw(srv.port, req(body=b"0\r\n\r\n", port=srv.port,
                                       headers=[("Transfer-Encoding", "chunked")]) + smuggled)
        assert status(resp) == 400
        await asyncio.sleep(0.05)
        assert effects == []


@pytest.mark.parametrize("headers", [
    [("Content-Length", "5"), ("Content-Length", "6")],   # duplicate, differing
    [("Content-Length", "-1")],
    [("Content-Length", "5x")],
    [("Content-Length", "+5")],
])
async def test_ambiguous_content_length_rejected(headers):
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        resp = await raw(srv.port, req(body=b"12345", port=srv.port, headers=[AUTH, *headers]))
        assert status(resp) == 400
        assert effects == []


async def test_malformed_header_lines_rejected():
    orch, _ = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        for payload in (
            b"GET /health HTTP/1.1\r\nHost: x\r\nNoColonHere\r\n\r\n",
            b"GET /health HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n",          # obs-fold
            b"GET /health HTTP/1.1\r\nHost : x\r\n\r\n",                     # space before colon
            b"GET /health HTTP/9.9\r\nHost: x\r\n\r\n",
        ):
            assert status(await raw(srv.port, payload)) == 400, payload


# --------------------------------------------------------------------- C-008
@pytest.mark.parametrize("body", [
    b'{"capability":"echo","input":NaN}',
    b'{"capability":"echo","input":{"x":Infinity}}',
    b'{"capability":"echo","input":[-Infinity]}',
    b'{"capability":"echo","input":1e999}',                 # overflows to inf
    b'{"capability":"echo","input":"hi","timeout":NaN}',
    b'{"capability":"echo","input":"hi","timeout":Infinity}',
])
async def test_non_finite_json_rejected_400(body):
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        resp = await raw(srv.port, req(body=body, port=srv.port, headers=[AUTH]))
        assert status(resp) == 400
        assert effects == []


@pytest.mark.parametrize("path,body", [
    ("/workflows", b'{"plan":{"tasks":[{"id":"t","capability":"echo"}]},"deadline":Infinity}'),
    ("/workflows", b'{"plan":{"tasks":[{"id":"t","capability":"echo","timeout":NaN}]}}'),
    ("/approvals/apr_x", b'{"grant":true,"ttl":NaN}'),
    ("/invoke", b'{"capability":"echo","input":"hi","timeout":-5}'),
    ("/invoke", b'{"capability":"echo","input":"hi","timeout":true}'),
    ("/invoke", b'{"capability":"echo","input":"hi","timeout":"5"}'),
])
async def test_non_finite_or_invalid_numeric_fields_rejected(path, body):
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        resp = await raw(srv.port, req(path=path, body=body, port=srv.port, headers=[AUTH]))
        assert status(resp) == 400
        assert effects == []


async def test_core_rejects_non_finite_timeout_deadline_ttl():
    orch, _ = echo_orch()
    try:
        for bad in (math.inf, -math.inf, math.nan, 0, -1, True, "5"):
            with pytest.raises(UAOError):
                await orch.invoke("echo", "run", "hi", timeout=bad)
            with pytest.raises(UAOError):
                await orch.submit({"tasks": [{"id": "t", "capability": "echo"}]}, deadline=bad)
        with pytest.raises(UAOError):  # plan task timeout, non-JSON caller
            await orch.submit({"tasks": [{"id": "t", "capability": "echo", "timeout": math.inf}]})
        with pytest.raises(UAOError):  # manifest timeout_seconds
            orch.register(quick_manifest("slow", operations=[
                {"name": "run", "timeout_seconds": math.nan}]), lambda x: x)
        env = await orch.invoke("echo", "run", "hi", timeout=5)  # finite still works
        assert env.ok and env.output == "hi"
    finally:
        await orch.close()


async def test_approval_ttl_non_finite_rejected_even_when_denying():
    orch = Orchestrator()
    orch.register(quick_manifest("deploy", risk_class="high"), lambda x: "done", shared=True)
    try:
        env = await orch.invoke("deploy", "run", {}, actor="alice", task_id="t-1")
        assert env.status.value == "needs_approval"
        with pytest.raises(UAOError):
            orch.approve(env.provenance["approval_id"], "bob", grant=False, ttl=math.inf)
    finally:
        await orch.close()


# --------------------------------------------------------------------- C-009
async def test_header_count_cap_pre_auth():
    orch, _ = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        many = [(f"X-H-{i}", "v") for i in range(150)]
        resp = await raw(srv.port, req(method="GET", path="/stats", port=srv.port, headers=many))
        assert status(resp) == 431  # not 401: caps apply before authentication
        ok = [(f"X-H-{i}", "v") for i in range(50)]
        resp = await raw(srv.port, req(method="GET", path="/stats", port=srv.port,
                                       headers=[AUTH, *ok]))
        assert status(resp) == 200  # legitimate clients unaffected


async def test_request_line_and_header_size_caps():
    orch, _ = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        long_url = "/capabilities?q=" + "a" * 9000
        assert status(await raw(srv.port, req(method="GET", path=long_url, port=srv.port,
                                              headers=[AUTH]))) == 414
        assert status(await raw(srv.port, req(method="GET", path="/stats", port=srv.port,
                                              headers=[AUTH, ("X-Big", "a" * 9000)]))) == 431
        # Total header block cap: many individually-legal headers.
        fat = [(f"X-H-{i}", "a" * 1000) for i in range(60)]
        assert status(await raw(srv.port, req(method="GET", path="/stats", port=srv.port,
                                              headers=[AUTH, *fat]))) == 431
        # A long-but-legal header and URL still work.
        assert status(await raw(srv.port, req(method="GET", path="/capabilities?q=" + "a" * 2000,
                                              port=srv.port,
                                              headers=[AUTH, ("X-Ok", "a" * 2000)]))) == 200


async def test_large_body_and_keep_alive_still_work():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        big = "x" * 200_000  # far above the header-line stream limit
        resp = await raw(srv.port, req(body=invoke_body(input=big), port=srv.port, headers=[AUTH]))
        assert status(resp) == 200 and big.encode() in resp
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        try:
            for _ in range(2):
                writer.write(req(body=invoke_body(), port=srv.port, headers=[AUTH]))
                await writer.drain()
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
                n = int([l for l in head.split(b"\r\n")
                         if l.lower().startswith(b"content-length:")][0].split(b":")[1])
                await asyncio.wait_for(reader.readexactly(n), 3)
                assert head.startswith(b"HTTP/1.1 200")
        finally:
            writer.close()


# ------------------------------------------------------- timeouts / conn cap
async def test_slowloris_headers_cut():
    orch, _ = echo_orch()
    async with serve(orch, tokens=TOKENS, header_timeout=0.3,
                     request_line_timeout=0.3) as (_, srv):
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        try:
            writer.write(b"POST /invoke HTTP/1.1\r\nHost: x\r\nX-Drip: a")  # never completes
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4096), 3)
            assert data.startswith(b"HTTP/1.1 408") or data == b""
            # Dribbling one byte at a time must not reset the deadline.
            writer2_reader, writer2 = await asyncio.open_connection("127.0.0.1", srv.port)
            try:
                writer2.write(b"POST /invoke HTTP/1.1\r\n")
                await writer2.drain()
                for _ in range(10):
                    await asyncio.sleep(0.1)
                    try:
                        writer2.write(b"X-A: b\r\n")
                        await writer2.drain()
                    except ConnectionError:
                        break
                try:
                    data = await asyncio.wait_for(writer2_reader.read(4096), 3)
                except ConnectionError:
                    data = b""  # RST: cut with unread dripped bytes buffered
                assert data.startswith(b"HTTP/1.1 408") or data == b""
            finally:
                writer2.close()
        finally:
            writer.close()


async def test_slow_body_cut_and_slow_request_line_cut():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS, body_timeout=0.3,
                     request_line_timeout=0.3) as (_, srv):
        body = invoke_body()
        head = req(body=body, port=srv.port, headers=[AUTH])[:-len(body)]
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        try:
            writer.write(head + body[:5])  # body stalls
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4096), 3)
            assert data.startswith(b"HTTP/1.1 408") or data == b""
            assert effects == []
        finally:
            writer.close()
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.port)
        try:
            writer.write(b"POS")  # request line stalls
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4096), 3)
            assert data.startswith(b"HTTP/1.1 408") or data == b""
        finally:
            writer.close()


async def test_connection_cap():
    orch, _ = echo_orch()
    async with serve(orch, tokens=TOKENS, max_connections=2,
                     header_timeout=5) as (_, srv):
        held = []
        try:
            for _ in range(2):
                r, w = await asyncio.open_connection("127.0.0.1", srv.port)
                w.write(b"GET /health HTTP/1.1\r\n")  # hold the connection open
                await w.drain()
                held.append((r, w))
            await asyncio.sleep(0.1)
            resp = await raw(srv.port, req(method="GET", path="/health", port=srv.port))
            assert status(resp) == 503
            held[0][1].close()
            await asyncio.sleep(0.1)
            resp = await raw(srv.port, req(method="GET", path="/health", port=srv.port))
            assert status(resp) == 200  # slot released
        finally:
            for _, w in held:
                w.close()


def test_invalid_hardening_config_refused():
    orch = Orchestrator()
    for kw in ({"max_headers": 0}, {"header_timeout": math.inf}, {"body_timeout": -1},
               {"max_connections": 0}, {"max_header_line": 10}):
        with pytest.raises(ValueError):
            APIServer(orch, port=0, tokens=TOKENS, **kw)


# ---------------------------------------------------------------------- CSRF
async def test_csrf_anonymous_loopback():
    orch, effects = echo_orch()
    async with serve(orch, tokens=[]) as (_, srv):  # anonymous loopback mode
        p = srv.port
        # Non-browser client, no Origin: allowed (documented design).
        assert status(await raw(p, req(body=invoke_body(), port=p))) == 200
        # Same-origin browser: allowed, both spellings of loopback.
        for origin in (f"http://127.0.0.1:{p}", f"http://localhost:{p}"):
            assert status(await raw(p, req(body=invoke_body(), port=p,
                                           headers=[("Origin", origin)]))) == 200, origin
        assert status(await raw(p, req(body=invoke_body(), port=p,
                                       headers=[("Sec-Fetch-Site", "same-origin")]))) == 200
        assert status(await raw(p, req(body=invoke_body(), port=p,
                                       headers=[("Sec-Fetch-Site", "none")]))) == 200
        n = len(effects)
        # Cross-site browser: refused, no side effect.
        for headers in ([("Origin", "https://evil.example")],
                        [("Origin", f"http://127.0.0.1:{p + 1}")],   # other local service
                        [("Origin", "null")],
                        [("Sec-Fetch-Site", "cross-site")],
                        [("Sec-Fetch-Site", "same-site")],
                        [("Origin", "https://evil.example"),
                         ("Sec-Fetch-Site", "cross-site")]):
            resp = await raw(p, req(body=invoke_body(), port=p, headers=headers))
            assert status(resp) == 403, headers
        assert len(effects) == n
        # Reads are not CSRF-gated, but DNS-rebinding Host is refused.
        assert status(await raw(p, req(method="GET", path="/stats", port=p,
                                       headers=[("Origin", "https://evil.example")]))) == 200
        assert status(await raw(p, req(method="GET", path="/stats", port=p,
                                       host=f"evil.example:{p}"))) == 403
        assert status(await raw(p, req(body=invoke_body(), port=p,
                                       host=f"evil.example:{p}",
                                       headers=[("Origin", f"http://evil.example:{p}")]))) == 403
        assert len(effects) == n


async def test_csrf_not_applied_to_bearer_token_mode_and_allowlist():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        # Bearer tokens are not ambient credentials: a cross-site page cannot
        # attach one, so Origin does not gate authenticated requests.
        resp = await raw(srv.port, req(body=invoke_body(), port=srv.port,
                                       headers=[AUTH, ("Origin", "https://evil.example")]))
        assert status(resp) == 200
    orch, effects = echo_orch()
    async with serve(orch, tokens=[],
                     allowed_origins=["https://console.example"]) as (_, srv):
        resp = await raw(srv.port, req(body=invoke_body(), port=srv.port,
                                       headers=[("Origin", "https://console.example"),
                                                ("Sec-Fetch-Site", "cross-site")]))
        assert status(resp) == 200


# --------------------------------------------------------------- idempotency
async def test_idempotency_same_key_same_request_replays():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        body = invoke_body(idempotency_key="order-1")
        r1 = await raw(srv.port, req(body=body, port=srv.port, headers=[AUTH]))
        r2 = await raw(srv.port, req(body=body, port=srv.port, headers=[AUTH]))
        assert status(r1) == status(r2) == 200
        assert json.loads(r1.split(b"\r\n\r\n", 1)[1])["output"] == "hi"
        assert json.loads(r2.split(b"\r\n\r\n", 1)[1])["output"] == "hi"
        assert effects == ["hi"]


@pytest.mark.parametrize("second", [
    {"input": "different"},
    {"capability": "other", "input": "hi"},
    {"operation": "other-op", "input": "hi"},
])
async def test_idempotency_same_key_different_request_409(second):
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        r1 = await raw(srv.port, req(body=invoke_body(idempotency_key="k"),
                                     port=srv.port, headers=[AUTH]))
        assert status(r1) == 200
        body2 = json.dumps({"capability": "echo", "idempotency_key": "k", **second}).encode()
        r2 = await raw(srv.port, req(body=body2, port=srv.port, headers=[AUTH]))
        assert status(r2) == 409
        assert b'"hi"' not in r2.split(b"\r\n\r\n", 1)[1]  # first result not replayed
        assert effects == ["hi"]


async def test_idempotency_key_is_tenant_scoped():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        r1 = await raw(srv.port, req(body=invoke_body(idempotency_key="k"),
                                     port=srv.port, headers=[AUTH]))
        r2 = await raw(srv.port, req(body=invoke_body(input="other-tenant",
                                                      idempotency_key="k"),
                                     port=srv.port,
                                     headers=[("Authorization", "Bearer tok-b")]))
        assert status(r1) == status(r2) == 200
        assert effects == ["hi", "other-tenant"]


async def test_idempotency_concurrent_different_request_409():
    orch = Orchestrator()
    effects = []
    async def slow(x):
        effects.append(x)
        await asyncio.sleep(0.3)
        return x
    orch.register(quick_manifest("echo"), slow, shared=True)
    async with serve(orch, tokens=TOKENS) as (_, srv):
        r1, r2 = await asyncio.gather(
            raw(srv.port, req(body=invoke_body(idempotency_key="k"), port=srv.port, headers=[AUTH])),
            raw(srv.port, req(body=invoke_body(input="race", idempotency_key="k"),
                              port=srv.port, headers=[AUTH])))
        assert sorted([status(r1), status(r2)]) == [200, 409]
        assert len(effects) == 1


async def test_idempotency_failed_attempt_burns_key_for_other_requests():
    orch = Orchestrator()
    calls = []
    def flaky(x):
        calls.append(x)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return x
    orch.register(quick_manifest("echo"), flaky, shared=True)
    try:
        env = await orch.invoke("echo", "run", "hi", idempotency_key="k")
        assert not env.ok
        with pytest.raises(UAOError) as ei:  # different request, same key
            await orch.invoke("echo", "run", "changed", idempotency_key="k")
        assert ei.value.code == "idempotency_conflict"
        env = await orch.invoke("echo", "run", "hi", idempotency_key="k")  # same: retry
        assert env.ok and env.output == "hi"
        assert calls == ["hi", "hi"]
    finally:
        await orch.close()


async def test_idempotency_key_too_long_rejected():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        resp = await raw(srv.port, req(body=invoke_body(idempotency_key="k" * 1000),
                                       port=srv.port, headers=[AUTH]))
        assert status(resp) == 400
        assert effects == []


# --------------------------------------------------------------------- audit
async def test_security_rejections_are_audited_without_leaking_values():
    orch, _ = echo_orch()
    async with serve(orch, tokens=[]) as (_, srv):
        await raw(srv.port, req(body=invoke_body(), port=srv.port,
                                headers=[("Transfer-Encoding", "chunked-secret-value")]))
        await raw(srv.port, req(body=invoke_body(), port=srv.port,
                                headers=[("Origin", "https://evil.example")]))
        await raw(srv.port, req(body=b'{"capability":"echo","input":NaN}', port=srv.port))
    evs = [e for e in orch.events if e.type == "security.http_rejected"]
    reasons = {e.data.get("reason") for e in evs}
    assert {"transfer_encoding", "csrf_origin", "invalid_json"} <= reasons
    blob = json.dumps([e.to_dict() for e in evs])
    assert "chunked-secret-value" not in blob and "evil.example" not in blob


async def test_idempotency_conflict_is_audited():
    orch, _ = echo_orch()
    try:
        await orch.invoke("echo", "run", "hi", idempotency_key="k", tenant="tenant-a")
        with pytest.raises(UAOError):
            await orch.invoke("echo", "run", "changed", idempotency_key="k", tenant="tenant-a")
        evs = [e for e in orch.events if e.type == "security.idempotency_conflict"]
        assert len(evs) == 1 and evs[0].tenant == "tenant-a"
    finally:
        await orch.close()


async def test_underscore_framing_headers_and_duplicate_json_keys_rejected():
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        for headers, body in (
                ([AUTH, ("Transfer_Encoding", "chunked")], invoke_body()),
                ([AUTH, ("Content_Length", "5")], invoke_body()),
                ([AUTH], b'{"capability":"echo","capability":"other","input":"hi"}'),
                ([AUTH, ("Idempotency-Key", "header-key")],
                 invoke_body(idempotency_key="body-key"))):
            resp = await raw(srv.port, req(body=body, port=srv.port, headers=headers))
            assert status(resp) == 400, headers
        assert effects == []


# ------------------------------------------------- hostile-review follow-ups
async def test_huge_int_numeric_fields_rejected_not_500():
    # 10**400 is a finite int mathematically, but float() conversion of it
    # raises OverflowError: math.isfinite() on it crashed the handler (500)
    # instead of refusing the field like NaN/Infinity.
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        body = b'{"capability":"echo","input":"hi","timeout":1' + b"0" * 400 + b"}"
        resp = await raw(srv.port, req(body=body, port=srv.port, headers=[AUTH]))
        assert status(resp) == 400
        assert effects == []
    orch, _ = echo_orch()
    try:
        with pytest.raises(UAOError):
            await orch.invoke("echo", "run", "hi", timeout=10 ** 400)
        with pytest.raises(UAOError):
            await orch.submit({"tasks": [{"id": "t", "capability": "echo"}]},
                              deadline=10 ** 400)
        with pytest.raises(UAOError):
            await orch.wait("wf_missing", timeout=10 ** 400)
        with pytest.raises(UAOError):
            orch.approve("apr_missing", "bob", ttl=10 ** 400)
    finally:
        await orch.close()
    with pytest.raises(ValueError):  # hardening config, same crash class
        APIServer(Orchestrator(), port=0, tokens=TOKENS, max_body=10 ** 400)


async def test_idempotency_fingerprint_covers_schema_context_fallback():
    # Same key/capability/input but a different output_schema, context or
    # fallback is a different request: replaying the first envelope would
    # bypass the second request's output validation / execution context.
    orch, effects = echo_orch()
    try:
        env = await orch.invoke("echo", "run", "hi", idempotency_key="k")
        assert env.ok
        for kw in ({"output_schema": {"type": "integer"}},
                   {"context": {"tenant_note": "other"}},
                   {"fallback": False}):
            with pytest.raises(UAOError) as ei:
                await orch.invoke("echo", "run", "hi", idempotency_key="k", **kw)
            assert ei.value.code == "idempotency_conflict", kw
        env = await orch.invoke("echo", "run", "hi", idempotency_key="k")
        assert env.ok and effects == ["hi"]  # identical request still replays
    finally:
        await orch.close()


async def test_idempotency_fingerprint_surrogate_input():
    # A lone surrogate is legal in a JSON string escape; fingerprinting it
    # must not crash (it 400'd only when a key was present).
    orch, effects = echo_orch()
    async with serve(orch, tokens=TOKENS) as (_, srv):
        body = b'{"capability":"echo","input":"\\ud800","idempotency_key":"k"}'
        for _ in range(2):
            resp = await raw(srv.port, req(body=body, port=srv.port, headers=[AUTH]))
            assert status(resp) == 200
        assert len(effects) == 1


async def test_csrf_anonymous_non_loopback_host_must_be_allowlisted():
    # allow_anonymous on a non-loopback bind: a DNS-rebinding page presents
    # Host == Origin == attacker name; matching each other proves nothing.
    # The Host must still be loopback or operator-allowlisted (SECURITY.md).
    orch, effects = echo_orch()
    async with serve(orch, host="0.0.0.0", tokens=[],
                     allow_anonymous=True) as (_, srv):
        p = srv.port
        resp = await raw(p, req(body=invoke_body(), port=p, host=f"evil.example:{p}",
                                headers=[("Origin", f"http://evil.example:{p}")]))
        assert status(resp) == 403 and effects == []
        resp = await raw(p, req(body=invoke_body(), port=p))  # loopback Host
        assert status(resp) == 200
    orch, effects = echo_orch()
    async with serve(orch, host="0.0.0.0", tokens=[], allow_anonymous=True,
                     allowed_hosts=["console.internal"]) as (_, srv):
        p = srv.port
        resp = await raw(p, req(body=invoke_body(), port=p,
                                host=f"console.internal:{p}",
                                headers=[("Origin", f"http://console.internal:{p}")]))
        assert status(resp) == 200
