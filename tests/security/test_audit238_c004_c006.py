"""Audit-238 C-004 (HTTP slowloris) and C-006 (unclassified errors).

C-004: every socket read/write in api/server.py is deadline-bounded; a
connection stalling mid-headers or mid-body is closed at the deadline and
audited (``api.connection_timeout``), while normal requests are unaffected.

C-006: raw capability exceptions are classified by family instead of all
becoming UNKNOWN/non-retryable/no-fallback. Deterministic errors are
PERMANENT_FAILURE, connection/timeout errors on idempotent operations are
TRANSIENT/TIMEOUT with retry, and fallback to a different candidate is
contained for idempotent operations (UNKNOWN/PERMANENT included). Safety
invariants kept: UNKNOWN is never blindly retried, and timeout/connection
failures on non-idempotent operations stay UNKNOWN/outcome_unknown.
"""
import asyncio
import json
import socket
import urllib.request

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.core.types import ErrorCategory


# ------------------------------------------------------------------ C-004
def _raw_probe(port: int, payload: bytes, wait: float = 3.0):
    """Send payload then stall; return bytes received (b'' = server closed,
    None = still open after `wait`). Runs in a thread: a blocking recv on
    the event-loop thread would freeze the in-process server."""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        s.sendall(payload)
        s.settimeout(wait)
        try:
            return s.recv(4096)
        except socket.timeout:
            return None
    finally:
        s.close()


async def test_slowloris_partial_headers_closed_at_deadline_and_audited():
    orch = Orchestrator()
    srv = APIServer(orch, port=0, tokens=["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read"],
                    read_timeout=0.3, write_timeout=0.3)
    await srv.start()
    try:
        data = await asyncio.to_thread(
            _raw_probe, srv.port, b"GET /health HTTP/1.1\r\nHost: x\r\n")
        assert data.startswith(b"HTTP/1.1 408"), data
        events = [e for e in orch.events if e.type == "security.http_rejected"]
        assert len(events) == 1
        assert events[0].data["reason"] == "header_timeout"
        # Normal request still served after the slowloris close.
        def get_health():
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/health",
                                        timeout=5) as r:
                return r.status, json.loads(r.read())
        code, body = await asyncio.to_thread(get_health)
        assert code == 200 and body == {"status": "ok"}
    finally:
        await srv.stop()
        await orch.close()


async def test_slowloris_partial_body_closed_at_deadline_and_audited():
    orch = Orchestrator()
    srv = APIServer(orch, port=0, tokens=["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read"],
                    read_timeout=0.3, write_timeout=0.3)
    await srv.start()
    try:
        payload = (b"POST /invoke HTTP/1.1\r\nHost: x\r\n"
                   b"Authorization: Bearer tok-a\r\n"
                   b"Content-Length: 100\r\n\r\n{\"capability\":")  # 14 of 100 bytes
        data = await asyncio.to_thread(_raw_probe, srv.port, payload)
        assert data.startswith(b"HTTP/1.1 408"), data
        events = [e for e in orch.events if e.type == "security.http_rejected"]
        assert len(events) == 1 and events[0].data["reason"] == "body_timeout"
    finally:
        await srv.stop()
        await orch.close()


def test_invalid_timeouts_refused_at_startup():
    orch = Orchestrator()
    for kw in ({"read_timeout": 0}, {"read_timeout": -1}, {"write_timeout": float("inf")},
               {"read_timeout": float("nan")}, {"write_timeout": True}):
        with pytest.raises(ValueError):
            APIServer(orch, port=0, tokens=["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read"], **kw)


# ------------------------------------------------------------------ C-006
def test_classify_exception_families():
    from uao.core.orchestrator import classify_exception
    assert classify_exception(ZeroDivisionError("x"), idempotent=False).category \
        is ErrorCategory.PERMANENT_FAILURE
    assert classify_exception(ValueError("x"), idempotent=True).category \
        is ErrorCategory.PERMANENT_FAILURE
    assert classify_exception(KeyError("x"), idempotent=True).category \
        is ErrorCategory.PERMANENT_FAILURE
    assert classify_exception(PermissionError("x"), idempotent=True).category \
        is ErrorCategory.AUTHORIZATION
    assert classify_exception(NotImplementedError("x"), idempotent=True).category \
        is ErrorCategory.UNSUPPORTED_OPERATION
    err = classify_exception(ConnectionError("x"), idempotent=True)
    assert err.category is ErrorCategory.TRANSIENT_UNAVAILABLE and err.retryable
    err = classify_exception(TimeoutError("x"), idempotent=True)
    assert err.category is ErrorCategory.TIMEOUT and err.retryable
    # Non-idempotent: outcome may have taken effect -> unknown, never retry.
    for exc in (ConnectionError("x"), TimeoutError("x")):
        err = classify_exception(exc, idempotent=False)
        assert err.category is ErrorCategory.UNKNOWN and not err.retryable
        assert err.code == "outcome_unknown"
    # Truly unclassified stays UNKNOWN.
    assert classify_exception(RuntimeError("x"), idempotent=True).category \
        is ErrorCategory.UNKNOWN


async def test_zero_division_is_permanent_failure_not_unknown():
    orch = Orchestrator()
    orch.register(quick_manifest("boom"), lambda x: 1 / 0)
    env = await orch.invoke("boom", "run", {})
    assert env.status.value == "failed"
    assert env.error.category is ErrorCategory.PERMANENT_FAILURE
    assert env.error.retryable is False and env.provenance["attempts"] == 1
    assert orch.diagnostic(env.error.diagnostic_ref)
    failed = [e for e in orch.events if e.type == "invocation.failed"]
    assert len(failed) == 1
    assert failed[0].data["error"]["category"] == "PERMANENT_FAILURE"
    await orch.close()


async def test_idempotent_fallback_after_permanent_and_unknown():
    orch = Orchestrator()
    def boom(x):
        raise ZeroDivisionError("bug in primary")
    def weird(x):
        raise RuntimeError("unclassified primary failure")
    orch.register(quick_manifest("a.primary", operations=[{"name": "op", "idempotent": True}],
                                 config={"weight": 10}), boom)
    orch.register(quick_manifest("b.backup", operations=[{"name": "op", "idempotent": True}]),
                  lambda x: "recovered")
    env = await orch.invoke(None, "op", {})
    assert env.ok and env.output == "recovered"
    assert env.provenance["selection"]["tried"] == ["a.primary@1.0.0", "b.backup@1.0.0"]
    orch.register(quick_manifest("c.primary", operations=[{"name": "op2", "idempotent": True}],
                                 config={"weight": 10}), weird)
    orch.register(quick_manifest("d.backup", operations=[{"name": "op2", "idempotent": True}]),
                  lambda x: "recovered-2")
    env = await orch.invoke(None, "op2", {})
    assert env.ok and env.output == "recovered-2"
    await orch.close()


async def test_non_idempotent_unknown_still_no_retry_no_fallback():
    orch = Orchestrator()
    calls = {"n": 0}
    def boom(x):
        calls["n"] += 1
        raise RuntimeError("may have taken effect")
    orch.register(quick_manifest("a.primary", operations=[{"name": "op"}],
                                 config={"weight": 10}), boom)
    orch.register(quick_manifest("b.backup", operations=[{"name": "op"}]),
                  lambda x: "must not run")
    env = await orch.invoke(None, "op", {})
    assert not env.ok and env.error.category is ErrorCategory.UNKNOWN
    assert calls["n"] == 1
    assert env.provenance["selection"]["tried"] == ["a.primary@1.0.0"]
    await orch.close()


async def test_idempotent_connection_error_retried_as_transient():
    orch = Orchestrator()
    calls = {"n": 0}
    def flaky(x):
        calls["n"] += 1
        if calls["n"] < 3:
            raise ConnectionError("upstream reset")
        return "ok"
    orch.register(quick_manifest("flaky",
                                 operations=[{"name": "run", "idempotent": True}]), flaky)
    env = await orch.invoke("flaky", "run", {})
    assert env.ok and env.output == "ok" and calls["n"] == 3
    await orch.close()
