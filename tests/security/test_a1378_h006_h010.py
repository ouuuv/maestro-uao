"""A1378-H-006/H-010: control-plane /metrics authentication and HTTP read deadlines.

H-006: CP /metrics exported global cross-tenant aggregates (task/node counts by
status, outbox, member) with no authentication at all, unlike every neighbour
route. It now requires a platform-admin principal; tenant roles (including
operator/viewer with cluster.read) get 403, anonymous/garbage tokens 401.
Scraping therefore needs a platform token -- a declared, objectable choice
(a dedicated metrics.read role is an owner decision, not invented here).

H-010: the CP HTTP handler had no read timeout: an idle or trickling
(slowloris) connection held a handler thread forever, and connections were
unbounded. make_server now enforces a total request-read deadline (head +
body, trickle-proof), an idle socket timeout, and a connection cap. The
deadline disarms before dispatch, so legitimate long-poll handler execution
(lease wait up to 30s) is not cut.
"""
from __future__ import annotations

import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from uao.distributed.harness import LocalCluster, fresh_database
from uao.distributed.http import Router, make_server, serve_in_thread


# --------------------------------------------------------------------- H-006
@pytest.fixture
def cluster(tmp_path):
    c = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path))
    yield c
    c.close()


def _get(url: str, token: str | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_cp_metrics_requires_platform_admin(cluster):
    url = cluster.urls[0] + "/metrics"
    code, body = _get(url)
    assert code == 401 and "uao_cp_" not in body
    code, body = _get(url, token="garbage")
    assert code == 401 and "uao_cp_" not in body
    for roles in (["tenant_admin"], ["operator"], ["viewer"], ["submitter"]):
        client = cluster.token("acme", roles)
        code, body = _get(url, token=client.token)
        assert code == 403 and "uao_cp_" not in body, roles
    code, body = _get(url, token=cluster.admin_token)
    assert code == 200 and "uao_cp_" in body and "# TYPE" in body


def test_cp_healthz_stays_anonymous(cluster):
    code, _ = _get(cluster.urls[0] + "/healthz")
    assert code == 200


# --------------------------------------------------------------------- H-010
def _server(monkeypatch, *, timeout="0.5", max_conn="64", handler=None):
    monkeypatch.setenv("UAO_HTTP_REQUEST_TIMEOUT_S", timeout)
    monkeypatch.setenv("UAO_HTTP_MAX_CONNECTIONS", max_conn)
    router = Router()
    router.add("GET", "/ping", handler or (lambda q: {"ok": True}))
    router.add("POST", "/echo", handler or (lambda q: {"ok": True, "raw": len(q.raw)}))
    srv = make_server("127.0.0.1", 0, router)
    serve_in_thread(srv)
    return srv, srv.server_address[1]


def _closed_within(sock: socket.socket, budget: float) -> float | None:
    """Seconds until the peer closes (EOF/reset), or None if still open."""
    sock.settimeout(0.1)
    start = time.monotonic()
    while time.monotonic() - start < budget:
        try:
            data = sock.recv(4096)
        except socket.timeout:
            continue
        except OSError:
            return time.monotonic() - start
        if not data:
            return time.monotonic() - start
    return None


def test_idle_connection_is_closed_by_deadline(monkeypatch):
    srv, port = _server(monkeypatch)
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            assert _closed_within(s, 3.0) is not None, "idle connection held open"
    finally:
        srv.shutdown(); srv.server_close()


def test_trickling_headers_hit_total_deadline(monkeypatch):
    srv, port = _server(monkeypatch, timeout="0.6")
    stop = threading.Event()
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\nX-Trickle: ")
            def trickle():
                while not stop.is_set():
                    try:
                        s.sendall(b"a")
                    except OSError:
                        return
                    stop.wait(0.15)
            t = threading.Thread(target=trickle, daemon=True)
            t.start()
            elapsed = _closed_within(s, 4.0)
            stop.set()
            assert elapsed is not None, "trickling connection held open past deadline"
            assert elapsed < 2.5
    finally:
        stop.set()
        srv.shutdown(); srv.server_close()


def test_stalled_body_is_not_dispatched(monkeypatch):
    seen = []
    srv, port = _server(monkeypatch, handler=lambda q: seen.append(q) or {"ok": True})
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                      b"Content-Length: 100\r\n\r\n{}")
            assert _closed_within(s, 3.0) is not None
        assert seen == [], "handler dispatched on a stalled/truncated body"
    finally:
        srv.shutdown(); srv.server_close()


def test_truncated_raw_body_is_not_dispatched(monkeypatch):
    seen = []
    srv, port = _server(monkeypatch, timeout="5",
                        handler=lambda q: seen.append(q) or {"ok": True})
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\n"
                      b"Content-Type: application/octet-stream\r\n"
                      b"Content-Length: 100\r\n\r\nshort")
            s.shutdown(socket.SHUT_WR)
            _closed_within(s, 3.0)
        assert seen == [], "handler dispatched with a truncated raw body"
    finally:
        srv.shutdown(); srv.server_close()


def test_slow_request_within_deadline_and_long_handler(monkeypatch):
    def slow(q):
        time.sleep(1.0)  # handler execution exceeds the 0.6s read deadline: long-poll guard
        return {"ok": True}
    srv, port = _server(monkeypatch, timeout="0.6", handler=slow)
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.settimeout(5)
            s.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\n")
            time.sleep(0.3)
            s.sendall(b"\r\n")
            resp = b""
            while b"\r\n\r\n" not in resp or b'"ok"' not in resp:
                chunk = s.recv(4096)
                assert chunk, "connection closed before slow handler answered"
                resp += chunk
            assert b"200" in resp.split(b"\r\n", 1)[0]
    finally:
        srv.shutdown(); srv.server_close()


def test_keep_alive_second_request_then_idle_close(monkeypatch):
    srv, port = _server(monkeypatch, timeout="0.6")
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.settimeout(5)
            for _ in range(2):
                s.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
                resp = b""
                while b'"ok": true' not in resp:
                    chunk = s.recv(4096)
                    assert chunk
                    resp += chunk
            assert _closed_within(s, 3.0) is not None, "idle keep-alive held open"
    finally:
        srv.shutdown(); srv.server_close()


def test_connection_cap_rejects_excess(monkeypatch):
    srv, port = _server(monkeypatch, timeout="5", max_conn="2")
    held = []
    try:
        held = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
        time.sleep(0.3)  # both handler threads occupy the cap (idle, pre-request)
        with socket.create_connection(("127.0.0.1", port)) as third:
            third.settimeout(3)
            third.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
            resp = third.recv(4096)
            assert b"503" in resp.split(b"\r\n", 1)[0], resp[:200]
        held[0].close()
        time.sleep(0.3)
        with socket.create_connection(("127.0.0.1", port)) as fourth:
            fourth.settimeout(3)
            fourth.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
            assert b"200" in fourth.recv(4096).split(b"\r\n", 1)[0]
    finally:
        for s in held:
            s.close()
        srv.shutdown(); srv.server_close()


@pytest.mark.parametrize("env,value", [
    ("UAO_HTTP_REQUEST_TIMEOUT_S", "0"),
    ("UAO_HTTP_REQUEST_TIMEOUT_S", "-1"),
    ("UAO_HTTP_REQUEST_TIMEOUT_S", "nan"),
    ("UAO_HTTP_REQUEST_TIMEOUT_S", "inf"),
    ("UAO_HTTP_REQUEST_TIMEOUT_S", "soon"),
    ("UAO_HTTP_MAX_CONNECTIONS", "0"),
    ("UAO_HTTP_MAX_CONNECTIONS", "-2"),
    ("UAO_HTTP_MAX_CONNECTIONS", "many"),
])
def test_invalid_http_limits_refuse_startup(monkeypatch, env, value):
    monkeypatch.setenv(env, value)
    with pytest.raises(ValueError):
        make_server("127.0.0.1", 0, Router())


def test_transfer_encoding_and_conflicting_content_length_rejected(monkeypatch):
    seen = []
    srv, port = _server(monkeypatch, timeout="5",
                        handler=lambda q: seen.append(q) or {"ok": True})
    try:
        for payload in (
            b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
            b"Content-Length: 2\r\nContent-Length: 100\r\n\r\n{}",
        ):
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.settimeout(3)
                s.sendall(payload)
                resp = s.recv(4096)
                assert b"400" in resp.split(b"\r\n", 1)[0], resp[:200]
        assert seen == []
    finally:
        srv.shutdown(); srv.server_close()
