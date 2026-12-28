"""A121 F-005/F-008/F-009/F-010 (audit 121, executor directive section F).

F-005: SSRF guard port allow-list -- 80/443 by default, explicit
``allow_ports`` config escape, 22/6379/5432/25 refused by name.
F-008: token file wider than 0600 refuses startup (fail closed), with a
documented explicit escape that starts with a warning.
F-009: per-source auth-failure rate limit; a valid request is never
punished, /health is exempt.
F-010: CSRF bypass in token mode is intended and bounded -- bearer tokens
are not ambient, so cross-site headers alone forge nothing: without a
valid bearer the request is 401 with no side effect; with one it passes
because the caller proved possession, not because a browser attached it.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import socket

import pytest

from uao import Orchestrator, quick_manifest
from uao.adapters.http import guard_url
from uao.api import APIServer
from uao.core.types import ErrorCategory, UAOError

TOKENS = ["tok-a:alice:tenant-a:read+invoke+capability:write+"
          "capability:activate+approval:decide+stats:read"]
TOK_A, TOK_B, WRONG = "tok-a", "tok-b", "wrong"
AUTH = {"authorization": f"Bearer {TOK_A}"}
ENTRY = "tok-a:alice:tenant-a:stats:read+invoke\n"


def _fake_dns(monkeypatch, answers):
    def fake_gai(host, port, *a, **k):
        out = []
        for addr in answers[host]:
            if ":" in addr:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "",
                            (addr, port, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "",
                            (addr, port)))
        return out
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)


# --------------------------------------------------------------------- F-005
@pytest.mark.parametrize("port", [22, 6379, 5432, 25])
def test_f005_dangerous_ports_refused_by_name(monkeypatch, port):
    _fake_dns(monkeypatch, {"example.com": ["93.184.216.34"]})
    with pytest.raises(UAOError) as e:
        guard_url(f"http://example.com:{port}/", {})
    assert e.value.category is ErrorCategory.SECURITY_BLOCK
    assert e.value.retryable is False
    assert str(port) in str(e.value)


@pytest.mark.parametrize("url", ["http://example.com:80/", "https://example.com:443/",
                                 "http://example.com/", "https://example.com/",
                                 "http://example.com:443/", "https://example.com:80/"])
def test_f005_default_ports_accepted(monkeypatch, url):
    _fake_dns(monkeypatch, {"example.com": ["93.184.216.34"]})
    assert guard_url(url, {}) == ["93.184.216.34"]


def test_f005_explicit_allow_ports_escape(monkeypatch):
    _fake_dns(monkeypatch, {"example.com": ["93.184.216.34"]})
    # A1378-C-002: manifest allow_ports is a request; the operator
    # host:port entry is the grant. It opens no other port.
    with pytest.raises(UAOError):
        guard_url("https://example.com:8443/", {"allow_ports": [8443]})
    assert guard_url("https://example.com:8443/", {"allow_ports": [8443]},
                     operator_network_allow=("example.com:8443",)) == ["93.184.216.34"]
    with pytest.raises(UAOError):
        guard_url("https://example.com:22/", {"allow_ports": [8443]},
                  operator_network_allow=("example.com:8443",))


@pytest.mark.parametrize("bad", [[0], [65536], [-1], ["8443"], [True], [8443.0],
                                 "8443", 8443, ["*"], [None]])
def test_f005_malformed_allow_ports_fail_closed(monkeypatch, bad):
    _fake_dns(monkeypatch, {"example.com": ["93.184.216.34"]})
    with pytest.raises(UAOError) as e:
        guard_url("https://example.com:8443/", {"allow_ports": bad})
    assert e.value.category is ErrorCategory.SECURITY_BLOCK


@pytest.mark.parametrize("url", ["http://example.com:0/", "http://example.com:99999/",
                                 "http://example.com:notaport/"])
def test_f005_malformed_url_port_is_classified_not_a_crash(monkeypatch, url):
    _fake_dns(monkeypatch, {"example.com": ["93.184.216.34"]})
    with pytest.raises(UAOError) as e:
        guard_url(url, {})
    assert e.value.category is ErrorCategory.SECURITY_BLOCK


def test_f005_allow_private_does_not_open_public_service_ports(monkeypatch):
    # allow_private is consent to reach non-global targets (local services
    # on custom ports); it is not consent to probe a public host's SSH.
    _fake_dns(monkeypatch, {"example.com": ["93.184.216.34"],
                            "svc.internal": ["10.0.0.5"]})
    with pytest.raises(UAOError):
        guard_url("http://example.com:22/", {"allow_private": True})
    assert guard_url("http://svc.internal:11434/", {"allow_private": True},
                     operator_network_allow=("svc.internal:11434",)) == ["10.0.0.5"]
    # Mixed answers: one global answer makes the port rule apply.
    _fake_dns(monkeypatch, {"mixed.example": ["10.0.0.5", "93.184.216.34"]})
    with pytest.raises(UAOError):
        guard_url("http://mixed.example:22/", {"allow_private": True})


# --------------------------------------------------------------------- F-008
def _token_file(tmp_path, mode):
    f = tmp_path / "tokens.txt"
    f.write_text(ENTRY)
    os.chmod(f, mode)
    return f


def _wide_token_file(tmp_path, text=ENTRY):
    """A tokens file as an operator's editor creates it: mode 0644.

    Created under the default umask rather than chmodded wide -- the
    fixture is the accident F-008 must refuse, reproduced the way it
    actually happens.
    """
    f = tmp_path / "tokens.txt"
    f.unlink(missing_ok=True)
    old_umask = os.umask(0o022)
    try:
        f.write_text(text)  # default creation mode & ~umask == 0644
    finally:
        os.umask(old_umask)
    assert f.stat().st_mode & 0o777 == 0o644
    return f


def test_f008_0644_token_file_refuses_startup(tmp_path):
    f = _wide_token_file(tmp_path)
    with pytest.raises(ValueError, match="chmod 600"):
        APIServer(Orchestrator(), port=0, tokens_file=str(f))


@pytest.mark.parametrize("mode", [0o640, 0o620])
def test_f008_group_accessible_token_file_refuses_startup(tmp_path, mode):
    f = _token_file(tmp_path, mode)
    with pytest.raises(ValueError, match="chmod 600"):
        APIServer(Orchestrator(), port=0, tokens_file=str(f))


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_f008_owner_only_token_file_starts(tmp_path, mode):
    f = _token_file(tmp_path, mode)
    srv = APIServer(Orchestrator(), port=0, tokens_file=str(f))
    assert srv._principal(AUTH) is not None


def test_f008_documented_escape_starts_with_warning(tmp_path, caplog):
    f = _wide_token_file(tmp_path)
    with caplog.at_level(logging.WARNING, logger="uao.api"):
        srv = APIServer(Orchestrator(), port=0, tokens_file=str(f),
                        allow_insecure_token_file_permissions=True)
    assert srv._principal(AUTH) is not None
    assert any("group/world-accessible" in r.message for r in caplog.records)


def test_f008_env_escape(tmp_path, monkeypatch):
    f = _wide_token_file(tmp_path)
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    monkeypatch.setenv("UAO_API_TOKENS_FILE", str(f))
    monkeypatch.setenv("UAO_API_ALLOW_INSECURE_TOKEN_FILE_PERMISSIONS", "1")
    srv = APIServer(Orchestrator(), port=0)
    assert srv._principal(AUTH) is not None
    monkeypatch.setenv("UAO_API_ALLOW_INSECURE_TOKEN_FILE_PERMISSIONS", "yes")
    with pytest.raises(ValueError):  # only an explicit 1/true opens the escape
        APIServer(Orchestrator(), port=0)


def test_f008_reload_to_wide_permissions_keeps_last_good(tmp_path):
    f = _token_file(tmp_path, 0o600)
    orch = Orchestrator()
    srv = APIServer(orch, port=0, tokens_file=str(f))
    assert srv._principal(AUTH) is not None
    # Rotation replaces the file with a world-readable one carrying a new
    # token: the replacement must not take effect, the last good set stays.
    f = _wide_token_file(tmp_path, "tok-b:bob:tenant-b:stats:read+invoke\n")
    assert srv._principal({"authorization": f"Bearer {TOK_B}"}) is None
    assert srv._principal(AUTH) is not None  # never anonymous, never locked out
    reasons = [e.data.get("reason") for e in orch.events.tail(100)
               if e.type == "security.http_rejected"]
    assert "token_reload_failed" in reasons
    # Fixing the mode lets the same content in on the next request.
    os.chmod(f, 0o600)
    assert srv._principal({"authorization": f"Bearer {TOK_B}"}) is not None


# --------------------------------------------------------------------- F-009
async def _call(srv, headers, peer="203.0.113.7", path="/stats", method="GET",
                body=b""):
    return await srv._route(method, path, headers, body, peer=peer)


async def test_f009_failures_rate_limited_per_source_valid_never_punished():
    srv = APIServer(Orchestrator(), port=0, tokens=TOKENS,
                    auth_failure_limit=5, auth_failure_window_s=60.0)
    bad = {"authorization": f"Bearer {WRONG}"}
    codes = [(await _call(srv, bad))[0] for _ in range(5)]
    assert codes == [401] * 5
    status, payload, _ctype, extra = await _call(srv, bad)
    assert status == 429
    assert int(extra["Retry-After"]) >= 1
    # The valid request from the same (now limited) source still succeeds,
    # and its success does not hand the attacker a fresh budget.
    assert (await _call(srv, AUTH))[0] == 200
    assert (await _call(srv, bad))[0] == 429
    # A different source is unaffected; /health is exempt even when limited.
    assert (await _call(srv, bad, peer="198.51.100.9"))[0] == 401
    assert (await _call(srv, {}, path="/health"))[0] == 200
    # Missing credentials count as failures too (probing is probing).
    srv2 = APIServer(Orchestrator(), port=0, tokens=TOKENS,
                     auth_failure_limit=2, auth_failure_window_s=60.0)
    assert [(await _call(srv2, {}))[0] for _ in range(3)] == [401, 401, 429]


async def test_f009_window_expiry_restores_401_and_ipv6_bucketed_by_64():
    now = [1000.0]
    srv = APIServer(Orchestrator(), port=0, tokens=TOKENS,
                    auth_failure_limit=2, auth_failure_window_s=30.0,
                    monotonic=lambda: now[0])
    bad = {"authorization": f"Bearer {WRONG}"}
    peer = "2001:db8:1:2::1"
    assert [(await _call(srv, bad, peer=peer))[0] for _ in range(2)] == [401, 401]
    # Rotating the host part inside the same /64 does not reset the budget.
    assert (await _call(srv, bad, peer="2001:db8:1:2::99"))[0] == 429
    assert (await _call(srv, bad, peer="2001:db8:1:3::1"))[0] == 401
    now[0] += 31.0
    assert (await _call(srv, bad, peer=peer))[0] == 401


async def test_f009_default_limit_refuses_within_100_failures():
    srv = APIServer(Orchestrator(), port=0, tokens=TOKENS)
    bad = {"authorization": f"Bearer {WRONG}"}
    codes = [(await _call(srv, bad))[0] for _ in range(100)]
    assert codes[0] == 401 and 429 in codes and codes[-1] == 429
    assert (await _call(srv, AUTH))[0] == 200


def test_f009_invalid_limit_config_refused():
    for kw in ({"auth_failure_limit": 0}, {"auth_failure_limit": -1},
               {"auth_failure_window_s": 0}, {"auth_failure_window_s": -5}):
        with pytest.raises(ValueError):
            APIServer(Orchestrator(), port=0, tokens=TOKENS, **kw)


# --------------------------------------------------------------------- F-010
def _echo_orch():
    orch, effects = Orchestrator(), []
    orch.register(quick_manifest("echo"), lambda x: effects.append(x) or x, shared=True)
    return orch, effects


async def _raw(port, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(payload)
        await writer.drain()
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(reader.read(65536), 3)
            if not chunk:
                break
            buf += chunk
        head, _, body = buf.partition(b"\r\n\r\n")
        n = next((int(line.split(b":", 1)[1]) for line in head.split(b"\r\n")[1:]
                  if line.lower().startswith(b"content-length:")), 0)
        while len(body) < n:
            body += await asyncio.wait_for(reader.read(65536), 3)
        return head + b"\r\n\r\n" + body
    finally:
        writer.close()


def _req(port, headers, body=None, host=None, path="/invoke"):
    body = body if body is not None else json.dumps(
        {"capability": "echo", "input": "hi"}).encode()
    lines = [f"POST {path} HTTP/1.1", f"Host: {host or f'127.0.0.1:{port}'}"]
    lines += [f"{k}: {v}" for k, v in headers]
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _status(resp: bytes) -> int:
    return int(resp.split(b" ", 2)[1])


async def test_f010_token_mode_csrf_bypass_is_bounded_by_possession():
    orch, effects = _echo_orch()
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    try:
        p = srv.port
        cross = [("Origin", "https://evil.example"),
                 ("Sec-Fetch-Site", "cross-site")]
        # What a cross-site page can actually send: no bearer (it cannot
        # attach one), an ambient cookie, or the token smuggled in the
        # query/body. All refuse 401 with no side effect -- the bypass
        # grants nothing to a request that does not prove possession.
        for headers, path, body in (
                (cross, "/invoke", None),
                (cross + [("Cookie", "session=tok-a")], "/invoke", None),
                (cross, "/invoke?token=tok-a", None),
                (cross + [("Authorization", f"Bearer {WRONG}")], "/invoke", None),
                (cross, "/invoke", json.dumps(
                    {"capability": "echo", "input": "hi",
                     "token": "tok-a"}).encode())):
            resp = await _raw(p, _req(p, headers, body=body, path=path))
            assert _status(resp) == 401, headers
        assert effects == []
        # DNS-rebinding shape (attacker Host+Origin) without a bearer: 401.
        resp = await _raw(p, _req(p, [("Origin", f"http://evil.example:{p}")],
                                  host=f"evil.example:{p}"))
        assert _status(resp) == 401
        assert effects == []
        # With the bearer, cross-site headers do not gate: possession is
        # the proof, and a browser cannot attach it cross-site (a custom
        # Authorization header forces a CORS preflight this server never
        # answers affirmatively). This is the intended, bounded bypass.
        resp = await _raw(p, _req(p, cross + [("Authorization", f"Bearer {TOK_A}")]))
        assert _status(resp) == 200
        assert effects == ["hi"]
    finally:
        await srv.stop()
        await orch.close()


def test_f005_webhook_plane_escape_is_operator_config_not_request(tmp_path, monkeypatch):
    # The distributed plane gets the same escape, but only from operator
    # configuration: a subscription to a public custom port is refused by
    # default and accepted when the operator enumerated the port.
    from uao.distributed.auth import Principal
    from uao.distributed.db import Database
    from uao.distributed.migrations import migrate
    from uao.distributed.outbox import create_subscription
    _fake_dns(monkeypatch, {"hooks.example.com": ["93.184.216.34"]})
    db = Database(str(tmp_path / "s.db"))
    migrate(db)
    p = Principal("user", "u", "acme", ("tenant_admin",))
    with pytest.raises(UAOError):
        create_subscription(db, p, url="https://hooks.example.com:8443/hook",
                            topics=["*"], secret_ref=None)
    out = create_subscription(db, p, url="https://hooks.example.com:8443/hook",
                              topics=["*"], secret_ref=None,
                              allowed_ports=(8443,))
    assert out["url"].endswith(":8443/hook")
