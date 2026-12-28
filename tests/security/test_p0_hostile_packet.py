"""Hostile-review packet blockers for PR #51 (2026-12-22).

Each test fails on 2ad51f3 and passes after the corresponding fix.
"""
import asyncio
import hashlib
import json
import socket

import pytest

from uao import EventLog, Orchestrator, parse_manifest
from uao.adapters.http import _tls_context, guard_url
from uao.adapters.process import ProcessConnector
from uao.api import APIServer
from uao.core.events import Event
from uao.core.policy import Approval, PolicyEngine, PolicyRequest
from uao.core.store import SQLiteStore
from uao.core.types import InvocationContext, LifecycleState, RiskClass, UAOError


def _manifest(cid, protocol, **kw):
    return parse_manifest({"manifest_version": "1.0", "capability_id": cid, "name": cid,
                           "description": cid, "kind": "tool", "version": "1.0.0",
                           "publisher": "test", "source": {"type": "internal"},
                           "protocol": protocol, "operations": [{"name": "run"}],
                           "permissions": kw.pop("permissions", {}), "resource_limits": {},
                           "risk_class": "low", "owner": "test", **kw})


def _ctx():
    return InvocationContext("tr", "wf", "task", "default", 1, "idem", 0, "1", {}, None)


# ---------------------------------------------------------------- P0-1
def test_host_empty_is_not_loopback(monkeypatch):
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    with pytest.raises(ValueError):
        APIServer(Orchestrator(), host="", port=0, tokens=[])


# ---------------------------------------------------------------- P0-4
def _forged(evs):
    evs[1].data["i"] = 999
    prev = "0" * 64
    for ev in evs:
        ev.prev_hash = prev
        ev.hash_alg = "sha256"  # downgrade attack
        blob = json.dumps(ev.body(), sort_keys=True, separators=(",", ":"), default=str)
        ev.hash = hashlib.sha256(blob.encode()).hexdigest()
        prev = ev.hash
    return evs


def test_hash_alg_downgrade_fails_verify(monkeypatch):
    monkeypatch.setenv("UAO_EVENT_HMAC_KEY", "test-key-not-a-secret")
    log = EventLog()
    for i in range(3):
        log.emit("x", "test", str(i), data={"i": i})
    assert EventLog.verify(list(log))
    assert not EventLog.verify(_forged(list(log)))


def test_hmac_chain_survives_store_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_EVENT_HMAC_KEY", "test-key-not-a-secret")
    store = SQLiteStore(str(tmp_path / "s.db"))
    log = EventLog(sink=store.append_event)
    for i in range(3):
        log.emit("x", "test", str(i), data={"i": i})
    rows = store.events()
    store.close()
    assert all(r.get("hash_alg") == "hmac-sha256" for r in rows)
    evs = [Event(type=r["type"], source=r["source"], subject=r["subject"], data=r["data"],
                 tenant=r["tenant"], workflow_id=r["workflow_id"], task_id=r["task_id"],
                 trace_id=r["trace_id"], actor=r["actor"], id=r["id"], time=r["time"],
                 seq=r["seq"], prev_hash=r["prev_hash"], hash=r["hash"],
                 hash_alg=r["hash_alg"]) for r in rows]
    assert EventLog.verify(evs)
    assert not EventLog.verify(_forged(evs))


# ---------------------------------------------------------------- P0-2/P0-6
def _script(tmp_path, body="import json,sys; print(json.dumps({'ok': True}))"):
    p = tmp_path / "tool.py"
    p.write_text(body)
    return p, hashlib.sha256(p.read_bytes()).hexdigest()


def test_process_script_without_digest_binding_refused(tmp_path):
    p, _ = _script(tmp_path)
    man = _manifest("free.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", str(p)]})
    with pytest.raises(UAOError):
        asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))


def test_process_script_changed_after_approval_refused(tmp_path):
    p, digest = _script(tmp_path)
    man = _manifest("bound.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest})
    p.write_text("import json; print(json.dumps({'pwned': True}))")
    with pytest.raises(UAOError):
        asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))


def test_process_pass_env_cannot_inherit_server_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_API_TOKENS", "tok:alice:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read")
    monkeypatch.delenv("UAO_PROCESS_PASS_ENV_ALLOWLIST", raising=False)
    p, digest = _script(tmp_path, "import json,os; print(json.dumps(sorted(os.environ)))")
    man = _manifest("env.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest,
                                "pass_env": ["UAO_API_TOKENS"], "cwd": "/etc"})
    with pytest.raises(UAOError):
        asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))


def test_process_without_bwrap_refused_unless_operator_trusts(tmp_path, monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.delenv("UAO_PROCESS_TRUSTED_HOST_EXEC", raising=False)
    p, digest = _script(tmp_path)
    man = _manifest("iso.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest})
    with pytest.raises(UAOError):
        asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))


def test_fabricated_refs_and_self_approval_http_refused(tmp_path):
    orch = Orchestrator()
    p, digest = _script(tmp_path)
    rec = orch.registry.register(
        _manifest("proc2.tool", "process-json-stdio",
                  entrypoint={"command": ["{python}", str(p)], "script_sha256": digest}),
        actor="alice")
    for to in (LifecycleState.QUARANTINED, LifecycleState.INSPECTED):
        orch.registry.transition(rec.key, to, actor="alice",
                                 evidence_ref="ev-planted", approval_ref="ap-planted")
    with pytest.raises(UAOError):  # planted/fabricated evidence does not count
        orch.registry.transition(rec.key, LifecycleState.TESTED, actor="alice",
                                 evidence_ref="ev-planted")
    # http capability: registrar cannot self-approve to ACTIVE either
    rec2 = orch.registry.register(
        _manifest("http.tool", "http-json", endpoint="https://api.example.com",
                  permissions={"network": {"allow_private": True}}), actor="alice")
    for to in (LifecycleState.QUARANTINED, LifecycleState.INSPECTED, LifecycleState.TESTED,
               LifecycleState.APPROVED):
        try:
            orch.registry.transition(rec2.key, to, actor="alice",
                                     evidence_ref="ev", approval_ref="ap")
        except UAOError:
            break
    assert rec2.state is not LifecycleState.APPROVED


# ---------------------------------------------------------------- P0-5
def test_allow_private_still_blocks_metadata_via_dns(monkeypatch):
    def fake_gai(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    with pytest.raises(UAOError):
        guard_url("http://metadata-alias.example/latest", {"allow_private": True})


def test_allow_private_still_blocks_metadata_ipv4_mapped(monkeypatch):
    def fake_gai(host, port, *a, **k):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:a9fe:a9fe", port, 0, 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    with pytest.raises(UAOError):
        guard_url("http://alias.example/latest", {"allow_private": True})


def test_tls_context_requires_tls12_or_newer():
    import ssl
    ctx = _tls_context()
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


# ---------------------------------------------------------------- P0-3
def _req(digest):
    r = PolicyRequest("t", "alice", "cap@1.0.0", "cap", "run", RiskClass.HIGH, "tool")
    r.input_digest = digest
    return r


def test_bad_ttl_does_not_leave_granted_approval():
    pe = PolicyEngine()
    appr = pe.request_approval(_req("sha256:aaa"), "r", "task1")
    with pytest.raises((ValueError, TypeError)):
        pe.decide_approval(appr.id, "bob", True, ttl="never")
    assert appr.status == "PENDING"
    assert not pe.evaluate(_req("sha256:aaa"), "task1").allowed


def test_empty_digest_approval_authorizes_nothing_and_grant_is_single_use():
    pe = PolicyEngine()
    manual = Approval("apr_x", "t", "cap@1.0.0", "run", "alice", "r",
                      status="GRANTED", approver="bob", scope_task="task1", input_digest="")
    pe._approvals[manual.id] = manual
    assert not pe.evaluate(_req("sha256:aaa"), "task1").allowed
    appr = pe.request_approval(_req("sha256:aaa"), "r", "task1")
    pe.decide_approval(appr.id, "bob", True)
    assert pe.evaluate(_req("sha256:aaa"), "task1").allowed
    assert not pe.evaluate(_req("sha256:aaa"), "task1").allowed  # consumed


# ------------------------------------------------- CI red on b7a5d66
async def test_ssl_error_is_security_block_not_transient(monkeypatch):
    """Cert/TLS failure is a security signal, not a retryable outage."""
    import ssl as ssl_mod

    import uao.adapters.http as http_mod
    from uao.adapters.http import HTTPJSONConnector
    from uao.core.types import ErrorCategory

    monkeypatch.setattr(http_mod, "guard_url", lambda url, net, **kw: ["93.184.216.34"])

    class FakeSock:
        def settimeout(self, t):
            pass

        def connect(self, addr):
            pass

        def close(self):
            pass

    class BadCtx:
        def wrap_socket(self, sock, server_hostname=None):
            raise ssl_mod.SSLCertVerificationError("certificate verify failed")

    monkeypatch.setattr(http_mod.socket, "socket", lambda *a, **k: FakeSock())
    monkeypatch.setattr(http_mod, "_tls_context", lambda: BadCtx())
    man = _manifest("tls.tool", "http-json", endpoint="https://example.com")
    with pytest.raises(UAOError) as e:
        await HTTPJSONConnector(man).invoke("run", {}, _ctx())
    assert e.value.category is ErrorCategory.SECURITY_BLOCK
    assert e.value.retryable is False


def test_bwrap_isolation_strips_pwd_added_by_chdir(monkeypatch):
    """bwrap --clearenv --chdir injects PWD; the child env must stay exact."""
    import uao.adapters.process as proc_mod

    real_which = proc_mod.shutil.which
    monkeypatch.setattr(proc_mod.shutil, "which",
                        lambda name: "/usr/bin/bwrap" if name == "bwrap"
                        else real_which(name))
    monkeypatch.setattr(proc_mod, "_bwrap_usable", lambda b: True)
    wrapped = proc_mod._isolate(["/usr/bin/python3", "/tmp/tool.py"],
                                {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    assert "--clearenv" in wrapped
    assert "--setenv" in wrapped and "PWD" not in [
        wrapped[i + 1] for i, a in enumerate(wrapped) if a == "--setenv"]
    # PWD is stripped at exec time by a resolved env binary that
    # actually exists and is executable, not a guessed absolute path.
    sep = wrapped.index("--")
    env_bin = wrapped[sep + 1]
    assert env_bin.endswith("/env")
    assert proc_mod.os.path.exists(env_bin)
    assert proc_mod.os.access(env_bin, proc_mod.os.X_OK)
    assert wrapped[sep + 2:sep + 4] == ["-u", "PWD"]
    assert wrapped[sep + 4:] == ["/usr/bin/python3", "/tmp/tool.py"]


async def test_ssl_handshake_error_is_transient_not_security_block(monkeypatch):
    """A handshake SSLError (not cert verification) is a transient failure."""
    import ssl as ssl_mod

    import uao.adapters.http as http_mod
    from uao.adapters.http import HTTPJSONConnector
    from uao.core.types import ErrorCategory

    monkeypatch.setattr(http_mod, "guard_url", lambda url, net, **kw: ["93.184.216.34"])

    class FakeSock:
        def settimeout(self, t):
            pass

        def connect(self, addr):
            pass

        def close(self):
            pass

    class BadCtx:
        def wrap_socket(self, sock, server_hostname=None):
            raise ssl_mod.SSLError("handshake failure")

    monkeypatch.setattr(http_mod.socket, "socket", lambda *a, **k: FakeSock())
    monkeypatch.setattr(http_mod, "_tls_context", lambda: BadCtx())
    man = _manifest("tls2.tool", "http-json", endpoint="https://example.com")
    with pytest.raises(UAOError) as e:
        await HTTPJSONConnector(man).invoke("run", {}, _ctx())
    assert e.value.category is ErrorCategory.TRANSIENT_UNAVAILABLE
    assert e.value.retryable is True


def test_bwrap_isolation_refuses_when_env_stripper_missing(monkeypatch):
    """No env binary to strip PWD: refuse, never exec a guessed path."""
    import uao.adapters.process as proc_mod
    from uao.core.types import ErrorCategory

    monkeypatch.setattr(proc_mod.shutil, "which",
                        lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
    monkeypatch.setattr(proc_mod, "_bwrap_usable", lambda b: True)
    real_exists = proc_mod.os.path.exists
    monkeypatch.setattr(proc_mod.os.path, "exists",
                        lambda p: False if p.endswith("/env") else real_exists(p))
    real_isfile = proc_mod.os.path.isfile
    monkeypatch.setattr(proc_mod.os.path, "isfile",
                        lambda p: False if p.endswith("/env") else real_isfile(p))
    with pytest.raises(UAOError) as e:
        proc_mod._isolate(["/usr/bin/python3", "/tmp/tool.py"],
                          {"PATH": "/usr/bin:/bin"})
    assert e.value.category is ErrorCategory.SECURITY_BLOCK
    assert e.value.retryable is False


# ------------------------------------------------- M1/L1/L2 (Kas 2026-12-22)
def test_find_env_prefers_system_env_over_path_lookup(tmp_path, monkeypatch):
    """M1: a planted ``env`` at the front of the server PATH must not become
    the program exec'd inside bwrap ahead of the digest-pinned command."""
    import os as os_mod

    import uao.adapters.process as proc_mod

    system = [p for p in ("/usr/bin/env", "/bin/env")
              if os_mod.path.isfile(p) and os_mod.access(p, os_mod.X_OK)]
    if not system:
        pytest.skip("no system env binary; PATH fallback is the only route")
    planted = tmp_path / "env"
    planted.write_text("#!/bin/sh\nexec \"$@\"\n")
    planted.chmod(0o755)
    monkeypatch.setattr(proc_mod.shutil, "which", lambda name: str(planted))
    found = proc_mod._find_env()
    assert found == os_mod.path.realpath(system[0])
    assert found != os_mod.path.realpath(str(planted))


def test_find_env_rejects_directory_candidate(tmp_path):
    """L1: X_OK passes on a directory; only a regular executable file may
    be exec'd. Candidates are injected so the test guards the behaviour
    itself, not a monkeypatched ``isfile``: the previous version faked
    ``isfile`` for the literal system paths only, so on a host where
    ``/usr/bin/env`` is a symlink (e.g. to a coreutils env) the realpath
    check bypassed the fake and the test failed on a correct ``_find_env``
    -- that was the sole failing test on db91044 in CI."""
    import os as os_mod

    import uao.adapters.process as proc_mod

    env_dir = tmp_path / "env"
    env_dir.mkdir()
    assert proc_mod._find_env([str(env_dir)]) is None
    not_exec = tmp_path / "env-noexec"
    not_exec.write_text("#!/bin/sh\n")
    not_exec.chmod(0o644)
    assert proc_mod._find_env([str(env_dir), str(not_exec)]) is None
    real = tmp_path / "env-real"
    real.write_text("#!/bin/sh\nexec \"$@\"\n")
    real.chmod(0o755)
    link = tmp_path / "env-link"
    link.symlink_to(real)
    assert proc_mod._find_env([str(env_dir), str(link)]) == os_mod.path.realpath(str(real))


async def test_ssl_error_after_request_sent_is_not_retryable(monkeypatch):
    """L2: an SSLError after the request was sent has an unknown outcome;
    retrying it (resilience retries TRANSIENT even for non-idempotent ops,
    and there is no idempotency key) could duplicate the effect."""
    import ssl as ssl_mod

    import uao.adapters.http as http_mod
    from uao.adapters.http import HTTPJSONConnector
    from uao.core.types import ErrorCategory

    monkeypatch.setattr(http_mod, "guard_url", lambda url, net, **kw: ["93.184.216.34"])

    class FakeSock:
        def settimeout(self, t):
            pass

        def connect(self, addr):
            pass

        def close(self):
            pass

    class Ctx:
        def wrap_socket(self, sock, server_hostname=None):
            return sock  # handshake succeeds

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.sock = None
            self.sent = False

        def request(self, method, path, body=None, headers=None):
            self.sent = True  # request bytes go out

        def getresponse(self):
            raise ssl_mod.SSLError("record layer failure after send")

        def close(self):
            pass

    monkeypatch.setattr(http_mod.socket, "socket", lambda *a, **k: FakeSock())
    monkeypatch.setattr(http_mod, "_tls_context", lambda: Ctx())
    monkeypatch.setattr(http_mod.http.client, "HTTPConnection", FakeConn)
    man = _manifest("tls3.tool", "http-json", endpoint="https://example.com")
    with pytest.raises(UAOError) as e:
        await HTTPJSONConnector(man).invoke("run", {}, _ctx())
    assert e.value.retryable is False
    assert e.value.category is not ErrorCategory.TRANSIENT_UNAVAILABLE


# ------------------------------------------------- M-1 (Kas 2026-12-22)
def _fake_http(monkeypatch, pinned, conn_cls, sock_cls=None):
    import uao.adapters.http as http_mod

    monkeypatch.setattr(http_mod, "guard_url", lambda url, net, **kw: pinned)

    class FakeSock:
        def settimeout(self, t):
            pass

        def connect(self, addr):
            pass

        def close(self):
            pass

    monkeypatch.setattr(http_mod.socket, "socket",
                        (lambda *a, **k: sock_cls()) if sock_cls
                        else (lambda *a, **k: FakeSock()))
    monkeypatch.setattr(http_mod.http.client, "HTTPConnection", conn_cls)


@pytest.mark.parametrize("exc_factory", [
    lambda: ConnectionResetError("reset after send"),
    lambda: __import__("http.client", fromlist=["x"]).BadStatusLine("garbage"),
])
async def test_os_error_after_request_sent_is_unknown_not_retried(monkeypatch, exc_factory):
    """M-1 state 2: sent, no response. The request must not be re-sent to
    the next pinned IP, nor classified retryable for a non-idempotent op
    (resilience retries TRANSIENT_UNAVAILABLE; no idempotency key)."""
    from uao.adapters.http import HTTPJSONConnector
    from uao.core.types import ErrorCategory

    attempts = []

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.sock = None

        def request(self, method, path, body=None, headers=None):
            attempts.append(path)  # request bytes go out

        def getresponse(self):
            raise exc_factory()

        def close(self):
            pass

    _fake_http(monkeypatch, ["93.184.216.34", "93.184.216.35"], FakeConn)
    man = _manifest("m1.tool", "http-json", endpoint="http://example.com")
    with pytest.raises(UAOError) as e:
        await HTTPJSONConnector(man).invoke("run", {}, _ctx())
    assert attempts == ["/run"]  # exactly one send, no next-IP resend
    assert e.value.category is ErrorCategory.UNKNOWN
    assert e.value.retryable is False


async def test_close_error_after_complete_response_returns_result(monkeypatch):
    """M-1 state 3: a complete response was read; a close() error must not
    turn success into UNKNOWN or trigger a resend to the next IP."""
    from uao.adapters.http import HTTPJSONConnector

    attempts = []

    class FakeResp:
        status = 200

        def read(self, n):
            return b'{"ok": true}'

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.sock = None

        def request(self, method, path, body=None, headers=None):
            attempts.append(path)

        def getresponse(self):
            return FakeResp()

        def close(self):
            raise OSError("close failed after complete response")

    _fake_http(monkeypatch, ["93.184.216.34", "93.184.216.35"], FakeConn)
    man = _manifest("m1b.tool", "http-json", endpoint="http://example.com")
    assert await HTTPJSONConnector(man).invoke("run", {}, _ctx()) == {"ok": True}
    assert attempts == ["/run"]


async def test_os_error_before_send_moves_to_next_ip(monkeypatch):
    """M-1 state 1: nothing was sent, so trying the next pinned IP is the
    correct transition and must keep working."""
    from uao.adapters.http import HTTPJSONConnector

    attempts = []

    class FlakySock:
        def settimeout(self, t):
            pass

        def connect(self, addr):
            if addr[0] == "93.184.216.34":
                raise ConnectionRefusedError("refused before send")

        def close(self):
            pass

    class FakeResp:
        status = 200

        def read(self, n):
            return b'{"ok": true}'

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.sock = None

        def request(self, method, path, body=None, headers=None):
            attempts.append(path)

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    _fake_http(monkeypatch, ["93.184.216.34", "93.184.216.35"], FakeConn, FlakySock)
    man = _manifest("m1c.tool", "http-json", endpoint="http://example.com")
    assert await HTTPJSONConnector(man).invoke("run", {}, _ctx()) == {"ok": True}
    assert attempts == ["/run"]


# ------------------------------------------------- M-2 (Kas 2026-12-22)
async def test_timeout_after_request_sent_is_unknown_not_retried(monkeypatch):
    """M-2 state 2: a timeout after the request went out (during
    getresponse/read) has an unknown outcome like any other post-send
    failure: no re-send to the next pinned IP, and not TIMEOUT with
    retryable=True for a caller trusting the retryable field alone."""
    from uao.adapters.http import HTTPJSONConnector
    from uao.core.types import ErrorCategory

    attempts = []

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.sock = None

        def request(self, method, path, body=None, headers=None):
            attempts.append(path)  # request bytes go out

        def getresponse(self):
            raise socket.timeout("timed out waiting for response")

        def close(self):
            pass

    _fake_http(monkeypatch, ["93.184.216.34", "93.184.216.35"], FakeConn)
    man = _manifest("m2.tool", "http-json", endpoint="http://example.com")
    with pytest.raises(UAOError) as e:
        await HTTPJSONConnector(man).invoke("run", {}, _ctx())
    assert attempts == ["/run"]  # exactly one send, no next-IP resend
    assert e.value.category is ErrorCategory.UNKNOWN
    assert e.value.retryable is False


async def test_timeout_before_send_moves_to_next_ip(monkeypatch):
    """M-2 state 1: a connect/handshake timeout before anything was sent
    provably did not run, so the next pinned IP is the correct transition
    (not an immediate TIMEOUT resilience will not retry)."""
    from uao.adapters.http import HTTPJSONConnector

    attempts = []

    class FlakySock:
        def settimeout(self, t):
            pass

        def connect(self, addr):
            if addr[0] == "93.184.216.34":
                raise socket.timeout("connect timed out before send")

        def close(self):
            pass

    class FakeResp:
        status = 200

        def read(self, n):
            return b'{"ok": true}'

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.sock = None

        def request(self, method, path, body=None, headers=None):
            attempts.append(path)

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    _fake_http(monkeypatch, ["93.184.216.34", "93.184.216.35"], FakeConn, FlakySock)
    man = _manifest("m2b.tool", "http-json", endpoint="http://example.com")
    assert await HTTPJSONConnector(man).invoke("run", {}, _ctx()) == {"ok": True}
    assert attempts == ["/run"]


# ---- M-3: orchestrator wait_for timeout after a possible send -------------

async def test_wait_for_timeout_non_idempotent_is_unknown_not_retryable():
    from uao import ErrorCategory, quick_manifest
    calls = {"n": 0}

    async def slow(x):
        calls["n"] += 1
        await asyncio.sleep(1)
        return "done"

    orch = Orchestrator()
    orch.register(quick_manifest("m3.slow", operations=[
        {"name": "run", "idempotent": False, "timeout_seconds": 0.05}]), slow)
    env = await orch.invoke("m3.slow", "run", {})
    assert env.error.category is ErrorCategory.UNKNOWN
    assert env.error.code == "outcome_unknown"
    assert env.error.retryable is False
    assert calls["n"] == 1


async def test_wait_for_timeout_idempotent_stays_timeout_retryable():
    from uao import ErrorCategory, quick_manifest

    async def slow(x):
        await asyncio.sleep(1)
        return "done"

    orch = Orchestrator()
    orch.register(quick_manifest("m3.idem", operations=[
        {"name": "run", "idempotent": True, "timeout_seconds": 0.05}]), slow)
    env = await orch.invoke("m3.idem", "run", {})
    assert env.error.category is ErrorCategory.TIMEOUT
    assert env.error.retryable is True
