"""A121-F-007 (approval TTL cap) and A121-F-011 (no ``assert`` in src/).

F-007: a granted approval must always expire. The cap is 24 h
(``APPROVAL_TTL_MAX_S``), the documented default is 1 h
(``APPROVAL_TTL_DEFAULT_S``), and ``None`` -- which previously meant
"never expires" -- is rejected like zero, negative and over-cap values,
in the kernel policy engine, the orchestrator entry point and the
distributed ``create_approval`` sibling. A rejected TTL never mutates
the pending approval.

F-011: ``assert`` statements are stripped under ``python -O`` /
``PYTHONOPTIMIZE=1``, so every guard in ``src/`` is an explicit check
raising a classified exception. The AST scan pins zero ``Assert``
nodes in ``src/`` (including the scaffold's generated test template,
whose checks must also survive ``-O``), and a subprocess run under
``-O`` proves the guards still fire with optimization on.
"""
from __future__ import annotations

import ast
import math
import subprocess
import sys
import time
from pathlib import Path

import pytest

from uao.core.policy import PolicyEngine, PolicyRequest
from uao.core.types import RiskClass, UAOError

SRC = Path(__file__).resolve().parents[2] / "src"
MAX_TTL = 24 * 3600
DEFAULT_TTL = 3600

BAD_TTLS = [None, 0, 0.0, -1, -0.5, MAX_TTL + 1, MAX_TTL + 0.5,
            365 * 86400, True, False, "3600", [3600], {"ttl": 1},
            math.nan, math.inf, -math.inf, 10 ** 400]


def _pending(pe: PolicyEngine):
    req = PolicyRequest("default", "alice", "cap@1.0.0", "cap", "run", RiskClass.HIGH, "tool")
    req.input_digest = "sha256:aaa"
    return pe.request_approval(req, "r", "task1")


# ------------------------------------------------------------------ F-007
def test_approval_ttl_constants_documented():
    from uao.core import policy
    assert policy.APPROVAL_TTL_MAX_S == MAX_TTL
    assert policy.APPROVAL_TTL_DEFAULT_S == DEFAULT_TTL


@pytest.mark.parametrize("ttl", BAD_TTLS)
def test_decide_approval_rejects_unbounded_or_invalid_ttl(ttl):
    pe = PolicyEngine()
    appr = _pending(pe)
    with pytest.raises(ValueError, match="ttl"):
        pe.decide_approval(appr.id, "bob", True, ttl=ttl)
    # No state change: still pending, no approver, no expiry stamped.
    assert appr.status == "PENDING"
    assert appr.approver is None
    assert appr.expires_at is None


@pytest.mark.parametrize("ttl", [None, 0, -5, MAX_TTL + 1, 365 * 86400])
def test_decide_approval_rejects_bad_ttl_even_when_denying(ttl):
    pe = PolicyEngine()
    appr = _pending(pe)
    with pytest.raises(ValueError, match="ttl"):
        pe.decide_approval(appr.id, "bob", False, ttl=ttl)
    assert appr.status == "PENDING"


def test_decide_approval_accepts_cap_and_default():
    pe = PolicyEngine()
    appr = _pending(pe)
    before = time.time()
    pe.decide_approval(appr.id, "bob", True, ttl=MAX_TTL)
    assert appr.status == "GRANTED"
    assert before + MAX_TTL - 5 <= appr.expires_at <= time.time() + MAX_TTL + 5

    pe2 = PolicyEngine()
    appr2 = _pending(pe2)
    before = time.time()
    pe2.decide_approval(appr2.id, "bob", True)  # documented default: 1 h
    assert before + DEFAULT_TTL - 5 <= appr2.expires_at <= time.time() + DEFAULT_TTL + 5


def test_decide_approval_small_positive_ttl_still_works():
    pe = PolicyEngine()
    appr = _pending(pe)
    pe.decide_approval(appr.id, "bob", True, ttl=0.5)
    assert appr.status == "GRANTED"
    assert appr.expires_at is not None and appr.expires_at > time.time()


@pytest.mark.parametrize("ttl", [None, 0, -1, MAX_TTL + 1, 365 * 86400, math.inf, "x"])
async def test_orchestrator_approve_rejects_unbounded_ttl(ttl):
    from uao.core.orchestrator import Orchestrator
    orch = Orchestrator()
    try:
        appr = _pending(orch.policy)
        with pytest.raises(UAOError) as exc:
            orch.approve(appr.id, "bob", True, ttl=ttl)
        assert exc.value.code == "approval_ttl_invalid"
        assert appr.status == "PENDING"
        assert appr.expires_at is None
    finally:
        await orch.close()


class _FakeCursor:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        return self

    def one(self):
        return None


def _create_approval(ttl_s_marker, cursor):
    from uao.distributed.service import Service
    svc = Service.__new__(Service)  # create_approval needs no instance state
    kwargs = {} if ttl_s_marker == "default" else {"ttl_s": ttl_s_marker}
    return svc.create_approval(
        cursor, tenant="t", subject_type="task", subject_id="s1",
        command={"capability": "ot.write"}, required={"roles": ["approver"]},
        requested_by="alice", requested_by_person_id="person-1", **kwargs)


@pytest.mark.parametrize("ttl_s", [None, 0, -5, MAX_TTL + 1, 365 * 86400,
                                   True, "3600", math.nan, math.inf, 10 ** 400])
def test_distributed_create_approval_rejects_unbounded_ttl(ttl_s):
    from uao.distributed.auth import AuthError
    cursor = _FakeCursor()
    with pytest.raises(AuthError) as exc:
        _create_approval(ttl_s, cursor)
    assert exc.value.code == "invalid_ttl"
    assert cursor.calls == []  # rejected before any INSERT


def test_distributed_create_approval_default_and_cap_expire():
    cursor = _FakeCursor()
    before = time.time()
    _create_approval("default", cursor)
    expires_at = cursor.calls[0][1][9]
    assert before + MAX_TTL - 5 <= expires_at <= time.time() + MAX_TTL + 5

    cursor2 = _FakeCursor()
    _create_approval(60, cursor2)
    assert cursor2.calls[0][1][9] is not None


# ------------------------------------------------------------------ F-011
def test_no_assert_statements_in_src():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert offenders == []


def test_scaffold_generated_test_has_no_assert():
    from uao.scaffold import render_connector_scaffold
    files = render_connector_scaffold("acme.echo", protocol="acme-echo")
    generated = [c for name, c in files.items() if name.endswith("test_connector.py")]
    assert len(generated) == 1
    tree = ast.parse(generated[0])
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    assert "AssertionError" in generated[0]  # explicit checks survive -O


_OPTIMIZED_PROBE = r"""
import asyncio, sys
sys.path.insert(0, {src!r})
assert __debug__ is False, "probe must run optimized"

from uao.core.types import UAOError

# process adapter: missing pipes raise a classified error, not AttributeError
from uao.adapters.process import _communicate_capped
class _NoPipes:
    stdin = stdout = stderr = None
try:
    asyncio.run(_communicate_capped(_NoPipes(), b"{{}}", 1024))
    raise SystemExit("process guard did not fire")
except UAOError as e:
    assert e.code == "process_pipes_missing", e.code

# MCP adapter: send before connect, and read loop with no process
from uao.adapters.mcp import MCPStdioConnector
conn = MCPStdioConnector.__new__(MCPStdioConnector)  # guards need no manifest
conn._proc = None
conn._pending = {{}}
try:
    asyncio.run(conn._send({{"jsonrpc": "2.0", "method": "ping"}}))
    raise SystemExit("mcp send guard did not fire")
except UAOError as e:
    assert e.code == "mcp_not_connected", e.code

async def _read_loop_fails_pending():
    fut = asyncio.get_running_loop().create_future()
    conn._pending[1] = fut
    await conn._read_loop()  # must fail the pending future, not hang/crash
    return fut
fut = asyncio.run(_read_loop_fails_pending())
assert fut.done() and isinstance(fut.exception(), UAOError)

# distributed harness: admin client before any control plane starts
from uao.distributed.harness import ProcCluster
cluster = ProcCluster.__new__(ProcCluster)
cluster.admin = None
for call in (lambda: cluster.enrollment("t"), lambda: cluster.client("t", ["approver"])):
    try:
        call()
        raise SystemExit("harness guard did not fire")
    except UAOError as e:
        assert e.code == "harness_admin_unavailable", e.code

print("optimized guards OK")
"""


def test_guards_fire_under_python_optimize():
    probe = _OPTIMIZED_PROBE.format(src=str(SRC))
    proc = subprocess.run([sys.executable, "-O", "-c", probe],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert "optimized guards OK" in proc.stdout


async def test_http_approval_ttl_cap_enforced():
    """The HTTP decide route cannot mint a non-expiring or over-cap grant:
    explicit ``ttl: null`` and a one-year ttl are 400s with the classified
    code, the approval stays pending, and cap/default grants expire."""
    import asyncio
    import json
    import urllib.error
    import urllib.request

    from uao import Orchestrator
    from uao.api import APIServer

    orch = Orchestrator()
    srv = APIServer(orch, port=0, tokens=[
        "tok-bob:bob:default:read+approval:decide"])
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"

    def call(path, body):
        req = urllib.request.Request(
            base + path, method="POST", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer tok-bob"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    try:
        appr = _pending(orch.policy)
        for bad in (None, 365 * 86400, MAX_TTL + 1, 0, -1, True):
            code, body = await asyncio.to_thread(
                call, f"/approvals/{appr.id}", {"grant": True, "ttl": bad})
            assert code == 400, (bad, code, body)
            assert appr.status == "PENDING" and appr.expires_at is None
        code, body = await asyncio.to_thread(
            call, f"/approvals/{appr.id}", {"grant": True, "ttl": MAX_TTL})
        assert code == 200 and body["status"] == "GRANTED"
        assert body["expires_at"] is not None

        appr2_req = PolicyRequest("default", "alice", "cap@1.0.0", "cap", "run",
                                  RiskClass.HIGH, "tool")
        appr2_req.input_digest = "sha256:bbb"
        appr2 = orch.policy.request_approval(appr2_req, "r", "task2")
        before = time.time()
        code, body = await asyncio.to_thread(
            call, f"/approvals/{appr2.id}", {"grant": True})
        assert code == 200
        assert before + DEFAULT_TTL - 5 <= body["expires_at"] \
            <= time.time() + DEFAULT_TTL + 5
    finally:
        await srv.stop()
        await orch.close()


def test_grant_without_expiry_authorizes_nothing():
    """Fail-closed consumption (hostile pass): a GRANTED record with
    ``expires_at=None`` -- the pre-fix ``ttl=None`` shape, or a hand-built
    record -- is expired on every consumption path, never honoured."""
    from uao.core.policy import Approval, Effect
    pe = PolicyEngine()
    req = PolicyRequest("default", "alice", "cap@1.0.0", "cap", "run",
                        RiskClass.HIGH, "tool")
    req.input_digest = "sha256:aaa"
    manual = Approval("apr_manual", "default", "cap@1.0.0", "run", "alice",
                      "r", status="GRANTED", approver="bob",
                      scope_task="task1", input_digest="sha256:aaa",
                      expires_at=None)
    pe._approvals[manual.id] = manual
    assert not manual.valid_for(req, "task1")
    assert manual.status == "EXPIRED"

    manual2 = Approval("apr_manual2", "default", "cap@1.0.0", "run", "alice",
                       "r", status="GRANTED", approver="bob",
                       scope_task=None, input_digest="sha256:aaa",
                       expires_at=None)
    pe._approvals[manual2.id] = manual2
    decision = pe.evaluate(req, None, approval_id="apr_manual2")
    assert decision.effect is Effect.DENY
    assert decision.error_code == "approval_expired"
