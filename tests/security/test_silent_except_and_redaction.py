"""Completion 6/5/4 (2026-12-26): swallowed exceptions must be observable,
and security-critical redaction/auth paths measured uncovered by the
coverage baseline get direct tests. Log assertions check the exception
*type* only -- exception text is untrusted and must not leak."""
from __future__ import annotations

import logging
import math

import pytest

from uao.adapters import process as process_adapter
from uao.adapters.pool import _safe_close
from uao.core.events import EventLog
from uao.core.policy import Approval, Effect, Layer, PolicyEngine, PolicyRequest, Rule
from uao.core.types import RiskClass
from uao.distributed import auth
from uao.distributed.secrets import redact

_SECRET = "uaot_" + "A" * 24  # placeholder shape, not a credential


class _BadClose:
    async def close(self):
        raise RuntimeError(_SECRET)


async def test_pool_safe_close_failure_is_logged_without_leaking(caplog):
    with caplog.at_level(logging.WARNING, logger="uao.pool"):
        await _safe_close(_BadClose())  # must not raise
    assert "RuntimeError" in caplog.text
    assert _SECRET not in caplog.text


def test_faulty_event_subscriber_is_logged_and_others_still_run(caplog):
    log = EventLog()
    seen = []

    def bad(_ev):
        raise RuntimeError(_SECRET)

    log.subscribe(bad)
    log.subscribe(seen.append)
    with caplog.at_level(logging.WARNING, logger="uao.events"):
        log.emit("test.event", "test", "subject")
    assert len(seen) == 1  # dispatch continues past the faulty subscriber
    assert "RuntimeError" in caplog.text
    assert _SECRET not in caplog.text


def _req() -> PolicyRequest:
    return PolicyRequest(tenant="t1", actor="alice", capability_key="cap.x",
                         capability_id="cap.x", operation="invoke",
                         risk=RiskClass.LOW, kind="tool", input_digest="d1")


def _boom(_req):
    raise RuntimeError(_SECRET)


def test_broken_deny_rule_fails_closed_and_is_logged(caplog):
    engine = PolicyEngine(rules=[Rule("broken-deny", Layer.PLATFORM, Effect.DENY, _boom, "no")])
    with caplog.at_level(logging.WARNING, logger="uao.policy"):
        decision = engine.evaluate(_req())
    assert decision.effect is Effect.DENY
    assert "broken-deny" in caplog.text and "RuntimeError" in caplog.text
    assert _SECRET not in caplog.text


def test_broken_allow_rule_does_not_allow_and_is_logged(caplog):
    engine = PolicyEngine(rules=[Rule("broken-allow", Layer.TASK, Effect.ALLOW, _boom, "yes")])
    with caplog.at_level(logging.WARNING, logger="uao.policy"):
        decision = engine.evaluate(_req())
    assert decision.effect is not Effect.ALLOW or "broken-allow" not in " ".join(decision.reasons)
    assert "broken-allow" in caplog.text
    assert _SECRET not in caplog.text


def test_bwrap_probe_failure_is_logged_and_reports_unusable(caplog, monkeypatch):
    monkeypatch.setattr(process_adapter, "_BWRAP_USABLE", None)

    def boom(*_a, **_k):
        raise OSError(_SECRET)

    monkeypatch.setattr(process_adapter.subprocess, "run", boom)
    with caplog.at_level(logging.WARNING, logger="uao.process"):
        assert process_adapter._bwrap_usable("/usr/bin/bwrap") is False
    assert "OSError" in caplog.text
    assert _SECRET not in caplog.text


# --- coverage-baseline security gaps: redaction -----------------------------

def test_redact_hostile_str_and_nonfinite_and_key_collision():
    class Hostile:
        def __str__(self):
            raise RuntimeError(_SECRET)

    assert redact(Hostile()) == "[unserializable omitted]"
    assert redact(float("nan")) is None
    assert redact({float("inf"): 1}) == {None: 1}
    # keys colliding after normalization are distinguished, never dropped
    out = redact({_SECRET: 1, "[REDACTED]": 2})
    assert sorted(out.values()) == [1, 2] and len(out) == 2
    # token shapes hidden in bytes / sets are redacted, not stringified raw
    assert _SECRET not in repr(redact({("x " + _SECRET).encode()}))
    assert _SECRET not in repr(redact({"note": _SECRET, "api_key_ref": "vault://k"}))
    assert redact({"api_key_ref": "vault://k"})["api_key_ref"] == "vault://k"
    assert math.isfinite(redact(1.5))


# --- coverage-baseline security gaps: auth ABAC / tenant scoping ------------

def test_require_site_abac_denial_and_cross_tenant_404():
    p = auth.Principal("user", "alice", "t1", ("operator",), {"sites": ["site-a"]})
    perm = sorted(p.permissions())[0]
    auth.require(p, perm, "t1", site="site-a")  # allowed site passes
    with pytest.raises(auth.AuthError) as exc:
        auth.require(p, perm, "t1", site="site-b")
    assert exc.value.status == 403
    with pytest.raises(auth.AuthError) as exc:
        auth.require(p, perm, "t2")  # other tenant answers as missing
    assert exc.value.status == 404


def test_scope_tenant_platform_admin_must_name_tenant():
    admin = auth.Principal("user", "root", "*", ("platform_admin",))
    with pytest.raises(auth.AuthError):
        auth.scope_tenant(admin, None)
    assert auth.scope_tenant(admin, "t9") == "t9"
    user = auth.Principal("user", "alice", "t1", ("operator",))
    with pytest.raises(auth.AuthError):
        auth.scope_tenant(user, "t2")
    assert auth.scope_tenant(user, None) == "t1"


def test_approval_valid_for_expiry_and_scope_binding():
    import time as _time
    req = _req()
    a = Approval("apr_1", "t1", "cap.x", "invoke", "alice", "why",
                 status="GRANTED", scope_task="task-1", input_digest="d1",
                 expires_at=_time.time() + 3600)
    assert a.valid_for(req, "task-1")
    assert not a.valid_for(req, "task-2")  # scope-bound
    a.expires_at = 0.0  # long past
    assert not a.valid_for(req, "task-1")
    assert a.status == "EXPIRED"
