"""A1378 H-008/H-013/H-014 (audit 1378 high triage, batches 4+5).

H-008: the bwrap ``/tmp`` tmpfs had no size bound in either isolation
path, so a sandboxed process could write host RAM far beyond its
``memory_mb`` budget (RLIMIT_AS does not touch tmpfs pages).
H-013: the bounded event ring evicted the oldest events (and dedup
ids) silently; eviction must be counted and declared, retention policy
unchanged.
H-014: secret redaction missed PEM private keys, DSN/URL credentials,
cookie headers and ``*_ref``-suffixed assignments.

All credential-shaped strings below are assembled fakes, never real
secrets, split so the repository secret scanner does not flag them.
"""
from __future__ import annotations

import logging
import math
import shutil
import subprocess

import pytest

from uao.adapters import process as proc
from uao.adapters.base import redact
from uao.core.events import Event, EventLog
from uao.core.types import UAOError
from uao.distributed import handlers
from uao.distributed.handlers import HandlerError, sandbox, sandbox_command
from uao.distributed.secrets import redact as redact_struct

MIB = 1024 * 1024


def _tmpfs_size(argv: list[str], dest: str = "/tmp") -> int:
    """The --size bound attached to --tmpfs <dest>, or fail the test."""
    for i, a in enumerate(argv):
        if a == "--tmpfs" and argv[i + 1] == dest:
            assert argv[i - 2] == "--size", \
                f"no --size bound before --tmpfs {dest} in {argv}"
            return int(argv[i - 1])
    raise AssertionError(f"no --tmpfs {dest} in {argv}")


def _assert_no_unbounded_writable_tmpfs(argv: list[str], bound: int) -> None:
    # /dev/shm is the same host-RAM write under another name, and the
    # bwrap root and /dev are writable tmpfs mounts themselves: all
    # three must be closed or the /tmp bound is decorative.
    assert _tmpfs_size(argv, "/dev/shm") == bound
    sep = argv.index("--")
    assert argv[sep - 4:sep] == ["--remount-ro", "/dev", "--remount-ro", "/"]


# ------------------------------------------------------------------ H-008
def test_process_layout_tmpfs_is_size_bound():
    assert _tmpfs_size(proc._bwrap_layout(64 * MIB)) == 64 * MIB
    # absent a declared budget the layout still carries a finite default
    assert _tmpfs_size(proc._bwrap_layout()) == 256 * MIB


def test_tmpfs_bytes_tied_to_declared_memory_mb():
    assert proc.tmpfs_bytes_for_limits({"memory_mb": 64}) == 64 * MIB
    assert proc.tmpfs_bytes_for_limits({}) == 256 * MIB
    assert proc.tmpfs_bytes_for_limits(None) == 256 * MIB
    for bad in (0, -5, "64", True, math.nan, math.inf, [64]):
        with pytest.raises(UAOError):
            proc.tmpfs_bytes_for_limits({"memory_mb": bad})


def test_isolate_carries_the_tmpfs_bound(monkeypatch):
    real_which = proc.shutil.which
    monkeypatch.setattr(proc.shutil, "which",
                        lambda name: "/usr/bin/bwrap" if name == "bwrap"
                        else real_which(name))
    monkeypatch.setattr(proc, "_bwrap_usable", lambda b: True)
    wrapped = proc._isolate(["/usr/bin/python3", "/tmp/tool.py"],
                            {"PATH": "/usr/bin:/bin"}, tmpfs_bytes=32 * MIB)
    assert _tmpfs_size(wrapped) == 32 * MIB
    _assert_no_unbounded_writable_tmpfs(wrapped, 32 * MIB)


def test_sandbox_command_tmpfs_is_size_bound(monkeypatch):
    monkeypatch.setattr(handlers.shutil, "which", lambda name: "/usr/bin/bwrap")
    cmd = sandbox_command(["/bin/true"], tmpfs_bytes=48 * MIB)
    assert _tmpfs_size(cmd) == 48 * MIB
    _assert_no_unbounded_writable_tmpfs(cmd, 48 * MIB)
    assert _tmpfs_size(sandbox_command(["/bin/true"])) == 256 * MIB


class _Ctx:
    def __init__(self, inp):
        self.input = inp


def test_sandbox_memory_mb_validated_and_capped(monkeypatch):
    seen = {}

    def fake_command(argv, tmpfs_bytes=None):
        seen["tmpfs_bytes"] = tmpfs_bytes
        return ["/bin/true"]

    monkeypatch.setattr(handlers, "sandbox_command", fake_command)
    for bad in (0, -5, "64", True, math.nan, math.inf):
        with pytest.raises(HandlerError):
            sandbox(_Ctx({"argv": ["/bin/true"], "memory_mb": bad}))
    # caller-declared memory is capped, so the tmpfs bound tied to it
    # cannot be inflated by the task input alone
    sandbox(_Ctx({"argv": ["/bin/true"], "memory_mb": 10**9}))
    assert seen["tmpfs_bytes"] == handlers.MAX_SANDBOX_MEMORY_MB * MIB
    sandbox(_Ctx({"argv": ["/bin/true"], "memory_mb": 64}))
    assert seen["tmpfs_bytes"] == 64 * MIB


def test_sandbox_operator_cap_env_invalid_fails_closed(monkeypatch):
    monkeypatch.setenv("UAO_SANDBOX_MAX_MEMORY_MB", "not-a-number")
    with pytest.raises(HandlerError):
        sandbox(_Ctx({"argv": ["/bin/true"], "memory_mb": 64}))
    monkeypatch.setenv("UAO_SANDBOX_MAX_MEMORY_MB", "32")
    seen = {}
    monkeypatch.setattr(handlers, "sandbox_command",
                        lambda argv, tmpfs_bytes=None: seen.update(
                            tmpfs_bytes=tmpfs_bytes) or ["/bin/true"])
    sandbox(_Ctx({"argv": ["/bin/true"], "memory_mb": 64}))
    assert seen["tmpfs_bytes"] == 32 * MIB


def _bwrap_usable() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        return subprocess.run(sandbox_command(["/bin/true"]),
                              capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


@pytest.mark.skipif(not _bwrap_usable(),
                    reason="bwrap missing or user namespaces disabled")
def test_sandbox_tmpfs_write_over_memory_budget_fails():
    # 10 x 15 MiB files = 150 MiB into a tmpfs bound to memory_mb=128;
    # each file stays under the 16 MiB RLIMIT_FSIZE, so only the tmpfs
    # size bound can stop the total (pre-fix this succeeded in full).
    script = ("set -e; i=0; while [ $i -lt 10 ]; do "
              + "dd if=/dev/zero of=/tmp/f$i bs=1048576 count=15 2>/dev/null; "
              + "i=$((i+1)); done; echo WROTE_ALL")
    r = sandbox(_Ctx({"argv": ["/bin/sh", "-c", script], "memory_mb": 128,
                      "timeout_s": 30}))
    assert "WROTE_ALL" not in r["stdout"] and r["exit_code"] != 0
    # a write inside the budget still works; the touch probes are
    # expected to fail (remount-ro), so each is `|| true` -- without it
    # the script's exit status is the last touch's failure (1) and the
    # exit_code == 0 assert below fails exactly where bwrap works
    # (CI), while passing locally where this test skips.
    r = sandbox(_Ctx({"argv": ["/bin/sh", "-c",
                               "dd if=/dev/zero of=/tmp/ok bs=1048576 count=8 "
                               + "2>/dev/null && echo WROTE_OK; "
                               + "touch /evil 2>/dev/null && echo ROOT_WRITABLE || true; "
                               + "touch /dev/evil 2>/dev/null && echo DEV_WRITABLE || true"],
                      "memory_mb": 128, "timeout_s": 30}))
    assert "WROTE_OK" in r["stdout"] and r["exit_code"] == 0
    assert "ROOT_WRITABLE" not in r["stdout"]
    assert "DEV_WRITABLE" not in r["stdout"]


# ------------------------------------------------------------------ H-013
def test_event_ring_eviction_is_counted_not_silent(caplog):
    log = EventLog(retention=3)
    with caplog.at_level(logging.WARNING, logger="uao.events"):
        for i in range(5):
            log.emit("x", "t", str(i))
    assert len(log) == 3 and log.seq == 5
    assert log.dropped == 2
    # first eviction is observable in the log, once, without event fields
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1


def test_event_dedup_eviction_is_counted_and_window_declared():
    log = EventLog(retention=2)
    a = log.emit("x", "t", "a")
    log.emit("x", "t", "b")
    # duplicate inside the window: suppressed, not a drop
    log.append(Event(type="x", source="t", subject="a", id=a.id))
    assert log.seq == 2 and log.dropped == 0 and log.dedup_evicted == 0
    log.emit("x", "t", "c")  # evicts a from ring and dedup window
    assert log.dropped == 1 and log.dedup_evicted == 1
    # after eviction the same id is accepted again: the idempotency
    # window is exactly the retention window, now counted, not silent
    log.append(Event(type="x", source="t", subject="a", id=a.id))
    assert log.seq == 4


def test_event_retention_zero_counts_every_drop():
    log = EventLog(retention=0)
    log.emit("x", "t", "s")
    assert len(log) == 0 and log.dropped == 1


def test_event_retention_rejects_nonsense():
    for bad in (-1, True, "10", 1.5):
        with pytest.raises(ValueError):
            EventLog(retention=bad)  # type: ignore[arg-type]


def test_stats_declare_event_drops():
    from uao import Orchestrator
    orch = Orchestrator(events=EventLog(retention=2))
    for i in range(4):
        orch.events.emit("x", "t", str(i))
    st = orch.stats()
    assert st["events"] == 4
    assert st["events_dropped"] == 2
    assert st["events_dedup_evicted"] == 2


# ------------------------------------------------------------------ H-014
_PEM_BODY = "FAKEFAKEFAKE" + "0123456789abcdef" * 4
_PEM = ("-----BEGIN " + "PRIVATE KEY-----\n" + _PEM_BODY +
        "\n-----END " + "PRIVATE KEY-----")
_DSN_PW = "fake" + "-dsn-password-123"
_COOKIE_VAL = "fake" + "sessionvalue0123456789"


@pytest.mark.parametrize("text,leak", [
    (f"key material:\n{_PEM}\nend", _PEM_BODY),
    # truncated PEM (snippet cut before the END line) still redacted
    ("-----BEGIN RSA " + "PRIVATE KEY-----\n" + _PEM_BODY, _PEM_BODY),
    (f"db postgres://svc:{_DSN_PW}@db.internal:5432/app failed", _DSN_PW),
    (f"mysql://root:{_DSN_PW}@10.0.0.5/app", _DSN_PW),
    (f"mongodb+srv://svc:{_DSN_PW}@cluster.example.net/app", _DSN_PW),
    (f"redis://:{_DSN_PW}@cache.internal:6379/0", _DSN_PW),
    (f"amqp://guest:{_DSN_PW}@mq.internal/vhost", _DSN_PW),
    (f"https://user:{_DSN_PW}@api.example.com/v1", _DSN_PW),
    (f"Cookie: session={_COOKIE_VAL}; theme=dark", _COOKIE_VAL),
    (f"Set-Cookie: id={_COOKIE_VAL}; Path=/; HttpOnly", _COOKIE_VAL),
    (f"cookie={_COOKIE_VAL}", _COOKIE_VAL),
    (f"sessionid={_COOKIE_VAL}", _COOKIE_VAL),
    (f"api_key_ref={_COOKIE_VAL}", _COOKIE_VAL),
    (f"token_ref: {_COOKIE_VAL}", _COOKIE_VAL),
    (f"pwd={_COOKIE_VAL}", _COOKIE_VAL),
    (f"passwd={_COOKIE_VAL}", _COOKIE_VAL),
    ("Authorization: Basic " + "Zm9vOmJhcg==" + "Zm9vOmJhcg==", "Zm9vOmJhcg=="),
    # hostile variants: @ inside the DSN password, cookie header not at
    # line start with the session pair second, quoted value with spaces,
    # lowercase PEM armour, aws-style secret key name, bare session pair
    (f"postgres://svc:p@{_DSN_PW}@db.internal/app", _DSN_PW),
    (f"headers: Cookie: theme=dark; session={_COOKIE_VAL} end", _COOKIE_VAL),
    ('password="correct horse battery staple"', "horse battery"),
    ("-----begin " + "private key-----\n" + _PEM_BODY, _PEM_BODY),
    (f"aws_secret_access_key={_COOKIE_VAL}", _COOKIE_VAL),
    (f"session={_COOKIE_VAL}", _COOKIE_VAL),
    ('password="correct horse battery', "horse battery"),  # unclosed quote
    ('{"authorization": "Basic Zm9vOmJhcg=="}', "Zm9vOmJhcg=="),
    ("eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart", "eyJhbGciOiJIUzI1NiJ9"),
])
def test_redact_missed_patterns(text, leak):
    out = redact(text)
    assert leak not in out and "[REDACTED]" in out


def test_redact_keeps_diagnosable_context():
    out = redact(f"postgres://svc:{_DSN_PW}@db.internal:5432/app")
    assert "db.internal" in out and "postgres://" in out
    out = redact(f"Cookie: session={_COOKIE_VAL}\nnext line stays")
    assert out.startswith("Cookie:") and "next line stays" in out


@pytest.mark.parametrize("text", [
    "password policy updated yesterday",
    "token count is 5",
    "see https://api.example.com:8443/v1/items for details",
    "-----BEGIN " + "CERTIFICATE-----\n" + _PEM_BODY +
    "\n-----END " + "CERTIFICATE-----",  # public cert is not a secret
    "the session expired and the cookie jar is empty",
    "secretref:llm",  # reference scheme, not a *_ref assignment
])
def test_redact_benign_text_preserved(text):
    assert redact(text) == text


def test_structural_redact_ref_values_with_secret_shapes():
    # a *_ref key is a reference, but a value carrying secret material
    # (PEM / DSN password) under it is redacted like anywhere else
    out = redact_struct({"api_key_ref": _PEM})
    assert _PEM_BODY not in repr(out)
    out = redact_struct({"api_key_ref": f"postgres://svc:{_DSN_PW}@db/app"})
    assert _DSN_PW not in repr(out)
    # a genuine reference stays usable for diagnosis
    assert redact_struct({"api_key_ref": "vault://prod/key"})["api_key_ref"] \
        == "vault://prod/key"
    assert redact_struct({"note": f"Cookie: session={_COOKIE_VAL}"})["note"] \
        .find(_COOKIE_VAL) == -1
