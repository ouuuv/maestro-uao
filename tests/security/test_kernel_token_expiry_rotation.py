"""F-005 (audit-200 M-05): kernel API token expiry and no-downtime rotation.

Owner decision 2026-12-26 (xuuux-voox, decision 3): implement ``expires_at``
and rotation of kernel ``UAO_API_TOKENS`` without downtime; no deferral.

Format: the existing ``token:actor:tenant`` entry gains an optional
``;exp=<unix-seconds>`` suffix, e.g. ``tok:alice:acme:stats:read+invoke;exp=1893456000``.
The suffix is stripped before the colon split, so the same suffix composes
with the PR #59 scoped form ``token:actor:tenant:scope+scope;exp=...``
(scopes contain ':' themselves; ';' never appears in a scope name).
A token is valid iff ``now < exp``; at ``now == exp`` it is expired and
answers exactly like an unknown token (401, same body; the audit reason
alone distinguishes ``token_expired``). Entries without ``;exp=`` never
expire (back-compatible with current ``main``).

Rotation without downtime has two halves, both tested here:
* overlap -- old and new entries for the same actor:tenant coexist, the
  old one carrying the earlier ``exp``; and
* hot reload -- with ``UAO_API_TOKENS_FILE`` / ``tokens_file=`` the file
  is re-read when it changes, on the same running server. A malformed,
  empty or deleted replacement never drops the server to anonymous and
  never locks out the last good set: the last good entries stay in force
  and the failure is logged/audited. Revocation is writing the file
  without the token. An already-expired entry in the file is accepted
  (it simply never authenticates) so a rotation file may keep listing
  the old token past its expiry without breaking reload.
"""
import asyncio
import json
import os
import urllib.error
import urllib.request

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.api.server import _parse_token_entry

NOW = 1_800_000_000  # fixed fake-clock epoch for every test below


def _call(base, method, path, body=None, token=None, headers=None):
    req = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {}),
                 **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


async def _serve(clock, **kw):
    orch = Orchestrator()
    orch.register(quick_manifest("upper", tags=["text"]), lambda s: s.upper())
    srv = APIServer(orch, port=0, clock=lambda: clock[0], **kw)
    await srv.start()
    return orch, srv, f"http://127.0.0.1:{srv.port}"


def _stats(base, token):
    return asyncio.to_thread(_call, base, "GET", "/stats", None, token)


# ------------------------------------------------------------------- expiry
async def test_expired_token_is_401_and_boundary_is_expired():
    clock = [NOW]
    orch, srv, base = await _serve(clock, tokens=[
        f"tok-live:alice:acme:stats:read+invoke;exp={NOW + 60}",
        f"tok-dead:alice:acme:stats:read+invoke;exp={NOW - 1}",
        f"tok-edge:alice:acme:stats:read+invoke;exp={NOW}",          # now == exp: expired
        "tok-forever:bob:acme:stats:read+invoke",                     # legacy: no expiry
    ])
    try:
        assert (await _stats(base, "tok-live"))[0] == 200
        assert (await _stats(base, "tok-forever"))[0] == 200
        dead = await _stats(base, "tok-dead")
        edge = await _stats(base, "tok-edge")
        unknown = await _stats(base, "tok-nope")
        assert dead[0] == edge[0] == unknown[0] == 401
        # The response must not distinguish expired from unknown.
        assert dead[1] == unknown[1]
        # One second before expiry the live token still works; at exp it dies.
        clock[0] = NOW + 59
        assert (await _stats(base, "tok-live"))[0] == 200
        clock[0] = NOW + 60
        assert (await _stats(base, "tok-live"))[0] == 401
        assert (await _stats(base, "tok-forever"))[0] == 200
        reasons = [e.data.get("reason") for e in orch.events.tail(50)
                   if e.type == "security.http_rejected"]
        assert "token_expired" in reasons
    finally:
        await srv.stop()


async def test_all_expired_is_not_anonymous_local():
    clock = [NOW]
    orch, srv, base = await _serve(
        clock, tokens=[f"tok-dead:alice:acme:stats:read+invoke;exp={NOW - 1}"])
    try:
        # Loopback + configured-but-expired tokens: never actor 'local'.
        assert (await _stats(base, None))[0] == 401
        assert (await _stats(base, "tok-dead"))[0] == 401
        # Mutating cross-site request is an auth failure (401), not the
        # anonymous-mode CSRF path (403): token mode stays token mode.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", "/invoke", {"capability": "upper"},
            "tok-dead", {"Origin": "http://evil.example",
                         "Sec-Fetch-Site": "cross-site"})
        assert code == 401
    finally:
        await srv.stop()


async def test_overlap_rotation_old_and_new_coexist():
    clock = [NOW]
    orch, srv, base = await _serve(clock, tokens=[
        f"tok-old:alice:acme:stats:read+invoke;exp={NOW + 100}",
        f"tok-new:alice:acme:stats:read+invoke;exp={NOW + 10_000}",
    ])
    try:
        assert (await _stats(base, "tok-old"))[0] == 200
        assert (await _stats(base, "tok-new"))[0] == 200
        clock[0] = NOW + 100  # old expires mid-overlap; no downtime
        assert (await _stats(base, "tok-old"))[0] == 401
        assert (await _stats(base, "tok-new"))[0] == 200
    finally:
        await srv.stop()


# ------------------------------------------------------------- hostile format
@pytest.mark.parametrize("entry", [
    "tok:alice:acme:stats:read+invoke;exp=abc",
    "tok:alice:acme:stats:read+invoke;exp=",
    "tok:alice:acme:stats:read+invoke;exp=-5",
    "tok:alice:acme:stats:read+invoke;exp=0",
    "tok:alice:acme:stats:read+invoke;exp=1.5",
    "tok:alice:acme:stats:read+invoke;exp=+1893456000",
    "tok:alice:acme:stats:read+invoke;exp= 1893456000",
    "tok:alice:acme:stats:read+invoke;exp=1893456000 ",          # trailing space: not trimmed
    "tok:alice:acme:stats:read+invoke;exp=99999999999999999999",  # beyond sane epoch range
    "tok:alice:acme:stats:read+invoke;foo=1893456000",            # unknown parameter
    "tok:alice:acme:stats:read+invoke;exp=1893456000;exp=1893456001",  # duplicate parameter
    "tok:alice:acme:stats:read+invoke;",                          # empty suffix
    "to;k:alice:acme:stats:read+invoke",                          # ';' inside the token part
    ";exp=1893456000",                          # suffix with no entry
    "tok:alice:acme:stats:read+invoke;EXP=1893456000",            # case-sensitive key
])
def test_malformed_expiry_refuses_startup(entry):
    with pytest.raises(ValueError):
        APIServer(Orchestrator(), port=0, tokens=[entry])


def test_duplicate_token_with_different_expiry_refuses_startup():
    with pytest.raises(ValueError):
        APIServer(Orchestrator(), port=0, tokens=[
            f"tok:alice:acme:stats:read+invoke;exp={NOW + 100}",
            f"tok:alice:acme:stats:read+invoke;exp={NOW + 200}"])


def test_suffix_composes_with_pr59_scoped_form():
    # The suffix is stripped before the colon split, so PR #59's scoped
    # entry (scopes contain ':' and are '+'-joined) survives intact.
    entry, exp = _parse_token_entry(
        "tok:alice:acme:capability:write+invoke;exp=1893456000")
    assert entry == "tok:alice:acme:capability:write+invoke"
    assert exp == 1893456000
    assert _parse_token_entry("tok:alice:acme:stats:read+invoke") == ("tok:alice:acme:stats:read+invoke", None)


def test_env_tokens_with_expiry(monkeypatch):
    monkeypatch.setenv("UAO_API_TOKENS", f"tok:alice:acme:stats:read+invoke;exp={NOW + 60}")
    monkeypatch.delenv("UAO_API_TOKENS_FILE", raising=False)
    srv = APIServer(Orchestrator(), port=0, clock=lambda: NOW)
    p = srv._principal({"authorization": "Bearer tok"})
    assert (p.actor, p.tenant) == ("alice", "acme")


# ---------------------------------------------------------------- hot reload
def _write(path, text):
    # +2 s from the post-write stat only separates writes when the
    # filesystem clock has advanced since the previous write; two writes
    # inside one mtime pulse get the same value, so this helper does not
    # defeat the grain (A121-H04). The same-stamp case is covered
    # deterministically in test_kernel_token_revocation_stamp.py.
    path.write_text(text)
    os.chmod(path, 0o600)  # A121-F-008: wider modes refuse startup
    st = path.stat()
    os.utime(path, (st.st_atime + 2, st.st_mtime + 2))


async def test_tokens_file_hot_rotation_without_restart(tmp_path):
    clock = [NOW]
    f = tmp_path / "tokens.txt"
    _write(f, f"tok-old:alice:acme:stats:read+invoke;exp={NOW + 100}\n")
    orch, srv, base = await _serve(clock, tokens_file=str(f))
    try:
        assert (await _stats(base, "tok-old"))[0] == 200
        # Overlap: add the new token; both work on the same server/port.
        _write(f, f"tok-old:alice:acme:stats:read+invoke;exp={NOW + 100}\n"
                  f"tok-new:alice:acme:stats:read+invoke;exp={NOW + 10_000}\n")
        assert (await _stats(base, "tok-old"))[0] == 200
        assert (await _stats(base, "tok-new"))[0] == 200
        # Revoke the old one by removing it; the new one is unaffected.
        _write(f, f"tok-new:alice:acme:stats:read+invoke;exp={NOW + 10_000}\n")
        assert (await _stats(base, "tok-old"))[0] == 401
        assert (await _stats(base, "tok-new"))[0] == 200
        # Extending an expiry in the file takes effect before it lapses.
        clock[0] = NOW + 9_999
        _write(f, f"tok-new:alice:acme:stats:read+invoke;exp={NOW + 20_000}\n")
        clock[0] = NOW + 15_000
        assert (await _stats(base, "tok-new"))[0] == 200
    finally:
        await srv.stop()


async def test_bad_replacement_keeps_last_good_never_anonymous(tmp_path):
    clock = [NOW]
    f = tmp_path / "tokens.txt"
    _write(f, f"tok-new:alice:acme:stats:read+invoke;exp={NOW + 10_000}\n")
    orch, srv, base = await _serve(clock, tokens_file=str(f))
    try:
        assert (await _stats(base, "tok-new"))[0] == 200
        for bad in ("garbage-entry\n", "", "tok-x:alice:acme:stats:read+invoke;exp=abc\n"):
            _write(f, bad)
            assert (await _stats(base, "tok-new"))[0] == 200, bad
            assert (await _stats(base, None))[0] == 401, bad  # not anonymous
        f.unlink()  # deleted file: last good stays, still not anonymous
        assert (await _stats(base, "tok-new"))[0] == 200
        assert (await _stats(base, None))[0] == 401
        reasons = [e.data.get("reason") for e in orch.events.tail(100)
                   if e.type == "security.http_rejected"]
        assert "token_reload_failed" in reasons
        # A later good file is picked up again (recovery, still no restart).
        _write(f, f"tok-next:alice:acme:stats:read+invoke;exp={NOW + 10_000}\n")
        assert (await _stats(base, "tok-next"))[0] == 200
        assert (await _stats(base, "tok-new"))[0] == 401
    finally:
        await srv.stop()


def test_tokens_file_initial_state_refuses_startup(tmp_path):
    with pytest.raises(ValueError):  # missing file: fail closed
        APIServer(Orchestrator(), port=0, tokens_file=str(tmp_path / "nope"))
    empty = tmp_path / "empty.txt"
    empty.write_text("\n")
    os.chmod(empty, 0o600)
    with pytest.raises(ValueError):  # empty file is not anonymous mode
        APIServer(Orchestrator(), port=0, tokens_file=str(empty))
    bad = tmp_path / "bad.txt"
    bad.write_text("tok:alice\n")
    os.chmod(bad, 0o600)
    with pytest.raises(ValueError):
        APIServer(Orchestrator(), port=0, tokens_file=str(bad))


def test_conflicting_token_sources_refuse_startup(tmp_path, monkeypatch):
    f = tmp_path / "tokens.txt"
    f.write_text("tok:alice:acme:stats:read+invoke\n")
    with pytest.raises(ValueError):  # tokens= and tokens_file= together
        APIServer(Orchestrator(), port=0, tokens=["tok:alice:acme:stats:read+invoke"],
                  tokens_file=str(f))
    monkeypatch.setenv("UAO_API_TOKENS", "tok:alice:acme:stats:read+invoke")
    monkeypatch.setenv("UAO_API_TOKENS_FILE", str(f))
    with pytest.raises(ValueError):  # both env sources: ambiguous, refuse
        APIServer(Orchestrator(), port=0)


async def test_env_tokens_file(tmp_path, monkeypatch):
    clock = [NOW]
    f = tmp_path / "tokens.txt"
    _write(f, "tok:alice:acme:stats:read+invoke\n")
    monkeypatch.delenv("UAO_API_TOKENS", raising=False)
    monkeypatch.setenv("UAO_API_TOKENS_FILE", str(f))
    orch, srv, base = await _serve(clock)
    try:
        assert (await _stats(base, "tok"))[0] == 200
        assert (await _stats(base, None))[0] == 401
    finally:
        await srv.stop()
