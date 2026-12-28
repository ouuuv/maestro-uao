"""A1378 surviving mutants M02/M09/M14 + H-017 git option injection.

M02 (H-023): the evidence_ref digest binding in registry.transition had no
test that fails when the binding check is removed. These tests assert only
the rejection side (empty / missing / wrong-digest / partial-digest refs),
which must hold under both the current string-binding mechanism and the
server-issued-record mechanism prepared locally for A1378-C-003; the
positive path is mechanism-specific and is not asserted here.

M09 (H-024): control-plane API-token expiry in distributed/auth.authenticate
had no test that fails when the expiry check is removed. Boundary: a token
is valid iff now < expires_at (same boundary as the kernel token plane).

M14 (H-025) + H-017: import_git had no test at all, and its URL reached
``git clone`` unvalidated, so a leading-dash URL was parsed as a clone
option and a ``word::`` prefix as a transport command. Validation is
fail-closed; the happy path is exercised with git faked at the subprocess boundary\n(no network and no local clone in tests; real-git integration is unproven here).
"""
from __future__ import annotations

import pathlib
import subprocess
import time

import pytest

from uao import Orchestrator, quick_manifest
from uao.core.types import ErrorCategory, LifecycleState as L, UAOError
from uao.distributed import auth as auth_mod
from uao.distributed.auth import AuthError, authenticate, create_api_token, new_token_id
from uao.distributed.db import Database
from uao.distributed.harness import fresh_database
from uao.distributed.migrations import migrate
from uao.importer import Importer

TENANT = "acme"


# --------------------------------------------------------------------- M02
def _gated_inspected(orch: Orchestrator):
    man = quick_manifest("gated-net", protocol="http-json", risk_class="medium",
                         entrypoint={"url": "http://127.0.0.1:9/"})
    rec = orch.registry.register(man, actor="alice", owner_tenant=TENANT)
    for to in (L.QUARANTINED, L.INSPECTED):
        orch.registry.transition(rec.key, to, actor="alice", tenant=TENANT)
    return rec


@pytest.mark.parametrize("bad_ref", [None, "", "   ", "ev:no-digest-here"])
def test_tested_rejects_evidence_ref_without_digest_binding(bad_ref):
    orch = Orchestrator()
    rec = _gated_inspected(orch)
    with pytest.raises(UAOError) as e:
        orch.registry.transition(rec.key, L.TESTED, actor="bob", tenant=TENANT,
                                 evidence_ref=bad_ref)
    assert e.value.code == "evidence_required"
    assert orch.registry.get(rec.key).state is L.INSPECTED
    assert orch.registry.get(rec.key).evidence_ref == ""


def test_tested_rejects_wrong_and_partial_digest_evidence_ref():
    orch = Orchestrator()
    rec = _gated_inspected(orch)
    digest = orch.registry.manifest(rec.key).digest
    wrong = "sha256:" + "0" * 64
    assert wrong != digest
    for bad_ref in (f"ev [{wrong}]", f"ev [{digest[:24]}]", f"ev [{digest[:-1]}]"):
        with pytest.raises(UAOError) as e:
            orch.registry.transition(rec.key, L.TESTED, actor="bob", tenant=TENANT,
                                     evidence_ref=bad_ref)
        assert e.value.code == "evidence_required", bad_ref
        assert orch.registry.get(rec.key).state is L.INSPECTED
        assert orch.registry.get(rec.key).evidence_ref == ""


# --------------------------------------------------------------------- M09
def _db_with_token(tmp_path, *, ttl_s):
    db = Database(fresh_database(None, str(tmp_path)))
    migrate(db)
    token = create_api_token(db, token_id=new_token_id(), tenant_id=TENANT,
                             principal="alice", roles=["viewer"], ttl_s=ttl_s)
    return db, token


def test_cp_token_expired_is_rejected(tmp_path):
    db, token = _db_with_token(tmp_path, ttl_s=60)
    assert authenticate(db, f"Bearer {token}").id == "alice"
    with db.tx(lock=True) as c:
        c.execute("UPDATE api_tokens SET expires_at=?", (time.time() - 1,))
    with pytest.raises(AuthError) as e:
        authenticate(db, f"Bearer {token}")
    assert e.value.status == 401


def test_cp_token_expiry_boundary_is_expired(tmp_path, monkeypatch):
    db, token = _db_with_token(tmp_path, ttl_s=60)
    row = db.query_one("SELECT expires_at FROM api_tokens")
    expires_at = row["expires_at"]
    assert expires_at is not None
    monkeypatch.setattr(auth_mod.time, "time", lambda: expires_at - 0.001)
    assert authenticate(db, f"Bearer {token}").id == "alice"
    monkeypatch.setattr(auth_mod.time, "time", lambda: expires_at)
    with pytest.raises(AuthError) as e:
        authenticate(db, f"Bearer {token}")
    assert e.value.status == 401


def test_cp_token_without_expiry_still_authenticates(tmp_path):
    db, token = _db_with_token(tmp_path, ttl_s=None)
    assert authenticate(db, f"Bearer {token}").id == "alice"


def test_cp_token_zero_expiry_is_expired_not_no_expiry(tmp_path):
    db, token = _db_with_token(tmp_path, ttl_s=60)
    with db.tx(lock=True) as c:
        c.execute("UPDATE api_tokens SET expires_at=0")
    with pytest.raises(AuthError) as e:
        authenticate(db, f"Bearer {token}")
    assert e.value.status == 401


def test_cp_token_zero_ttl_is_not_no_expiry(tmp_path):
    db, token = _db_with_token(tmp_path, ttl_s=0)
    row = db.query_one("SELECT expires_at FROM api_tokens")
    assert row["expires_at"] is not None
    with pytest.raises(AuthError) as e:
        authenticate(db, f"Bearer {token}")
    assert e.value.status == 401


def test_cp_token_non_numeric_expiry_fails_closed(tmp_path):
    db, token = _db_with_token(tmp_path, ttl_s=60)
    for bad in ("abc", "NaN", "Infinity"):
        with db.tx(lock=True) as c:
            c.execute("UPDATE api_tokens SET expires_at=?", (bad,))
        with pytest.raises(AuthError) as e:
            authenticate(db, f"Bearer {token}")
        assert e.value.status == 401, bad


def test_cp_token_create_rejects_non_finite_or_bad_ttl(tmp_path):
    db = Database(fresh_database(None, str(tmp_path)))
    migrate(db)
    for bad_ttl in (float("nan"), float("inf"), -5, "60", True):
        with pytest.raises(AuthError):
            create_api_token(db, token_id=new_token_id(), tenant_id=TENANT,
                             principal="alice", roles=["viewer"], ttl_s=bad_ttl)


# --------------------------------------------------------------- H-017/M14
BAD_URLS = [
    "--upload-pack=touch /tmp/uao-pwn",
    "-oProxyCommand=touch /tmp/uao-pwn",
    "--config=protocol.ext.allow=always",
    "-c",
    "--",
    "ext::sh -c touch /tmp/uao-pwn",
    "fd::17",
    "file:///etc/passwd",
    "ftp://example.invalid/repo.git",
    "https://",
    "",
    "   ",
    " https://example.invalid/repo.git",
    "https://example.invalid/repo.git\n",
    "https://example.invalid/\x01repo.git",
    "C:\\repos\\x",
    "/srv/repos/repo.git",
    "relative/repo.git",
    "../repo.git",
    None,
    123,
    # host/user must not start with '-' (option-shaped) in any form
    "git@-oProxyCommand=touch:repo.git",
    "git@-host.example:repo.git",
    "ssh://git@-oProxyCommand=touch/repo.git",
    "ssh://-oProxyCommand=touch@example.invalid/repo.git",
    # empty authority/host/path, internal whitespace, unicode format chars
    "https:///example.invalid/repo.git",
    "https://?x",
    "git@host.example:",
    "https://exam ple.invalid/repo.git",
    "https://example.invalid/repo path.git",
    "https://example.invalid/re\u00a0po.git",
    "https://example.invalid/repo.git\u202e",
    "https://example.invalid/\u200brepo.git",
    # transport-helper syntax hiding in scp form, encoded/backslash authority,
    # and credentials embedded in the URL (would be persisted in rep.source)
    "a@ext::sh -c id",
    "git@host.example::id",
    "git@host.example:path::x",
    "ssh://%2doProxyCommand=evil/repo.git",
    "https://host\\attacker.invalid/repo.git",
    "https://user:secret-token@host.example/repo.git",
    "ssh://user:secret@host.example/repo.git",
]

GOOD_URLS = [
    "https://example.invalid/org/repo.git",
    "http://example.invalid/repo.git",
    "git://example.invalid/repo.git",
    "ssh://git@example.invalid/org/repo.git",
    "git+ssh://git@example.invalid/org/repo.git",
    "git@example.invalid:org/repo.git",
    "ssh+git://git@example.invalid/org/repo.git",
    "ssh://git@[2001:db8::1]:2222/org/repo.git",
    "git@example.invalid:/srv/repos/repo.git",
]


@pytest.mark.parametrize("url", BAD_URLS)
def test_import_git_rejects_injecting_urls(tmp_path, url, monkeypatch):
    # Rejection must happen before any subprocess: if validation is removed,
    # this fails here instead of attempting a real clone of a hostile URL.
    import uao.importer as importer_mod

    def forbidden_run(*args, **kwargs):
        raise AssertionError(f"git must not run for rejected URL {url!r}")

    monkeypatch.setattr(importer_mod.subprocess, "run", forbidden_run)
    imp = Importer(Orchestrator().registry, tmp_path / "eco")
    with pytest.raises(UAOError) as e:
        imp.import_git(url, "v1.0", actor="dev")
    assert e.value.category is ErrorCategory.INVALID_INPUT
    assert imp.reports == {}


@pytest.mark.parametrize("url", GOOD_URLS)
def test_git_url_validation_accepts_legitimate_forms(url):
    Importer._validate_git_url(url)  # must not raise


def test_import_git_remote_clone_end_to_end(tmp_path, monkeypatch):
    """M14 happy path: clone argv is option-safe and the inspected tree is
    the checked-out revision. git itself is faked at the subprocess boundary
    (no network in tests); URL/revision validation above runs for real."""
    import uao.importer as importer_mod

    head = "a" * 40
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if "clone" in argv:
            dest = pathlib.Path(argv[-1])
            dest.mkdir(parents=True)
            (dest / "README.md").write_text("hello\n")
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if "rev-parse" in argv:
            return subprocess.CompletedProcess(argv, 0, head + "\n", "")
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(importer_mod.subprocess, "run", fake_run)
    imp = Importer(Orchestrator().registry, tmp_path / "eco")
    url = "https://example.invalid/org/repo.git"
    rep = imp.import_git(url, "v1.0", actor="dev")
    clone_argv = calls[0]
    assert clone_argv[clone_argv.index("--") + 1] == url
    assert "protocol.file.allow=never" in clone_argv
    assert rep.source == f"{url}@{head}"
    assert rep.files == 1
    assert rep.digest.startswith("sha256:")
    assert rep.manifest_key is None  # no manifest in the imported tree
    assert any("no UAO manifest" in x for x in rep.unverified)


def test_import_git_rejects_bad_revision(tmp_path):
    imp = Importer(Orchestrator().registry, tmp_path / "eco")
    for revision in ("--upload-pack=x", "-x", "main;rm", "../etc", "", None, 123):
        with pytest.raises(UAOError) as e:
            imp.import_git("https://example.invalid/org/repo.git", revision, actor="dev")
        assert e.value.category is ErrorCategory.INVALID_INPUT
