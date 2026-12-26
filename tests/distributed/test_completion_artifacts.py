"""Completion item 2 (artifacts remainder): backup includes blobs, GC collects orphans.

Acceptance (COMPLETION_1_7_PREP_2026-12-24 item 2): a backup includes the
artifact blobs or explicitly refuses when they are missing; restore into an
empty directory returns a byte-identical artifact; GC under a declared
(operator-supplied) grace policy collects unreferenced blobs, never a
referenced one, with tenant isolation. No retention duration is invented
here: ``grace_seconds`` defaults to the owner-decided 30-day retention. Encryption at rest
(BLK-04) and object storage (BLK-01) stay owner decisions, untouched.
"""
import hashlib
import os
import time

import pytest

from uao.distributed import artifacts
from uao.distributed.artifacts import ArtifactStore, collect_garbage
from uao.distributed.auth import Principal
from uao.distributed.backup import create_backup, restore_backup
from uao.distributed.db import Database
from uao.distributed.migrations import migrate


def _db(tmp_path, name="a.db"):
    db = Database(str(tmp_path / name))
    migrate(db)
    return db


def _user(tenant):
    return Principal(kind="user", id=f"{tenant}-admin", tenant_id=tenant,
                     roles=("tenant_admin",))


def _upload(db, store, tenant, data, name="f.bin"):
    return artifacts.upload(db, store, _user(tenant), data, name=name)


def test_backup_includes_blobs_and_restore_returns_identical_content(tmp_path):
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    data = b"artifact-bytes-" * 64
    a = _upload(db, store, "acme", data)
    m = create_backup(db, str(tmp_path / "bk"), artifact_store=store)
    assert m["artifacts"]["blobs"] == 1
    assert m["artifacts"]["bytes"] == len(data)

    db2 = _db(tmp_path, "b.db")
    store2 = ArtifactStore(str(tmp_path / "store2"))
    res = restore_backup(db2, str(tmp_path / "bk"), artifact_store=store2)
    assert res["artifacts_restored"] == 1
    got, headers = artifacts.content(db2, store2, _user("acme"), a["artifact_id"])
    assert got == data
    assert headers["X-UAO-SHA256"] == hashlib.sha256(data).hexdigest()


def test_backup_refuses_when_artifacts_exist_but_no_store_given(tmp_path):
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    _upload(db, store, "acme", b"x")
    with pytest.raises(RuntimeError, match="artifact"):
        create_backup(db, str(tmp_path / "bk"))
    assert not (tmp_path / "bk").exists()  # no partial backup left behind


def test_backup_refuses_when_blob_missing_from_store(tmp_path):
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    a = _upload(db, store, "acme", b"gone")
    os.unlink(store.path("acme", a["sha256"]))
    with pytest.raises(RuntimeError, match="artifact"):
        create_backup(db, str(tmp_path / "bk"), artifact_store=store)
    assert not (tmp_path / "bk").exists()


def test_restore_refuses_blob_backup_without_store(tmp_path):
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    _upload(db, store, "acme", b"x")
    create_backup(db, str(tmp_path / "bk"), artifact_store=store)
    db2 = _db(tmp_path, "b.db")
    with pytest.raises(RuntimeError, match="artifact"):
        restore_backup(db2, str(tmp_path / "bk"))
    # refusal happens before any row is restored
    assert db2.query("SELECT COUNT(*) AS n FROM artifacts")[0]["n"] == 0


def test_restore_refuses_legacy_backup_with_artifact_rows_but_no_blobs(tmp_path):
    # A pre-item-2 backup (metadata only) must not silently restore dangling
    # references; the operator must opt in explicitly.
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    _upload(db, store, "acme", b"x")
    create_backup(db, str(tmp_path / "bk"), artifact_store=store)
    import json
    import shutil
    man = json.loads((tmp_path / "bk" / "manifest.json").read_text())
    del man["artifacts"]
    (tmp_path / "bk" / "manifest.json").write_text(json.dumps(man))
    shutil.rmtree(tmp_path / "bk" / "artifacts")
    db2 = _db(tmp_path, "b.db")
    with pytest.raises(RuntimeError, match="artifact"):
        restore_backup(db2, str(tmp_path / "bk"),
                       artifact_store=ArtifactStore(str(tmp_path / "s2")))
    res = restore_backup(db2, str(tmp_path / "bk"),
                         artifact_store=ArtifactStore(str(tmp_path / "s2")),
                         allow_missing_artifacts=True)
    assert res["artifacts_restored"] == 0


def test_gc_collects_only_old_unreferenced_blobs_per_tenant(tmp_path):
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    keep = _upload(db, store, "acme", b"referenced")
    # orphan blobs: written to the store, no metadata row (crash leftovers)
    orphan_sha, _, _ = store.put("acme", b"orphan-acme")
    other_sha, _, _ = store.put("globex", b"orphan-globex")
    fresh_sha, _, _ = store.put("acme", b"fresh-orphan")
    old = time.time() - 3600
    for tenant, sha in (("acme", keep["sha256"]), ("acme", orphan_sha),
                        ("globex", other_sha)):
        os.utime(store.path(tenant, sha), (old, old))

    # dry-run reports, deletes nothing
    rep = collect_garbage(db, store, grace_seconds=60, tenant_id="acme",
                          dry_run=True)
    assert rep["candidates"] == 1 and rep["deleted"] == 0
    assert os.path.exists(store.path("acme", orphan_sha))

    rep = collect_garbage(db, store, grace_seconds=60, tenant_id="acme")
    assert rep["deleted"] == 1 and rep["bytes_reclaimed"] == len(b"orphan-acme")
    assert not os.path.exists(store.path("acme", orphan_sha))
    # referenced (even old), fresh orphan, and the other tenant are untouched
    assert os.path.exists(store.path("acme", keep["sha256"]))
    assert os.path.exists(store.path("acme", fresh_sha))
    assert os.path.exists(store.path("globex", other_sha))

    # all-tenants sweep reaches globex via the tenants/artifacts tables only
    # if globex is known to the DB; an unknown tenant dir is never guessed.
    rep = collect_garbage(db, store, grace_seconds=60)
    assert rep["deleted"] == 0
    assert os.path.exists(store.path("globex", other_sha))


def test_gc_default_retention_is_30_days_and_rejects_negative(tmp_path):
    # Owner decision 2026-12-26 (decision 11): 30-day default retention.
    from uao.distributed.artifacts import DEFAULT_RETENTION_SECONDS
    assert DEFAULT_RETENTION_SECONDS == 30 * 24 * 3600
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    rep = collect_garbage(db, store, dry_run=True)
    assert rep["grace_seconds"] == DEFAULT_RETENTION_SECONDS
    with pytest.raises(ValueError):
        collect_garbage(db, store, grace_seconds=-1)


def test_restore_rejects_crafted_manifest_blob_path(tmp_path):
    # The manifest is untrusted on restore: sha256 must never become a path.
    import json
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    _upload(db, store, "acme", b"x")
    create_backup(db, str(tmp_path / "bk"), artifact_store=store)
    man = json.loads((tmp_path / "bk" / "manifest.json").read_text())
    man["artifacts"]["entries"][0]["sha256"] = "../../etc/passwd"
    (tmp_path / "bk" / "manifest.json").write_text(json.dumps(man))
    db2 = _db(tmp_path, "b.db")
    with pytest.raises(RuntimeError, match="corrupt"):
        restore_backup(db2, str(tmp_path / "bk"),
                       artifact_store=ArtifactStore(str(tmp_path / "s2")))


def test_gc_never_follows_symlinks_out_of_store(tmp_path):
    db = _db(tmp_path)
    store = ArtifactStore(str(tmp_path / "store"))
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / ("ab" + "0" * 62)
    victim.write_bytes(b"victim")
    old = time.time() - 3600
    os.utime(victim, (old, old))
    tdir = store._tdir("acme")
    os.makedirs(tdir)
    os.symlink(outside, os.path.join(tdir, "ab"))  # symlinked shard dir
    rep = collect_garbage(db, store, grace_seconds=60, tenant_id="acme")
    assert rep["deleted"] == 0 and victim.exists()
