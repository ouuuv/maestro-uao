"""Logical backup and restore of the authoritative state (B-11, B-12.11, ADR-0006).

``create_backup`` takes a consistent snapshot (REPEATABLE READ on PostgreSQL, a
WAL read transaction on SQLite) and writes one gzip JSON-lines file per table
plus ``manifest.json`` with row counts and SHA-256 digests. ``restore_backup``
loads it into an *empty* database (refuses otherwise), resets sequences and
verifies the audit hash chain. Works across dialects (SQLite <-> PostgreSQL).

Artifact blobs are part of the backup, not an afterthought: when the
``artifacts`` table references blobs, ``create_backup`` requires the
``ArtifactStore`` and copies every referenced blob (digest-verified) under
``artifacts/`` in the backup directory, or refuses and leaves no partial
backup behind. ``restore_backup`` likewise refuses a blob-carrying backup
without a target store, and refuses a legacy metadata-only backup whose
artifact rows would dangle, unless the operator passes
``allow_missing_artifacts=True`` explicitly.

For production PostgreSQL, physical backups/PITR (pg_basebackup + WAL archiving)
give a lower RPO; this logical format is the portable, tested baseline.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import time
from typing import Any

from . import audit
from .db import Database
from .migrations import current_version, migrate

TABLES = ["tenants", "api_tokens", "enrollment_tokens", "nodes", "cp_members", "cp_partitions", "cp_decisions",
          "workflows", "tasks", "attempts", "effects", "outbox", "deliveries", "inbox", "dead_letters",
          "subscriptions", "audit", "audit_head", "approvals", "spans", "checkpoints", "knowledge", "artifacts",
          "entities", "usage", "persons", "proof_nonces", "task_policies", "human_tasks", "entity_links", "plans"]
SERIAL = {"cp_decisions": "id", "attempts": "id", "outbox": "id", "dead_letters": "id", "audit": "seq",
          "checkpoints": "id"}


def _snapshot_cursor(db: Database) -> Any:
    conn = db._conn()
    cur = conn.cursor()
    cur.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY" if db.dialect == "postgresql" else "BEGIN")
    return conn, cur


def _blob_relpath(tenant_id: str, sha: str) -> str:
    # hashed tenant directory, same scheme as ArtifactStore._tdir: the
    # backup layout never needs the raw tenant id as a path component
    return os.path.join("artifacts",
                        hashlib.sha256(tenant_id.encode()).hexdigest()[:32], sha)


def _referenced_blobs(cur: Any) -> list[dict]:
    cur.execute("SELECT tenant_id, sha256, MAX(size) FROM artifacts "
                "GROUP BY tenant_id, sha256 ORDER BY tenant_id, sha256")
    return [{"tenant_id": r[0], "sha256": r[1], "size": int(r[2])} for r in cur.fetchall()]


def create_backup(db: Database, out_dir: str, *, artifact_store: Any = None) -> dict:
    os.makedirs(out_dir, exist_ok=False)
    try:
        return _create_backup(db, out_dir, artifact_store=artifact_store)
    except BaseException:
        # we created out_dir (exist_ok=False); a refused/failed backup
        # leaves nothing behind that could be mistaken for a good one
        shutil.rmtree(out_dir, ignore_errors=True)
        raise


def _create_backup(db: Database, out_dir: str, *, artifact_store: Any = None) -> dict:
    t0 = time.time()
    conn, cur = _snapshot_cursor(db)
    manifest: dict[str, Any] = {"format": "uao-logical-backup/1", "created_at": t0, "dialect": db.dialect,
                                "tables": {}}
    try:
        cur.execute("SELECT COALESCE(MAX(version),0) FROM schema_migrations")
        manifest["schema_version"] = int(cur.fetchone()[0])
        for table in TABLES:
            cur.execute(f"SELECT * FROM {table}")
            cols = [d[0] for d in cur.description]
            path = os.path.join(out_dir, f"{table}.jsonl.gz")
            h = hashlib.sha256()
            n = 0
            with gzip.open(path, "wt", encoding="utf-8") as f:
                for row in cur.fetchall():
                    # strict JSON, no default=str: every column is TEXT/INTEGER/REAL, so a non-JSON
                    # value here would be a bug to surface, not stringify into a backup file
                    line = json.dumps(dict(zip(cols, row, strict=True)), sort_keys=True)
                    f.write(line + "\n")
                    h.update(line.encode())
                    n += 1
            manifest["tables"][table] = {"rows": n, "sha256": h.hexdigest(), "columns": cols}
        cur.execute("SELECT COALESCE(MAX(created_at),0) FROM workflows")
        manifest["last_write_at"] = float(cur.fetchone()[0] or 0)
        blobs = _referenced_blobs(cur)
    finally:
        cur.execute("COMMIT")
    if blobs and artifact_store is None:
        raise RuntimeError(
            f"backup refused: {len(blobs)} artifact blob(s) are referenced but no "
            "artifact store was given (--artifact-dir); a metadata-only backup "
            "would restore dangling references")
    total = 0
    for b in blobs:
        try:
            data = artifact_store.get(b["tenant_id"], b["sha256"])  # digest-verified read
        except Exception as e:
            raise RuntimeError(
                f"backup refused: artifact blob {b['sha256'][:12]}... for tenant "
                f"{b['tenant_id']!r} is missing or corrupt in the store "
                f"({type(e).__name__})") from None
        if len(data) != b["size"]:
            raise RuntimeError("backup refused: artifact blob size does not match metadata")
        dest = os.path.join(out_dir, _blob_relpath(b["tenant_id"], b["sha256"]))
        os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)
        os.chmod(dest, 0o600)
        total += len(data)
    manifest["artifacts"] = {"blobs": len(blobs), "bytes": total, "entries": blobs}
    manifest["duration_s"] = time.time() - t0
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    return manifest


_SHA_RE = re.compile(r"[0-9a-f]{64}")


def _check_entries(entries: Any) -> list[dict]:
    """Validate manifest blob entries before any path is built from them.

    The manifest is untrusted input on restore/verify: a crafted ``sha256``
    like ``../../x`` must never become a filesystem path.
    """
    if not isinstance(entries, list):
        raise RuntimeError("backup is corrupt: artifacts.entries is not a list")
    for b in entries:
        if (not isinstance(b, dict) or not isinstance(b.get("tenant_id"), str)
                or not _SHA_RE.fullmatch(str(b.get("sha256", "")))
                or not isinstance(b.get("size"), int) or b["size"] < 0):
            raise RuntimeError("backup is corrupt: invalid artifact blob entry in manifest")
    return entries


def _verify_blobs(in_dir: str, entries: list[dict]) -> None:
    """Every manifest blob present, right size, digest matches its name."""
    for b in _check_entries(entries):
        path = os.path.join(in_dir, _blob_relpath(b["tenant_id"], b["sha256"]))
        try:
            with open(path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            raise RuntimeError(f"backup is corrupt: artifact blob {b['sha256'][:12]}... "
                               "is missing from the backup directory") from None
        if len(data) != int(b["size"]) or hashlib.sha256(data).hexdigest() != b["sha256"]:
            raise RuntimeError(f"backup is corrupt: artifact blob {b['sha256'][:12]}... "
                               "fails digest verification")


def restore_backup(db: Database, in_dir: str, *, artifact_store: Any = None,
                   allow_missing_artifacts: bool = False) -> dict:
    t0 = time.time()
    with open(os.path.join(in_dir, "manifest.json")) as f:
        manifest = json.load(f)
    # Artifact gate first, before any row is restored: a restore that
    # cannot place the blobs must not leave metadata pointing at nothing.
    art = manifest.get("artifacts")
    entries = _check_entries(art.get("entries", [])) if isinstance(art, dict) else []
    artifact_rows = int(manifest.get("tables", {}).get("artifacts", {}).get("rows", 0))
    if entries and artifact_store is None:
        raise RuntimeError(
            f"restore refused: backup carries {len(entries)} artifact blob(s) but no "
            "artifact store was given (--artifact-dir)")
    if artifact_rows and not entries and not allow_missing_artifacts:
        raise RuntimeError(
            "restore refused: backup has artifact metadata but no artifact blobs "
            "(legacy metadata-only backup); pass allow_missing_artifacts=True / "
            "--allow-missing-artifacts to restore dangling references explicitly")
    if entries:
        _verify_blobs(in_dir, entries)
    migrate(db, partitions=0)
    if manifest["schema_version"] > current_version(db):
        raise RuntimeError("backup is from a newer schema; upgrade the software first")
    with db.tx() as c:
        busy = c.execute("SELECT (SELECT COUNT(*) FROM workflows) + (SELECT COUNT(*) FROM audit)").scalar()
        if busy:
            raise RuntimeError("refusing to restore into a non-empty database")
        c.execute("DELETE FROM audit_head")  # created empty by migrate(); replaced by the backup's head
        c.execute("DELETE FROM cp_partitions")
    counts = {}
    for table in TABLES:
        meta = manifest["tables"].get(table)
        if meta is None:  # backup taken before this table existed (older schema): nothing to restore
            continue
        path = os.path.join(in_dir, f"{table}.jsonl.gz")
        h = hashlib.sha256()
        rows = []
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                h.update(line.encode())
                rows.append(json.loads(line))
        if h.hexdigest() != meta["sha256"] or len(rows) != meta["rows"]:
            raise RuntimeError(f"backup file for {table} is corrupt (digest mismatch)")
        with db.tx() as c:
            for r in rows:
                cols = list(r)
                c.execute(f"INSERT INTO {table}({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                          [r[k] for k in cols])
        counts[table] = len(rows)
    if db.dialect == "postgresql":
        with db.tx() as c:
            for table, col in SERIAL.items():
                c.execute(f"SELECT setval(pg_get_serial_sequence('{table}', '{col}'),"
                          f" COALESCE((SELECT MAX({col}) FROM {table}), 0) + 1, false)")
    with db.tx() as c:
        # leases from the old cluster are void after restore: force re-acquisition with a higher epoch
        c.execute("UPDATE cp_partitions SET lease_until=0, epoch=epoch+1000")
        c.execute("UPDATE tasks SET status='READY', reason='requeued after restore', lease_until=NULL"
                  " WHERE status='RUNNING' AND idempotent=1")
        c.execute("UPDATE tasks SET status='NEEDS_RECONCILIATION', reason='running at backup time; verify effect'"
                  " WHERE status='RUNNING' AND idempotent=0")
        c.execute("UPDATE workflows SET dirty=1")
    chain = audit.verify(db)
    if not chain["ok"]:
        raise RuntimeError(f"audit chain broken after restore: {chain}")
    restored_blobs = 0
    for b in entries:
        with open(os.path.join(in_dir, _blob_relpath(b["tenant_id"], b["sha256"])), "rb") as f:
            data = f.read()
        # put() re-verifies the digest against the declared sha
        artifact_store.put(b["tenant_id"], data, b["sha256"])
        restored_blobs += 1
    return {"restored_rows": counts, "duration_s": time.time() - t0, "audit": chain,
            "artifacts_restored": restored_blobs,
            "backup_created_at": manifest["created_at"]}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m uao.distributed.backup",
                                 description="Logical backup/restore of the UAO state store")
    ap.add_argument("action", choices=["create", "restore", "verify"])
    ap.add_argument("--dsn", default=os.environ.get("UAO_DSN"), help="state store DSN (or UAO_DSN)")
    ap.add_argument("--dir", required=True, help="backup directory (create: must not exist)")
    ap.add_argument("--artifact-dir", default=os.environ.get("UAO_ARTIFACT_DIR"),
                    help="artifact blob store directory (required when artifacts exist)")
    ap.add_argument("--allow-missing-artifacts", action="store_true",
                    help="restore a legacy metadata-only backup with dangling artifact rows")
    a = ap.parse_args(argv)
    if not a.dsn and a.action != "verify":
        ap.error("--dsn or UAO_DSN is required")
    store = None
    if a.artifact_dir:
        from .artifacts import ArtifactStore
        store = ArtifactStore(a.artifact_dir)
    if a.action == "create":
        m = create_backup(Database(a.dsn), a.dir, artifact_store=store)
        print(json.dumps({"ok": True, "rows": sum(t["rows"] for t in m["tables"].values()),
                          "artifact_blobs": m["artifacts"]["blobs"],
                          "schema_version": m["schema_version"], "duration_s": round(m["duration_s"], 3)}))
    elif a.action == "restore":
        r = restore_backup(Database(a.dsn), a.dir, artifact_store=store,
                           allow_missing_artifacts=a.allow_missing_artifacts)
        print(json.dumps({"ok": True, "rows": sum(r["restored_rows"].values()), "audit": r["audit"],
                          "artifacts_restored": r["artifacts_restored"],
                          "duration_s": round(r["duration_s"], 3)}))
    else:
        with open(os.path.join(a.dir, "manifest.json")) as f:
            manifest = json.load(f)
        bad = []
        for table, meta in manifest["tables"].items():
            h = hashlib.sha256()
            with gzip.open(os.path.join(a.dir, f"{table}.jsonl.gz"), "rt", encoding="utf-8") as f:
                for line in f:
                    h.update(line.rstrip("\n").encode())
            if h.hexdigest() != meta["sha256"]:
                bad.append(table)
        entries = (manifest.get("artifacts") or {}).get("entries", [])
        try:
            _verify_blobs(a.dir, entries)
            blobs_ok = True
        except RuntimeError:
            blobs_ok = False
        print(json.dumps({"ok": not bad and blobs_ok, "corrupt_tables": bad,
                          "artifact_blobs": len(entries), "artifact_blobs_ok": blobs_ok}))
        return 1 if bad or not blobs_ok else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
