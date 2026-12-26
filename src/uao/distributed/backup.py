"""Logical backup and restore of the authoritative state (B-11, B-12.11, ADR-0006).

``create_backup`` takes a consistent snapshot (REPEATABLE READ on PostgreSQL, a
WAL read transaction on SQLite) and writes one gzip JSON-lines file per table
plus ``manifest.json`` with row counts and SHA-256 digests. ``restore_backup``
loads it into an *empty* database (refuses otherwise), resets sequences and
verifies the audit hash chain. Works across dialects (SQLite <-> PostgreSQL).

For production PostgreSQL, physical backups/PITR (pg_basebackup + WAL archiving)
give a lower RPO; this logical format is the portable, tested baseline.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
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


def create_backup(db: Database, out_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=False)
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
                    line = json.dumps(dict(zip(cols, row)), sort_keys=True)
                    f.write(line + "\n")
                    h.update(line.encode())
                    n += 1
            manifest["tables"][table] = {"rows": n, "sha256": h.hexdigest(), "columns": cols}
        cur.execute("SELECT COALESCE(MAX(created_at),0) FROM workflows")
        manifest["last_write_at"] = float(cur.fetchone()[0] or 0)
    finally:
        cur.execute("COMMIT")
    manifest["duration_s"] = time.time() - t0
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    return manifest


def restore_backup(db: Database, in_dir: str) -> dict:
    t0 = time.time()
    with open(os.path.join(in_dir, "manifest.json")) as f:
        manifest = json.load(f)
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
    return {"restored_rows": counts, "duration_s": time.time() - t0, "audit": chain,
            "backup_created_at": manifest["created_at"]}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="python -m uao.distributed.backup",
                                 description="Logical backup/restore of the UAO state store")
    ap.add_argument("action", choices=["create", "restore", "verify"])
    ap.add_argument("--dsn", default=os.environ.get("UAO_DSN"), help="state store DSN (or UAO_DSN)")
    ap.add_argument("--dir", required=True, help="backup directory (create: must not exist)")
    a = ap.parse_args(argv)
    if not a.dsn and a.action != "verify":
        ap.error("--dsn or UAO_DSN is required")
    if a.action == "create":
        m = create_backup(Database(a.dsn), a.dir)
        print(json.dumps({"ok": True, "rows": sum(t["rows"] for t in m["tables"].values()),
                          "schema_version": m["schema_version"], "duration_s": round(m["duration_s"], 3)}))
    elif a.action == "restore":
        r = restore_backup(Database(a.dsn), a.dir)
        print(json.dumps({"ok": True, "rows": sum(r["restored_rows"].values()), "audit": r["audit"],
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
        print(json.dumps({"ok": not bad, "corrupt_tables": bad}))
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
