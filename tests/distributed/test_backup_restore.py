"""Backup and real restore with measured RPO/RTO (B-12.11)."""
import json
import os
import time

import pytest

from uao.distributed import audit
from uao.distributed.backup import create_backup, restore_backup
from uao.distributed.db import Database
from uao.distributed.harness import LocalCluster, fresh_database

from .conftest import PG

EVIDENCE = os.environ.get("UAO_EVIDENCE_DIR")


def _run(cl, c, n):
    ids = [c.post("/v1/workflows", {"name": f"w{i}", "tasks": [{"name": "a", "capability": "echo",
                                                                  "input": {"i": i}}]})["workflow_id"]
           for i in range(n)]
    for w in ids:
        cl.wait_workflow(c, w)
    return ids


@pytest.mark.parametrize("target", ["same", "cross"])
def test_backup_restore_rpo_rto(dsn, tmp_path, target):
    cl = LocalCluster(dsn, str(tmp_path))
    try:
        c = cl.token("acme", ["submitter"])
        cl.worker("acme", ["echo"])
        before = _run(cl, c, 20)
        m = create_backup(Database(dsn), str(tmp_path / "bk"))
        backup_at = time.time()
        after = _run(cl, c, 5)  # written after the backup -> lost in a disaster (RPO window)
        disaster_at = time.time()
    finally:
        cl.close()
    if target == "same":
        new = fresh_database(PG if dsn.startswith("postgresql") else None, str(tmp_path))
    else:  # cross-dialect restore (e.g. dev SQLite -> PostgreSQL), only when both available
        if not PG:
            pytest.skip("cross-dialect restore needs PostgreSQL")
        new = fresh_database(None if dsn.startswith("postgresql") else PG, str(tmp_path))
    t0 = time.time()
    res = restore_backup(Database(new), str(tmp_path / "bk"))
    restore_s = time.time() - t0
    db = Database(new)
    have = {r["workflow_id"] for r in db.query("SELECT workflow_id FROM workflows")}
    assert set(before) <= have and not (set(after) & have)
    assert res["audit"]["ok"] and audit.verify(db)["ok"]
    with pytest.raises(RuntimeError):
        restore_backup(Database(new), str(tmp_path / "bk"))
    # the restored cluster is operational and continues (new leases, new epochs)
    os.makedirs(tmp_path / "after")
    cl2 = LocalCluster(new, str(tmp_path / "after"))
    try:
        c2 = cl2.token("acme", ["submitter"])
        cl2.worker("acme", ["echo"])
        assert c2.get(f"/v1/workflows/{before[0]}")["status"] == "SUCCEEDED"
        w = c2.post("/v1/workflows", {"name": "post-restore", "tasks": [{"name": "a", "capability": "echo"}]})
        assert cl2.wait_workflow(c2, w["workflow_id"])["status"] == "SUCCEEDED"
        rto_s = time.time() - t0
    finally:
        cl2.close()
    report = {"backend": Database(dsn).dialect, "restore_target": Database(new).dialect,
              "backup_duration_s": round(m["duration_s"], 4), "restore_duration_s": round(restore_s, 4),
              "rto_to_first_new_workflow_s": round(rto_s, 3),
              "rpo_window_s": round(disaster_at - backup_at, 3), "workflows_lost_after_backup": len(after),
              "rows": sum(v["rows"] for v in m["tables"].values())}
    print(json.dumps(report))
    if EVIDENCE:
        with open(os.path.join(EVIDENCE, "backup_restore.jsonl"), "a") as f:
            f.write(json.dumps(report) + "\n")


def test_corrupt_backup_rejected(tmp_path):
    db = Database(str(tmp_path / "a.db"))
    from uao.distributed.migrations import migrate
    migrate(db)
    audit.record(db, actor="x", action="y")
    create_backup(db, str(tmp_path / "bk"))
    import gzip
    with gzip.open(tmp_path / "bk" / "audit.jsonl.gz", "at") as f:
        f.write('{"seq": 99}\n')
    with pytest.raises(RuntimeError, match="corrupt"):
        restore_backup(Database(str(tmp_path / "b.db")), str(tmp_path / "bk"))


def test_backup_cli_roundtrip(tmp_path):
    import subprocess
    import sys
    from uao.distributed.migrations import migrate
    src = str(tmp_path / "src.db")
    db = Database(src)
    migrate(db)
    audit.record(db, actor="ops", action="test")
    run = lambda *a: subprocess.run([sys.executable, "-m", "uao.distributed.backup", *a], capture_output=True,
                                    text=True)
    r = run("create", "--dsn", src, "--dir", str(tmp_path / "bk"))
    assert r.returncode == 0 and json.loads(r.stdout)["ok"]
    assert json.loads(run("verify", "--dir", str(tmp_path / "bk")).stdout)["ok"]
    r = run("restore", "--dsn", str(tmp_path / "dst.db"), "--dir", str(tmp_path / "bk"))
    assert r.returncode == 0 and json.loads(r.stdout)["audit"]["ok"]
