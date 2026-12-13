import sqlite3

import pytest

from uao.distributed import audit
from uao.distributed.db import Database
from uao.distributed.migrations import MIGRATIONS, current_version, migrate


def test_migrations_idempotent_and_versioned(dsn):
    db = Database(dsn)
    first = migrate(db, partitions=8)
    assert first == [m[0] for m in MIGRATIONS]
    assert migrate(db, partitions=8) == []
    assert current_version(db) == MIGRATIONS[-1][0]
    assert db.query_one("SELECT COUNT(*) AS n FROM cp_partitions")["n"] == 8
    # partitions can be added, never removed
    migrate(db, partitions=12)
    assert db.query_one("SELECT COUNT(*) AS n FROM cp_partitions")["n"] == 12


def test_audit_chain_append_only(dsn):
    db = Database(dsn)
    migrate(db)
    for i in range(5):
        audit.record(db, actor="t", action="a", tenant_id="x", target=str(i), detail={"api_key": "sk-abcdefghijklmnop12"})
    v = audit.verify(db)
    assert v == {"ok": True, "records": 5, "broken_at": None}
    row = db.query_one("SELECT detail FROM audit ORDER BY seq LIMIT 1")
    assert "sk-abcdef" not in row["detail"] and "REDACTED" in row["detail"]
    with pytest.raises(Exception):
        with db.tx() as c:
            c.execute("UPDATE audit SET actor='evil' WHERE seq=1")
    with pytest.raises(Exception):
        with db.tx() as c:
            c.execute("DELETE FROM audit")
    assert audit.verify(db)["ok"]


def test_audit_tamper_detected_on_offline_copy(tmp_path):
    path = str(tmp_path / "a.db")
    db = Database(path)
    migrate(db)
    for i in range(3):
        audit.record(db, actor="t", action="a", target=str(i))
    db.close()
    copy = str(tmp_path / "copy.db")
    src = sqlite3.connect(path)
    dst = sqlite3.connect(copy)
    src.backup(dst)
    src.close()
    # an attacker with raw file access removes the trigger in a copy and edits a record
    dst.execute("DROP TRIGGER audit_no_update")
    dst.execute("UPDATE audit SET actor='evil' WHERE seq=2")
    dst.commit()
    dst.close()
    v = audit.verify(Database(copy))
    assert v["ok"] is False and v["broken_at"] == 2
