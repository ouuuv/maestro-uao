import time

import pytest

from uao.distributed.db import Database
from uao.distributed.migrations import migrate
from uao.distributed.partitions import FencedError, PartitionLeases


def test_fencing_rejects_stale_owner(dsn):
    db = Database(dsn)
    migrate(db, partitions=2)
    a = PartitionLeases(Database(dsn), "A", ttl=0.5)
    b = PartitionLeases(Database(dsn), "B", ttl=0.5)
    a.tick()
    assert set(a.held) == {0, 1}
    epoch_a = a.held[0]
    with a.db.tx() as c:
        a.fence(c, 0, kind="test")
    # A "pauses" (no renewals) past its lease; B takes over with a higher epoch
    time.sleep(0.7)
    b.tick()
    assert 0 in b.held and b.held[0] == epoch_a + 1
    with pytest.raises(FencedError):
        with a.db.tx() as c:
            a.fence(c, 0, kind="stale-write")
            c.execute("INSERT INTO cp_members(member_id) VALUES ('should-not-commit')")
    assert db.query_one("SELECT COUNT(*) AS n FROM cp_members WHERE member_id='should-not-commit'")["n"] == 0
    assert 0 not in a.held
    # A's renewal also fails and it does not get the partition back while B is live
    a.tick()
    assert db.query_one("SELECT owner FROM cp_partitions WHERE part=0")["owner"] == "B"


def test_fair_share_between_members(dsn):
    db = Database(dsn)
    migrate(db, partitions=8)
    a = PartitionLeases(Database(dsn), "A", ttl=2)
    b = PartitionLeases(Database(dsn), "B", ttl=2)
    a.tick()
    assert len(a.held) == 8
    b.heartbeat_member()
    a.tick()  # sees 2 members, releases surplus
    b.tick()
    assert len(a.held) == 4 and len(b.held) == 4
    assert not set(a.held) & set(b.held)


def test_decision_log_epochs_monotonic(dsn):
    db = Database(dsn)
    migrate(db, partitions=1)
    ms = [PartitionLeases(Database(dsn), m, ttl=0.2) for m in "ABC"]
    for round_ in range(6):
        m = ms[round_ % 3]
        time.sleep(0.25)
        m.tick()
        with m.db.tx() as c:
            m.fence(c, 0, kind="decide")
    rows = db.query("SELECT epoch, owner FROM cp_decisions WHERE part=0 ORDER BY id")
    owners: dict[int, str] = {}
    last = 0
    for r in rows:
        assert r["epoch"] >= last
        last = r["epoch"]
        assert owners.setdefault(r["epoch"], r["owner"]) == r["owner"]
