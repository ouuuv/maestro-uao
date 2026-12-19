import contextlib

import pytest

from uao.distributed import db as db_mod
from uao.distributed.db import Database
from uao.distributed.migrations import migrate
from uao.distributed import partitions as partitions_mod
from uao.distributed.partitions import FencedError, PartitionLeases


class FakeClock:
    """Controlled lease clock: lease expiry depends on explicit advances, not on runner speed.

    With a real clock and TTLs of 0.2-0.5 s, a slow CI runner could let a lease expire between
    ``tick()`` and ``fence()``; the fence then (correctly) rejected the write and the test failed
    (CI run 49210319007, test (3.13)). Here time only moves when the test says so.
    """

    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def time(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(partitions_mod, "time", c)
    return c


def test_fencing_rejects_stale_owner(dsn, clock):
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
    clock.advance(0.7)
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


def test_decision_log_epochs_monotonic(dsn, clock):
    db = Database(dsn)
    migrate(db, partitions=1)
    ms = [PartitionLeases(Database(dsn), m, ttl=0.2) for m in "ABC"]
    for round_ in range(6):
        m = ms[round_ % 3]
        clock.advance(0.25)  # the previous owner's 0.2 s lease has expired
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


class _Counter:
    """Counts Cursor.execute statements and Database.tx transactions (X10-007 part 3b)."""

    def __init__(self, monkeypatch):
        self.statements: list[str] = []
        self.transactions = 0
        orig_execute = db_mod.Cursor.execute
        orig_tx = db_mod.Database.tx

        def counting(cursor, sql, *a, **k):
            self.statements.append(" ".join(sql.split()))
            return orig_execute(cursor, sql, *a, **k)

        @contextlib.contextmanager
        def tx_count(db, *a, **k):
            self.transactions += 1
            with orig_tx(db, *a, **k) as c:
                yield c

        monkeypatch.setattr(db_mod.Cursor, "execute", counting)
        monkeypatch.setattr(db_mod.Database, "tx", tx_count)

    def reset(self):
        self.statements.clear()
        self.transactions = 0


@pytest.fixture
def counter(monkeypatch):
    return _Counter(monkeypatch)


def test_tick_batches_lease_maintenance(dsn, clock, counter):
    """Steady-state tick is one transaction regardless of partition count.

    Before part 3b this was 1 + 2 + 8 = 11 transactions / 11 statements to
    renew 8 partitions (19/19 at the default 16); acquisition was another
    transaction and 3 statements per partition.
    """
    db = Database(dsn)
    migrate(db, partitions=8)
    a = PartitionLeases(Database(dsn), "A", ttl=5)
    counter.reset()
    a.tick()  # acquire all 8: heartbeat+snapshot phase, then one acquire phase
    assert set(a.held) == set(range(8))
    assert counter.transactions == 2
    assert len(counter.statements) == 7  # heartbeat UPDATE+INSERT, 2 SELECTs, acquire SELECT+UPDATE+INSERT
    clock.advance(1)
    counter.reset()
    a.tick()  # steady-state renewal
    assert set(a.held) == set(range(8))
    assert counter.transactions == 1
    assert len(counter.statements) == 4  # heartbeat, batched renew, partitions snapshot, live members
    rows = db.query("SELECT lease_until FROM cp_partitions")
    assert all(r["lease_until"] == clock.now + 5 for r in rows)


def test_tick_renewal_drops_only_taken_over_partition(dsn, clock):
    db = Database(dsn)
    migrate(db, partitions=4)
    a = PartitionLeases(Database(dsn), "A", ttl=5)
    a.tick()
    assert set(a.held) == {0, 1, 2, 3}
    # B took over partition 1 with a higher epoch and a live lease.
    with db.tx() as c:
        c.execute("UPDATE cp_partitions SET owner='B', epoch=epoch+1, lease_until=? WHERE part=1",
                  (clock.now + 60,))
    clock.advance(1)
    a.tick()
    assert set(a.held) == {0, 2, 3}  # lost partition dropped, not stolen back
    rows = {r["part"]: r for r in db.query("SELECT part, owner, lease_until FROM cp_partitions")}
    assert rows[1]["owner"] == "B" and rows[1]["lease_until"] == clock.now + 59
    assert all(rows[p]["lease_until"] == clock.now + 5 for p in (0, 2, 3))


def test_fence_is_one_statement_and_records_decision(dsn, clock, counter):
    db = Database(dsn)
    migrate(db, partitions=2)
    a = PartitionLeases(Database(dsn), "A", ttl=5)
    a.tick()
    counter.reset()
    with a.db.tx() as c:
        assert a.fence(c, 0, kind="test.write", ref="wf_1") == a.held[0]
        assert len(counter.statements) == 1  # INSERT ... SELECT ... FOR UPDATE, no separate check
    rows = db.query("SELECT part, epoch, owner, kind, ref FROM cp_decisions WHERE kind='test.write'")
    assert rows == [{"part": 0, "epoch": a.held[0], "owner": "A", "kind": "test.write", "ref": "wf_1"}]


def test_fence_rejects_expired_lease_without_decision(dsn, clock):
    db = Database(dsn)
    migrate(db, partitions=1)
    a = PartitionLeases(Database(dsn), "A", ttl=0.5)
    a.tick()
    clock.advance(0.6)  # own lease expired, nobody took over yet
    with pytest.raises(FencedError):
        with a.db.tx() as c:
            a.fence(c, 0, kind="expired-write")
    assert a.held == {}
    assert db.query_one("SELECT COUNT(*) AS n FROM cp_decisions WHERE kind='expired-write'")["n"] == 0


def test_release_all_is_one_transaction(dsn, clock, counter):
    db = Database(dsn)
    migrate(db, partitions=8)
    a = PartitionLeases(Database(dsn), "A", ttl=5)
    a.tick()
    counter.reset()
    a.release_all()
    assert a.held == {}
    assert counter.transactions == 1
    assert len(counter.statements) == 1
    assert all(r["lease_until"] == 0 for r in db.query("SELECT lease_until FROM cp_partitions"))
