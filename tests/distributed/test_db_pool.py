"""Connection pool behaviour of Database (UAO-X10-007 part 3, ADR-0027).

The control plane HTTP server is thread-per-request; these tests pin down that short-lived threads reuse
pooled connections instead of opening one each, that pinning keeps its old single-connection
semantics, that the idle list is bounded, that broken or mid-transaction connections are never handed
out again, and (PostgreSQL) that a connection killed while idle is transparently replaced exactly once.
"""
import threading

import pytest

from uao.distributed.db import Database, DatabaseUnavailable
from uao.distributed.migrations import migrate


def _in_thread(fn):
    out = {}

    def run():
        try:
            out["v"] = fn()
        except Exception as exc:  # surfaced to the test thread
            out["e"] = exc

    t = threading.Thread(target=run)
    t.start()
    t.join(30)
    if "e" in out:
        raise out["e"]
    return out.get("v")


def test_short_lived_threads_reuse_one_connection(dsn):
    db = Database(dsn)
    migrate(db, partitions=2)
    db.close()
    base = db.pool_stats["connects"]
    for _ in range(40):
        assert _in_thread(lambda: db.query_one("SELECT COUNT(*) AS n FROM cp_partitions"))["n"] == 2
    # one connection serves all 40 sequential request-threads (before: one connect per thread)
    assert db.pool_stats["connects"] - base == 1
    assert db.pool_stats["reused"] >= 39


def test_pinned_connection_outside_tx_is_kept_by_its_thread(dsn):
    db = Database(dsn)
    migrate(db, partitions=2)
    db.close()
    pinned = db._conn()  # backup/migration path
    with db.tx(readonly=True) as c:
        c.execute("SELECT 1").scalar()
    assert db._local.conn is pinned
    assert pinned not in db._idle


def test_idle_pool_is_bounded(dsn, monkeypatch):
    monkeypatch.setenv("UAO_DB_POOL_MAX_IDLE", "2")
    db = Database(dsn)
    assert db.pool_max_idle == 2
    migrate(db, partitions=2)
    db.close()
    n = 5
    barrier = threading.Barrier(n)

    def hold():
        with db.tx(readonly=True) as c:
            c.execute("SELECT 1").scalar()
            barrier.wait(10)  # all five transactions are open at once -> five connections

    threads = [threading.Thread(target=hold) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(db._idle) <= 2
    assert db.pool_stats["discarded"] >= n - 2


def test_connection_left_inside_a_transaction_is_never_pooled(dsn):
    db = Database(dsn)
    migrate(db, partitions=2)
    db.close()
    conn, _ = db._checkout()
    cur = conn.cursor()
    cur.execute("BEGIN")
    assert db._healthy(conn) is False
    db._local.conn, db._local.pinned = conn, False
    db._release()
    assert conn not in db._idle
    # and a checkout never returns an unhealthy connection that slipped into the idle list
    bad, _ = db._checkout()
    bad.cursor().execute("BEGIN")
    db._idle.append(bad)
    got, reused = db._checkout()
    assert got is not bad and reused is False
    assert db.pool_stats["discarded"] >= 1


def test_failed_transaction_rolls_back_before_the_connection_is_reused(dsn):
    db = Database(dsn)
    migrate(db, partitions=2)
    db.close()  # migrate() pins a connection to this thread; start from an empty pool

    def doomed():
        with db.tx() as c:
            c.execute("UPDATE cp_partitions SET owner=? WHERE part=0", ("doomed",))
            raise ValueError("boom")

    pytest.raises(ValueError, doomed)
    assert len(db._idle) == 1 and db._healthy(db._idle[0])
    assert db.query_one("SELECT owner FROM cp_partitions WHERE part=0")["owner"] != "doomed"


def test_idle_connection_killed_by_server_is_replaced_once(pg_dsn):
    db = Database(pg_dsn)
    migrate(db, partitions=2)
    db.close()
    db.query_one("SELECT 1 AS x")
    assert len(db._idle) == 1
    pid = db._idle[0].info.backend_pid
    killer = Database(pg_dsn)
    assert killer.query_one("SELECT pg_terminate_backend(?) AS ok", (pid,))["ok"] is True
    killer.close()
    # the pooled connection is dead; the next transaction must still succeed on a fresh one
    assert db.query_one("SELECT COUNT(*) AS n FROM cp_partitions")["n"] == 2
    assert db.pool_stats["stale_retries"] == 1
    assert db._idle[0].info.backend_pid != pid


def test_unreachable_server_still_fails_closed(pg_dsn):
    db = Database(pg_dsn)
    migrate(db, partitions=2)
    db.close()
    bad = Database(pg_dsn.replace(":55432/", ":1/") if ":55432/" in pg_dsn else "postgresql://u:x@127.0.0.1:1/x",
                   connect_timeout=1)
    with pytest.raises(DatabaseUnavailable):
        bad.query_one("SELECT 1")
    assert bad._idle == []


def test_threads_do_not_leak_server_connections(pg_dsn):
    db = Database(pg_dsn)
    migrate(db, partitions=2)
    for _ in range(30):
        _in_thread(lambda: db.query_one("SELECT 1 AS x"))
    obs = Database(pg_dsn)
    n = obs.query_one("SELECT COUNT(*) AS n FROM pg_stat_activity WHERE datname = current_database()"
                      " AND pid <> pg_backend_pid()")["n"]
    obs.close()
    assert n <= 2, n
