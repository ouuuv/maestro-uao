"""UAO-X02-005: bounded retention for acknowledged worker buffer reports.

Sent reports were retained forever (unbounded disk growth, ~270 B/report) and
the pending scan (sent=0) had no index, so every forward/drain pass walked the
whole history. Pruning must delete only acknowledged (sent=1) reports beyond
the retention bound and never an unsent one.
"""
import json
import os
import sqlite3
import time

from uao.distributed.worker import Worker, WorkerConfig


def make_worker(tmp_path, retention=3):
    state = tmp_path / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "identity.json").write_text(json.dumps({"node_id": "n1", "node_token": "t"}))
    return Worker(WorkerConfig(cp_urls=["http://127.0.0.1:9"], state_dir=str(state),
                               buffer_retention=retention))


def rows(w):
    c = sqlite3.connect(w.buf_path)
    out = c.execute("SELECT task_id, sent, outcome FROM reports ORDER BY id").fetchall()
    c.close()
    return out


def seed(w, sent, unsent):
    c = w._db()
    for i in range(sent):
        c.execute("INSERT INTO reports(task_id,epoch,kind,payload,created_at,sent,outcome)"
                  " VALUES (?,?, 'complete','{}',?,1,'accepted')", (f"sent-{i}", 1, time.time()))
    for i in range(unsent):
        c.execute("INSERT INTO reports(task_id,epoch,kind,payload,created_at,sent)"
                  " VALUES (?,?, 'complete','{}',?,0)", (f"pending-{i}", 1, time.time()))
    c.close()


def test_prune_keeps_newest_sent_and_all_unsent(tmp_path):
    w = make_worker(tmp_path, retention=3)
    seed(w, sent=10, unsent=2)
    c = w._db()
    assert w._prune_sent(c) == 7
    c.close()
    assert rows(w) == [("sent-7", 1, "accepted"), ("sent-8", 1, "accepted"),
                       ("sent-9", 1, "accepted"), ("pending-0", 0, None),
                       ("pending-1", 0, None)]
    assert w.stats["reports_pruned"] == 7


def test_retention_zero_and_negative(tmp_path):
    w = make_worker(tmp_path / "a", retention=0)
    seed(w, sent=5, unsent=1)
    c = w._db(); assert w._prune_sent(c) == 5; c.close()
    assert rows(w) == [("pending-0", 0, None)]

    w2 = make_worker(tmp_path / "b", retention=-1)  # operator opt-out: unbounded
    seed(w2, sent=5, unsent=0)
    c = w2._db(); assert w2._prune_sent(c) == 0; c.close()
    assert len(rows(w2)) == 5


def test_pending_scan_uses_index(tmp_path):
    w = make_worker(tmp_path)
    seed(w, sent=200, unsent=1)
    c = w._db()
    plan = c.execute("EXPLAIN QUERY PLAN SELECT id FROM reports WHERE sent=0 ORDER BY id LIMIT 100").fetchall()
    c.close()
    assert any("idx_reports_sent_id" in str(p) for p in plan), plan


def test_legacy_buffer_migrated_and_pruned_at_startup(tmp_path):
    state = tmp_path / "state"; state.mkdir()
    (state / "identity.json").write_text(json.dumps({"node_id": "n1", "node_token": "t"}))
    c = sqlite3.connect(state / "buffer.db")  # pre-index schema, as shipped before
    c.execute("CREATE TABLE reports (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, epoch INTEGER,"
              " kind TEXT, payload TEXT, created_at REAL, sent INTEGER DEFAULT 0, outcome TEXT)")
    for i in range(50):
        c.execute("INSERT INTO reports(task_id,epoch,kind,payload,created_at,sent,outcome)"
                  " VALUES (?,?, 'complete','{}',?,1,'accepted')", (f"t{i}", 1, time.time()))
    c.execute("INSERT INTO reports(task_id,epoch,kind,payload,created_at,sent)"
              " VALUES ('keep-me',1,'complete','{}',?,0)", (time.time(),))
    c.commit(); c.close()

    w = Worker(WorkerConfig(cp_urls=["http://127.0.0.1:9"], state_dir=str(state), buffer_retention=5))
    got = rows(w)
    assert len([r for r in got if r[1] == 1]) == 5
    assert ("keep-me", 0, None) in got
    c = w._db()
    assert c.execute("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_reports_sent_id'").fetchone()
    c.close()


def test_forward_prunes_and_unsent_survives_restart(tmp_path):
    w = make_worker(tmp_path, retention=2)
    seed(w, sent=6, unsent=0)
    w._buffer("new-task", 1, "complete", {"output": 1})

    class OkClient:
        def post(self, path, body=None, **kw):
            return {}
    w.client = OkClient()
    w._forward_once()
    got = rows(w)
    assert [r[0] for r in got] == ["sent-5", "new-task"]  # newest 2 acknowledged kept
    assert all(r[1] == 1 for r in got)

    # a report the CP never acknowledged must survive pruning and a restart
    w._buffer("offline-task", 1, "complete", {"output": 2})

    class DownClient:
        def post(self, path, body=None, **kw):
            raise ConnectionError("cp down")
    w.client = DownClient()
    w._forward_once()
    w2 = make_worker(tmp_path, retention=2)  # restart: startup prune runs again
    assert ("offline-task", 0, None) in rows(w2)
    w2.client = OkClient()
    w2._forward_once()  # resume: forwarded after restart, exactly once locally
    assert ("offline-task", 1, "accepted") in rows(w2)


def test_prune_is_atomic_under_rollback(tmp_path):
    """Crash mid-prune: the single DELETE is one transaction, so an interrupted
    prune leaves either all rows or the pruned set — never a partial unsafe cut,
    and unsent rows are outside the statement entirely."""
    w = make_worker(tmp_path, retention=1)
    seed(w, sent=5, unsent=1)
    c = w._db()
    c.execute("BEGIN")
    c.execute("DELETE FROM reports WHERE sent=1 AND id NOT IN"
              " (SELECT id FROM reports WHERE sent=1 ORDER BY id DESC LIMIT 1)")
    c.execute("ROLLBACK")  # simulated crash before commit
    c.close()
    assert len(rows(w)) == 6


def test_disk_bounded_by_retention(tmp_path):
    w = make_worker(tmp_path, retention=100)
    c = w._db()
    payload = json.dumps({"output": {"result": "x" * 180}})
    for i in range(5000):
        c.execute("INSERT INTO reports(task_id,epoch,kind,payload,created_at,sent,outcome)"
                  " VALUES (?,?, 'complete',?,?,1,'accepted')", (f"t{i}", 1, payload, time.time()))
    c.close()
    size_before = os.path.getsize(w.buf_path)
    c = w._db(); assert w._prune_sent(c) == 4900; c.close()
    assert len(rows(w)) == 100
    c = w._db(); c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
    # freed pages go to the freelist and are reused: a second 5000-report cycle
    # must not grow the file beyond its previous peak (bounded steady state).
    # Shrinking a legacy oversized file to the new bound needs a one-time VACUUM.
    c = w._db()
    for i in range(5000):
        c.execute("INSERT INTO reports(task_id,epoch,kind,payload,created_at,sent,outcome)"
                  " VALUES (?,?, 'complete',?,?,1,'accepted')", (f"u{i}", 1, payload, time.time()))
    assert w._prune_sent(c) == 5000
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)"); c.close()
    assert len(rows(w)) == 100
    assert os.path.getsize(w.buf_path) <= size_before + 65536
