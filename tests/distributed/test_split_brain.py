"""Split-brain protection with real control-plane processes (B-6.A, B-12.2, ADR-0007).

The replica owning partitions is frozen with SIGSTOP for longer than the lease TTL
(simulating a GC pause / VM freeze / partition), other replicas take over, then the
frozen replica resumes. Invariants checked on the durable decision log:

* for every partition, the fencing epoch never decreases in commit order;
* every epoch belongs to exactly one owner (no two replicas decided under one epoch);
* all work completes and every external effect lands once at the idempotency-protected target
  (dedupe by idempotency key; delivery itself is at-least-once, never claimed exactly-once).

PostgreSQL only: SQLite is single-writer, so a frozen replica holding the write lock stalls
every replica. That is why SQLite is restricted to development and single-replica use (ADR-0006).
"""
import signal
import sqlite3
import time
import urllib.request

import pytest

from uao.distributed.db import Database
from uao.distributed.harness import ProcCluster, fresh_database, wait_for

from .conftest import PG

pytestmark = [pytest.mark.distributed,
              pytest.mark.skipif(not PG, reason="multi-replica split-brain requires PostgreSQL (SQLite is single-writer)")]


def test_sigstop_owner_no_split_brain(tmp_path):
    dsn = fresh_database(PG, str(tmp_path))
    sink = str(tmp_path / "effects.db")
    pc = ProcCluster(dsn, str(tmp_path), partitions=6, partition_ttl=1.5, node_ttl=6.0,
                     env={"UAO_EFFECT_SINK": sink})
    try:
        for n in ("cp-1", "cp-2", "cp-3"):
            pc.start_cp(n)
        db = Database(dsn)
        wait_for(lambda: len({r["owner"] for r in db.query("SELECT owner FROM cp_partitions")} - {None}) == 3, 30,
                 msg="partitions spread over 3 replicas")
        c = pc.client("acme", ["submitter"])
        for i in range(2):
            pc.start_worker(f"w-{i}", "acme", ["effect.idempotent", "echo"], concurrency=4)
        ids = []
        for i in range(40):
            ids.append(c.post("/v1/workflows", {"name": f"wf-{i}", "tasks": [
                {"name": "a", "capability": "effect.idempotent", "input": {"delay_s": 0.2}, "timeout_s": 3},
                {"name": "b", "capability": "echo", "deps": ["a"]}]})["workflow_id"])
        victim = db.query("SELECT owner, COUNT(*) AS n FROM cp_partitions GROUP BY owner ORDER BY n DESC")[0]["owner"]
        before = {r["part"]: r["epoch"] for r in db.query("SELECT part, epoch FROM cp_partitions WHERE owner=?",
                                                          (victim,))}
        pc.signal(victim, signal.SIGSTOP)
        stopped_at = time.time()
        wait_for(lambda: all(r["owner"] != victim for r in db.query("SELECT owner FROM cp_partitions")), 30,
                 msg="takeover")
        takeover_s = time.time() - stopped_at
        time.sleep(1.0)
        pc.signal(victim, signal.SIGCONT)
        # other clients keep working; the resumed replica must not commit stale decisions
        statuses = wait_for(lambda: (lambda s: s if all(x in ("SUCCEEDED", "FAILED") for x in s) else None)(
            [c.get(f"/v1/workflows/{w}")["status"] for w in ids]), 120, 0.5)
        assert statuses.count("SUCCEEDED") == 40
        for part, ep in before.items():
            assert db.query_one("SELECT epoch FROM cp_partitions WHERE part=?", (part,))["epoch"] > ep
        rows = db.query("SELECT part, epoch, owner, kind, at FROM cp_decisions ORDER BY id")
        last: dict[int, int] = {}
        owner_of: dict[tuple[int, int], str] = {}
        for r in rows:
            assert r["epoch"] >= last.get(r["part"], 0), f"epoch went backwards on partition {r['part']}"
            last[r["part"]] = r["epoch"]
            assert owner_of.setdefault((r["part"], r["epoch"]), r["owner"]) == r["owner"], "two owners, one epoch"
        con = sqlite3.connect(sink)
        keys = [k for (k,) in con.execute("SELECT idem_key FROM effects")]
        con.close()
        assert len(keys) == len(set(keys)) == 40
        # the resumed replica rejoins and gets a fair share again eventually
        wait_for(lambda: any(r["owner"] == victim for r in db.query("SELECT owner FROM cp_partitions")), 30,
                 msg="victim rejoins")
        req = urllib.request.Request(pc.urls[victim] + "/metrics",
                                     headers={"Authorization": f"Bearer {pc.admin_token}"})
        metrics = urllib.request.urlopen(req, timeout=5).read().decode()
        (tmp_path / "split_brain_metrics.txt").write_text(metrics + f"\ntakeover_seconds {takeover_s:.3f}\n")
        print(f"takeover after SIGSTOP: {takeover_s:.2f}s; decisions checked: {len(rows)}")
    finally:
        pc.close()
