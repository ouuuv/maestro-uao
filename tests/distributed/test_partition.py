"""Site network partition between worker and control plane: store-and-forward (B-12.5)."""
import json
import os
import sqlite3
import time

import pytest

from uao.distributed.harness import ProcCluster, TCPProxy, fresh_database, wait_for

from .conftest import PG

pytestmark = pytest.mark.distributed


@pytest.fixture
def pc(tmp_path):
    dsn = fresh_database(PG, str(tmp_path))
    c = ProcCluster(dsn, str(tmp_path), partitions=4, partition_ttl=2.0, node_ttl=30.0,
                    env={"UAO_EFFECT_SINK": str(tmp_path / "effects.db")})
    c.sink = str(tmp_path / "effects.db")
    yield c
    c.close()


def reports(state_dir):
    con = sqlite3.connect(os.path.join(state_dir, "buffer.db"))
    rows = con.execute("SELECT task_id, kind, sent, outcome FROM reports").fetchall()
    con.close()
    return rows


def test_short_partition_buffered_result_delivered(pc, tmp_path):
    url = pc.start_cp("cp-1")
    host, port = url.split("//")[1].split(":")
    proxy = TCPProxy(host, int(port))
    c = pc.client("acme", ["submitter"])
    state = str(tmp_path / "site-worker")
    pc.start_worker("site", "acme", ["sleep", "echo"], cp_urls=[proxy.url], state_dir=state)
    wid = c.post("/v1/workflows", {"name": "site-job", "tasks": [
        {"name": "work", "capability": "sleep", "input": {"seconds": 2.0}, "timeout_s": 20}]})["workflow_id"]
    wait_for(lambda: c.get(f"/v1/workflows/{wid}")["tasks"][0]["status"] == "RUNNING", 20)
    proxy.cut()
    # finishes while offline -> buffered locally, not lost
    wait_for(lambda: any(r[2] == 0 for r in reports(state)), 20, msg="buffered report")
    assert c.get(f"/v1/workflows/{wid}")["tasks"][0]["status"] == "RUNNING"
    time.sleep(1.0)
    proxy.restore()
    w = wait_for(lambda: (lambda w: w if w["status"] == "SUCCEEDED" else None)(c.get(f"/v1/workflows/{wid}")), 30)
    assert w["tasks"][0]["attempts"] == 1
    assert [r[3] for r in reports(state)] == ["accepted"]
    proxy.close()


def test_long_partition_lease_expires_rerouted_late_report_discarded(pc, tmp_path):
    url = pc.start_cp("cp-1")
    host, port = url.split("//")[1].split(":")
    proxy = TCPProxy(host, int(port))
    c = pc.client("acme", ["submitter"])
    state = str(tmp_path / "site-a")
    site_a = pc.start_worker("site-a", "acme", ["effect.idempotent"], cp_urls=[proxy.url], state_dir=state)
    wid = c.post("/v1/workflows", {"name": "transfer", "tasks": [
        {"name": "post", "capability": "effect.idempotent", "input": {"delay_s": 3.0}, "timeout_s": 1.0,
         "max_attempts": 3}]})["workflow_id"]
    wait_for(lambda: c.get(f"/v1/workflows/{wid}")["tasks"][0]["status"] == "RUNNING", 20)
    proxy.cut()
    # control plane notices the lease expired and re-routes to a reachable worker
    pc.start_worker("site-b", "acme", ["effect.idempotent"])
    w = wait_for(lambda: (lambda w: w if w["status"] == "SUCCEEDED" else None)(c.get(f"/v1/workflows/{wid}")), 40)
    assert w["tasks"][0]["lease_owner"] != site_a and w["tasks"][0]["attempts"] >= 2
    wait_for(lambda: any(r[2] == 0 for r in reports(state)), 20, msg="site-a buffered its late result")
    proxy.restore()
    wait_for(lambda: all(r[2] == 1 for r in reports(state)), 30, msg="late report forwarded")
    assert [r[3] for r in reports(state)] == ["rejected:stale_lease"]
    con = sqlite3.connect(pc.sink)
    n = con.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
    con.close()
    assert n == 1, "both sites executed, but the idempotency key absorbed the duplicate effect"
    proxy.close()
