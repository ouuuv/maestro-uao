#!/usr/bin/env python3
"""Worker-crash recovery timing (Work ID UAO-X10-005, ADR-0030).

A raw node leases one task and then goes silent (crash: no heartbeat, no renew,
no report). Config node_ttl=1.0s, lease_grace=0.2s, task timeout_s=30.0s,
scheduler tick 0.05s, so the components are separable: node-liveness detection
(~node_ttl), the renewal-silence floor max(node_ttl, 3x5s)=15s, and lease
expiry (timeout_s + grace = 30.2s). Reports crash->OFFLINE,
crash->recovered (READY/requeued or NEEDS_RECONCILIATION) and crash->terminal
for an idempotent and a non-idempotent task, median of N reps.

Single-host SQLite measurement; it proves the recovery bound tracks
min(timeout_s+grace, max(node_ttl, 15s))+tick, not multi-host behaviour.

    python benchmarks/recovery_bench.py [reps]
"""
from __future__ import annotations

import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.distributed.harness import LocalCluster, fresh_database, wait_for  # noqa: E402
from uao.distributed.http import Client  # noqa: E402
from uao.distributed.service import Config  # noqa: E402


def one(idempotent: bool) -> dict:
    workdir = tempfile.mkdtemp(prefix="x10-005-")
    cfg = Config(partitions=4, partition_ttl=2.0, node_ttl=1.0, lease_grace=0.2,
                 retry_base_s=0.05, allow_private_webhooks=True, outbox_backoff_s=0.02)
    cluster = LocalCluster(fresh_database(None, workdir), workdir, config=cfg)
    try:
        c = cluster.token("acme", ["submitter", "operator"])
        tok = cluster.enrollment("acme")
        node = Client(cluster.urls).post("/v1/nodes/enroll",
                                         {"enrollment_token": tok, "capabilities": ["echo"]})
        nc = Client(cluster.urls, node["node_token"])
        c.post("/v1/workflows", {"name": "bench", "tasks": [
            {"name": "a", "capability": "echo", "timeout_s": 30.0, "idempotent": idempotent,
             "max_attempts": 3}]})
        leased = wait_for(lambda: nc.post("/v1/nodes/lease", {"wait_s": 1})["tasks"], 10)[0]
        t0 = time.time()  # crash
        if idempotent:
            cluster.worker("acme", ["echo"])
        offline_at = recovered_at = terminal_at = None
        task = {}
        while time.time() - t0 < 40:
            nodes = {n["node_id"]: n for n in cluster.admin.get("/v1/nodes")}
            if offline_at is None and nodes[node["node_id"]]["status"] == "OFFLINE":
                offline_at = time.time() - t0
            task = c.get(f"/v1/tasks/{leased['task_id']}")
            if recovered_at is None and task["status"] in ("READY", "NEEDS_RECONCILIATION", "SUCCEEDED"):
                recovered_at = time.time() - t0
            if task["status"] in ("SUCCEEDED", "NEEDS_RECONCILIATION"):
                terminal_at = time.time() - t0
                break
            time.sleep(0.02)
        return {"idempotent": idempotent, "offline_s": offline_at, "recovered_s": recovered_at,
                "terminal_s": terminal_at, "final": task.get("status"), "attempts": task.get("attempts")}
    finally:
        cluster.close()


def main() -> None:
    reps = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    out: dict = {"config": {"node_ttl": 1.0, "lease_grace": 0.2, "timeout_s": 30.0, "tick_s": 0.05},
                 "runs": []}
    for idem in (True, False):
        runs = [one(idem) for _ in range(reps)]
        out["runs"] += runs
        for k in ("offline_s", "recovered_s", "terminal_s"):
            vals = [r[k] for r in runs if r[k] is not None]
            out[f"{'idem' if idem else 'nonidem'}_{k}_median"] = \
                round(statistics.median(vals), 3) if vals else None
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
