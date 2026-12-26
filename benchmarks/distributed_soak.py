#!/usr/bin/env python3
"""Constant-load soak for the distributed runtime (Work ID UAO-X10-006).

One open-loop rate held for the whole run (unlike the stepped
``distributed_load.py``), sampling every process's RSS once a second, so two
questions can be answered from the same run:

* is control-plane / worker RSS bounded under sustained load, or does it grow
  with the number of completed workflows (slope in MB per 1000 workflows,
  first/middle/last-third means, raw samples kept for recomputation)?
* what is the fixed orchestration overhead per workflow (e2e minus the known
  capability time), split into dispatch wait and dependency hand-off, and does
  it drift as state accumulates (per-window p50/p95/p99)?

The workload is the same 2-task chain as the stepped benchmark
(``sleep --work-s`` -> ``echo``) against real OS processes (``ProcCluster``)
on SQLite or PostgreSQL (``--pg-dsn``). SINGLE-HOST measurement: client,
control plane, workers and database share the same CPUs; it does not prove
multi-host behaviour, capacity, or long-horizon (hours/days) memory bounds.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import distributed_load as load  # noqa: E402
from uao.distributed.db import Database  # noqa: E402
from uao.distributed.harness import ProcCluster, fresh_database  # noqa: E402


def slope(xs: list[float], ys: list[float]) -> float | None:
    """Least-squares slope dy/dx; None when undefined (constant x or <2 points)."""
    if len(xs) < 2:
        return None
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True)) / den


def rss_series(samples: list[dict], name: str, warmup_s: float) -> dict:
    pts = [(s["t_s"], s["rss_mb"][name]) for s in samples
           if s["t_s"] >= warmup_s and s["rss_mb"].get(name) is not None]
    if not pts:
        return {"n": 0}
    ts, rss = [p[0] for p in pts], [p[1] for p in pts]
    third = max(1, len(rss) // 3)
    sl = slope(ts, rss)
    return {"n": len(rss), "first_mb": rss[0], "last_mb": rss[-1], "min_mb": min(rss), "max_mb": max(rss),
            "mean_first_third_mb": round(statistics.fmean(rss[:third]), 1),
            "mean_middle_third_mb": round(statistics.fmean(rss[third:2 * third]), 1),
            "mean_last_third_mb": round(statistics.fmean(rss[-third:]), 1),
            "slope_mb_per_min": round(sl * 60, 3) if sl is not None else None}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--rate", type=float, default=10.0, help="constant offered workflow rate (wf/s)")
    ap.add_argument("--duration", type=float, default=180.0, help="seconds of offered load")
    ap.add_argument("--work-s", type=float, default=0.05, help="known capability time of the first task")
    ap.add_argument("--replicas", type=int, default=1)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--partitions", type=int, default=8)
    ap.add_argument("--windows", type=int, default=6, help="latency windows across the run")
    ap.add_argument("--sample-s", type=float, default=1.0, help="RSS sampling interval")
    ap.add_argument("--warmup-s", type=float, default=10.0, help="excluded from RSS slope/thirds")
    ap.add_argument("--drain-timeout", type=float, default=120.0)
    ap.add_argument("--pg-dsn", default=os.environ.get("UAO_TEST_PG_DSN"))
    ap.add_argument("--workdir")
    ap.add_argument("-o", "--output", help="write full JSON (summary + raw samples)")
    a = ap.parse_args(argv)
    workdir = a.workdir or tempfile.mkdtemp(prefix="uao-soak-")
    Path(workdir).mkdir(parents=True, exist_ok=True)
    backend = "postgresql" if a.pg_dsn else "sqlite"
    dsn = fresh_database(a.pg_dsn or None, workdir)
    pc = ProcCluster(dsn, workdir, partitions=a.partitions, partition_ttl=2.0, node_ttl=4.0)
    out = {"benchmark": "uao-soak", "work_id": "UAO-X10-006",
           "environment": load.environment(backend, a),
           "params": {k: v for k, v in vars(a).items() if k not in ("pg_dsn", "output", "workdir")}}
    samples: list[dict] = []
    stop = threading.Event()
    t0 = time.monotonic()
    try:
        for i in range(a.replicas):
            pc.start_cp(f"cp-{i + 1}")
        for i in range(a.workers):
            pc.start_worker(f"w-{i}", "bench", ["sleep", "echo"], concurrency=a.concurrency)
        client = pc.client("bench", ["submitter"])
        db = Database(dsn)
        warm = load.Step(2, 1.0)
        load.drive(client, warm, a.work_s, "warmup")
        load.analyse(db, warm, a.work_s, 30)

        def sampler() -> None:
            while not stop.is_set():
                samples.append({"t_s": round(time.monotonic() - t0, 2),
                                "rss_mb": {n: load.proc_stats(p.pid)["rss_mb"] for n, p in pc.procs.items()}})
                stop.wait(a.sample_s)

        before = {n: load.proc_stats(p.pid) for n, p in pc.procs.items()}
        t0 = time.monotonic()
        threading.Thread(target=sampler, daemon=True).start()
        step = load.Step(a.rate, a.duration)
        load.drive(client, step, a.work_s, "soak")
        res = load.analyse(db, step, a.work_s, a.drain_timeout)
        wall = time.monotonic() - t0
        stop.set()
        after = {n: load.proc_stats(p.pid) for n, p in pc.procs.items()}
    finally:
        stop.set()
        pc.close()
    # per-window latency from raw samples, windowed by submit order (open loop => uniform in time)
    raw = res.pop("samples")
    per = max(1, len(raw) // a.windows)
    windows = []
    for i in range(a.windows):
        chunk = raw[i * per:(i + 1) * per] if i < a.windows - 1 else raw[i * per:]
        if not chunk:
            continue
        windows.append({"window": i + 1, "n": len(chunk),
                        "overhead": load.summary([s["e2e_s"] - a.work_s for s in chunk]),
                        "dispatch_wait": load.summary([s["dispatch_s"] for s in chunk if "dispatch_s" in s]),
                        "dependency_handoff": load.summary([s["handoff_s"] for s in chunk if "handoff_s" in s])})
    done = sum(v for k, v in res["statuses"].items() if k in load.TERMINAL)
    rss = {n: rss_series(samples, n, a.warmup_s) for n in before}
    for _n, r in rss.items():
        if r.get("slope_mb_per_min") is not None and done:
            r["slope_mb_per_1000_wf"] = round(r["slope_mb_per_min"] / (done / wall * 60) * 1000, 2)
    out.update({"wall_s": round(wall, 1), "result": res, "windows": windows, "rss": rss,
                "cpu_util_pct": {n: round(100 * (after[n]["cpu_s"] - before[n]["cpu_s"]) / wall, 1)
                                 if after[n]["cpu_s"] is not None and before[n]["cpu_s"] is not None else None
                                 for n in before},
                "db_bytes": sum(Path(dsn + suf).stat().st_size for suf in ("", "-wal", "-shm")
                                if backend == "sqlite" and Path(dsn + suf).exists()) or None,
                "rss_samples": samples, "samples": raw})
    brief = {"rate": a.rate, "duration_s": a.duration, "submitted": res["submitted"], "statuses": res["statuses"],
             "overhead_p50/p95/p99_ms": [res["orchestration_overhead"].get(x) for x in ("p50_ms", "p95_ms", "p99_ms")],
             "handoff_p50_ms": res["dependency_handoff"].get("p50_ms"),
             "dispatch_p50_ms": res["dispatch_wait"].get("p50_ms"),
             "rss": {n: {k: r.get(k) for k in ("first_mb", "last_mb", "mean_last_third_mb", "slope_mb_per_1000_wf")}
                     for n, r in rss.items()},
             "cpu_util_pct": out["cpu_util_pct"]}
    print(json.dumps(brief), flush=True)
    if a.output:
        Path(a.output).write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return 1 if res["not_terminal_after_drain"] + res["submit_errors"] else 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main())
