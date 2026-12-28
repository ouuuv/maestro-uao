"""Scale benchmark: millions of capabilities and virtual agents on one process.

Run:  python benchmarks/scale.py --capabilities 1000000 --agents 1000000 --invocations 200000
Results are printed as JSON so they can be committed as evidence.
"""
from __future__ import annotations

import argparse
import asyncio
import gc
import json
import os
import platform
import resource
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao import (Orchestrator, OrchestratorConfig, Query, VirtualAgent, quick_manifest)  # noqa: E402
from uao.core.manifest import Manifest, Operation  # noqa: E402
from uao.core.types import CapabilityKind, RiskClass  # noqa: E402


def rss_mb() -> float:
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024
    except OSError:
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


KINDS = [CapabilityKind.TOOL, CapabilityKind.AGENT, CapabilityKind.MODEL, CapabilityKind.API]
OPS = ["search", "summarize", "translate", "classify", "extract", "plan", "route", "compute"]
TAGS = ["ar", "en", "fast", "cheap", "vision", "code", "finance", "legal", "medical", "gpu"]


def synth(i: int) -> Manifest:
    op = OPS[i % len(OPS)]
    ops = {op: Operation(op, idempotent=True, timeout_seconds=10)}
    return Manifest(capability_id=f"fleet.cap-{i}", name=f"cap {i}", description="synthetic",
                    kind=KINDS[i % len(KINDS)], version="1.0.0", publisher="bench", protocol="python",
                    owner="bench", risk_class=RiskClass.LOW, operations=ops, source={"type": "internal"},
                    tags=(TAGS[i % 10], TAGS[(i // 10) % 10]), digest=f"sha256:{i:064x}")


class Session(VirtualAgent):
    async def op_hit(self, inp, ctx):
        self.state["n"] = self.state.get("n", 0) + 1
        return self.state["n"]


async def bench_registry(n: int) -> dict:
    orch = Orchestrator(config=OrchestratorConfig(audit_invocations=False))
    orch.registry.manifests._cache_size = 1000
    handler = lambda x: x  # noqa: E731 -- one shared function for the whole fleet
    gc.collect()
    base = rss_mb()
    t = time.perf_counter()
    orch.registry.register_many((synth(i) for i in range(n)), activate=True, factory=handler)  # trusted synth fleet
    reg_s = time.perf_counter() - t
    gc.collect()
    mem = rss_mb() - base
    # selection latency over the full fleet
    lat = []
    for j in range(2000):
        q = Query(operation=OPS[j % len(OPS)], tags=[TAGS[j % 10]], limit=3, scan_limit=2000)
        t0 = time.perf_counter()
        res = orch.registry.select(q)
        lat.append((time.perf_counter() - t0) * 1e3)
        assert res, "selection must find candidates"
    lat.sort()
    # invoke a random spread of capabilities (lazy connectors, bounded pool)
    orch.pool.max_instances = 1000
    t = time.perf_counter()
    k = 20_000
    envs = await asyncio.gather(*(orch.invoke(f"fleet.cap-{(i * 7919) % n}", OPS[((i * 7919) % n) % len(OPS)], i)
                                  for i in range(k)))
    inv_s = time.perf_counter() - t
    ok = sum(e.ok for e in envs)
    out = {"capabilities": n, "register_seconds": round(reg_s, 2), "register_per_sec": int(n / reg_s),
           "registry_rss_mb": round(mem, 1), "bytes_per_capability": int(mem * 1024 * 1024 / n),
           # A1378-H-027: the latency is bounded by the scan window, not the
           # fleet; record the window and sample size next to the percentiles.
           "select_queries": len(lat), "select_scan_limit": 2000,
           "select_p50_ms": round(lat[len(lat) // 2], 3),
           "select_p95_ms": round(lat[int(len(lat) * .95)], 3),
           "select_p99_ms": round(lat[int(len(lat) * .99)], 3),
           "spread_invocations": k, "spread_ok": ok, "spread_per_sec": int(k / inv_s),
           "live_connectors_after": len(orch.pool), "connector_pool_cap": orch.pool.max_instances}
    await orch.close()
    return out


async def bench_agents(n_agents: int, n_msgs: int) -> dict:
    orch = Orchestrator(config=OrchestratorConfig(audit_invocations=False, max_inflight=20_000))
    orch.pool.actors.max_active = 10_000
    orch.pool.actors.persist_each = False  # write-behind on deactivation
    orch.register(quick_manifest("session-agent", kind="agent", protocol="actor", operations=[{"name": "hit"}]),
                  Session)
    gc.collect()
    base = rss_mb()
    t = time.perf_counter()
    batch = 20_000
    done = 0
    ok = 0
    while done < n_msgs:
        envs = await asyncio.gather(*(orch.invoke("session-agent", "hit", None,
                                                  actor_id=f"a{(i * 104729) % n_agents}")
                                      for i in range(done, min(done + batch, n_msgs))))
        ok += sum(e.ok for e in envs)
        done += len(envs)
    secs = time.perf_counter() - t
    st = orch.pool.actors.stats()
    # A1378-H-028/H-029: addressable != touched. Record how many distinct
    # agents the messages actually touched, which store retained their
    # state, and absolute RSS (the delta alone is misleading when this runs
    # after the registry bench in the same process: freed registry memory
    # is not returned to the OS, which produced a negative delta).
    touched = len({(i * 104729) % n_agents for i in range(n_msgs)})
    out = {"addressable_agents": n_agents, "distinct_touched_agents": touched,
           "state_store": type(orch.store).__name__,
           "messages": n_msgs, "ok": ok, "seconds": round(secs, 2),
           "messages_per_sec": int(n_msgs / secs), "max_active": st["max_active"], "active_after": st["active"],
           "activations": st["activations"], "deactivations": st["deactivations"],
           "rss_before_mb": round(base, 1), "rss_after_mb": round(rss_mb(), 1),
           "rss_delta_mb": round(rss_mb() - base, 1)}
    await orch.close()
    return out


async def bench_workflow(items: int) -> dict:
    orch = Orchestrator(config=OrchestratorConfig(audit_invocations=False))
    orch.register(quick_manifest("gen", operations=[{"name": "gen"}]), lambda x: list(range(x)))
    orch.register(quick_manifest("double", operations=[{"name": "double", "idempotent": True}]), lambda x: 2 * x)
    orch.register(quick_manifest("total", operations=[{"name": "total"}]), lambda xs: sum(xs))
    t = time.perf_counter()
    run = await orch.run({"tasks": [
        {"id": "g", "operation": "gen", "input": items},
        {"id": "d", "operation": "double", "for_each": {"$ref": "g.output"}, "input": "${item}", "max_parallel": 512},
        {"id": "t", "operation": "total", "input": {"$ref": "d.output"}}]})
    secs = time.perf_counter() - t
    assert run.result["t"] == items * (items - 1), run.error
    out = {"fan_out_items": items, "status": run.status.value, "seconds": round(secs, 2),
           "items_per_sec": int(items / secs)}
    await orch.close()
    return out


async def run_all(caps: int, agents: int, msgs: int) -> dict:
    res = {"python": platform.python_version(), "cpus": os.cpu_count(), "platform": platform.platform()}
    res["registry"] = await bench_registry(caps)
    gc.collect()
    res["virtual_agents"] = await bench_agents(agents, msgs)
    gc.collect()
    res["workflow"] = await bench_workflow(min(msgs, 100_000))
    print(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--capabilities", type=int, default=1_000_000)
    ap.add_argument("--agents", type=int, default=1_000_000)
    ap.add_argument("--invocations", type=int, default=200_000)
    a = ap.parse_args()
    asyncio.run(run_all(a.capabilities, a.agents, a.invocations))
