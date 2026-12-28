"""Scale benchmark: addressable capabilities and virtual agents on one process.

Run:  python benchmarks/scale.py --capabilities 1000000 --agents 1000000 --messages 200000

Option semantics (A1378-M-030): ``--messages`` is the number of virtual-agent
messages (and caps the workflow fan-out); it does NOT control the spread
invocations over registered capabilities, which is ``--spread-invocations``
(default 20,000). ``--invocations`` is a deprecated alias for ``--messages``,
kept so historical commands still run, and says so in ``--help``.

Methodology limits (A1378-M-031) are printed in every result under
``methodology``: the default mode is an upper bound, not a production
measurement. ``--production-like`` removes the named shortcuts that can be
removed locally (lifecycle walk, invocation audit, per-message persistence,
distinct handlers); it still uses synthetic manifests and one process.
Results are printed as JSON so they can be committed as evidence.
"""
from __future__ import annotations

import argparse
import asyncio
import gc
import json
import math
import os
import platform
import resource
import statistics
import subprocess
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


def percentile(values: list[float], q: float) -> float:
    """Nearest-rank percentile of a non-empty sample (q in 0..100)."""
    if not values:
        raise ValueError("percentile of an empty sample")
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


# Two-sided 95% Student-t critical values by degrees of freedom (1..30).
_T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365,
        8: 2.306, 9: 2.262, 10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145,
        15: 2.131, 16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086, 21: 2.080,
        22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060, 26: 2.056, 27: 2.052, 28: 2.048,
        29: 2.045, 30: 2.042}


def summarize(values: list[float]) -> dict:
    """Mean/stdev and a Student-t 95% CI for the mean (A1378-M-032).

    With fewer than two repeats there is no spread to report: stdev and the
    interval are ``None``, never a fabricated zero-width interval. The t
    coefficient matters at bench repeat counts: 1.96 at n=2 understates the
    half-width by ~6.5x.
    """
    n = len(values)
    if n == 0:
        raise ValueError("summarize of an empty sample")
    mean = statistics.fmean(values)
    if n < 2:
        return {"n": n, "mean": round(mean, 4), "stdev": None, "ci95": None}
    stdev = statistics.stdev(values)
    half = _T95[min(n - 1, 30)] * stdev / math.sqrt(n) if n <= 31 else 1.96 * stdev / math.sqrt(n)
    return {"n": n, "mean": round(mean, 4), "stdev": round(stdev, 4),
            "ci95": [round(mean - half, 4), round(mean + half, 4)]}


def rss_delta_warning(delta_mb: float) -> str | None:
    """A negative RSS delta is a sequencing artifact, not negative memory.

    Sections run in one process: an earlier section's freed memory is not
    returned to the OS, so a later section's baseline sits on that arena and
    its delta can go negative (A1378-M-029; historical results.json carried
    -483.1 MB with no warning). Name it instead of publishing it bare.
    """
    if delta_mb < 0:
        return ("negative rss_delta_mb: baseline was measured after an earlier "
                "section freed memory in this process that the OS did not "
                "reclaim; read rss_before_mb/rss_after_mb, not the delta, "
                "and rerun this section in a fresh process for a clean delta")
    return None


def methodology(production_like: bool) -> dict:
    """Declared shortcuts, so the numbers are never read as production (M-031)."""
    if production_like:
        return {
            "mode": "production-like",
            "registration": "register(activate=True) per capability: full lifecycle walk",
            "audit_invocations": True,
            "agent_persist_each": True,
            "handlers": "one distinct handler function per capability",
            "manifests": "synthetic (synth()); digests are synthetic sha256 of the index",
            "limits": ["one process, one host", "local no-op handlers, no network/model latency",
                       "agent state persists to the in-memory store, not disk",
                       "manifest cache capped at 1000, max_active=10000, max_inflight=20000",
                       "workflow handlers are shared lambdas in both modes",
                       "still not a production deployment measurement"],
        }
    return {
        "mode": "upper-bound (default)",
        "registration": "register_many(activate=True): sets ACTIVE directly, "
                        "skipping the lifecycle walk and per-capability events",
        "audit_invocations": False,
        "agent_persist_each": False,
        "handlers": "one shared lambda for the whole fleet",
        "manifests": "synthetic (synth()); digests are synthetic sha256 of the index",
        "limits": ["one process, one host", "local no-op handlers, no network/model latency",
                   "manifest cache capped at 1000, max_active=10000, max_inflight=20000",
                   "numbers are an upper bound, not a production measurement; "
                   "use --production-like for the closer-to-production mode"],
    }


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


def _handler(i: int):
    return lambda x: x  # distinct function object per capability (production-like)


async def bench_registry(n: int, spread: int = 20_000, *, production_like: bool = False,
                         warmup_queries: int = 50) -> dict:
    if n < 200 or spread <= 0:
        # selection queries cycle 8 operations x 10 tags; a smaller synthetic
        # fleet has empty combinations and the bench would assert, not measure
        raise ValueError("capabilities must be >= 200 and spread invocations positive")
    orch = Orchestrator(config=OrchestratorConfig(audit_invocations=production_like))
    orch.registry.manifests._cache_size = 1000
    gc.collect()
    base = rss_mb()
    t = time.perf_counter()
    if production_like:
        for i in range(n):
            orch.registry.register(synth(i), activate=True, factory=_handler(i))
    else:
        handler = lambda x: x  # noqa: E731 -- one shared function for the whole fleet
        orch.registry.register_many((synth(i) for i in range(n)), activate=True, factory=handler)
    reg_s = time.perf_counter() - t
    gc.collect()
    mem = rss_mb() - base
    # selection latency over the full fleet; warmup queries are not sampled (M-032)
    def _select(j: int):
        q = Query(operation=OPS[j % len(OPS)], tags=[TAGS[j % 10]], limit=3, scan_limit=2000)
        res = orch.registry.select(q)
        assert res, "selection must find candidates"
        return res
    for j in range(warmup_queries):
        _select(j)
    lat = []
    for j in range(2000):
        t0 = time.perf_counter()
        _select(j)
        lat.append((time.perf_counter() - t0) * 1e3)
    # spread invocations over distinct capabilities (bounded connector pool);
    # per-invocation latency is sampled, not only throughput (M-032)
    orch.pool.max_instances = 1000
    targets = [(i * 7919) % n for i in range(spread)]

    async def _timed(idx: int):
        t0 = time.perf_counter()
        env = await orch.invoke(f"fleet.cap-{idx}", OPS[idx % len(OPS)], idx)
        return env, (time.perf_counter() - t0) * 1e3
    t = time.perf_counter()
    pairs = await asyncio.gather(*(_timed(idx) for idx in targets))
    inv_s = time.perf_counter() - t
    ok = sum(e.ok for e, _ in pairs)
    inv_lat = [ms for _, ms in pairs]
    out = {"capabilities": n, "register_seconds": round(reg_s, 2), "register_per_sec": int(n / reg_s),
           "registry_rss_mb": round(mem, 1), "bytes_per_capability": int(mem * 1024 * 1024 / n),
           "rss_before_mb": round(base, 1), "rss_after_mb": round(base + mem, 1),
           "rss_delta_warning": rss_delta_warning(mem),
           # the latency is bounded by the scan window, not the fleet (A1378-H-027)
           "select_queries": len(lat), "select_scan_limit": 2000, "select_warmup_queries": warmup_queries,
           "select_p50_ms": round(percentile(lat, 50), 3),
           "select_p95_ms": round(percentile(lat, 95), 3),
           "select_p99_ms": round(percentile(lat, 99), 3),
           "spread_invocations": spread, "distinct_spread_capabilities": len(set(targets)),
           "spread_ok": ok, "spread_per_sec": int(spread / inv_s),
           "invoke_p50_ms": round(percentile(inv_lat, 50), 3),
           "invoke_p95_ms": round(percentile(inv_lat, 95), 3),
           "invoke_p99_ms": round(percentile(inv_lat, 99), 3),
           "live_connectors_after": len(orch.pool), "connector_pool_cap": orch.pool.max_instances}
    await orch.close()
    return out


async def bench_agents(n_agents: int, n_msgs: int, *, production_like: bool = False) -> dict:
    if n_agents <= 0 or n_msgs <= 0:
        raise ValueError("agents and messages must be positive")
    orch = Orchestrator(config=OrchestratorConfig(audit_invocations=production_like,
                                                  max_inflight=20_000))
    orch.pool.actors.max_active = 10_000
    orch.pool.actors.persist_each = production_like  # default: write-behind on deactivation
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
    after = rss_mb()
    delta = after - base
    # addressable != touched (A1378-H-028/H-029); absolute RSS beside the delta,
    # and a named warning when the delta is a sequencing artifact (M-029)
    touched = len({(i * 104729) % n_agents for i in range(n_msgs)})
    out = {"addressable_agents": n_agents, "distinct_touched_agents": touched,
           "state_store": type(orch.store).__name__,
           "messages": n_msgs, "ok": ok, "seconds": round(secs, 2),
           "messages_per_sec": int(n_msgs / secs), "max_active": st["max_active"], "active_after": st["active"],
           "activations": st["activations"], "deactivations": st["deactivations"],
           "rss_before_mb": round(base, 1), "rss_after_mb": round(after, 1),
           "rss_delta_mb": round(delta, 1), "rss_delta_warning": rss_delta_warning(delta)}
    await orch.close()
    return out


async def bench_workflow(items: int, *, production_like: bool = False) -> dict:
    if items <= 0:
        raise ValueError("workflow fan-out items must be positive")
    orch = Orchestrator(config=OrchestratorConfig(audit_invocations=production_like))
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


def summarize_runs(runs: list[dict]) -> dict:
    """Per-section numeric-leaf summary across repeats (mean/stdev/CI95)."""
    summary: dict = {}
    for section in ("registry", "virtual_agents", "workflow"):
        leaves: dict[str, list[float]] = {}
        for run in runs:
            for key, value in run.get(section, {}).items():
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    leaves.setdefault(key, []).append(float(value))
        summary[section] = {key: summarize(vals) for key, vals in sorted(leaves.items())}
    return summary


async def run_once(caps: int, agents: int, msgs: int, *, spread: int = 20_000,
                   production_like: bool = False) -> dict:
    res = {"registry": await bench_registry(caps, spread, production_like=production_like)}
    gc.collect()
    res["virtual_agents"] = await bench_agents(agents, msgs, production_like=production_like)
    gc.collect()
    res["workflow"] = await bench_workflow(min(msgs, 100_000), production_like=production_like)
    return res


async def run_all(caps: int, agents: int, msgs: int, *, spread: int = 20_000,
                  production_like: bool = False) -> dict:
    """One in-process run. Repeats belong in separate processes (see main()):
    RSS deltas of later in-process repeats sit on earlier sections' arenas."""
    run = await run_once(caps, agents, msgs, spread=spread, production_like=production_like)
    res = {"python": platform.python_version(), "cpus": os.cpu_count(), "platform": platform.platform(),
           "parameters": {"capabilities": caps, "agents": agents, "messages": msgs,
                          "spread_invocations": spread, "production_like": production_like},
           "methodology": methodology(production_like),
           "repeats": 1, "runs": [run], "summary": summarize_runs([run]),
           # first-run sections at top level, as historical results.json consumers read them
           **run}
    print(json.dumps(res, indent=2))
    return res


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--capabilities", type=_positive_int, default=1_000_000)
    ap.add_argument("--agents", type=_positive_int, default=1_000_000,
                    help="addressable virtual agents (only --messages of them are touched)")
    ap.add_argument("--messages", type=_positive_int, default=None,
                    help="virtual-agent messages; also caps the workflow fan-out at 100,000")
    ap.add_argument("--invocations", type=_positive_int, default=None,
                    help="deprecated alias for --messages (agent messages, NOT spread "
                         "invocations; see --spread-invocations)")
    ap.add_argument("--spread-invocations", type=_positive_int, default=20_000,
                    help="invocations spread over registered capabilities (default 20,000)")
    ap.add_argument("--repeats", type=_positive_int, default=1,
                    help="repeat the whole run in a fresh subprocess per repeat and "
                         "report mean/stdev/CI95 per metric (default 1: no interval)")
    ap.add_argument("--production-like", action="store_true",
                    help="remove the declared default shortcuts (lifecycle walk, audit, "
                         "per-message persistence, distinct handlers); still synthetic, one process")
    return ap


def resolve_messages(args: argparse.Namespace) -> int:
    if args.messages is not None and args.invocations is not None and args.messages != args.invocations:
        raise SystemExit("--messages and its deprecated alias --invocations disagree; pass one")
    return args.messages or args.invocations or 200_000


def main(argv: list[str] | None = None) -> dict:
    args = build_parser().parse_args(argv)
    msgs = resolve_messages(args)
    if args.repeats == 1:
        return asyncio.run(run_all(args.capabilities, args.agents, msgs,
                                   spread=args.spread_invocations,
                                   production_like=args.production_like))
    # Fresh subprocess per repeat: in-process repeats would share RSS arenas
    # and understate memory exactly as M-029 describes.
    runs = []
    for _ in range(args.repeats):
        cmd = [sys.executable, str(Path(__file__).resolve()),
               "--capabilities", str(args.capabilities), "--agents", str(args.agents),
               "--messages", str(msgs), "--spread-invocations", str(args.spread_invocations),
               "--repeats", "1"] + (["--production-like"] if args.production_like else [])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        if proc.returncode != 0:
            raise SystemExit(f"repeat subprocess failed ({proc.returncode}): {proc.stderr[-2000:]}")
        runs.append(json.loads(proc.stdout)["runs"][0])
    res = {"python": platform.python_version(), "cpus": os.cpu_count(), "platform": platform.platform(),
           "parameters": {"capabilities": args.capabilities, "agents": args.agents, "messages": msgs,
                          "spread_invocations": args.spread_invocations,
                          "production_like": args.production_like},
           "methodology": methodology(args.production_like),
           "repeats": args.repeats, "runs": runs, "summary": summarize_runs(runs),
           **runs[0]}
    print(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    main()
