"""Capability selection with hard constraints and audited reasons (B-10, UAO-X08-002).

Hard constraints filter (tenant, site, minimum trust, required data scopes); the survivors are
scored on observed success rate (Laplace-smoothed over the last 7 days), observed latency and a
declared cost label. The result names *a capability and constraints*, never a node: placement
stays with the scheduler, which re-checks the same constraints at claim time. Every decision
carries the reasons it was made, so a reviewer can see why a capability (or the human fallback)
was chosen.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .world import TRUST_ORDER, World

NATIVE = {"entity.": "control plane (atomic entity operation)", "human.": "control plane (human task)"}
OT_CAPS = {"ot.read", "ot.write", "ot.stop"}


@dataclass
class Choice:
    need: str
    capability: str | None
    constraints: dict = field(default_factory=dict)
    candidates: int = 0
    score: float | None = None
    reasons: list[str] = field(default_factory=list)
    fallback: str | None = None   # "human" when no machine capability qualifies

    def as_dict(self) -> dict:
        return {"need": self.need, "capability": self.capability, "constraints": self.constraints,
                "candidates": self.candidates, "score": self.score, "reasons": self.reasons,
                "fallback": self.fallback}


def _eligible(n: dict, cap: str, site: str | None, min_trust: str | None, scopes: list[str] | None) -> str | None:
    if cap not in n["capabilities"]:
        return "lacks capability"
    if site and n["labels"].get("site") != site:
        return f"site {n['labels'].get('site')!r} != {site!r}"
    if min_trust and TRUST_ORDER.get(n["trust"], 1) < TRUST_ORDER.get(min_trust, 1):
        return f"trust {n['trust']} < {min_trust}"
    if scopes:
        have = set(str(n["labels"].get("data_scopes", "")).split(","))
        if not set(scopes) <= have:
            return f"data scopes {sorted(set(scopes) - have)} missing"
    return None


def choose(world: World, need: str, alternatives: list[str], *, site: str | None = None,
           min_trust: str | None = None, data_scopes: list[str] | None = None) -> Choice:
    """Pick the best capability among ``alternatives`` (in preference order) for an abstract ``need``."""
    ch = Choice(need, None)
    for cap in alternatives:
        prefix = next((p for p in NATIVE if cap.startswith(p)), None)
        if prefix:
            if prefix in world.native:
                ch.capability, ch.score = cap, 1.0
                ch.reasons.append(f"{cap}: executed by the {NATIVE[prefix]}")
                return ch
            ch.reasons.append(f"{cap}: native executor not installed")
            continue
        need_trust = "ot" if cap in OT_CAPS else min_trust
        scored = []
        for n in world.nodes:
            why = _eligible(n, cap, site if cap in OT_CAPS or site else None, need_trust, data_scopes)
            if why:
                if cap in n["capabilities"]:
                    ch.reasons.append(f"{cap}@{n['node_id'][:12]} excluded: {why}")
                continue
            s = world.stats.get((n["node_id"], cap), {"ok": 0, "total": 0, "dur": 0.0})
            success = (s["ok"] + 1) / (s["total"] + 2)
            avg = s["dur"] / s["total"] if s["total"] else 1.0
            cost = float(n["labels"].get("cost", 0) or 0)
            score = round(0.7 * success + 0.2 / (1 + avg) + 0.1 / (1 + cost), 4)
            scored.append((score, n, s))
        if scored:
            scored.sort(key=lambda x: -x[0])
            best, n, s = scored[0]
            ch.capability, ch.score, ch.candidates = cap, best, len(scored)
            ch.constraints = {k: v for k, v in (("site", site), ("min_trust", need_trust),
                                                ("data_scopes", data_scopes)) if v}
            ch.reasons.append(f"{cap}: {len(scored)} eligible node(s); best score {best} "
                              f"(success {s['ok']}/{s['total']} in 7d, cost label {n['labels'].get('cost', 0)})")
            return ch
        ch.reasons.append(f"{cap}: no ACTIVE node satisfies the hard constraints")
    ch.fallback = "human" if "human." in world.native else None
    ch.reasons.append("falling back to a human task" if ch.fallback else "no capability and no human fallback")
    return ch


def summary(choices: list[Choice]) -> list[dict[str, Any]]:
    return [c.as_dict() for c in choices]
