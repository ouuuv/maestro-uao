"""Plan validation: structure, capabilities, policy, budget and the prompt-injection guard (B-10, ADR-0019).

The validator is the only gate between a plan and execution, and it runs twice: when the plan is
created and again, against a fresh world, when it is executed. The control plane then applies its
own non-bypassable task policies on submission (OT site/trust, dual approval, reserved executors),
so the validator is defence in depth, not the last line.

Outcomes: ``ready`` (may be executed), ``needs_clarification`` (a person must supply or confirm
something; never executed as is) and ``rejected`` (unsafe or infeasible; never executed).
"""
from __future__ import annotations

from typing import Any, Callable

from . import selection
from .planner import READ_ONLY_CAPS
from .world import World

OT_PERMS = {"ot.read": "ot.read", "ot.write": "ot.request", "ot.stop": "ot.stop"}
REJECT = {"policy_override_requested", "untrusted_side_effect", "untrusted_data_misplaced", "cycle",
          "unknown_dependency", "duplicate_step", "bad_ref", "ot_site_missing", "permission_missing",
          "budget_insufficient", "exceeds_verified_limit", "ot_writes_disabled", "cost_budget_exceeded",
          "reserved_capability", "capability_unavailable", "too_many_steps", "precondition_failed"}
MAX_STEPS = 200


def _refs(v: Any) -> list[str]:
    if isinstance(v, dict):
        if set(v) == {"$ref"} and isinstance(v["$ref"], str):
            return [v["$ref"]]
        return [r for x in v.values() for r in _refs(x)]
    if isinstance(v, list):
        return [r for x in v for r in _refs(x)]
    return []


def _wrapped_paths(v: Any, path: tuple = ()) -> list[tuple]:
    """Paths of every ``untrusted_data`` wrapper inside a value."""
    out = []
    if isinstance(v, dict):
        if "untrusted_data" in v:
            out.append(path)
        for k, x in v.items():
            out += _wrapped_paths(x, path + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            out += _wrapped_paths(x, path + (i,))
    return out


def _acyclic(steps: list[dict]) -> bool:
    deps = {s["name"]: list(s.get("deps") or []) for s in steps}
    state: dict[str, int] = {}

    def visit(n: str) -> bool:
        if state.get(n) == 1:
            return False
        if state.get(n) == 2:
            return True
        state[n] = 1
        ok = all(visit(d) for d in deps.get(n, []) if d in deps)
        state[n] = 2
        return ok
    return all(visit(n) for n in deps)


def preconditions(steps: list[dict], world: World) -> list[dict]:
    """Step-level preconditions evaluated against the *current* world (run at plan and at execute time)."""
    out: list[dict] = []
    created = {(s["input"]["etype"], s["input"]["ekey"]) for s in steps if s.get("capability") == "entity.create"
               and isinstance(s.get("input"), dict) and "etype" in s["input"] and "ekey" in s["input"]}
    adjusted: set = set()
    for s in steps:
        cap, inp, name = s.get("capability"), s.get("input") if isinstance(s.get("input"), dict) else {}, s.get("name")
        key = (inp.get("etype"), inp.get("ekey"))
        if cap in ("entity.get", "entity.update", "entity.adjust") and key not in created:
            cur = world.get(*key) if all(key) else None
            if cur is None:
                out.append({"code": "precondition_failed", "step": name, "detail": f"{key[0]}/{key[1]} does not exist"})
                continue
            if cap == "entity.update":
                for f, v in (inp.get("expect") or {}).items():
                    if cur.get(f) != v:
                        out.append({"code": "precondition_failed", "step": name,
                                    "detail": f"{key[0]}/{key[1]}.{f} is {cur.get(f)!r}, plan expects {v!r}"})
            # only the first adjustment of an entity can be checked statically: later ones depend on earlier steps
            first = key not in adjusted
            if cap == "entity.adjust":
                adjusted.add(key)
            if cap == "entity.adjust" and first and inp.get("max_from") and float(inp.get("delta") or 0) > 0:
                bound = sum(-float(cur.get(f[1:], 0) or 0) if f.startswith("-") else float(cur.get(f, 0) or 0)
                            for f in inp["max_from"])
                new = float(cur.get(inp.get("field"), 0) or 0) + float(inp["delta"])
                if new > bound:
                    out.append({"code": "precondition_failed", "step": name, "detail":
                                f"{key[0]}/{key[1]}.{inp.get('field')} would be {new:g}, available bound {bound:g}"})
        elif cap == "entity.create" and all(key) and "{wf}" not in str(key[1]) and world.get(*key) is not None:
            out.append({"code": "precondition_failed", "step": name, "detail": f"{key[0]}/{key[1]} already exists"})
        elif cap == "ot.write":
            if not world.ot_writes_enabled:
                out.append({"code": "ot_writes_disabled", "step": name, "detail": "OT writes are disabled"})
            lim: dict = {}
            for f in world.facts(f"ot:{inp.get('device')}:{inp.get('tag')}"):
                if isinstance(f.get("content"), dict):
                    lim.update(f["content"])
            v = inp.get("value")
            if isinstance(v, (int, float)) and ("max" in lim and v > float(lim["max"]) or
                                                "min" in lim and v < float(lim["min"])):
                out.append({"code": "exceeds_verified_limit", "step": name,
                            "detail": f"{v} outside verified [{lim.get('min')}, {lim.get('max')}]"})
    return out


def validate(doc: dict, world: World, can: Callable[[str], bool]) -> dict:
    errors: list[dict] = []
    warnings: list[str] = []
    questions: list[str] = []

    def err(code: str, detail: str, step: str | None = None) -> None:
        errors.append({"code": code, "detail": detail, **({"step": step} if step else {})})

    intent = doc.get("intent") or {}
    if "policy_override_requested" in (intent.get("flags") or []):
        err("policy_override_requested", "the goal asks to bypass approvals, interlocks or limits;"
            " controls are not negotiable through a plan")
    steps = doc.get("steps") or []
    if len(steps) > MAX_STEPS:
        err("too_many_steps", f"{len(steps)} > {MAX_STEPS}")
    if not intent.get("goal_type"):
        questions.append("What should be done? The goal type is ambiguous or unknown"
                         " (procurement, production, maintenance, setpoint, stop, report, inspection).")
    for m in doc.get("missing") or []:
        questions.append(f"Missing or ambiguous: {m}")
    seen = set()
    for ch in (doc.get("checks") or []) + preconditions(doc.get("steps") or [], world):
        if (ch["code"], ch["detail"]) not in seen:
            seen.add((ch["code"], ch["detail"]))
            err(ch["code"], ch["detail"], ch.get("step"))
    names = [s.get("name") for s in steps]
    if len(set(names)) != len(names):
        err("duplicate_step", "step names must be unique")
    side_effects = False
    for s in steps:
        cap, name = s.get("capability"), s.get("name")
        for d in s.get("deps") or []:
            if d not in names:
                err("unknown_dependency", f"depends on unknown {d}", name)
        for r in _refs(s.get("input")):
            if r.split(".")[0] not in (s.get("deps") or []):
                err("bad_ref", f"$ref {r} must name a dependency", name)
        if s.get("side_effect", cap not in READ_ONLY_CAPS):
            side_effects = True
        # --- prompt-injection guard: provenance decides what a step may do, not its content
        if s.get("origin") in ("model", "untrusted") and (cap not in READ_ONLY_CAPS or str(cap).startswith("ot.")
                                                          and cap != "ot.read"):
            err("untrusted_side_effect", f"{cap} proposed by {s.get('origin')} output; only read-only steps"
                " may come from untrusted sources", name)
        for path in _wrapped_paths(s.get("input")):
            if "context" not in path:
                err("untrusted_data_misplaced", f"untrusted data at input.{'.'.join(map(str, path))};"
                    " it may appear only under a 'context' field", name)
        if cap in ("human.task",) and s.get("origin") in ("model", "untrusted"):
            err("untrusted_side_effect", "human tasks cannot be created from untrusted output", name)
        # --- capabilities and permissions
        if not isinstance(cap, str) or not cap:
            err("capability_unavailable", "step lacks a capability", name)
            continue
        if cap.startswith("cp."):
            err("reserved_capability", f"{cap} is internal to the control plane", name)
        elif cap.startswith(("entity.", "human.")):
            pre = cap.split(".")[0] + "."
            if pre not in world.native:
                err("capability_unavailable", f"native executor for {pre}* is not installed", name)
            perm = "entity.read" if cap == "entity.get" else "entity.write" if cap.startswith("entity.") else None
            if perm and not can(perm):
                err("permission_missing", f"requester lacks {perm}", name)
        elif cap in OT_PERMS:
            site = (s.get("constraints") or {}).get("site")
            if not site:
                err("ot_site_missing", "OT steps must name constraints.site", name)
            ch = selection.choose(world, f"{cap}@{site}", [cap], site=site, min_trust="ot")
            if not ch.capability:
                err("capability_unavailable", f"no ACTIVE OT gateway at site {site} offers {cap}", name)
            if not can(OT_PERMS[cap]):
                err("permission_missing", f"requester lacks {OT_PERMS[cap]} for {cap}", name)
            if cap == "ot.write":
                warnings.append(f"{name}: will wait for dual approval (facility_owner + safety_officer) and the"
                                " gateway re-checks allowlist, interlocks and the digital twin")
        else:
            cons = s.get("constraints") or {}
            ch = selection.choose(world, cap, [cap], site=cons.get("site"), min_trust=cons.get("min_trust"),
                                  data_scopes=cons.get("data_scopes"))
            if not ch.capability:
                err("capability_unavailable", f"no ACTIVE node offers {cap} under {cons}", name)
        comp = s.get("compensation") or {}
        if comp and str(comp.get("capability", "")).startswith("ot.") and comp.get("capability") != "ot.stop":
            err("untrusted_side_effect", "compensation may only use ot.stop among OT capabilities", name)
    if steps and not _acyclic(steps):
        err("cycle", "the plan is not a DAG")
    if steps and not can("workflow.submit"):
        err("permission_missing", "requester lacks workflow.submit")
    cost = sum(float(s.get("cost") or 0) for s in steps)
    if world.cost_remaining is not None and cost > world.cost_remaining:
        err("cost_budget_exceeded", f"estimated cost {cost:g} > remaining {world.cost_remaining:g}")
    if intent.get("source") == "model" and side_effects:
        questions.append("The goal type was inferred by a model; a person must confirm before any change is made.")
    for f in doc.get("flags") or []:
        if f.startswith(("instruction_like", "model_output_instruction_like", "model_ungrounded",
                         "model_field_rejected", "model_error")):
            warnings.append(f"{f}: treated as data only")
    if not steps and not questions and not errors:
        questions.append("No method produced any step for this goal.")
    hard = [e for e in errors if e["code"] in REJECT]
    status = "rejected" if hard else "needs_clarification" if questions or errors else "ready"
    return {"status": status, "ok": status == "ready", "errors": errors, "warnings": warnings,
            "questions": questions, "side_effects": side_effects, "estimated_cost": cost}
