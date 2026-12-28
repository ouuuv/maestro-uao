"""Plans: validated DAGs of task specifications (UAO-DOC-03 §4.2).

A plan is pure data (JSON-serialisable) so it can be produced by a human, a
template, or a planning agent/model -- and is *always* validated before it
runs: unique ids, known dependencies, no cycles, bounded size.

Inputs may reference upstream outputs:
  * ``{"$ref": "fetch.output.items"}``     -> the raw value
  * ``"Summarise: ${fetch.output.text}"``  -> string interpolation
``for_each`` fans a task out over a list produced upstream (bounded by
``max_parallel``), which is how a single plan can drive millions of calls.

A task's ``actor`` names a virtual-agent instance. On the authenticated
API path it must be the submitting principal's own instance (or omitted,
meaning the principal); naming another user's instance is refused
(A1378-H-001). Trusted host code may still address named shared agents.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .schema import validate
from .types import ErrorCategory, UAOError

_INTERP = re.compile(r"\$\{([A-Za-z0-9_.\-\[\]]+)\}")
_ID = r"^[A-Za-z][A-Za-z0-9_\-]{0,127}$"

PLAN_SCHEMA = {
    "type": "object", "required": ["tasks"],
    "properties": {
        "goal": {"type": "string"},
        "max_parallel": {"type": "integer", "minimum": 1},
        "tasks": {"type": "array", "minItems": 1, "items": {
            "type": "object", "required": ["id"],
            "properties": {
                "id": {"type": "string", "pattern": _ID},
                "operation": {"type": "string"},
                "capability": {"type": ["string", "null"]},
                "kind": {"type": ["string", "null"]},
                "tags": {"type": "array", "items": {"type": "string"}},
                "input": {},
                "depends_on": {"type": "array", "items": {"type": "string"}},
                "for_each": {},
                "max_parallel": {"type": "integer", "minimum": 1},
                "timeout": {"type": "number", "exclusiveMinimum": 0},
                "max_attempts": {"type": "integer", "minimum": 1, "maximum": 20},
                "optional": {"type": "boolean"},
                "when": {},
                "output_schema": {"type": ["object", "boolean", "null"]},
                "fallback": {"type": "boolean"},
                "description": {"type": "string"},
                "actor": {"type": ["string", "null"]},
            }}},
    },
}


@dataclass(slots=True)
class TaskSpec:
    id: str
    operation: str = "run"
    capability: str | None = None
    kind: str | None = None
    tags: list[str] = field(default_factory=list)
    input: Any = None
    depends_on: list[str] = field(default_factory=list)
    for_each: Any = None
    max_parallel: int = 64
    timeout: float | None = None
    max_attempts: int = 3
    optional: bool = False
    when: Any = None
    output_schema: dict[str, Any] | bool | None = None
    fallback: bool = True
    description: str = ""
    actor: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k in self.__slots__ if (v := getattr(self, k)) is not None}


@dataclass(slots=True)
class Plan:
    tasks: dict[str, TaskSpec]
    goal: str = ""
    max_parallel: int = 256
    order: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, max_tasks: int = 100_000) -> "Plan":
        errs = validate(data, PLAN_SCHEMA)
        if errs:
            raise UAOError(ErrorCategory.INVALID_INPUT, "invalid plan: " + "; ".join(errs[:5]),
                           code="plan_invalid")
        if len(data["tasks"]) > max_tasks:
            raise UAOError(ErrorCategory.INVALID_INPUT, f"plan exceeds {max_tasks} tasks")
        tasks: dict[str, TaskSpec] = {}
        for t in data["tasks"]:
            if t["id"] in tasks:
                raise UAOError(ErrorCategory.INVALID_INPUT, f"duplicate task id {t['id']!r}",
                               code="plan_invalid")
            known = {k: v for k, v in t.items() if k in TaskSpec.__slots__}
            tasks[t["id"]] = TaskSpec(**known)
        plan = cls(tasks, data.get("goal", ""), int(data.get("max_parallel", 256)))
        plan.order = plan._toposort()
        return plan

    def to_dict(self) -> dict[str, Any]:
        return {"goal": self.goal, "max_parallel": self.max_parallel,
                "tasks": [t.to_dict() for t in self.tasks.values()]}

    def _toposort(self) -> list[str]:
        indeg = {k: 0 for k in self.tasks}
        children: dict[str, list[str]] = {k: [] for k in self.tasks}
        for t in self.tasks.values():
            implicit = set(refs_in(t.input)) | set(refs_in(t.for_each)) | set(refs_in(t.when))
            deps = list(dict.fromkeys([*t.depends_on, *sorted(implicit)]))
            for d in deps:
                if d not in self.tasks:
                    raise UAOError(ErrorCategory.INVALID_INPUT,
                                   f"task {t.id!r} depends on unknown task {d!r}", code="plan_invalid")
                if d == t.id:
                    raise UAOError(ErrorCategory.INVALID_INPUT, f"task {t.id!r} depends on itself",
                                   code="plan_invalid")
            t.depends_on = deps
            for d in deps:
                indeg[t.id] += 1
                children[d].append(t.id)
        ready = [k for k, v in indeg.items() if v == 0]
        order: list[str] = []
        while ready:
            k = ready.pop()
            order.append(k)
            for c in children[k]:
                indeg[c] -= 1
                if indeg[c] == 0:
                    ready.append(c)
        if len(order) != len(self.tasks):
            cyc = sorted(k for k, v in indeg.items() if v > 0)
            raise UAOError(ErrorCategory.INVALID_INPUT, f"plan has a dependency cycle among {cyc[:10]}",
                           code="plan_cycle")
        return order

    def children(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {k: [] for k in self.tasks}
        for t in self.tasks.values():
            for d in t.depends_on:
                out[d].append(t.id)
        return out


def refs_in(obj: Any) -> list[str]:
    """Return upstream task ids referenced by ``obj``."""
    out: list[str] = []
    if isinstance(obj, dict):
        if "$ref" in obj and isinstance(obj["$ref"], str):
            out.append(obj["$ref"].split(".", 1)[0])
        else:
            for v in obj.values():
                out.extend(refs_in(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(refs_in(v))
    elif isinstance(obj, str):
        for m in _INTERP.finditer(obj):
            head = m.group(1).split(".", 1)[0]
            if head not in ("item", "index"):
                out.append(head)
    return [r for r in out if r not in ("item", "index", "input")]


def _lookup(path: str, scope: dict[str, Any]) -> Any:
    parts = re.findall(r"[^.\[\]]+", path)
    cur: Any = scope
    for p in parts:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        elif isinstance(cur, list) and p.lstrip("-").isdigit():
            cur = cur[int(p)]
        else:
            raise UAOError(ErrorCategory.INVALID_INPUT, f"unresolvable reference {path!r}",
                           code="bad_reference", retryable=False)
    return cur


def resolve(obj: Any, scope: dict[str, Any]) -> Any:
    """Substitute ``$ref`` / ``${...}`` references using ``scope``."""
    if isinstance(obj, dict):
        if set(obj) == {"$ref"}:
            return _lookup(obj["$ref"], scope)
        return {k: resolve(v, scope) for k, v in obj.items()}
    if isinstance(obj, list):
        return [resolve(v, scope) for v in obj]
    if isinstance(obj, str) and "${" in obj:
        m = _INTERP.fullmatch(obj)
        if m:
            return _lookup(m.group(1), scope)
        return _INTERP.sub(lambda mm: str(_lookup(mm.group(1), scope)), obj)
    return obj


def evaluate_when(cond: Any, scope: dict[str, Any]) -> bool:
    """Safe condition language (no eval): bool, $ref, {eq|ne|in|not|exists|gt|lt: [...]}"""
    if cond is None:
        return True
    if isinstance(cond, bool):
        return cond
    if isinstance(cond, (str, list)) or (isinstance(cond, dict) and "$ref" in cond):
        return bool(resolve(cond, scope))
    if isinstance(cond, dict) and len(cond) == 1:
        op, args = next(iter(cond.items()))
        if op == "not":
            return not evaluate_when(args, scope)
        if op == "all":
            return all(evaluate_when(a, scope) for a in args)
        if op == "any":
            return any(evaluate_when(a, scope) for a in args)
        if op == "exists":
            try:
                resolve(args, scope)
                return True
            except UAOError:
                return False
        a, b = (resolve(x, scope) for x in args)
        return {"eq": lambda: a == b, "ne": lambda: a != b, "in": lambda: a in b,
                "gt": lambda: a > b, "lt": lambda: a < b, "ge": lambda: a >= b,
                "le": lambda: a <= b}[op]()
    raise UAOError(ErrorCategory.INVALID_INPUT, f"unsupported condition {cond!r}")
