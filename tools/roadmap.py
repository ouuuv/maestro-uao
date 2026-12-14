#!/usr/bin/env python3
"""Roadmap integrity tool (Work IDs UAO-X00-003).

* ``check``  -- validate the *baseline* ROADMAP.csv (read-only, never modified) and the
  active roadmap: unique IDs, every dependency resolvable, no cycles, all 119
  baseline IDs preserved, additions use fresh IDs.
* ``build``  -- regenerate ``spec/roadmap/ROADMAP_ACTIVE.csv`` deterministically from
  baseline + ``additions.csv`` + ``dependency_corrections.csv`` + ``status_log.csv``.

Exit status is non-zero on any violation so CI can gate on it.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_ZIP = ROOT / "spec/baseline/UAO_Architecture_Package_v0.1.0.zip"
BASELINE_SHA256 = "b18175a25d6bb08547284a8031d73bed61e522b04c9cf789a5a561c452d9f2f2"
BASELINE_CSV = ROOT / "spec/baseline/unpacked/UAO_Architecture_Package_v0.1.0/ROADMAP.csv"
LEGACY_CSV = ROOT / "docs/architecture-package/ROADMAP.csv"
RM = ROOT / "spec/roadmap"
ACTIVE_CSV = RM / "ROADMAP_ACTIVE.csv"
ID_RE = re.compile(r"^UAO-[PX]\d{2}-\d{3}$")
EXPECTED_BASELINE_ITEMS = 119
EXPECTED_BASELINE_PHASES = 14
ACTIVE_FIELDS = ["work_id", "origin", "phase", "phase_name", "title", "acceptance_criterion",
                 "dependencies", "soft_dependencies", "suggested_owner_role", "priority", "status",
                 "percent_complete", "evidence", "blocked_by", "updated_at", "mandate_ref", "change_ref"]
STATUSES = {"NOT_STARTED", "PROPOSED", "READY", "IN_PROGRESS", "BLOCKED", "IN_REVIEW", "DONE",
            "REJECTED", "DEFERRED", "REOPENED"}
_REVIEW_GATE = None


def review_problems(raw: str) -> list[str]:
    """ADR-0030 review gate, shared with tools/status_log.py (single implementation)."""
    global _REVIEW_GATE
    if _REVIEW_GATE is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "_status_log_review_gate", Path(__file__).with_name("status_log.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _REVIEW_GATE = module.review_problems
    return _REVIEW_GATE(raw)


def split_deps(raw: str) -> list[str]:
    return [d.strip() for d in re.split(r"[;,\s]+", raw or "") if d.strip() and d.strip() not in ("—", "-")]


def read_csv(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def find_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    color: dict[str, int] = {}
    cycles: list[list[str]] = []
    for start in sorted(graph):
        if color.get(start):
            continue
        stack = [(start, iter(graph.get(start, [])))]
        path = [start]
        color[start] = 1
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                stack.pop()
                path.pop()
                color[node] = 2
                continue
            if color.get(nxt) == 1:
                cycles.append(path[path.index(nxt):] + [nxt])
            elif not color.get(nxt) and nxt in graph:
                color[nxt] = 1
                path.append(nxt)
                stack.append((nxt, iter(graph.get(nxt, []))))
    return cycles


def analyse(rows: list[dict[str, str]], dep_field: str = "dependencies") -> dict:
    ids = [r["work_id"] for r in rows]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    known = set(ids)
    graph = {r["work_id"]: split_deps(r[dep_field]) for r in rows}
    missing = sorted((u, d) for u, ds in graph.items() for d in ds if d not in known)
    self_dep = sorted(u for u, ds in graph.items() if u in ds)
    bad_ids = sorted(i for i in ids if not ID_RE.match(i))
    return {"items": len(rows), "phases": len({r["phase"] for r in rows}), "duplicates": dup,
            "missing_dependencies": missing, "self_dependencies": self_dep, "bad_ids": bad_ids,
            "cycles": find_cycles(graph)}


def build() -> list[dict[str, str]]:
    base = read_csv(BASELINE_CSV)
    corrections = read_csv(RM / "dependency_corrections.csv")
    additions = read_csv(RM / "additions.csv")
    log = read_csv(RM / "status_log.csv") if (RM / "status_log.csv").exists() else []
    removed: dict[str, dict[str, str]] = {}
    for c in corrections:
        removed.setdefault(c["work_id"], {})[c["removed_hard_dependency"]] = c["correction_id"]
    out: list[dict[str, str]] = []
    for r in base:
        deps = split_deps(r["dependencies"])
        rm = removed.get(r["work_id"], {})
        hard = [d for d in deps if d not in rm]
        soft = [d for d in deps if d in rm]
        out.append({"work_id": r["work_id"], "origin": "baseline-v0.1.0", "phase": r["phase"],
                    "phase_name": r["phase_name"], "title": r["title"],
                    "acceptance_criterion": r["acceptance_criterion"],
                    "dependencies": ";".join(hard) or "—", "soft_dependencies": ";".join(soft),
                    "suggested_owner_role": r["suggested_owner_role"], "priority": r["priority"],
                    "status": r["status"], "percent_complete": r["percent_complete"],
                    "evidence": r["evidence"], "blocked_by": r["blocked_by"], "updated_at": r["updated_at"],
                    "mandate_ref": "", "change_ref": ";".join(rm[d] for d in soft)})
    for a in additions:
        out.append({"work_id": a["work_id"], "origin": "addition-B", "phase": a["phase"],
                    "phase_name": a["phase_name"], "title": a["title"],
                    "acceptance_criterion": a["acceptance_criterion"],
                    "dependencies": ";".join(split_deps(a["dependencies"])) or "—", "soft_dependencies": "",
                    "suggested_owner_role": a["suggested_owner_role"], "priority": a["priority"],
                    "status": "PROPOSED", "percent_complete": "0", "evidence": "", "blocked_by": "",
                    "updated_at": "", "mandate_ref": a["mandate_ref"], "change_ref": "additions.csv"})
    by_id = {r["work_id"]: r for r in out}
    for e in log:  # append-only log: the last entry per work id wins
        r = by_id.get(e["work_id"])
        if r is None:
            raise SystemExit(f"status_log references unknown work id {e['work_id']}")
        if e["status"] not in STATUSES:
            raise SystemExit(f"status_log: invalid status {e['status']!r}")
        if e["status"] == "DONE":
            for problem in review_problems(e.get("independent_review") or ""):
                raise SystemExit(f"status_log: {e['work_id']} DONE review invalid: {problem}")
        r["status"], r["percent_complete"] = e["status"], e["percent_complete"]
        r["evidence"], r["updated_at"] = e["evidence"], e["updated_at"]
        r["blocked_by"] = e.get("blocked_by", "")
    return out


def render(rows: list[dict[str, str]]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=ACTIVE_FIELDS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def check(verbose: bool = True) -> int:
    errors: list[str] = []
    digest = hashlib.sha256(BASELINE_ZIP.read_bytes()).hexdigest()
    if digest != BASELINE_SHA256:
        errors.append(f"baseline ZIP digest mismatch: {digest}")
    base = read_csv(BASELINE_CSV)
    a = analyse(base)
    if a["items"] != EXPECTED_BASELINE_ITEMS or a["phases"] != EXPECTED_BASELINE_PHASES:
        errors.append(f"baseline must have 119 items / 14 phases, got {a['items']} / {a['phases']}")
    if a["duplicates"] or a["missing_dependencies"] or a["bad_ids"]:
        errors.append(f"baseline integrity: {a}")
    if LEGACY_CSV.exists() and LEGACY_CSV.read_bytes() != BASELINE_CSV.read_bytes():
        errors.append("docs/architecture-package/ROADMAP.csv diverged from the baseline package")
    expected_cycles = {frozenset(c[:-1]) for c in a["cycles"]}
    corrected = {frozenset((c["work_id"], c["removed_hard_dependency"]))
                 for c in read_csv(RM / "dependency_corrections.csv")}
    if expected_cycles - corrected:
        errors.append(f"baseline cycles without a documented correction: {expected_cycles - corrected}")
    active_rows = build()
    act = analyse(active_rows)
    if act["duplicates"] or act["missing_dependencies"] or act["cycles"] or act["bad_ids"] or act["self_dependencies"]:
        errors.append(f"active roadmap integrity: {act}")
    base_ids = {r["work_id"] for r in base}
    act_ids = {r["work_id"] for r in active_rows}
    if not base_ids <= act_ids:
        errors.append(f"baseline IDs missing from active roadmap: {sorted(base_ids - act_ids)}")
    for r in active_rows:  # every soft dependency must still be a known ID (history kept)
        for d in split_deps(r["soft_dependencies"]):
            if d not in act_ids:
                errors.append(f"{r['work_id']}: unknown soft dependency {d}")
    if ACTIVE_CSV.exists() and ACTIVE_CSV.read_text(encoding="utf-8") != render(active_rows):
        errors.append("ROADMAP_ACTIVE.csv is stale: run `python tools/roadmap.py build`")
    if verbose:
        print(f"baseline: {a['items']} items, {a['phases']} phases, sha256 ok={digest == BASELINE_SHA256}")
        print(f"baseline cycles ({len(a['cycles'])}): " + "; ".join(" -> ".join(c) for c in a["cycles"]))
        print(f"active: {act['items']} items ({act['items'] - a['items']} additions), cycles={len(act['cycles'])}")
    for e in errors:
        print("ERROR:", e, file=sys.stderr)
    return 1 if errors else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["check", "build"])
    args = ap.parse_args()
    if args.cmd == "build":
        ACTIVE_CSV.write_text(render(build()), encoding="utf-8")
        print(f"wrote {ACTIVE_CSV.relative_to(ROOT)}")
        return check()
    return check()


if __name__ == "__main__":
    sys.exit(main())
