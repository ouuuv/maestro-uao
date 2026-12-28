#!/usr/bin/env python3
"""Local mutation check for named guards (A1378-M-022).

The audit found every killed mutant broke exactly one test under ``-x`` and
3/14 survived, with no automated mutation testing in CI. This tool is the
local, executable half: a curated catalogue of guard-disabling mutants, each
applied to a *copy* of the tree (the working tree is never mutated), run
against its named tests without ``-x`` so the kill depth is visible, and
reported killed/survived with the number of tests that failed. A guard whose
mutant breaks only one test is reported as shallow, not hidden.

Periodic execution in CI is a workflow change and therefore an owner step
(A-005); this tool deliberately adds no workflow. Run it locally:

    python tools/mutation_check.py            # all catalogue mutants
    python tools/mutation_check.py --list     # catalogue only
    python tools/mutation_check.py --only principal-uniqueness

Exit code is non-zero if any mutant survives, kills only shallowly, errors
(baseline not green / timeout), or any anchor no longer matches
exactly once (a stale catalogue is a failure, not a pass).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Each mutant disables one guard. ``tests`` are pytest node ids that must fail
# with the guard disabled; depth >= 2 is the point (one test is one accident
# away from a surviving mutant).
CATALOGUE: list[dict] = [
    {"id": "principal-uniqueness", "guard": "Person principal unique per tenant (H-009/M-034)",
     "file": "src/uao/enterprise/model.py",
     "old": "owner = _principal_owner(c, tenant, ekey, principal, svc.fu)",
     "new": "owner = None  # mutant: uniqueness check disabled",
     "tests": ["tests/test_a1378_m4_guard_depth.py::test_duplicate_principal_on_create_rejected",
               "tests/test_a1378_m4_guard_depth.py::test_duplicate_principal_on_merge_update_rejected",
               "tests/test_a1378_m4_properties.py::test_principal_uniqueness_matches_oracle"]},
    {"id": "principal-tenant-scope", "guard": "principal uniqueness is per-tenant, not global",
     "file": "src/uao/enterprise/model.py",
     "old": "\"SELECT ekey FROM entities WHERE tenant_id=? AND etype='Person'\"",
     "new": "\"SELECT ekey FROM entities WHERE etype='Person' AND ? IS NOT NULL\"",
     "tests": ["tests/test_a1378_m4_guard_depth.py::test_same_principal_in_other_tenant_allowed",
               "tests/test_a1378_m4_guard_depth.py::test_same_principal_other_tenant_via_merge_update_allowed"]},
    {"id": "entity-inline-secret", "guard": "entity attrs must not contain inline secrets",
     "file": "src/uao/enterprise/model.py",
     "old": "if redact(attrs) != attrs:",
     "new": "if False:  # mutant: inline-secret check disabled",
     "tests": ["tests/test_a1378_m4_guard_depth.py::test_inline_secret_in_entity_rejected",
               "tests/test_a1378_m4_guard_depth.py::test_inline_secret_in_extension_field_rejected"]},
    {"id": "duplicate-capability", "guard": "capability key re-registration refused",
     "file": "src/uao/core/registry.py",
     "old": "elif m.key in self._records:",
     "new": "elif False:  # mutant: duplicate check disabled",
     "tests": ["tests/test_a1378_m4_guard_depth.py::test_duplicate_capability_key_refused",
               "tests/test_a1378_m4_guard_depth.py::test_duplicate_capability_via_register_many_refused"]},
    {"id": "rss-delta-warning", "guard": "negative RSS delta carries a named warning (M-029)",
     "file": "benchmarks/scale.py",
     "old": "if delta_mb < 0:",
     "new": "if False:  # mutant: warning disabled",
     "tests": ["tests/test_a1378_m4_tests_perf.py::test_negative_rss_delta_warns",
               "tests/test_a1378_m4_tests_perf.py::test_bench_agents_output_names_rss_warning_field"]},
    {"id": "spread-invocations", "guard": "--spread-invocations controls spread count (M-030)",
     "file": "benchmarks/scale.py",
     "old": "targets = [(i * 7919) % n for i in range(spread)]",
     "new": "targets = [(i * 7919) % n for i in range(20_000)]  # mutant: literal restored",
     "tests": ["tests/test_a1378_m4_tests_perf.py::test_spread_invocations_parameter_controls_count",
               "tests/test_a1378_m4_tests_perf.py::test_run_all_spread_parameter_reaches_registry"]},
    {"id": "summary-ci95", "guard": "repeat summary reports a real CI95 width (M-032)",
     "file": "benchmarks/scale.py",
     "old": "half = _T95[min(n - 1, 30)] * stdev / math.sqrt(n) if n <= 31 else 1.96 * stdev / math.sqrt(n)",
     "new": "half = 0 * stdev / math.sqrt(n)  # mutant: zero-width interval",
     "tests": ["tests/test_a1378_m4_tests_perf.py::test_summarize_reports_ci95",
               "tests/test_a1378_m4_tests_perf.py::test_summarize_runs_aggregates_sections"]},
]


def validate_catalogue(root: Path, catalogue: list[dict] = CATALOGUE) -> list[str]:
    """Anchors must match exactly once and named test files must exist."""
    errors = []
    for mutant in catalogue:
        path = root / mutant["file"]
        if not path.is_file():
            errors.append(f"{mutant['id']}: missing file {mutant['file']}")
            continue
        count = path.read_text().count(mutant["old"])
        if count != 1:
            errors.append(f"{mutant['id']}: anchor occurs {count} times in {mutant['file']}")
        for node in mutant["tests"]:
            test_file, _, test_name = node.partition("::")
            if not (root / test_file).is_file():
                errors.append(f"{mutant['id']}: missing test file {node}")
            elif test_name and f"def {test_name.split('[')[0]}(" not in (root / test_file).read_text():
                errors.append(f"{mutant['id']}: missing test node {node}")
    return errors


def apply_mutant(tree: Path, mutant: dict) -> None:
    path = tree / mutant["file"]
    text = path.read_text()
    if text.count(mutant["old"]) != 1:
        raise ValueError(f"{mutant['id']}: anchor not unique in copy")
    path.write_text(text.replace(mutant["old"], mutant["new"]))


def _copy_tree(root: Path, dest: Path) -> None:
    shutil.copytree(root, dest, ignore=shutil.ignore_patterns(
        ".git", "__pycache__", ".pytest_cache", "*.pyc", "node_modules"))


def _run_tests(tree: Path, mutant: dict, python: str, timeout: int, home: str):
    return subprocess.run(
        [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", *mutant["tests"]],
        cwd=tree, capture_output=True, text=True, timeout=timeout,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": "src", "HOME": home})


def run_mutant(root: Path, mutant: dict, *, python: str = sys.executable,
               timeout: int = 600) -> dict:
    """Run one mutant in a copied tree; report kill depth (no -x).

    A kill is only a kill against a green baseline: the named tests first run
    unmutated in the same copy, and a baseline failure (missing node, broken
    environment, already-red test) is reported as an error, never counted as
    a mutant kill. A timeout is likewise an error, not a kill.
    """
    with tempfile.TemporaryDirectory(prefix="uao-mutant-") as tmp:
        tree = Path(tmp) / "tree"
        _copy_tree(root, tree)
        try:
            baseline = _run_tests(tree, mutant, python, timeout, tmp)
        except subprocess.TimeoutExpired:
            return {"id": mutant["id"], "guard": mutant["guard"], "killed": False,
                    "error": "baseline timeout", "tests_failed": 0,
                    "tests_named": len(mutant["tests"]), "depth": "error", "tail": []}
        if baseline.returncode != 0:
            tail = (baseline.stdout + baseline.stderr).strip().splitlines()[-5:]
            return {"id": mutant["id"], "guard": mutant["guard"], "killed": False,
                    "error": "baseline not green; kill would be meaningless",
                    "tests_failed": 0, "tests_named": len(mutant["tests"]),
                    "depth": "error", "tail": tail}
        apply_mutant(tree, mutant)
        try:
            proc = _run_tests(tree, mutant, python, timeout, tmp)
        except subprocess.TimeoutExpired:
            return {"id": mutant["id"], "guard": mutant["guard"], "killed": False,
                    "error": "mutant run timeout", "tests_failed": 0,
                    "tests_named": len(mutant["tests"]), "depth": "error", "tail": []}
        out = proc.stdout + proc.stderr
        tail = out.strip().splitlines()[-5:]
        failed = sum(1 for line in out.splitlines()
                     if line.startswith(("FAILED", "ERROR")))
        killed = proc.returncode != 0 and failed >= 1
        return {"id": mutant["id"], "guard": mutant["guard"],
                "killed": killed, "tests_failed": failed,
                "tests_named": len(mutant["tests"]),
                "depth": "deep" if killed and failed >= 2 else "shallow" if killed else "survived",
                "tail": tail}


def tree_fingerprint(root: Path) -> str:
    """Hash of catalogue files, to prove the working tree was not mutated."""
    h = hashlib.sha256()
    for name in sorted({m["file"] for m in CATALOGUE}):
        h.update((root / name).read_bytes())
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", action="store_true", help="print the catalogue and exit")
    ap.add_argument("--only", action="append", default=[], help="mutant id to run (repeatable)")
    ap.add_argument("--root", type=Path, default=ROOT)
    args = ap.parse_args(argv)
    catalogue = [m for m in CATALOGUE if not args.only or m["id"] in args.only]
    if args.only and len(catalogue) != len(set(args.only)):
        print(json.dumps({"error": "unknown mutant id", "only": args.only}))
        return 2
    errors = validate_catalogue(args.root, catalogue)
    if args.list:
        print(json.dumps({"mutants": [{k: m[k] for k in ("id", "guard", "file", "tests")}
                                      for m in catalogue], "errors": errors}, indent=2))
        return 1 if errors else 0
    if errors:
        print(json.dumps({"errors": errors}, indent=2))
        return 1
    before = tree_fingerprint(args.root)
    results = [run_mutant(args.root, m) for m in catalogue]
    assert tree_fingerprint(args.root) == before, "working tree mutated by mutation check"
    print(json.dumps({"results": results,
                      "survived": [r["id"] for r in results if r["depth"] == "survived"],
                      "shallow": [r["id"] for r in results if r["depth"] == "shallow"],
                      "errors": [r["id"] for r in results if r["depth"] == "error"]}, indent=2))
    return 1 if any(r["depth"] != "deep" for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
