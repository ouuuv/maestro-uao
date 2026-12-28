#!/usr/bin/env python3
"""Supply-chain checks (Work ID UAO-X09-005, ADR-0021). Standard library only.

Subcommands
-----------
``sbom``      CycloneDX 1.5 JSON SBOM of the project's declared dependencies (pyproject
              runtime/extras/build-system plus the hash-pinned ``tools/requirements*.txt``
              tooling) as installed, with their transitive closure, purls, licenses and
              the Requires-Dist graph. Deterministic unless ``SOURCE_DATE_EPOCH`` is set.
``licenses``  Evaluates the project's declared dependencies (same scope as ``sbom``) against
              ``tools/license_policy.json``: ``allow`` passes, ``review`` passes only with a
              documented exception for that package, anything else (unknown or ``deny``)
              fails. Declared-but-not-installed names are reported as ``not-installed``,
              never failed and never silently dropped. Packages that merely share the
              host environment (a developer's audit tools, say) are not the project's
              dependencies and do not judge it (A1378-M-023); ``--all`` explicitly
              widens either command to every installed distribution. A run that
              judges zero distributions fails rather than passing empty, and
              ``--require-declared`` additionally fails on any not-installed name.
              Declared bound: CI's supply-chain job installs ``.[dev,postgres]``
              only, so tooling/build names are judged only where installed until
              the owner adds them to that job (workflows are owner-reserved);
              ``--require-declared`` is the flag that job would use.
``secrets``   Scans every git-tracked text file for high-confidence credential patterns
              (private keys, cloud/VCS/chat tokens). Hits fail unless the exact
              ``path`` + SHA-256 of the literal is listed in ``tools/secret_allowlist.json`` with a reason.

Vulnerability scanning is done by pip-audit in CI (hash-pinned in
``tools/requirements-supply-chain.txt``); this tool does not query any network service.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "tools/license_policy.json"
ALLOWLIST = ROOT / "tools/secret_allowlist.json"

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    "aws-access-key-id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "openai-style-key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    "stripe-live-key": re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}\b"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
}

_NORM = re.compile(r"[-_.]+")

# Trove classifier -> SPDX id. "BSD License" is ambiguous (2- or 3-clause) and stays "BSD".
CLASSIFIER_SPDX = {
    "MIT License": "MIT", "Apache Software License": "Apache-2.0", "BSD License": "BSD",
    "ISC License (ISCL)": "ISC", "Python Software Foundation License": "PSF-2.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "GNU Affero General Public License v3": "AGPL-3.0-only",
}


def norm(name: str) -> str:
    """PEP 503 normalised project name."""
    return _NORM.sub("-", name).lower()


# -- environment inventory ---------------------------------------------------------------

def distributions() -> dict[str, metadata.Distribution]:
    out: dict[str, metadata.Distribution] = {}
    for d in metadata.distributions():
        name = d.metadata.get("Name")
        if name and norm(name) not in out:
            out[norm(name)] = d
    return out


def license_of(d: metadata.Distribution) -> str:
    """Best-effort SPDX-ish license string from core metadata (PEP 639 first)."""
    md = d.metadata
    expr = md.get("License-Expression")
    if expr:
        return expr.strip()
    classifiers = [CLASSIFIER_SPDX.get(c.split("::")[-1].strip(), c.split("::")[-1].strip())
                   for c in (md.get_all("Classifier") or [])
                   if c.startswith("License ::") and c.strip() != "License :: OSI Approved"]
    if classifiers:
        return " OR ".join(sorted(set(classifiers)))
    lic = (md.get("License") or "").strip()
    if lic and "\n" not in lic and len(lic) <= 80:
        return lic
    detected = license_from_files(d)
    return detected[0] if detected else "UNKNOWN"


# Fallback for distributions that declare no license field but ship the license text (e.g.
# setuptools 79.0.1: only "License-File: LICENSE"). Each signature is a verbatim sentence of the
# canonical license text; a match is reported with its file as provenance, never silently.
LICENSE_TEXT_SIGNATURES = [
    ("MIT", "permission is hereby granted, free of charge, to any person obtaining a copy"),
    ("Apache-2.0", "apache license version 2.0, january 2004"),
    ("BSD-3-Clause", "neither the name of the copyright holder nor the names of its contributors may be used"),
    ("ISC", "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"),
]
_GPL_FAMILY = ("gnu general public license", "gnu lesser general public license", "gnu affero general public license")


def license_from_files(d: metadata.Distribution) -> tuple[str, str] | None:
    """(SPDX id, provenance) detected from the distribution's License-File texts, or None.
    Any GPL-family text makes detection refuse (returns None -> UNKNOWN -> policy failure)."""
    names = d.metadata.get_all("License-File") or []
    for name in names:
        text = None
        for candidate in (f"licenses/{name}", name):  # PEP 639 location first
            try:
                text = d.read_text(candidate)
            except (OSError, ValueError):
                text = None
            if text:
                break
        if not text:
            continue
        flat = " ".join(text.lower().split())
        if any(g in flat for g in _GPL_FAMILY):
            return None
        for spdx, sig in LICENSE_TEXT_SIGNATURES:
            if sig in flat:
                return spdx, f"license text in {name}"
    return None


def license_provenance(d: metadata.Distribution) -> str:
    md = d.metadata
    if md.get("License-Expression"):
        return "License-Expression"
    if any(c.startswith("License ::") and c.strip() != "License :: OSI Approved" for c in (md.get_all("Classifier") or [])):
        return "classifier"
    lic = (md.get("License") or "").strip()
    if lic and "\n" not in lic and len(lic) <= 80:
        return "License field"
    detected = license_from_files(d)
    return detected[1] if detected else "none"


_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


_REQ_PARSE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?\s*([^;]*)?(?:;(.*))?$")


def parse_requirement(req: str) -> tuple[str, frozenset, str, str] | None:
    """(normalised name, requested extras, version spec, marker) or None."""
    m = _REQ_PARSE.match(req.strip().rstrip("\\").strip())
    if not m:
        return None
    extras = frozenset(norm(e) for e in (m.group(2) or "").split(",") if e.strip())
    return norm(m.group(1)), extras, (m.group(3) or "").strip(), (m.group(4) or "").strip()


def _marker_env(extra: str) -> dict[str, str]:
    import platform
    return {"extra": extra, "sys_platform": sys.platform, "os_name": os.name,
            "platform_system": platform.system(), "platform_machine": platform.machine(),
            "implementation_name": sys.implementation.name,
            "python_version": ".".join(str(x) for x in sys.version_info[:2]),
            "python_full_version": ".".join(str(x) for x in sys.version_info[:3])}


def _ver_tuple(v: str) -> tuple:
    parts = []
    for piece in re.split(r"[.!+_-]", v.strip().strip("\"'")):
        parts.append((0, int(piece), "") if piece.isdigit() else (1, 0, piece))
    return tuple(parts)


def _compare(op: str, left: str, right: str) -> bool:
    if op in ("in", "not in"):
        return (left in right) == (op == "in")
    if op in ("==", "!=") and right.endswith(".*"):
        hit = left.startswith(right[:-1])
        return hit == (op == "==")
    a, b = _ver_tuple(left), _ver_tuple(right)
    n = max(len(a), len(b))
    a += ((0, 0, ""),) * (n - len(a))
    b += ((0, 0, ""),) * (n - len(b))
    return {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b,
            ">": a > b, ">=": a >= b, "~=": a >= b}[op]


_MARKER_TOKEN = re.compile(r"\s*(\(|\)|and\b|or\b|not\b|==|!=|<=|>=|<|>|~=|"
                           r"'[^']*'|\"[^\"]*\"|[A-Za-z_][A-Za-z0-9_.]*)")


def marker_applies(marker: str, extras: frozenset) -> bool:
    """Evaluate the common PEP 508 marker subset (extra/platform/python
    comparisons with and/or/not/parens). An unrecognised marker is treated as
    applying -- judged, not silently skipped -- and that bound is declared."""
    if not marker:
        return True
    tokens, pos = [], 0
    while pos < len(marker):
        m = _MARKER_TOKEN.match(marker, pos)
        if not m:
            return True
        tokens.append(m.group(1))
        pos = m.end()
    # `extra == "x"` is true iff x was actually requested for this package.
    def parse_expr(i):
        val, i = parse_term(i)
        while i < len(tokens) and tokens[i] == "or":
            rhs, i = parse_term(i + 1)
            val = val or rhs
        return val, i

    def parse_term(i):
        val, i = parse_atom(i)
        while i < len(tokens) and tokens[i] == "and":
            rhs, i = parse_atom(i + 1)
            val = val and rhs
        return val, i

    def parse_atom(i):
        if i >= len(tokens):
            return True, i
        if tokens[i] == "not":
            val, j = parse_atom(i + 1)
            return not val, j
        if tokens[i] == "(":
            val, j = parse_expr(i + 1)
            return val, j + 1 if j < len(tokens) and tokens[j] == ")" else j
        if i + 2 < len(tokens) + 1 and i + 2 <= len(tokens) - 1:
            left, op, right = tokens[i], tokens[i + 1], tokens[i + 2]
            if op == "not" and right == "in" and i + 3 < len(tokens):
                op, right, step = "not in", tokens[i + 3], 4
            else:
                step = 3
            if op in ("==", "!=", "<", "<=", ">", ">=", "~=", "in", "not in"):
                def value(tok):
                    if tok[:1] in "\"'":
                        return tok[1:-1]
                    return _marker_env("").get(tok, tok)
                if left == "extra":
                    hit = norm(right.strip("\"'")) in extras
                    return (hit if op == "==" else not hit), i + step
                if right == "extra":
                    hit = norm(left.strip("\"'")) in extras
                    return (hit if op == "==" else not hit), i + step
                return _compare(op, value(left), value(right)), i + step
        return True, i + 1

    try:
        return parse_expr(0)[0]
    except Exception:
        return True


def version_satisfies(version: str, spec: str) -> bool:
    """Minimal PEP 440 specifier check (==,!=,<,<=,>,>=,~=, comma-AND)."""
    for clause in spec.split(","):
        clause = clause.strip()
        if not clause:
            continue
        m = re.match(r"(===|==|!=|<=|>=|<|>|~=)\s*(.+)$", clause)
        if not m:
            continue  # unparseable clause (URL etc.): not judged, declared bound
        op, want = m.group(1), m.group(2).strip()
        if op == "~=":
            base = want.rsplit(".", 1)[0]
            if not (_compare(">=", version, want) and version.startswith(base + ".")):
                return False
        elif not _compare("==" if op == "===" else op, version, want):
            return False
    return True


def requires(d: metadata.Distribution, installed: dict[str, metadata.Distribution],
             extras: frozenset = frozenset()) -> list[str]:
    """Installed distributions this one depends on *for the requested extras
    on this platform*: marker/extra-gated edges that were not requested do
    not pull a host package into the project's scope (A1378-M-023)."""
    out = set()
    for req in d.requires or []:
        parsed = parse_requirement(req)
        if parsed and parsed[0] in installed and marker_applies(parsed[3], extras):
            out.add(parsed[0])
    return sorted(out)


def declared_requirements() -> dict[str, list[tuple[frozenset, str]]]:
    """Declared project requirements by normalised name: pyproject runtime,
    extras and build-system, plus the hash-pinned tooling files in tools/."""
    import tomllib
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    reqs = list(data.get("build-system", {}).get("requires", []))
    project = data.get("project", {})
    reqs += list(project.get("dependencies", []))
    for extra in project.get("optional-dependencies", {}).values():
        reqs += list(extra)
    tooling = []
    for req_file in sorted((ROOT / "tools").glob("*requirements*.txt")):
        for line in req_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith(("#", "-")):
                tooling.append(line)
    out: dict[str, list[tuple[frozenset, str]]] = {}
    for req in reqs:
        parsed = parse_requirement(req)
        if parsed and parsed[0] != "maestro-uao" and marker_applies(parsed[3], frozenset()):
            out.setdefault(parsed[0], []).append((parsed[1], parsed[2]))
    # Tooling files pin exact versions for their own isolated, hash-verified
    # venvs; in the main environment only the name is in license scope, or a
    # newer transitive copy would fail a license gate on version drift.
    for req in tooling:
        parsed = parse_requirement(req)
        if parsed and parsed[0] != "maestro-uao":
            out.setdefault(parsed[0], []).append((parsed[1], ""))
    return out


def declared_dependencies() -> set[str]:
    """Normalised names the project itself declares. This -- not whatever
    else shares the host -- is the scope the license gate and SBOM judge
    (A1378-M-023, A121-F-002)."""
    return set(declared_requirements())


def project_scope(installed: dict[str, metadata.Distribution]) -> tuple[set[str], set[str], dict[str, list[str]]]:
    """(in-scope installed keys, not-installed names, version violations).

    In scope: declared dependencies present in ``installed`` plus their
    transitive closure for the extras actually requested. Not-installed
    names cover declared *and* transitive requirements absent here, so a
    missing piece is named, never silently dropped. A present package whose
    version violates a declared/transitive spec is a violation, not a
    project component at whatever version the host happens to carry."""
    declared = declared_requirements()
    scope: set[str] = set()
    missing: set[str] = set()
    specs: dict[str, list[str]] = {}
    seen: set[tuple[str, frozenset]] = set()
    frontier: list[tuple[str, frozenset]] = []
    for name, variants in declared.items():
        for extras, spec in variants:
            if spec:
                specs.setdefault(name, []).append(spec)
            frontier.append((name, extras))
    while frontier:
        name, extras = frontier.pop()
        if (name, extras) in seen:
            continue
        seen.add((name, extras))
        if name not in installed:
            missing.add(name)
            continue
        scope.add(name)
        for req in installed[name].requires or []:
            parsed = parse_requirement(req)
            if not parsed or not marker_applies(parsed[3], extras):
                continue
            dep, dep_extras, dep_spec, _marker = parsed
            if dep_spec:
                specs.setdefault(dep, []).append(dep_spec)
            frontier.append((dep, dep_extras))
    violations = {name: [s for s in ss if not version_satisfies(installed[name].version, s)]
                  for name, ss in specs.items() if name in installed}
    violations = {k: v for k, v in violations.items() if v}
    return scope, missing, violations


def project_version() -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else "0.0.0"


# -- SBOM ------------------------------------------------------------------------------

def purl(name: str, version: str) -> str:
    return f"pkg:pypi/{norm(name)}@{version}"


def sbom(installed: dict[str, metadata.Distribution] | None = None, scope: str = "project") -> dict:
    if scope not in ("project", "all"):
        raise ValueError(f"unknown scope {scope!r}")
    inst = distributions() if installed is None else installed
    missing: set[str] = set()
    if scope == "project":
        keep, missing, _violations = project_scope(inst)
        inst = {k: v for k, v in inst.items() if k in keep or k == "maestro-uao"}
    project = "maestro-uao"
    components = []
    deps = []
    for key in sorted(inst):
        d = inst[key]
        name, version = d.metadata["Name"], d.version
        ref = purl(name, version)
        lic = license_of(d)
        comp = {"type": "library", "bom-ref": ref, "name": name, "version": version, "purl": ref,
                "licenses": [{"expression": lic}] if lic != "UNKNOWN" else []}
        if key == project:
            continue
        components.append(comp)
        deps.append({"ref": ref, "dependsOn": [purl(inst[r].metadata["Name"], inst[r].version)
                                               for r in requires(d, inst)]})
    root_ref = purl(project, project_version())
    root_deps = [purl(inst[r].metadata["Name"], inst[r].version) for r in requires(inst[project], inst)] \
        if project in inst else []
    deps.insert(0, {"ref": root_ref, "dependsOn": root_deps})
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": root_ref, "name": project,
                          "version": project_version(), "purl": root_ref,
                          "licenses": [{"expression": "Apache-2.0"}]},
            "tools": {"components": [{"type": "application", "name": "uao-supply-chain",
                                      "version": "1"}]},
            "properties": [{"name": "uao:python", "value": sys.version.split()[0]},
                           {"name": "uao:platform", "value": sys.platform},
                           {"name": "uao:declared-not-installed",
                            "value": ",".join(sorted(missing))}],
        },
        "components": components,
        "dependencies": deps,
    }
    sde = os.environ.get("SOURCE_DATE_EPOCH")
    if sde:
        import datetime as dt
        doc["metadata"]["timestamp"] = dt.datetime.fromtimestamp(int(sde), dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    body = json.dumps(doc, sort_keys=True).encode()
    doc["serialNumber"] = "urn:uuid:" + _uuid_from(hashlib.sha256(body).hexdigest())
    return doc


def _uuid_from(hexdigest: str) -> str:
    h = hexdigest[:32]
    return f"{h[:8]}-{h[8:12]}-5{h[13:16]}-{'89ab'[int(h[16], 16) % 4]}{h[17:20]}-{h[20:32]}"


# -- license policy --------------------------------------------------------------------

def _tokens(expr: str) -> list[str]:
    parts = re.split(r"\s+(?:OR|AND|WITH)\s+|[()]", expr)
    return [p.strip() for p in parts if p.strip()]


def evaluate_license(name: str, lic: str, policy: dict) -> tuple[str, str]:
    """Return (verdict, reason); verdict in {"allow", "review-ok", "fail"}."""
    allow, review, deny = set(policy["allow"]), set(policy["review"]), set(policy.get("deny", []))
    exc = policy.get("exceptions", {}).get(norm(name))
    toks = _tokens(lic) if lic != "UNKNOWN" else []
    if exc:
        if exc.get("license") == lic:
            return "review-ok", exc["reason"]
        return "fail", f"exception recorded for {exc.get('license')!r} but metadata says {lic!r}"
    if not toks:
        return "fail", "license unknown"
    if any(t in deny for t in toks) and " OR " not in lic:
        return "fail", f"denied license {lic}"
    if " OR " in lic:  # disjunction: one acceptable option is enough
        ok = any(t in allow for t in toks)
    else:
        ok = all(t in allow for t in toks)
    if ok:
        return "allow", ""
    if any(t in review for t in toks):
        return "fail", f"{lic} requires a documented exception in license_policy.json"
    return "fail", f"license {lic!r} not in policy"


def licenses_report(installed: dict[str, metadata.Distribution] | None = None,
                    scope: str = "project", require_declared: bool = False) -> tuple[list[dict], int]:
    if scope not in ("project", "all"):
        raise ValueError(f"unknown scope {scope!r}")
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    inst = distributions() if installed is None else installed
    if scope == "project":
        keep, missing, violations = project_scope(inst)
    else:
        keep, missing, violations = set(inst), set(), {}
    rows, bad = [], 0
    for key, d in sorted(inst.items()):
        if key == "maestro-uao" or key not in keep:
            continue
        lic = license_of(d)
        verdict, reason = evaluate_license(d.metadata["Name"], lic, policy)
        if key in violations:
            verdict = "fail"
            reason = (reason + " " if reason else "") + \
                f"installed {d.version} violates declared spec {', '.join(violations[key])}"
        bad += verdict == "fail"
        rows.append({"name": d.metadata["Name"], "version": d.version, "license": lic,
                     "license_source": license_provenance(d), "verdict": verdict, "reason": reason})
    for name in sorted(missing):
        rows.append({"name": name, "version": None, "license": None,
                     "license_source": "declared, not installed", "verdict": "not-installed",
                     "reason": "declared by the project (or a transitive requirement) but absent "
                               "from this environment; not judged here"})
        bad += bool(require_declared)
    if not any(r["verdict"] != "not-installed" for r in rows):
        bad += 1
        rows.append({"name": "(none)", "version": None, "license": None,
                     "license_source": "scope", "verdict": "fail",
                     "reason": "zero distributions judged; an empty gate is not a pass"})
    return rows, bad


# -- secret scan -----------------------------------------------------------------------

def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p]


def scan_text(path: str, text: str) -> list[dict]:
    hits = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for kind, rx in SECRET_PATTERNS.items():
            for m in rx.finditer(line):
                hits.append({"path": path, "line": lineno, "kind": kind, "match": m.group(0)})
    return hits


def scan_repository(files: list[str] | None = None) -> tuple[list[dict], list[dict]]:
    """Return (findings, suppressed). The raw matched literal never leaves this function: each record
    carries path, line, kind, the literal's SHA-256 (what the allowlist stores) and a redacted label."""
    allow = json.loads(ALLOWLIST.read_text(encoding="utf-8"))["allow"]
    allowed = {(a["path"], a["sha256"]) for a in allow}  # hashes: the allowlist must not itself match
    findings, suppressed = [], []
    for rel in files if files is not None else tracked_files():
        p = ROOT / rel
        if not p.is_file() or p.stat().st_size > 2_000_000:
            continue
        raw = p.read_bytes()
        if b"\0" in raw[:8192]:
            continue  # binary (e.g. the baseline ZIP)
        for h in scan_text(rel, raw.decode("utf-8", errors="replace")):
            literal = h.pop("match")
            rec = dict(h, sha256=fingerprint(literal), match=redact(literal))
            (suppressed if (rec["path"], rec["sha256"]) in allowed else findings).append(rec)
    return findings, suppressed


# Deprecated name kept for compatibility (UAO-X09-005); records no longer contain the raw literal.
secrets_report = scan_repository


def fingerprint(literal: str) -> str:
    return hashlib.sha256(literal.encode("utf-8")).hexdigest()


def redact(s: str) -> str:
    """Never reproduce any character of a candidate secret: fingerprint prefix + length only."""
    return f"sha256:{fingerprint(s)[:16]} ({len(s)} chars)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sbom", "licenses", "secrets"])
    ap.add_argument("--require-declared", action="store_true",
                    help="licenses only: fail on declared-but-not-installed names")
    ap.add_argument("--all", action="store_true",
                    help="judge every installed distribution, not only the project's "
                         "declared dependencies (explicit host audit)")
    ap.add_argument("-o", "--output", help="write JSON report/SBOM here")
    args = ap.parse_args()
    if args.cmd == "secrets" and (args.all or args.require_declared):
        ap.error("--all/--require-declared apply to sbom/licenses, not secrets")
    if args.cmd == "sbom" and args.require_declared:
        ap.error("--require-declared applies to licenses only")
    if args.cmd == "sbom":
        doc = sbom(scope="all" if args.all else "project")
        text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        print(f"sbom: {len(doc['components'])} components", file=sys.stderr)
        return 0
    if args.cmd == "licenses":
        rows, bad = licenses_report(scope="all" if args.all else "project",
                                    require_declared=args.require_declared)
        for r in rows:
            ver = f"=={r['version']}" if r["version"] else ""
            lic = f"[{r['license']}]" if r["license"] else ""
            print(f"{r['verdict']:<13} {r['name']}{ver}  {lic} {r['reason']}")
        if args.output:
            Path(args.output).write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
        print(f"licenses: {len(rows)} distributions, {bad} failing")
        return 1 if bad else 0
    findings, suppressed = scan_repository()
    for h in findings:  # location and kind only; the fingerprint is in the JSON report (-o) for allowlisting
        print(f"SECRET {h['kind']} {h['path']}:{h['line']}")
    if args.output:
        Path(args.output).write_text(json.dumps({"findings": findings, "suppressed": suppressed}, indent=2) + "\n",
                                     encoding="utf-8")
    print(f"secrets: {len(findings)} findings, {len(suppressed)} allowlisted test fixtures")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
