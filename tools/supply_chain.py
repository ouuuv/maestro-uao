#!/usr/bin/env python3
"""Supply-chain checks (Work ID UAO-X09-005, ADR-0021). Standard library only.

Subcommands
-----------
``sbom``      CycloneDX 1.5 JSON SBOM of the *installed* environment (the project plus every
              distribution importlib.metadata can see), with purls, licenses and the
              Requires-Dist graph. Deterministic unless ``SOURCE_DATE_EPOCH`` is set.
``licenses``  Evaluates every installed distribution against ``tools/license_policy.json``:
              ``allow`` passes, ``review`` passes only with a documented exception for that
              package, anything else (unknown or ``deny``) fails.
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


def requires(d: metadata.Distribution, installed: dict[str, metadata.Distribution]) -> list[str]:
    """Names of installed distributions this one depends on (extras/markers not evaluated:
    an edge is recorded only if the target is actually installed)."""
    out = set()
    for req in d.requires or []:
        m = _REQ_NAME.match(req)
        if m and norm(m.group(1)) in installed:
            out.add(norm(m.group(1)))
    return sorted(out)


def project_version() -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else "0.0.0"


# -- SBOM ------------------------------------------------------------------------------

def purl(name: str, version: str) -> str:
    return f"pkg:pypi/{norm(name)}@{version}"


def sbom() -> dict:
    inst = distributions()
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
                           {"name": "uao:platform", "value": sys.platform}],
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


def licenses_report() -> tuple[list[dict], int]:
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    rows, bad = [], 0
    for key, d in sorted(distributions().items()):
        if key == "maestro-uao":
            continue
        lic = license_of(d)
        verdict, reason = evaluate_license(d.metadata["Name"], lic, policy)
        bad += verdict == "fail"
        rows.append({"name": d.metadata["Name"], "version": d.version, "license": lic,
                     "license_source": license_provenance(d), "verdict": verdict, "reason": reason})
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
    ap.add_argument("-o", "--output", help="write JSON report/SBOM here")
    args = ap.parse_args()
    if args.cmd == "sbom":
        doc = sbom()
        text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        print(f"sbom: {len(doc['components'])} components", file=sys.stderr)
        return 0
    if args.cmd == "licenses":
        rows, bad = licenses_report()
        for r in rows:
            print(f"{r['verdict']:<9} {r['name']}=={r['version']}  [{r['license']}] {r['reason']}")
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
