#!/usr/bin/env python3
"""Status-log governance helper (Work ID UAO-X00-006).

``spec/roadmap/status_log.csv`` is append-only: the last entry per work id wins when
``tools/roadmap.py build`` renders ``ROADMAP_ACTIVE.csv``. This tool keeps that log
consistent with ``REQUIREMENTS_TRACEABILITY.csv`` without ever inventing acceptance:

* ``propose`` prints the entries the evidence currently supports that differ from the
  latest logged state; ``append`` writes them (existing lines are never rewritten);
* ``check`` validates the log (known ids/statuses, evidence paths exist, DONE requires a
  structured independent-review record, IN_REVIEW/IN_PROGRESS/BLOCKED carry evidence or blocker).
  A human ``acceptance_approver`` is optional metadata, never a gate (ADR-0030).
* ``independent_review`` is a ``key=value;...`` record (ADR-0030): ``reviewer``, ``type``
  (agent|ci|human), ``independent_of``, ``implementer``, ``commit`` (40-hex commit that exists
  in this repository), ``ref`` (https URL or repo-relative review artifact that exists),
  ``result`` (APPROVED), ``at`` (ISO-8601 with timezone, not before the reviewed commit).
  The parser rejects malformed records, an unknown commit, a reviewer equal to the implementer,
  non-APPROVED results, bad dates and a review dated before the commit it claims to review.
  This is a structural gate only: it cannot prove that a review was substantive or that an
  https ``ref`` says what it claims.

Derivation rule (documented in ADR-0020): for every work id referenced by the matrix, let
V/P/G/L be the number of linked requirements that are VERIFIED/PARTIAL/UNTESTED_GATE/PLANNED.

* all linked requirements VERIFIED          -> IN_REVIEW  (scope/acceptance review pending; never DONE)
* any VERIFIED or PARTIAL, not all VERIFIED  -> IN_PROGRESS
* only UNTESTED_GATE                         -> BLOCKED (blocked_by = the gate notes)
* only PLANNED                               -> no entry (stays NOT_STARTED/PROPOSED)

``percent_complete`` = round(100 * (V + 0.5 * P) / N), capped at 90 until the item is DONE.
It is an evidence ratio, not an effort estimate.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "spec/roadmap/status_log.csv"
MATRIX = ROOT / "REQUIREMENTS_TRACEABILITY.csv"
ACTIVE = ROOT / "spec/roadmap/ROADMAP_ACTIVE.csv"
FIELDS = ["work_id", "status", "percent_complete", "evidence", "updated_at", "blocked_by",
          "acceptance_approver", "note", "independent_review"]
STATUSES = {"NOT_STARTED", "PROPOSED", "READY", "IN_PROGRESS", "BLOCKED", "IN_REVIEW", "DONE",
            "REJECTED", "DEFERRED", "REOPENED"}
CAP_WITHOUT_ACCEPTANCE = 90
REVIEW_KEYS = {"reviewer", "type", "independent_of", "implementer", "commit", "ref", "result", "at"}
REVIEW_TYPES = {"agent", "ci", "human"}
REVIEW_RESULTS = {"APPROVED"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")


def read(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def refs(raw: str) -> list[str]:
    return [r.strip() for r in (raw or "").split(";") if r.strip()]


def parse_review(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part:
            continue
        key, sep, value = part.partition("=")
        if not sep or not key.strip():
            raise ValueError(f"segment {part!r} is not key=value")
        key = key.strip()
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value.strip()
    return out


def review_problems(raw: str, root: Path = ROOT) -> list[str]:
    """Return why ``raw`` is not an acceptable independent-review record (empty = acceptable)."""
    text = (raw or "").strip()
    if not text:
        return ["missing independent_review (DONE requires a structured review record)"]
    try:
        rec = parse_review(text)
    except ValueError as exc:
        return [f"malformed independent_review: {exc}"]
    problems = [f"missing key {k}" for k in sorted(REVIEW_KEYS - set(rec))]
    problems += [f"unknown key {k}" for k in sorted(set(rec) - REVIEW_KEYS)]
    if rec.get("type") and rec["type"] not in REVIEW_TYPES:
        problems.append(f"type must be one of {sorted(REVIEW_TYPES)}")
    if rec.get("result") not in REVIEW_RESULTS:
        problems.append("result must be APPROVED")
    reviewer, implementer = rec.get("reviewer", "").lower(), rec.get("implementer", "").lower()
    if reviewer and implementer and reviewer == implementer:
        problems.append("reviewer must be independent of implementer (same value)")
    if rec.get("independent_of") == rec.get("reviewer"):
        problems.append("independent_of cannot name the reviewer")
    sha = rec.get("commit", "")
    commit_time: int | None = None
    if sha:
        if not SHA40.match(sha):
            problems.append("commit must be a full 40-hex commit id")
        else:
            try:
                ok = subprocess.run(["git", "-C", str(root), "cat-file", "-e", f"{sha}^{{commit}}"],
                                    capture_output=True).returncode == 0
                if ok:
                    shown = subprocess.run(["git", "-C", str(root), "show", "-s", "--format=%ct", sha],
                                           capture_output=True, text=True).stdout.strip()
                    commit_time = int(shown) if shown.isdigit() else None
            except (OSError, ValueError):
                ok = False
                problems.append("cannot verify commit (git unavailable)")
            if not ok:
                problems.append(f"commit {sha} does not exist in this repository")
    ref = rec.get("ref", "")
    if ref and not ref.startswith(("http://", "https://")):
        path = ref.partition("::")[0]
        target = Path(path)
        if target.is_absolute() or ".." in target.parts:
            problems.append("ref must be a repo-relative path or an https URL")
        elif not (root / target).exists():
            problems.append(f"ref path does not exist: {ref}")
    at = rec.get("at", "")
    if at:
        try:
            when = dt.datetime.fromisoformat(at.replace("Z", "+00:00"))
        except ValueError:
            problems.append("at must be an ISO-8601 date-time")
        else:
            if when.tzinfo is None:
                problems.append("at must include a timezone offset")
            elif when > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
                problems.append("at is in the future")
            elif commit_time is not None and when.timestamp() < commit_time:
                problems.append("at precedes the reviewed commit")
    return problems


def latest(log: list[dict[str, str]]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for e in log:
        out[e["work_id"]] = e
    return out


def derive(matrix: list[dict[str, str]], updated_at: str) -> list[dict[str, str]]:
    linked: dict[str, list[dict[str, str]]] = {}
    for r in matrix:
        for w in refs(r["work_ids"]):
            linked.setdefault(w, []).append(r)
    out = []
    for w in sorted(linked):
        rs = linked[w]
        n = len(rs)
        by = {s: [r for r in rs if r["status"] == s] for s in ("VERIFIED", "PARTIAL", "UNTESTED_GATE", "PLANNED")}
        v, p, g = len(by["VERIFIED"]), len(by["PARTIAL"]), len(by["UNTESTED_GATE"])
        blocked_by = " | ".join(f"{r['req_id']}: {r['notes']}" for r in by["UNTESTED_GATE"])
        if v == n:
            status = "IN_REVIEW"
        elif v or p:
            status = "IN_PROGRESS"
        elif g == n:
            status = "BLOCKED"
        else:
            continue
        pct = min(CAP_WITHOUT_ACCEPTANCE, round(100 * (v + 0.5 * p) / n))
        evidence = sorted({e for r in rs if r["status"] in ("VERIFIED", "PARTIAL") for e in refs(r["evidence"])})
        reqs = ";".join(f"{r['req_id']}={r['status']}" for r in rs)
        out.append({"work_id": w, "status": status, "percent_complete": str(pct),
                    "evidence": ";".join(evidence), "updated_at": updated_at,
                    "blocked_by": blocked_by, "acceptance_approver": "",
                    "independent_review": "",
                    "note": f"derived from REQUIREMENTS_TRACEABILITY.csv ({reqs})"})
    return out


def changed(new: dict[str, str], old: dict[str, str] | None) -> bool:
    if old is None:
        return True
    if old["status"] == "DONE":  # a completed item is never overridden by derivation
        return False
    keys = ("status", "percent_complete", "evidence", "blocked_by")
    return any(new[k] != old.get(k, "") for k in keys)


def proposals(updated_at: str) -> list[dict[str, str]]:
    cur = latest(read(LOG))
    return [e for e in derive(read(MATRIX), updated_at) if changed(e, cur.get(e["work_id"]))]


def render(rows: list[dict[str, str]], header: bool) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS, lineterminator="\n")
    if header:
        w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def check() -> int:
    errors: list[str] = []
    log = read(LOG)
    ids = {r["work_id"] for r in read(ACTIVE)}
    with open(LOG, encoding="utf-8", newline="") as f:
        if next(csv.reader(f)) != FIELDS:
            errors.append(f"status_log header must be {FIELDS}")
    for i, e in enumerate(log, start=2):
        where = f"status_log.csv:{i} {e['work_id']}"
        if e["work_id"] not in ids:
            errors.append(f"{where}: unknown work id")
        if e["status"] not in STATUSES:
            errors.append(f"{where}: invalid status {e['status']}")
        try:
            pct = int(e["percent_complete"])
            if not 0 <= pct <= 100:
                raise ValueError
        except ValueError:
            errors.append(f"{where}: percent_complete must be an integer 0..100")
            pct = 0
        if e["status"] == "DONE":
            for problem in review_problems(e.get("independent_review") or ""):
                errors.append(f"{where}: DONE review invalid: {problem}")
        if e["status"] != "DONE" and pct > CAP_WITHOUT_ACCEPTANCE:
            errors.append(f"{where}: percent_complete > {CAP_WITHOUT_ACCEPTANCE} requires DONE")
        if e["status"] in ("IN_REVIEW", "DONE") and not refs(e["evidence"]):
            errors.append(f"{where}: {e['status']} requires evidence")
        if e["status"] == "BLOCKED" and not e["blocked_by"].strip():
            errors.append(f"{where}: BLOCKED requires blocked_by")
        for ref in refs(e["evidence"]):
            if not ref.startswith("http") and not (ROOT / ref.partition("::")[0]).exists():
                errors.append(f"{where}: missing evidence path {ref}")
        try:
            dt.date.fromisoformat(e["updated_at"])
        except ValueError:
            errors.append(f"{where}: updated_at must be an ISO date")
    pending = proposals(dt.date.today().isoformat())
    for e in pending:
        wid, st, pc = e["work_id"], e["status"], e["percent_complete"]
        errors.append(f"{wid}: traceability implies {st}/{pc}% but the log is not updated; "
                      "run: python tools/status_log.py append")
    by = {}
    for e in latest(log).values():
        by[e["status"]] = by.get(e["status"], 0) + 1
    print(f"status_log: {len(log)} entries, {len(latest(log))} work ids "
          + " ".join(f"{k}={v}" for k, v in sorted(by.items()))
          + f"; {len(pending)} derivable updates pending")
    for e in errors:
        print("ERROR:", e, file=sys.stderr)
    return 1 if errors else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["check", "propose", "append"])
    ap.add_argument("--date", default=dt.date.today().isoformat())
    args = ap.parse_args()
    if args.cmd == "check":
        return check()
    rows = proposals(args.date)
    if args.cmd == "propose":
        sys.stdout.write(render(rows, header=True))
        return 0
    with open(LOG, "a", encoding="utf-8", newline="") as f:
        f.write(render(rows, header=False))
    print(f"appended {len(rows)} entries to {LOG.relative_to(ROOT)}")
    return check()


if __name__ == "__main__":
    sys.exit(main())
