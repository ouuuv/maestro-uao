#!/usr/bin/env python3
"""Status-log governance helper (Work ID UAO-X00-006).

``spec/roadmap/status_log.csv`` is append-only: the last entry per work id wins when
``tools/roadmap.py build`` renders ``ROADMAP_ACTIVE.csv``. This tool keeps that log
consistent with ``REQUIREMENTS_TRACEABILITY.csv`` without ever inventing acceptance:

* ``propose`` prints the entries the evidence currently supports that differ from the
  latest logged state; ``append`` writes them (existing lines are never rewritten);
* ``check`` validates the log (known ids/statuses, evidence paths exist, DONE requires a
  human ``acceptance_approver``, IN_REVIEW/IN_PROGRESS/BLOCKED carry evidence or blocker).

Derivation rule (documented in ADR-0020): for every work id referenced by the matrix, let
V/P/G/L be the number of linked requirements that are VERIFIED/PARTIAL/UNTESTED_GATE/PLANNED.

* all linked requirements VERIFIED          -> IN_REVIEW  (awaits human acceptance; never DONE)
* any VERIFIED or PARTIAL, not all VERIFIED  -> IN_PROGRESS
* only UNTESTED_GATE                         -> BLOCKED (blocked_by = the gate notes)
* only PLANNED                               -> no entry (stays NOT_STARTED/PROPOSED)

``percent_complete`` = round(100 * (V + 0.5 * P) / N), capped at 90 until a human accepts the
item. It is an evidence ratio, not an effort estimate.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "spec/roadmap/status_log.csv"
MATRIX = ROOT / "REQUIREMENTS_TRACEABILITY.csv"
ACTIVE = ROOT / "spec/roadmap/ROADMAP_ACTIVE.csv"
FIELDS = ["work_id", "status", "percent_complete", "evidence", "updated_at", "blocked_by",
          "acceptance_approver", "note"]
STATUSES = {"NOT_STARTED", "PROPOSED", "READY", "IN_PROGRESS", "BLOCKED", "IN_REVIEW", "DONE",
            "REJECTED", "DEFERRED", "REOPENED"}
CAP_WITHOUT_ACCEPTANCE = 90


def read(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def refs(raw: str) -> list[str]:
    return [r.strip() for r in (raw or "").split(";") if r.strip()]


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
                    "note": f"derived from REQUIREMENTS_TRACEABILITY.csv ({reqs})"})
    return out


def changed(new: dict[str, str], old: dict[str, str] | None) -> bool:
    if old is None:
        return True
    if old["status"] == "DONE":  # human acceptance is never overridden by derivation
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
        if e["status"] == "DONE" and not e["acceptance_approver"].strip():
            errors.append(f"{where}: DONE requires a human acceptance_approver")
        if e["status"] != "DONE" and pct > CAP_WITHOUT_ACCEPTANCE:
            errors.append(f"{where}: percent_complete > {CAP_WITHOUT_ACCEPTANCE} requires acceptance (DONE)")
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
