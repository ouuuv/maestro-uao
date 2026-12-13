#!/usr/bin/env python3
"""Requirements traceability checker (Work ID UAO-X00-004).

Validates ``REQUIREMENTS_TRACEABILITY.csv``:

* unique ``req_id``; every row has a source, design and status from the allowed set;
* every referenced work id exists in the active roadmap;
* for rows claiming ``VERIFIED`` or ``PARTIAL``, every referenced implementation path and
  test path exists (``path`` or ``path::test_name`` -- the test function must exist in the file);
* ``VERIFIED`` rows must reference at least one test;
* ``UNTESTED_GATE`` rows must explain why in ``notes``.

``python tools/traceability.py set REQ-ID STATUS`` updates one status in place (keeps every row).
"""
from __future__ import annotations

import csv
import io
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "REQUIREMENTS_TRACEABILITY.csv"
ACTIVE = ROOT / "spec/roadmap/ROADMAP_ACTIVE.csv"
FIELDS = ["req_id", "source", "requirement", "work_ids", "design", "implementation", "tests", "evidence",
          "status", "notes"]
STATUSES = {"VERIFIED", "PARTIAL", "PLANNED", "UNTESTED_GATE", "NOT_APPLICABLE"}


def refs(raw: str) -> list[str]:
    return [r.strip() for r in (raw or "").split(";") if r.strip()]


def path_exists(ref: str) -> str | None:
    path, _, name = ref.partition("::")
    p = ROOT / path
    if not p.exists():
        return f"missing path {path}"
    if name:
        if not p.is_file():
            return f"{path} is not a file"
        src = p.read_text(encoding="utf-8", errors="replace")
        if not re.search(rf"^\s*(async\s+)?def\s+{re.escape(name)}\b|^\s*class\s+{re.escape(name)}\b", src, re.M):
            return f"{path} has no {name}"
    return None


def load() -> list[dict[str, str]]:
    with open(MATRIX, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def check() -> int:
    rows = load()
    errors: list[str] = []
    with open(ACTIVE, encoding="utf-8", newline="") as f:
        work_ids = {r["work_id"] for r in csv.DictReader(f)}
    seen: set[str] = set()
    counts: dict[str, int] = {}
    for r in rows:
        rid = r["req_id"]
        if rid in seen:
            errors.append(f"duplicate req_id {rid}")
        seen.add(rid)
        st = r["status"]
        counts[st] = counts.get(st, 0) + 1
        if st not in STATUSES:
            errors.append(f"{rid}: invalid status {st}")
        if not r["source"] or not r["design"]:
            errors.append(f"{rid}: source and design are required")
        for w in refs(r["work_ids"]):
            if w not in work_ids:
                errors.append(f"{rid}: unknown work id {w}")
        if st in ("VERIFIED", "PARTIAL"):
            for ref in refs(r["implementation"]) + refs(r["tests"]) + refs(r["design"]):
                if ref.startswith("http"):
                    continue
                err = path_exists(ref)
                if err:
                    errors.append(f"{rid}: {err}")
        if st == "VERIFIED" and not refs(r["tests"]):
            errors.append(f"{rid}: VERIFIED requires tests")
        if st == "UNTESTED_GATE" and not r["notes"]:
            errors.append(f"{rid}: UNTESTED_GATE requires notes")
    print(f"requirements: {len(rows)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    for e in errors:
        print("ERROR:", e, file=sys.stderr)
    return 1 if errors else 0


def set_status(req_id: str, status: str) -> int:
    rows = load()
    hit = [r for r in rows if r["req_id"] == req_id]
    if not hit or status not in STATUSES:
        print("unknown req or status", file=sys.stderr)
        return 1
    hit[0]["status"] = status
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    MATRIX.write_text(buf.getvalue(), encoding="utf-8")
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "set":
        sys.exit(set_status(sys.argv[2], sys.argv[3]))
    sys.exit(check())
