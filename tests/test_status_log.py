"""Status-log governance (UAO-X00-006, ADR-0020)."""
import csv
import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("status_log", ROOT / "tools/status_log.py")
status_log = importlib.util.module_from_spec(spec)
spec.loader.exec_module(status_log)


def req(rid, work_ids, status, evidence="", notes=""):
    return {"req_id": rid, "work_ids": work_ids, "status": status, "evidence": evidence, "notes": notes}


def test_status_log_integrity():
    r = subprocess.run([sys.executable, str(ROOT / "tools/status_log.py"), "check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "0 derivable updates pending" in r.stdout


def test_status_log_is_not_empty_and_never_done_without_approver():
    with open(ROOT / "spec/roadmap/status_log.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows, "status_log.csv must be used, not left as an empty template"
    for e in rows:
        if e["status"] == "DONE":
            assert e["acceptance_approver"].strip()
        else:
            assert int(e["percent_complete"]) <= status_log.CAP_WITHOUT_ACCEPTANCE


def test_derivation_rules():
    m = [req("A", "W-1", "VERIFIED", "e1"), req("B", "W-1;W-2", "VERIFIED", "e2"),
         req("C", "W-2", "PARTIAL", "e3"), req("D", "W-3", "UNTESTED_GATE", notes="needs two hosts"),
         req("E", "W-4", "PLANNED"), req("F", "W-5", "PARTIAL"), req("G", "W-5", "PLANNED")]
    out = {e["work_id"]: e for e in status_log.derive(m, "2026-12-14")}
    assert out["W-1"]["status"] == "IN_REVIEW" and out["W-1"]["percent_complete"] == "90"
    assert out["W-1"]["evidence"] == "e1;e2" and out["W-1"]["acceptance_approver"] == ""
    assert out["W-2"]["status"] == "IN_PROGRESS" and out["W-2"]["percent_complete"] == "75"
    assert out["W-3"]["status"] == "BLOCKED" and "needs two hosts" in out["W-3"]["blocked_by"]
    assert "W-4" not in out  # PLANNED only: no entry, never promoted
    assert out["W-5"]["status"] == "IN_PROGRESS" and out["W-5"]["percent_complete"] == "25"
    assert all(e["status"] != "DONE" for e in out.values())


def test_derivation_never_overrides_human_acceptance():
    new = {"work_id": "W-1", "status": "IN_REVIEW", "percent_complete": "90", "evidence": "x", "blocked_by": ""}
    done = dict(new, status="DONE", percent_complete="100", acceptance_approver="owner")
    assert status_log.changed(new, done) is False
    assert status_log.changed(new, None) is True
    assert status_log.changed(new, dict(new)) is False


def test_done_requires_approver(tmp_path, monkeypatch):
    log = tmp_path / "status_log.csv"
    log.write_text(",".join(status_log.FIELDS) + "\n"
                   "UAO-X00-006,DONE,100,tools/status_log.py,2026-12-14,,,no approver\n"
                   "UAO-X00-006,IN_REVIEW,95,,2026-12-14,,,over cap and no evidence\n"
                   "UAO-X00-006,BLOCKED,0,TEST_EVIDENCE/does-not-exist.txt,not-a-date,,,\n", encoding="utf-8")
    monkeypatch.setattr(status_log, "LOG", log)
    monkeypatch.setattr(status_log, "proposals", lambda _d: [])
    assert status_log.check() == 1
