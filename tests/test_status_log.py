"""Status-log governance (UAO-X00-006, ADR-0020)."""
import csv
import datetime as dt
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


def test_status_log_is_not_empty_and_done_requires_independent_review():
    with open(ROOT / "spec/roadmap/status_log.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows, "status_log.csv must be used, not left as an empty template"
    for e in rows:
        if e["status"] == "DONE":
            assert e["independent_review"].strip()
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


def test_derivation_never_overrides_existing_done():
    new = {"work_id": "W-1", "status": "IN_REVIEW", "percent_complete": "90", "evidence": "x", "blocked_by": ""}
    done = dict(new, status="DONE", percent_complete="100", acceptance_approver="owner")
    assert status_log.changed(new, done) is False
    assert status_log.changed(new, None) is True
    assert status_log.changed(new, dict(new)) is False


def write_log(tmp_path, monkeypatch, rows):
    log = tmp_path / "status_log.csv"
    log.write_text(",".join(status_log.FIELDS) + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    monkeypatch.setattr(status_log, "LOG", log)
    monkeypatch.setattr(status_log, "proposals", lambda _d: [])


HEAD = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                       capture_output=True, text=True).stdout.strip()
HEAD_TS = int(subprocess.run(["git", "-C", str(ROOT), "show", "-s", "--format=%ct", "HEAD"],
                             capture_output=True, text=True).stdout.strip())
REVIEW_AT = dt.datetime.fromtimestamp(HEAD_TS + 60, dt.timezone.utc).isoformat()
REF = "TEST_EVIDENCE/phase4/done-policy/README.md"


def review(**over):
    rec = {"reviewer": "reviewer-agent-7", "type": "agent", "independent_of": "implementer",
           "implementer": "implementer-agent-3", "commit": HEAD, "ref": REF,
           "result": "APPROVED", "at": REVIEW_AT}
    rec.update(over)
    return ";".join(f"{k}={v}" for k, v in rec.items() if v is not None)


def done_row(independent_review, evidence="tools/status_log.py", approver=""):
    return f"UAO-X00-006,DONE,100,{evidence},2026-12-14,,{approver},note,{independent_review}"


def rejected(tmp_path, monkeypatch, row):
    write_log(tmp_path, monkeypatch, [row])
    assert status_log.check() == 1


def test_done_rejects_missing_review(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row(""))


def test_done_rejects_malformed_review(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row("agent-review:run-1"))


def test_done_rejects_non_independent_review(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row(review(reviewer="agent-3", implementer="agent-3")))


def test_done_rejects_unknown_commit(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row(review(commit="a" * 40)))


def test_done_rejects_unacceptable_result(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row(review(result="CHANGES_REQUESTED")))


def test_done_rejects_invalid_review_date(tmp_path, monkeypatch):
    for bad in ("2026-12-13T10:00:00", "14/12/2026"):
        rejected(tmp_path, monkeypatch, done_row(review(at=bad)))


def test_done_rejects_review_before_the_commit(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row(review(at="2000-01-01T00:00:00+00:00")))


def test_done_rejects_missing_review_evidence_path(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row(review(), evidence="TEST_EVIDENCE/nope.txt"))


def test_done_rejects_legacy_human_approver_only(tmp_path, monkeypatch):
    rejected(tmp_path, monkeypatch, done_row("", approver="owner"))


def test_done_with_valid_independent_review_is_accepted(tmp_path, monkeypatch):
    write_log(tmp_path, monkeypatch, [done_row(review())])
    assert status_log.check() == 0


def test_derivation_never_emits_done():
    matrix = [req("A", "W-1", "VERIFIED", "e1"), req("B", "W-1", "VERIFIED", "e2")]
    out = status_log.derive(matrix, "2026-12-14")
    assert [e["status"] for e in out] == ["IN_REVIEW"]


def test_roadmap_build_gate_uses_same_review_rules():
    spec = importlib.util.spec_from_file_location("roadmap_under_test", ROOT / "tools/roadmap.py")
    roadmap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(roadmap)
    assert roadmap.review_problems("")
    assert roadmap.review_problems(review()) == []
