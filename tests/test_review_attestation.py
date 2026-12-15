"""Signed review attestation contract (UAO-X00-007)."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("review_attestation", ROOT / "tools/review_attestation.py")
review_attestation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review_attestation)

HEAD = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                      capture_output=True, text=True, check=True).stdout.strip()
AUTHOR = subprocess.run(["git", "-C", str(ROOT), "show", "-s", "--format=%an%x00%ae%x00%ct", HEAD],
                        capture_output=True, text=True, check=True).stdout.strip().split("\x00")
AUTHOR_NAME, AUTHOR_EMAIL, COMMIT_TS = AUTHOR[0], AUTHOR[1], int(AUTHOR[2])
REPORT = "TEST_EVIDENCE/reviews/ATTESTATION_CONTRACT.md"
REPORT_SHA = hashlib.sha256((ROOT / REPORT).read_bytes()).hexdigest()
COMMIT_AT = dt.datetime.fromtimestamp(COMMIT_TS, dt.timezone.utc)
REVIEW_AT = min(COMMIT_AT + dt.timedelta(seconds=60), dt.datetime.now(dt.timezone.utc)).isoformat()
PRINCIPAL = "reviewer@sealed.example"
REPOSITORY = "uooouy/maestro-uao"
PULL_REQUEST = 42
BASE_SHA = "b" * 40


def base_record() -> dict:
    return {
        "version": 1,
        "work_id": "UAO-X00-007",
        "reviewer": {
            "principal": PRINCIPAL,
            "kind": "agent",
            "provider": "independent-review-service",
            "tool": "review-runner",
            "version": "1.0",
        },
        "review_run": {
            "session_id": "review-session-1",
            "workspace_id": "review-workspace-1",
            "environment_id": "review-env-1",
        },
        "implementation": {
            "principal": "implementer-agent",
            "git_author_name": AUTHOR_NAME,
            "git_author_email": AUTHOR_EMAIL,
            "session_id": "impl-session-1",
            "workspace_id": "impl-workspace-1",
            "environment_id": "impl-env-1",
        },
        "reviewed_commit": HEAD,
        "binding": {
            "repository": REPOSITORY,
            "pull_request": PULL_REQUEST,
            "base_sha": BASE_SHA,
            "head_sha": HEAD,
        },
        "report": {"path": REPORT, "sha256": REPORT_SHA},
        "decision": "APPROVED",
        "reviewed_at": REVIEW_AT,
        "separation": {
            "distinct_principal": True,
            "distinct_session": True,
            "distinct_workspace": True,
            "reviewer_cannot_modify": True,
        },
        "signature": {"scheme": "ssh-ed25519", "identity": PRINCIPAL, "value": ""},
    }


@pytest.fixture()
def signer(tmp_path: Path):
    if shutil.which("ssh-keygen") is None:
        pytest.fail("ssh-keygen is required to exercise the attestation contract")
    key = tmp_path / "reviewer"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f"{PRINCIPAL} {Path(str(key) + '.pub').read_text().strip()}\n", encoding="utf-8")
    return key, allowed


def signed(record: dict, key: Path) -> dict:
    out = copy.deepcopy(record)
    payload = review_attestation.canonical_payload(out)
    msg = key.parent / "payload.bin"
    msg.write_bytes(payload)
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "uao-review", str(msg)],
                   check=True, capture_output=True)
    sig = Path(str(msg) + ".sig").read_text(encoding="utf-8")
    out["signature"]["value"] = sig
    return out


def problems(record: dict, allowed: Path, **kwargs) -> list[str]:
    return review_attestation.verify_record(record, allowed_signers=allowed, **kwargs)


def test_valid_attestation_is_accepted(signer):
    key, allowed = signer
    assert problems(
        signed(base_record(), key), allowed,
        expected_commit=HEAD, repository=REPOSITORY, pull_request=PULL_REQUEST,
        base_sha=BASE_SHA, work_id="UAO-X00-007",
    ) == []


def test_rejects_reviewer_equal_to_git_author(signer):
    key, allowed = signer
    rec = base_record()
    rec["reviewer"]["principal"] = AUTHOR_EMAIL
    rec["signature"]["identity"] = AUTHOR_EMAIL
    assert any("reviewer principal is the implementer" in p for p in problems(signed(rec, key), allowed))


def test_rejects_same_session_workspace_or_environment(signer):
    key, allowed = signer
    for field in ("session_id", "workspace_id", "environment_id"):
        rec = base_record()
        rec["review_run"][field] = rec["implementation"][field]
        found = problems(signed(rec, key), allowed)
        assert any(f"review_run.{field} is the implementation {field}" in p for p in found), field


def test_rejects_report_digest_change(signer):
    key, allowed = signer
    rec = base_record()
    rec["report"]["sha256"] = "0" * 64
    assert any("report.sha256 does not match" in p for p in problems(signed(rec, key), allowed))


def test_rejects_commit_that_is_not_the_expected_pr_head(signer):
    key, allowed = signer
    assert any("does not match the expected PR head" in p
               for p in problems(signed(base_record(), key), allowed, expected_commit="a" * 40))


def test_rejects_review_before_commit(signer):
    key, allowed = signer
    rec = base_record()
    rec["reviewed_at"] = "2000-01-01T00:00:00+00:00"
    assert any("before the reviewed commit" in p for p in problems(signed(rec, key), allowed))


def test_rejects_invalid_signature(signer):
    key, allowed = signer
    rec = signed(base_record(), key)
    rec["reviewer"]["provider"] = "different-provider"
    assert any("does not verify" in p for p in problems(rec, allowed))


def test_rejects_untrusted_principal(signer, tmp_path):
    key, _ = signer
    other = tmp_path / "other"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
    allowed = tmp_path / "other_allowed"
    allowed.write_text(f"someone-else {Path(str(other) + '.pub').read_text().strip()}\n", encoding="utf-8")
    assert any("does not verify" in p for p in problems(signed(base_record(), key), allowed))


def test_rejects_missing_separation_flag_and_missing_field(signer):
    key, allowed = signer
    rec = base_record()
    rec["separation"]["distinct_workspace"] = False
    assert any("separation.distinct_workspace must be true" in p for p in problems(signed(rec, key), allowed))
    rec = base_record()
    del rec["reviewer"]["tool"]
    assert any("reviewer.tool is required" in p for p in problems(signed(rec, key), allowed))


def test_requires_trust_root_and_rejects_identity_mismatch(signer):
    key, allowed = signer
    rec = signed(base_record(), key)
    assert any("no allowed-signers trust root" in p
               for p in review_attestation.verify_record(rec))
    rec = signed(base_record(), key)
    rec["signature"]["identity"] = "other@example"
    assert any("signature.identity must equal reviewer.principal" in p for p in problems(rec, allowed))


def test_payload_excludes_signature(signer):
    key, _ = signer
    rec = signed(base_record(), key)
    payload = review_attestation.canonical_payload(rec)
    assert b"BEGIN SSH SIGNATURE" not in payload
    assert b'"signature"' not in payload
    assert json.loads(payload)["reviewed_commit"] == HEAD


def test_rejects_binding_mismatch(signer):
    key, allowed = signer
    rec = signed(base_record(), key)
    assert any("binding.repository does not match" in p
               for p in problems(rec, allowed, repository="other/repo"))
    assert any("binding.pull_request does not match" in p
               for p in problems(rec, allowed, pull_request=PULL_REQUEST + 1))
    assert any("binding.base_sha does not match" in p
               for p in problems(rec, allowed, base_sha="c" * 40))
    assert any("work_id does not match" in p
               for p in problems(rec, allowed, work_id="UAO-X00-008"))


def test_rejects_binding_head_that_differs_from_reviewed_commit(signer):
    key, allowed = signer
    rec = base_record()
    rec["binding"]["head_sha"] = "c" * 40
    assert any("binding.head_sha does not match the reviewed commit" in p
               for p in problems(signed(rec, key), allowed))


def test_rejects_report_symlink_outside_repository(signer, tmp_path):
    key, allowed = signer
    outside = tmp_path / "outside.md"
    outside.write_text("outside the repository\n", encoding="utf-8")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "link.md").symlink_to(outside)
    rec = base_record()
    rec["report"] = {
        "path": "link.md",
        "sha256": hashlib.sha256(outside.read_bytes()).hexdigest(),
    }
    assert any("report.path escapes the repository root" in p
               for p in problems(signed(rec, key), allowed, root=root))


def test_rejects_review_timestamp_in_the_future(signer):
    key, allowed = signer
    rec = base_record()
    rec["reviewed_at"] = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).isoformat()
    assert any("reviewed_at is in the future" in p
               for p in problems(signed(rec, key), allowed))
