#!/usr/bin/env python3
"""Review attestation contract verifier (UAO-X00-007).

The status log's ``independent_review`` record is a structural gate.  It can
show that fields exist and that a commit is old enough, but it cannot show who
the reviewer was or that the review ran in a separate session.  This tool
verifies a stricter, signed attestation document alongside a review report.

What is checked here:

* the record has the documented shape and an APPROVED decision;
* the reviewed commit exists and matches an expected PR head when supplied;
* the record is bound to a repository, pull request, base SHA and head SHA, and
  the official CLI requires the caller to supply the expected values;
* the implementer name/email match the Git commit author, not a self-declared
  string;
* the review report exists, is repo-relative, resolves inside the repository
  root even through symlinks, and its SHA-256 matches;
* the review timestamp carries a timezone and is neither before the commit nor
  materially in the future;
* reviewer and implementation principals/sessions/workspaces differ and the
  separation flags are true;
* an SSH signature over the canonical record verifies against a caller-supplied
  allowed-signers trust root.

It does not prove the review was substantive, that the reviewer's account was
not shared, or that the report says what the record claims beyond its digest.
No DONE transition is made by this tool.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SHA40 = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
NAMESPACE = "uao-review"

TOP_KEYS = {
    "version", "work_id", "reviewer", "review_run", "implementation",
    "reviewed_commit", "binding", "report", "decision", "reviewed_at",
    "separation", "signature",
}
REVIEWER_KEYS = {"principal", "kind", "provider", "tool", "version"}
RUN_KEYS = {"session_id", "workspace_id", "environment_id"}
IMPLEMENTATION_KEYS = {
    "principal", "git_author_name", "git_author_email",
    "session_id", "workspace_id", "environment_id",
}
BINDING_KEYS = {"repository", "pull_request", "base_sha", "head_sha"}
REPORT_KEYS = {"path", "sha256"}
SEPARATION_KEYS = {
    "distinct_principal", "distinct_session", "distinct_workspace",
    "reviewer_cannot_modify",
}
SIGNATURE_KEYS = {"scheme", "identity", "value"}
REVIEWER_KINDS = {"agent", "human", "service"}


def canonical_payload(record: dict[str, Any]) -> bytes:
    """Canonical bytes signed by the reviewer (all fields except signature)."""
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _require_mapping(record: dict[str, Any], key: str, required: set[str], problems: list[str]) -> dict[str, Any]:
    value = record.get(key)
    if not isinstance(value, dict):
        problems.append(f"{key} must be an object")
        return {}
    for missing in sorted(required - set(value)):
        problems.append(f"{key}.{missing} is required")
    return value


def _git_author(root: Path, commit: str) -> tuple[str, str, int] | None:
    r = subprocess.run(
        ["git", "-C", str(root), "show", "-s", "--format=%an%x00%ae%x00%ct", commit],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        return None
    parts = r.stdout.strip().split("\x00")
    if len(parts) != 3 or not parts[2].isdigit():
        return None
    return parts[0], parts[1], int(parts[2])


def _verify_ssh_signature(record: dict[str, Any], allowed_signers: Path, problems: list[str]) -> None:
    signature = record.get("signature") or {}
    scheme = signature.get("scheme")
    identity = signature.get("identity")
    value = signature.get("value")
    reviewer = record.get("reviewer") or {}
    principal = reviewer.get("principal")

    if scheme != "ssh-ed25519":
        problems.append("signature.scheme must be ssh-ed25519")
    if not isinstance(value, str) or "BEGIN SSH SIGNATURE" not in value:
        problems.append("signature.value must contain an SSH signature")
    if not identity or identity != principal:
        problems.append("signature.identity must equal reviewer.principal")
    if not allowed_signers.is_file():
        problems.append("identity cannot be verified: allowed-signers file is missing")
    if problems:
        return

    with tempfile.TemporaryDirectory() as td:
        sig_path = Path(td) / "attestation.sig"
        sig_path.write_text(value, encoding="utf-8")
        try:
            r = subprocess.run(
                [
                    "ssh-keygen", "-Y", "verify",
                    "-f", str(allowed_signers),
                    "-I", str(principal),
                    "-n", NAMESPACE,
                    "-s", str(sig_path),
                ],
                input=canonical_payload(record),
                capture_output=True,
            )
        except OSError:
            problems.append("identity cannot be verified: ssh-keygen is unavailable")
            return
        if r.returncode != 0:
            problems.append("signature does not verify against the allowed signers trust root")


def verify_record(
    record: dict[str, Any],
    *,
    root: Path = ROOT,
    allowed_signers: Path | None = None,
    expected_commit: str | None = None,
    repository: str | None = None,
    pull_request: int | None = None,
    base_sha: str | None = None,
    work_id: str | None = None,
) -> list[str]:
    """Return every reason the attestation is not acceptable (empty means accepted)."""
    problems: list[str] = []

    for key in sorted(TOP_KEYS - set(record)):
        problems.append(f"{key} is required")
    for key in sorted(set(record) - TOP_KEYS):
        problems.append(f"unknown field {key}")
    if record.get("version") != 1:
        problems.append("version must be 1")
    if not isinstance(record.get("work_id"), str) or not record.get("work_id", "").strip():
        problems.append("work_id must be a non-empty string")
    if record.get("decision") != "APPROVED":
        problems.append("decision must be APPROVED")

    reviewer = _require_mapping(record, "reviewer", REVIEWER_KEYS, problems)
    review_run = _require_mapping(record, "review_run", RUN_KEYS, problems)
    implementation = _require_mapping(record, "implementation", IMPLEMENTATION_KEYS, problems)
    binding = _require_mapping(record, "binding", BINDING_KEYS, problems)
    report = _require_mapping(record, "report", REPORT_KEYS, problems)
    separation = _require_mapping(record, "separation", SEPARATION_KEYS, problems)
    signature = _require_mapping(record, "signature", SIGNATURE_KEYS, problems)

    if reviewer.get("kind") not in REVIEWER_KINDS:
        problems.append(f"reviewer.kind must be one of {sorted(REVIEWER_KINDS)}")
    for field in ("principal", "kind", "provider", "tool", "version"):
        if not isinstance(reviewer.get(field), str) or not reviewer.get(field, "").strip():
            problems.append(f"reviewer.{field} must be a non-empty string")
    for field in sorted(RUN_KEYS):
        if not isinstance(review_run.get(field), str) or not review_run.get(field, "").strip():
            problems.append(f"review_run.{field} must be a non-empty string")
    for field in sorted(IMPLEMENTATION_KEYS):
        if not isinstance(implementation.get(field), str) or not implementation.get(field, "").strip():
            problems.append(f"implementation.{field} must be a non-empty string")

    bound_repository = binding.get("repository")
    if not isinstance(bound_repository, str) or not REPOSITORY.match(bound_repository or ""):
        problems.append("binding.repository must be owner/repository")
    bound_pull_request = binding.get("pull_request")
    if isinstance(bound_pull_request, bool) or not isinstance(bound_pull_request, int) or bound_pull_request < 1:
        problems.append("binding.pull_request must be a positive integer")
    for field in ("base_sha", "head_sha"):
        value = binding.get(field)
        if not isinstance(value, str) or not SHA40.match(value or ""):
            problems.append(f"binding.{field} must be a full 40-hex commit id")

    if work_id is not None and record.get("work_id") != work_id:
        problems.append("work_id does not match the expected work item")
    if repository is not None and bound_repository != repository:
        problems.append("binding.repository does not match the expected repository")
    if pull_request is not None and bound_pull_request != pull_request:
        problems.append("binding.pull_request does not match the expected pull request")
    if base_sha is not None and binding.get("base_sha") != base_sha:
        problems.append("binding.base_sha does not match the expected base commit")

    for flag in sorted(SEPARATION_KEYS):
        if separation.get(flag) is not True:
            problems.append(f"separation.{flag} must be true")

    reviewer_principal = str(reviewer.get("principal") or "").casefold()
    implementation_principal = str(implementation.get("principal") or "").casefold()
    author_name = str(implementation.get("git_author_name") or "").casefold()
    author_email = str(implementation.get("git_author_email") or "").casefold()
    if reviewer_principal and reviewer_principal in {implementation_principal, author_name, author_email}:
        problems.append("reviewer principal is the implementer")
    if reviewer_principal and any(
        reviewer_principal == str(review_run.get(k) or "").casefold()
        for k in ("session_id", "workspace_id", "environment_id")
    ):
        problems.append("reviewer principal is reused as a review-run identifier")
    for key in sorted(RUN_KEYS):
        if str(review_run.get(key) or "").casefold() == str(implementation.get(key) or "").casefold():
            problems.append(f"review_run.{key} is the implementation {key}")

    commit = str(record.get("reviewed_commit") or "")
    if not SHA40.match(commit):
        problems.append("reviewed_commit must be a full 40-hex commit id")
        commit_time = None
    else:
        author = _git_author(root, commit)
        commit_time = None
        if author is None:
            problems.append("reviewed_commit does not exist in this repository")
        else:
            name, email, commit_time = author
            if implementation.get("git_author_name") != name:
                problems.append("implementation.git_author_name does not match the Git commit author")
            if implementation.get("git_author_email") != email:
                problems.append("implementation.git_author_email does not match the Git commit author")
    if binding.get("head_sha") != commit:
        problems.append("binding.head_sha does not match the reviewed commit")
    if expected_commit is not None and commit != expected_commit:
        problems.append("reviewed_commit does not match the expected PR head")

    report_path = str(report.get("path") or "")
    report_sha = str(report.get("sha256") or "")
    if not SHA256.match(report_sha):
        problems.append("report.sha256 must be a full 64-hex digest")
    target = Path(report_path)
    if not report_path or target.is_absolute() or ".." in target.parts:
        problems.append("report.path must be repo-relative")
    else:
        try:
            resolved = (root / target).resolve(strict=True)
        except (OSError, RuntimeError):
            problems.append("report.path does not exist")
        else:
            try:
                resolved.relative_to(root.resolve())
            except ValueError:
                problems.append("report.path escapes the repository root")
            else:
                if not resolved.is_file():
                    problems.append("report.path is not a file")
                elif SHA256.match(report_sha):
                    actual = hashlib.sha256(resolved.read_bytes()).hexdigest()
                    if actual != report_sha:
                        problems.append("report.sha256 does not match the review report")

    at = str(record.get("reviewed_at") or "")
    try:
        reviewed_at = dt.datetime.fromisoformat(at)
        if reviewed_at.tzinfo is None:
            problems.append("reviewed_at must include a timezone")
        elif commit_time is not None and int(reviewed_at.timestamp()) < commit_time:
            problems.append("reviewed_at is before the reviewed commit")
        elif reviewed_at > dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5):
            problems.append("reviewed_at is in the future")
    except ValueError:
        problems.append("reviewed_at must be ISO-8601 with timezone")

    if allowed_signers is None:
        problems.append("identity cannot be verified: no allowed-signers trust root supplied")
    else:
        _verify_ssh_signature(record, allowed_signers, problems)

    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a signed review attestation record")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="verify an attestation JSON file")
    check.add_argument("record", type=Path)
    check.add_argument("--allowed-signers", type=Path, required=True)
    check.add_argument("--repository", required=True, help="expected owner/repository")
    check.add_argument("--pull-request", type=int, required=True, help="expected pull request number")
    check.add_argument("--base-sha", required=True, help="expected pull request base commit")
    check.add_argument("--expected-commit", required=True, help="expected pull request head commit")
    check.add_argument("--work-id", required=True, help="expected Work ID")
    check.add_argument("--root", type=Path, default=ROOT)

    payload = sub.add_parser("payload", help="print canonical bytes for signing")
    payload.add_argument("record", type=Path)

    args = parser.parse_args(argv)
    try:
        record = json.loads(args.record.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read attestation: {exc}", file=sys.stderr)
        return 2
    if not isinstance(record, dict):
        print("ERROR: attestation must be a JSON object", file=sys.stderr)
        return 2

    if args.command == "payload":
        sys.stdout.buffer.write(canonical_payload(record))
        return 0

    problems = verify_record(
        record,
        root=args.root,
        allowed_signers=args.allowed_signers,
        expected_commit=args.expected_commit,
        repository=args.repository,
        pull_request=args.pull_request,
        base_sha=args.base_sha,
        work_id=args.work_id,
    )
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}")
        return 1
    print(f"attestation OK: {record.get('work_id')} {record.get('reviewed_commit')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
