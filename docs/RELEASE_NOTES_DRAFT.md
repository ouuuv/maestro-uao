# Release notes — DRAFT (no tag exists; owner decision pending)

Status: draft prepared for an owner tag decision. **No tag** has been
created, nothing is published, and the package version `0.1.0` in
`pyproject.toml` is a package version, not a tagged release. Publication
channel (GitHub Release artifacts vs PyPI), artifact signing, and tag
timing/condition are owner decisions recorded as open in the completion
preparation; this draft assumes none of them.

## What this tree is

Maestro UAO: one logical core for registering and coordinating agents,
models, tools, and humans, with tenant-bound API tokens, a hash-chained
audit log, a distributed control plane/worker runtime (SQLite single-host
evaluation mode; PostgreSQL for multi-replica), a connector SDK with an
external-package example, content-addressed tenant artifacts with
blob-inclusive backup/restore and operator-policy garbage collection,
and a built sdist+wheel whose install-from-package smoke is checked by
`tools/release_check.py`.

## Honest limits (read before any tag)

- **Not production ready.** BLK-01..BLK-08 in `docs/BLOCKERS.md` remain
  open: no multi-host/HA proof (BLK-01/02/05/06), no real OT connectors
  or industrial-safety behavior (BLK-03, simulator only), no encryption
  at rest with production key management (BLK-04), no planner-quality
  proof with a real model (BLK-07), no human DONE acceptance (BLK-08).
- Role scopes for the core API (audit-238 **C-003**) are not in this
  tree; any valid token may register its own capability, and the
  loopback anonymous principal remains a declared residual.
- Exactly-once delivery is not claimed (at-least-once + idempotency
  keys). The PostgreSQL throughput ceiling (X10-007 part 3b) is measured
  only as far as `TEST_EVIDENCE/completion-2026-12-24/x10-007-3b/`
  states; a single-host number is not a capacity claim.
- No working model for coordinating a state agency or a state; that
  class is declared as a gap in `docs/UNIVERSALITY_MATRIX.md`.

## Migration notes

- Connector `health()` default changed from `{"status": "ok"}` to
  `{"status": "unknown"}`: a connector with no healthcheck no longer
  claims health. Overrides returning `"ok"` are unaffected.
- Backups that reference artifact blobs now require the artifact store
  (`--artifact-dir`); metadata-only backup/restore of artifact rows is
  refused unless explicitly opted into. Old backups without blobs need
  `--allow-missing-artifacts` to restore, knowingly dangling.

## Release gate checklist (GOVERNANCE.md)

Green CI on all declared Python versions; `EXECUTION_STATUS.md` updated;
changelog; migration notes (above); SBOM artifact and SHA-256 digests
from `tools/release_check.py`; untested-gates list (above). Tag only
when the owner decides, on the exact SHA whose package was built and
install-tested.
