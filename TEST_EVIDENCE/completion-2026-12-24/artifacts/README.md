# Completion item 2 — artifacts remainder (backup blobs + GC)

Base `main` `d4e011d` + completion-1237 tree. Environment: Python 3.12.3,
isolated venv; SQLite locally and PostgreSQL 16.2 (pgserver-bundled,
same host) for the pre-existing artifacts/backup suites.

Reproduce: `python -m pytest tests/distributed/test_completion_artifacts.py -q`
and with `UAO_TEST_PG_DSN=...` for
`tests/distributed/test_artifacts.py tests/distributed/test_backup_restore.py`.

- Fail-before: collection error (`collect_garbage` did not exist);
  backup was metadata-only.
- After: 9 new tests passed (blob-inclusive backup, byte-identical
  restore into an empty store, refusal with no store / missing blob /
  legacy metadata-only backup, crafted-manifest path rejection, GC
  dry-run + delete with referenced/fresh/other-tenant untouched,
  symlink non-following, explicit-grace requirement). Mutation check:
  disabling the GC reference check fails the GC test.
- Pre-existing suites on PostgreSQL: artifacts + backup/restore
  40 passed + CLI roundtrip passed with `PYTHONPATH=src` (in CI the
  package is installed, so the subprocess finds it).
- Not done, by design (owner decisions): retention duration (GC takes a
  required operator `grace_seconds`, no invented default), encryption
  at rest (BLK-04), object storage (BLK-01), delete/expiry API.
  A store directory whose tenant the DB does not know is never guessed
  at by the all-tenants sweep; pass `tenant_id` explicitly.

Update 2026-12-26 (owner decision 11, xuuux-voox): the retention duration
is decided -- 30 days by default. `collect_garbage` now defaults
`grace_seconds` to `DEFAULT_RETENTION_SECONDS = 30 * 24 * 3600`; an
explicit operator value still overrides it. The "no invented default"
note above records the state before that decision. Encryption at rest,
object storage and delete/expiry API remain owner decisions.
