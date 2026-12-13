## Work IDs
<!-- Every PR maps to one or more Work IDs from spec/roadmap/ROADMAP_ACTIVE.csv -->
- 

## Summary

## Tests and evidence
- [ ] `pytest -q` (SQLite) — result:
- [ ] `UAO_TEST_PG_DSN=... pytest -q` (PostgreSQL) — result / not run:
- [ ] `python tools/roadmap.py check` and `python tools/traceability.py check`
- Evidence files under `TEST_EVIDENCE/`:

## Risk, compatibility, rollback
- [ ] Nothing existing was deleted (files, tests, APIs, data, history)
- [ ] Migrations are additive only
- [ ] No secrets, tokens, real endpoints or personal data
- [ ] Untested gates are explicitly marked untested
- Rollback plan:
