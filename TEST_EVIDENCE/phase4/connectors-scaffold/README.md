# UAO-P04-011 — connector scaffold evidence

Base: `main` 744d63d. Local: Python 3.12.3, isolated venv, SQLite,
single host. No GitHub write in this cycle; CI is the gate after push.

## What was added

- `src/uao/scaffold.py`: `render_connector_scaffold` /
  `write_connector_scaffold` generate `manifest.json` (validated with
  `parse_manifest` before emission), a fail-closed `Connector` subclass
  (`invoke` raises `not_implemented` / `unsupported_operation`), a
  P04-012 probe + `contract_test` skeleton, and a README checklist.
- Invalid capability IDs, protocol/operation names, kinds, owners, and
  non-`env:NAME` auth profiles are rejected; writing refuses to
  overwrite and checks all targets before the first write; generation
  and import register/activate nothing.
- `docs/CONNECTOR_SCAFFOLD.md` documents usage and limits.
- The four pre-existing pyflakes F401 warnings are fixed
  (`db.py` psycopg availability probe via `importlib.import_module`;
  three unused test imports removed).

## Verification (local, observed)

- `tests/test_connector_scaffold.py`: 12 tests — manifest parses,
  generated connector fails closed, nothing auto-registered, generated
  test compiles, 9 invalid-input cases rejected, overwrite refusal
  leaves destination untouched.
- Generated scaffold's own `test_connector.py` run standalone: 2 passed.
- Affected suites: 53 passed. Full suite: 312 passed, 18 skipped.
- `pyflakes src tests benchmarks`: clean (was 4 F401).
- Governance: roadmap active 164 items cycles=0; traceability
  90 requirements; status_log 74 entries, 0 derivable updates pending.

## Limits

Template only: the placeholder contract case expects
`UNSUPPORTED_OPERATION` and must be replaced with real cases. Roadmap
status of P04-011 is unchanged (no status files touched, avoiding
conflict with PR #21); no DONE claim.
