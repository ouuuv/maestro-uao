# Coverage baseline — completion item 5 (2026-12-26)

Tree measured: `main` `d4e011d8bd1807926fa0935ee9ab0c8885b1a418` (local copy
`wt-completion-654`, before this branch's changes for the baseline; final
numbers below after the branch's tests). Environment: Python 3.12.3,
coverage.py 7.18.0 (pinned in `pyproject.toml` dev deps), SQLite only
(no `UAO_TEST_PG_DSN`), bwrap present but user namespaces unusable here,
no Chromium/Playwright, openssl present. Claim limit: OBSERVED for this
environment; PostgreSQL/bwrap/browser paths are covered only in CI jobs
(`distributed-postgres`, `ui-e2e`) and are **not** in these numbers.

Reproduce (full suite; the `fail_under` floor applies to this run only):

```bash
pip install -e ".[dev,postgres]"
PYTHONPATH=src coverage run -m pytest -q -rs
coverage report
coverage json -o coverage.json
```

## Baseline (unmodified main d4e011d)

`495 passed, 2 failed, 18 skipped, 1 xfailed, 1 error` — the 2 failures and
1 error are environment artifacts of that run (package not installed in the
venv, so subprocess tests could not import `uao`); with `PYTHONPATH=src`
they pass (final run below). Raw output: `baseline-pytest.txt`,
`baseline-coverage.txt`, `baseline-coverage.json`.

Total: **83.8%** line+branch (statements 85.9%, branches 77.3%;
10,475 statements / 1,480 missed; 3,370 branches / 765 missed).

Per directory (line+branch, baseline):

| directory | cover |
|---|---|
| src/uao (top-level modules) | 59.0% |
| src/uao/adapters | 83.4% |
| src/uao/api | 85.7% |
| src/uao/core | 88.3% |
| src/uao/distributed | 83.4% |
| src/uao/enterprise | 89.6% |
| src/uao/importer | 79.3% |
| src/uao/ot | 78.0% |
| src/uao/planning | 89.1% |
| src/uao/ui | 100% |

Lowest modules: `admin_cli.py` 41%, `cli.py` 47%, `ot/plc_sim.py` 54%,
`distributed/backup.py` 67%, `distributed/db.py` 68% (PostgreSQL paths
unmeasured locally), `distributed/controlplane.py` 69%.

Skips in the baseline run (18): PostgreSQL DSN absent (9), Playwright/
Chromium absent (4, CI `ui-e2e`), bwrap/user-namespaces unusable (5,
quarantine gate UNTESTED here). One strict xfail (C-003 leak-matrix row).

## Security paths measured uncovered, and what was added

- `distributed/secrets.py` 77.5%: hostile `__str__`, NaN/Infinity keys and
  values, post-normalization key collisions, token shapes in bytes/sets —
  now tested in `tests/security/test_silent_except_and_redaction.py`.
- `distributed/auth.py` 92.3%: site ABAC denial, cross-tenant 404,
  platform-admin tenant scoping — now tested (same file).
- `core/policy.py` broken-rule paths (lines 163-164) and approval
  expiry/scope binding — now tested (same file).
- Still uncovered locally by construction: PostgreSQL dialect paths in
  `db.py`/`controlplane.py`, bwrap sandbox execution in
  `adapters/process.py`, browser e2e, TLS peer-certificate failure in
  `distributed/http.py`. These need CI or a host with those facilities;
  they are declared, not claimed.

## Gate

`[tool.coverage.report] fail_under = 82` in `pyproject.toml` — below the
83.8% baseline so it catches regressions, not noise. A CI coverage job
needs workflow permission (owner/Kas pushes `.github/workflows`); until
then the gate is the documented local command in `CONTRIBUTING.md`.
Threshold choice is an executor assumption open to owner objection.

## Final run on this branch

`507 passed, 18 skipped, 1 xfailed` (same skips as baseline), total
**84.1%** line+branch
(10484 statements / 1446 missed;
3370 branches / 756 missed),
`coverage report` exit 0 against the `fail_under = 82` floor.
Raw: `final-pytest.txt`, `final-coverage.txt`, `final-coverage.json`.
Note: an earlier final attempt was destroyed mid-run by a shared
`/tmp` (tmpfs full / basetemp cleaned by a parallel run); the numbers
above are from the rerun with a private `--basetemp`.
