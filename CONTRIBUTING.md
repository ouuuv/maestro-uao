# Contributing to Maestro UAO

## Ground rules

1. **Every change maps to a Work ID** from `spec/roadmap/ROADMAP_ACTIVE.csv` (e.g. `UAO-P06-005`, `UAO-X01-002`). Put it in the branch name, commit subject and PR description. New work is proposed by adding a row to `spec/roadmap/additions.csv` with a fresh, never-reused ID; run `python tools/roadmap.py build` and `check`.
2. **No deletion policy.** Do not delete files, tests, docs, branches, tags, CI jobs, features, data or history. Replace behaviour by adding the new path and keeping the old one as a documented legacy/deprecated path. No `git push --force`, no history rewriting, no destructive migrations. Unsafe behaviour is disabled by an auditable policy, not erased.
3. **Baseline is immutable.** `spec/baseline/` and `docs/architecture-package/` are byte-for-byte copies of the owner's package; corrections go into new, versioned files or ADRs.
4. **Never claim unmeasured results.** Benchmarks must ship code, command, environment and raw output. Untested infrastructure gates are marked "untested".

## Branches, commits, PRs

- `main` is protected: changes only via Pull Request with green required checks and resolved conversations.
- Branch names: `feat/<WORK-ID>-short-name`, `fix/<WORK-ID>-...`, `docs/<WORK-ID>-...`.
- Commit subject: `<WORK-ID>: imperative summary`. Small, focused commits.
- Fill in `.github/pull_request_template.md`: Work IDs, tests run, evidence, risk, rollback.
- No Developer Certificate of Origin (DCO) sign-off is required. By contributing you agree your contribution is licensed under Apache-2.0.

## Local checks

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,postgres]"
pytest -q                               # unit/contract/integration/distributed (SQLite)
UAO_TEST_PG_DSN=postgresql://... pytest -q   # same suites against PostgreSQL
python tools/roadmap.py check
python tools/traceability.py check
python tools/status_log.py check
ruff check src tests tools benchmarks examples   # rules/version pinned in pyproject.toml
PYTHONPATH=src coverage run -m pytest -q -rs && coverage report && coverage json -o coverage.json && python tools/coverage_ratchet.py check   # full suite only; ratchet floors in tools/coverage_baseline.json, never decrease (update only raises them)
```

## Security

Report vulnerabilities privately (see `SECURITY.md`). Never commit secrets, tokens, real endpoints or personal data; test fixtures must use placeholders such as `example.invalid`.
