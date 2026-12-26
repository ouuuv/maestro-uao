# Coverage baseline — completion item 5 (2026-12-26)

Tree measured: `main` `d4e011d8bd1807926fa0935ee9ab0c8885b1a418` (local copy
`wt-completion-654`, before this branch's changes for the baseline; final
numbers below after the branch's tests). Environment: Python 3.12.3,
coverage.py 7.18.0 (pinned in `pyproject.toml` dev deps), SQLite only
(no `UAO_TEST_PG_DSN`), bwrap present but user namespaces unusable here,
no Chromium/Playwright, openssl present. Claim limit: OBSERVED for this
environment; PostgreSQL/bwrap/browser paths are covered only in CI jobs
(`distributed-postgres`, `ui-e2e`) and are **not** in these numbers.

Reproduce (full suite; the ratchet gate applies to this run only):

```bash
pip install -e ".[dev,postgres]"
PYTHONPATH=src coverage run -m pytest -q -rs
coverage report
coverage json -o coverage.json
python tools/coverage_ratchet.py check
```

Measurement definition: `branch = true`, `source = ["src/uao"]` (76 files),
no `omit`/`exclude_lines` overrides in `pyproject.toml`; the only
exclusions are coverage.py defaults plus `# pragma: no cover` (21 excluded
lines). Three metrics are reported: line+branch combined
(`percent_covered`), statements (`percent_statements_covered`) and
branches (`percent_branches_covered`).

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

## Gate — owner decision 7 (2026-12-26): 82 rejected, ratchet instead

The owner (xuuux-voox) rejected the executor's `fail_under = 82` and
required coverage no lower than the current 86, or a ratchet that never
decreases. The 86 is the **statement** metric: main `d4e011d` measured
statements 85.8711% (display 86), combined line+branch 83.7848%, branches
77.2997%; this branch measures statements 86.1694%, combined 84.0840%,
branches 77.5964% (fresh run below). The combined number is not 86 and is
not presented as 86; dropping branch coverage to reach 86 would weaken
the measurement, so the ratchet alternative was implemented on all three
metrics:

- `tools/coverage_baseline.json` — machine-measured baseline written by
  `tools/coverage_ratchet.py update` from the fresh `coverage json`
  report (exact totals + counts + scope + coverage version + timestamp).
- Floors are the measured metrics truncated to 0.1 point
  (84.0 / 86.1 / 77.5; the statement floor is above the owner's 86).
  Exact-value ratcheting is provably flaky here: two full-suite runs on
  this tree measured combined 84.1057% (`final-coverage.json`, 507 passed)
  and 84.0840% (`ratchet-coverage.json`, 513 passed), trading the
  timing-dependent worker HTTP-426 lines (`worker.py:258-261`) against a
  harness branch (`harness.py` 248→258). The 0.1 band absorbs that
  measured noise; any drop below a floor fails.
- `tools/coverage_ratchet.py check` fails (exit 1) if any metric is below
  its floor, and fails closed on a missing/corrupt report or baseline, a
  line-only report, a report outside `src/uao`, or a hand-edited baseline
  whose floors are not the truncation of its recorded totals.
  `update` refuses any report whose floors would decrease (mixed moves
  included) and leaves the baseline byte-identical.
- `fail_under = 84.0` in `pyproject.toml` is only the combined floor for
  `coverage report`; the ratchet check is authoritative.
- Evidence (`ratchet-gate.txt`): fresh report passes; the earlier
  same-tree report passes; the unmodified-main report **fails** all three
  floors (83.7848/85.8711/77.2997) and `update` from it is refused.
  Fail-before/pass-after for the gate tests: `ratchet-fail-before.txt`
  (6 failed, tool absent) / `ratchet-pass-after.txt` (6 passed).
- A CI coverage job needs workflow permission; the owner pushes workflow
  changes himself (decision 7), so no `.github/workflows` change is in
  this branch. Until then the gate is the documented local command in
  `CONTRIBUTING.md`. Environment limit: a baseline measured without
  PostgreSQL/bwrap/Chromium is a floor for that environment's full-suite
  run; CI, which runs those paths, should measure at or above it, but
  that is UNTESTED until the owner's workflow runs it.

## Final runs on this branch

First final run: `507 passed, 18 skipped, 1 xfailed` (same skips as
baseline), combined **84.1057%**, statements 86.2076%, branches 77.5668%
(10484 statements / 1446 missed; 3370 branches / 756 missed).
Raw: `final-pytest.txt`, `final-coverage.txt`, `final-coverage.json`.
Note: an earlier final attempt was destroyed mid-run by a shared
`/tmp` (tmpfs full / basetemp cleaned by a parallel run); the numbers
above are from the rerun with a private `--basetemp`.

Ratchet run (after adding `tools/coverage_ratchet.py` +
`tests/test_coverage_ratchet.py`, which do not touch `src/uao`):
`513 passed, 18 skipped, 1 xfailed`, combined **84.0840%**, statements
86.1694%, branches 77.5964% (10484 statements / 1450 missed; 3370
branches / 755 missed; 21 excluded). This is the run the baseline in
`tools/coverage_baseline.json` was machine-generated from.
Raw: `ratchet-pytest.txt`, `ratchet-coverage.json`, `ratchet-gate.txt`.
