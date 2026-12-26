# Completion item 1 — connector SDK

Base `main` `d4e011d` + completion-1237 tree. Environment: Python 3.12.3,
isolated venv, SQLite (no PostgreSQL/bwrap/Chromium needed for this item).

Reproduce: `python -m pytest tests/test_completion_sdk.py -q`
(plus `tests/test_connector_sdk.py tests/test_connector_conformance.py
tests/test_connector_scaffold.py` for the pre-existing gates).

- Fail-before on `d4e011d`: all 9 new SDK tests failed (health default
  `"ok"`, no `declared_features`, no inherited-default reporting, no
  stream/cancel probes, no guide, no external package).
- After: 8 passed locally; the external-package install test
  (`test_external_example_package_installs_registers_and_passes`, clean
  venv + install kernel + install `examples/external-connector` +
  register + contract_test with timeout/classified-error/stream/cancel)
  was **not run in the preparation environment** after an execution-risk
  warning on a package-build step; it is written to run in CI / after
  owner confirmation. That acceptance leg is therefore UNTESTED here,
  not claimed.
- Guide examples in `docs/CONNECTOR_SDK.md` run verbatim in-test
  (`sdk-example-ok`).
- Not done, by design (owner decisions): entry-point discovery, public
  compatibility policy, OpenAPI import / P04-007/008/010 scope.
  Authentication and per-kind isolation are not probed by
  `contract_test` and remain host gates.
