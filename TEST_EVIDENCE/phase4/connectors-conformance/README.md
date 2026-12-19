# UAO-P04-012 — contract_test conformance probes (2026-12-19)

Gap proven on main `994372a`: a connector whose `validate_config` reported
errors, whose `health` returned `{"status": "down"}`, and whose `discover`
claimed a different `capability_id`/operations still passed `contract_test`
(`ok=True`) on invoke cases alone — the INSPECTED -> TESTED gate never
probed them. An invoke timeout was reported as "unclassified exception
TimeoutError" and could not satisfy `expect_error="TIMEOUT"`; a raising
`close()` crashed the gate instead of failing it.

Change (`src/uao/testing.py`): default-on probes before invoke cases —
`validate_config` must return `list[str]` and be empty, `health` must return
a dict with status `ok`/`unknown`, `discover` must return a non-empty dict
and, when it declares `capability_id`/`version`/`operations`, they must
match the manifest. Foreign discover shapes without identity fields (A2A
agent cards, MCP tool lists) are shape-checked only. Probe failure skips
invoke cases (no side effects against a misconfigured/misidentified
connector) and fails the report with diagnostics (redacted, truncated).
Timeouts classify as TIMEOUT; `close()`/check failures and unknown
protocols are reported, not raised; empty case lists and invalid
`expect_error` values fail with diagnostics. `probes=False` is an explicit
offline opt-out.

Tests: `tests/test_connector_conformance.py` — 17 cases, 15 fail on
pre-change main. Full local suite and governance results are in the PR body.

Limits: probes exercise the connector in-process; stream/cancel/auth and
per-protocol failure injection remain P04-012/P11-002 work. A discover or
health endpoint that is unreachable at contract-test time now fails the
gate (by design); use `probes=False` only for documented offline runs.
