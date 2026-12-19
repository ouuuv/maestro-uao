# UAO-P04-001 — Connector SDK protocol-registry integrity

## Gap (proven on `main` 994372a)
`register_protocol` overwrote `PROTOCOLS[name]` unconditionally. Demonstrated
locally: after importing the builtin connectors, registering a foreign class
with `protocols = ("python",)` silently replaced `PythonConnector`; a class
that is not a `Connector` at all and a class with empty `protocols` were also
accepted. The connector pool instantiates the registered class with each
capability's manifest, factory and `SecretResolver`, so a silent overwrite
hijacks execution and credential resolution for every capability using that
protocol — automatic trust the directive forbids (least privilege, no
connector inherits another's permissions).

## Change (`src/uao/adapters/base.py`, plus tests)
`register_protocol(cls, *, replace=False)` is now fail-closed and atomic:
- `cls` must be a concrete `Connector` subclass (abstract `invoke` refused);
- `protocols` must be a non-empty tuple of unique names matching
  `^[a-z0-9][a-z0-9._-]{0,63}$`;
- a name already served by a different class raises
  `SECURITY_BLOCK` / `protocol_conflict` and registers nothing (no partial
  registration when one of several names conflicts);
- re-registering the same class object is idempotent, but module reload
  is not: `importlib.reload(uao.adapters.python)` re-executes the module
  and creates a new `PythonConnector` class object, so the decorator
  raises `protocol_conflict` and the original registration stays in place
  (an earlier draft of this note wrongly implied reload was idempotent);
- trusted host code may substitute a connector only explicitly: define
  the replacement class without the auto-registering decorator and call
  `register_protocol(Cls, replace=True)`, or restart the process.

No lifecycle state, roadmap, traceability or status files touched;
UAO-P04-001 stays IN_PROGRESS. No capability is activated by registration.

## Tests
`tests/test_connector_sdk.py`: 17 cases (hijack refusal, atomicity, explicit
replace, idempotent same-object re-register, module-reload conflict plus
explicit `register_protocol(Cls, replace=True)` substitution in a subprocess,
doc-claim guard, new protocol, 8 invalid-name shapes, non-Connector,
abstract subclass). 15 of 17 fail on pre-change `main`; all pass after.
Full local suite and governance tools: see PR description.

## Limits
- `PROTOCOLS` remains a plain module dict; code already running in-process
  with import access can still mutate it directly. This closes the official
  SDK registration path, not in-process code execution — untrusted connectors
  still belong in process/sandbox isolation (P04-002/P08-005), never imported
  into the control plane.
- Conformance-lab breadth (P04-012: discover/health/validate_config checks in
  `contract_test`, timeout/cancel/stream probes per protocol) and the
  scaffolding template (P04-011) remain open.
