# Connector SDK guide

Every integration — agent, model, tool, HTTP API, MCP server, A2A agent,
CLI program, human — implements one contract: `uao.adapters.base.Connector`.
The orchestrator never talks to anything else. This guide is the external
developer's contract; the `python sdk-test` blocks below are executed
verbatim by `tests/test_completion_sdk.py`, so they cannot rot silently.

## The contract

Required: a `protocols` tuple of protocol names and `invoke(operation,
input, ctx)`. Everything else is optional with a **declared-absence
default** — never a fabricated success:

| Method | Default | Meaning |
|---|---|---|
| `discover()` | echoes the manifest identity | no live discovery ran |
| `validate_config()` | `[]` | no config check exists |
| `health()` | `{"status": "unknown"}` | no healthcheck ran; not `"ok"` |
| `stream()` | yields the single `invoke` result | not incremental |
| `cancel(id)` | `False` | nothing was cancelled |
| `get_status(id)` | `{"status": "unknown"}` | no executions tracked |
| `close()` | no-op | nothing to release |

`Connector.declared_features()` states, per method, `"implemented"` or
`"default"`, and every `contract_test` report names the inherited
defaults. A connector that implements only `invoke` therefore never looks
complete. `contract_test(..., require_explicit=("cancel",))` turns a named
default into a gate failure for capabilities whose contract really needs
it.

Errors are classified: raise `UAOError(ErrorCategory...., ...)`; an
unclassified exception fails the contract gate and is contained by the
runtime, but it is a defect in the connector. Credentials are references
only: resolve `self.manifest.auth_profile` through
`self.secrets.resolve(...)`, never log or return a credential value, and
note the resolver is fail-closed (operator allow-list; server secrets
never resolve through a manifest).

## Registration is explicit and fail-closed

Installing or importing a connector package registers nothing. Trusted
host code registers the class; a protocol already served by a different
class is a conflict, never a silent overwrite (that would hijack
execution and credential resolution for every capability on the
protocol). There is **no entry-point/package discovery** — whether to add
one is an owner decision, not assumed by this SDK. Likewise no public
compatibility policy is promised before 0.1.0 is tagged: the contract
above is what the current tree implements and tests.

```python sdk-test
import asyncio

from uao import parse_manifest
from uao.adapters.base import Connector, register_protocol, PROTOCOLS
from uao.core.registry import CapabilityRegistry
from uao.core.types import ErrorCategory, UAOError
from uao.testing import ContractCase, contract_test


class ShoutConnector(Connector):
    protocols = ("guide-shout",)

    async def invoke(self, operation, input, ctx):
        if operation != "shout":
            raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                           f"unknown operation {operation!r}", retryable=False)
        if not isinstance(input, dict) or "message" not in input:
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           "shout requires {'message': str}", retryable=False)
        return {"echo": str(input["message"]).upper()}


manifest = parse_manifest({
    "manifest_version": "1.0", "capability_id": "guide.shout",
    "name": "guide.shout", "description": "Guide example.",
    "kind": "tool", "version": "1.0.0", "publisher": "guide",
    "source": {"type": "internal"}, "protocol": "guide-shout",
    "operations": [{"name": "shout"}], "permissions": {},
    "resource_limits": {}, "risk_class": "low", "owner": "guide"})

# only invoke is implemented, and that is declared, not hidden
feats = ShoutConnector.declared_features()
assert feats["invoke"] == "implemented" and feats["cancel"] == "default"
assert asyncio.run(ShoutConnector(manifest).health())["status"] == "unknown"

register_protocol(ShoutConnector)
registry = CapabilityRegistry()
registry.register(manifest)
report = asyncio.run(contract_test(
    registry, manifest.key,
    [ContractCase("shout", {"message": "hi"}, expect_output={"echo": "HI"}),
     ContractCase("shout", {}, expect_error="INVALID_INPUT")],
    probe_stream=("shout", {"message": "hi"}), probe_cancel=True))
assert report.ok, report.failed
assert "cancel" in report.inherited_defaults
print(report.evidence())
print("sdk-example-ok")
```

## Packaging a connector separately

`examples/external-connector/` is a complete separate distribution
(`uao-example-echo`) that depends on `maestro-uao`, ships its manifest in
the package, and passes `contract_test` — probes, invoke, timeout,
classified error, stream/cancel probes, close — with no kernel change.
Its README gives the install commands; until maestro-uao is published to
an index, install the kernel from its wheel/source first and the example
with `--no-deps`.

## What the contract gate does not prove

`contract_test` probes `validate_config`/`health`/`discover` shape and
identity, invoke cases with schema checks, timeouts and error
classification, and (opt-in) stream/cancel honesty. It does **not** probe
authentication, per-kind isolation, or load behavior; those remain the
host's gates. A passing report with inherited defaults proves exactly
what it names — read `inherited_defaults` before trusting `ok`.
