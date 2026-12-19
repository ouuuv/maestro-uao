# Connector scaffold (UAO-P04-011)

`uao.scaffold` generates a minimal custom-connector package:

```python
from uao.scaffold import write_connector_scaffold

write_connector_scaffold(
    "connectors/acme-echo", "acme.echo",
    protocol="acme-echo", operations=["echo", "ping"],
    auth_profile="env:ACME_API_KEY")  # reference only, never a value
```

Generated files:

| File | Purpose |
|---|---|
| `manifest.json` | Capability manifest, validated with `parse_manifest` before emission |
| `connector.py` | `Connector` subclass; `invoke` refuses (`not_implemented`) until implemented |
| `test_connector.py` | Probe + `contract_test` (P04-012) skeleton with a placeholder case |
| `README.md` | Implementation checklist |

Safety properties:

- Invalid capability IDs, protocol names, operation names, or auth
  references are rejected; a raw credential value is never accepted as
  `auth_profile` (only `env:NAME`).
- Writing refuses to overwrite any existing file and checks all targets
  before the first write, so a refusal leaves the destination untouched.
- Generating or importing a scaffold registers nothing and activates
  nothing. Registration stays explicit and fail-closed:
  `register_protocol(AcmeEchoConnector)` from trusted host code.

Limits: this is a starting template, not a working connector. The
placeholder contract case expects `UNSUPPORTED_OPERATION` from the
unimplemented stub and must be replaced with real cases; P04-011 remains
subject to review and its roadmap status is unchanged by this change.
