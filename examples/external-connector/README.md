# uao-example-echo — external connector example

A connector packaged as its **own distribution**, outside the kernel tree
(`src/`). It depends on `maestro-uao`, ships its manifest inside the
package, and registers nothing on install or import: trusted host code
calls `register_protocol(ExampleEchoConnector)` explicitly.

```bash
pip install .            # into an environment that has maestro-uao
```

Until maestro-uao is published to an index, install the kernel first from
its source tree or built wheel, then this package with `--no-deps` (its
`maestro-uao` dependency is already satisfied by that install):

```bash
pip install /path/to/maestro_uao-0.1.0-py3-none-any.whl
pip install --no-deps examples/external-connector
```

Then register and contract-test it as in `docs/CONNECTOR_SDK.md`. The
end-to-end proof (clean venv, install, register, probes + invoke + timeout
+ classified error + stream/cancel probes + close, no core change) is
`tests/test_completion_sdk.py::test_external_example_package_installs_registers_and_passes`.

Declared limits: only `invoke` is implemented. `health` reports
`"unknown"`, `cancel` returns `False`, `stream` yields the single invoke
result — all named as inherited defaults in the contract report, not
hidden. There is no entry-point discovery; that policy is an owner
decision and is not assumed here.
