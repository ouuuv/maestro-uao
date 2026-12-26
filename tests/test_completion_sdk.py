"""Completion item 1 (connector SDK): silent defaults are declared, not hidden.

Acceptance (COMPLETION_1_7_PREP_2026-12-24 item 1): an external connector
package outside ``src/`` registers and passes ``contract_test`` (probes +
invoke + timeout + classified error + close) with no core change; negative
cases fail the gate; the silent-default decision is documented and tested;
``docs/CONNECTOR_SDK.md`` examples run verbatim in a test.
"""
import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from uao import Orchestrator, parse_manifest
from uao.adapters.base import PROTOCOLS, Connector
from uao.testing import ContractCase, contract_test

ROOT = Path(__file__).resolve().parents[1]


def _manifest(cid, protocol):
    return parse_manifest({
        "manifest_version": "1.0", "capability_id": cid, "name": cid, "description": cid,
        "kind": "tool", "version": "1.0.0", "publisher": "test",
        "source": {"type": "internal"}, "protocol": protocol,
        "operations": [{"name": "run"}], "permissions": {}, "resource_limits": {},
        "risk_class": "low", "owner": "test"})


@pytest.fixture
def register_fake():
    names = []

    def _register(cls):
        for p in cls.protocols:
            PROTOCOLS[p] = cls
            names.append(p)
        orch = Orchestrator()
        m = _manifest(f"{cls.protocols[0]}.tool", cls.protocols[0])
        orch.register(m)
        return orch, m.key

    yield _register
    for n in names:
        PROTOCOLS.pop(n, None)


def _fake(name, **overrides):
    async def invoke(self, op, inp, ctx):
        return {"text": "ok"}
    attrs = {"protocols": (name,), "invoke": invoke}
    attrs.update(overrides)
    return type(f"Fake_{name}", (Connector,), attrs)


CASE = [ContractCase("run", {}, expect_output={"text": "ok"})]


def test_default_health_is_unknown_not_ok():
    # No healthcheck implemented => "unknown", never a fabricated "ok".
    conn = _fake("sdk-health")(_manifest("sdk-health.tool", "sdk-health"))
    assert asyncio.run(conn.health())["status"] == "unknown"


def test_declared_features_distinguish_implemented_from_default():
    async def health(self):
        return {"status": "ok"}
    cls = _fake("sdk-feat", health=health)
    feats = cls.declared_features()
    assert feats["health"] == "implemented"
    assert feats["cancel"] == "default"
    assert feats["get_status"] == "default"
    assert feats["invoke"] == "implemented"


async def test_contract_report_names_inherited_defaults(register_fake):
    orch, key = register_fake(_fake("sdk-defaults"))
    rep = await contract_test(orch.registry, key, CASE)
    assert rep.ok
    assert "cancel" in rep.inherited_defaults
    assert "health" in rep.inherited_defaults
    assert "cancel" in rep.evidence()


async def test_require_explicit_fails_on_inherited_default(register_fake):
    orch, key = register_fake(_fake("sdk-strict"))
    rep = await contract_test(orch.registry, key, CASE, require_explicit=("cancel",))
    assert not rep.ok and any("cancel" in f for f in rep.failed)


async def test_require_explicit_rejects_unknown_method_name(register_fake):
    orch, key = register_fake(_fake("sdk-badname"))
    rep = await contract_test(orch.registry, key, CASE, require_explicit=("fly",))
    assert not rep.ok and any("fly" in f for f in rep.failed)


async def test_stream_and_cancel_probes_opt_in(register_fake):
    orch, key = register_fake(_fake("sdk-probes"))
    rep = await contract_test(orch.registry, key, CASE,
                              probe_stream=("run", {}), probe_cancel=True)
    assert rep.ok, rep.failed


async def test_cancel_probe_rejects_true_for_unknown_execution(register_fake):
    async def cancel(self, execution_id):
        return True  # claims it cancelled an execution that never existed
    orch, key = register_fake(_fake("sdk-liar", cancel=cancel))
    rep = await contract_test(orch.registry, key, CASE, probe_cancel=True)
    assert not rep.ok and any("cancel" in f for f in rep.failed)


def test_sdk_guide_exists_and_examples_run_verbatim(tmp_path):
    doc = ROOT / "docs" / "CONNECTOR_SDK.md"
    assert doc.exists(), "docs/CONNECTOR_SDK.md missing"
    text = doc.read_text(encoding="utf-8")
    blocks = []
    in_block = False
    for line in text.splitlines():
        if line.strip() == "```python sdk-test":
            in_block, cur = True, []
        elif in_block and line.strip() == "```":
            blocks.append("\n".join(cur))
            in_block = False
        elif in_block:
            cur.append(line)
    assert blocks, "no ```python sdk-test blocks in CONNECTOR_SDK.md"
    script = tmp_path / "sdk_examples.py"
    script.write_text("\n\n".join(blocks), encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run([sys.executable, str(script)], capture_output=True,
                          text=True, env=env, timeout=120, cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "sdk-example-ok" in proc.stdout


def test_external_example_package_installs_registers_and_passes(tmp_path):
    """examples/external-connector: separate distribution, no core change."""
    pkg = ROOT / "examples" / "external-connector"
    assert (pkg / "pyproject.toml").exists()
    venv = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=300)
    py = venv / "bin" / "python"
    env = dict(os.environ, PIP_DISABLE_PIP_VERSION_CHECK="1")
    # maestro-uao itself from the source tree, then the external package
    # with --no-deps (its maestro-uao dependency is the tree just installed;
    # there is no published distribution to resolve it from yet).
    for target in (str(ROOT), str(pkg)):
        cmd = [str(py), "-m", "pip", "install", "--quiet", "--no-deps", target]
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600)
        assert proc.returncode == 0, proc.stderr[-2000:]
    check = tmp_path / "check_external.py"
    check.write_text(
        "import asyncio, json\n"
        "from importlib import resources\n"
        "from uao.core.manifest import parse_manifest\n"
        "from uao.core.registry import CapabilityRegistry\n"
        "from uao.adapters.base import register_protocol\n"
        "from uao.testing import ContractCase, contract_test\n"
        "from uao_example_echo import ExampleEchoConnector\n"
        "manifest = parse_manifest(json.loads(\n"
        "    resources.files('uao_example_echo').joinpath('manifest.json')\n"
        "    .read_text(encoding='utf-8')))\n"
        "register_protocol(ExampleEchoConnector)\n"
        "reg = CapabilityRegistry(); reg.register(manifest)\n"
        "rep = asyncio.run(contract_test(reg, manifest.key, [\n"
        "    ContractCase('echo', {'message': 'hi'}, expect_output={'echo': 'hi'}),\n"
        "    ContractCase('echo', {}, expect_error='INVALID_INPUT'),\n"
        "    ContractCase('slow', {'seconds': 5}, expect_error='TIMEOUT'),\n"
        "] , timeout=0.5, probe_stream=('echo', {'message': 'hi'}), probe_cancel=True))\n"
        "print(rep.evidence(), rep.failed)\n"
        "assert rep.ok, rep.failed\n"
        "print('external-connector-ok')\n", encoding="utf-8")
    # run from an empty cwd so the source tree cannot leak onto sys.path
    proc = subprocess.run([str(py), str(check)], capture_output=True, text=True,
                          env=env, timeout=300, cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "external-connector-ok" in proc.stdout
