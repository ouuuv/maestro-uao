"""UAO-P04-011: connector scaffold generation is valid and fail-closed."""
import asyncio
import importlib.util
import json
import sys

import pytest

from uao.adapters.base import PROTOCOLS, Connector
from uao.core.manifest import parse_manifest
from uao.core.types import UAOError
from uao.scaffold import render_connector_scaffold, write_connector_scaffold


def test_scaffold_manifest_parses_and_connector_fails_closed(tmp_path):
    written = write_connector_scaffold(
        tmp_path / "acme", "acme.echo", protocol="acme-echo",
        operations=["echo", "ping"], auth_profile="env:ACME_API_KEY")
    assert {p.name for p in written} == {
        "manifest.json", "connector.py", "test_connector.py", "README.md"}
    manifest = parse_manifest(json.loads((tmp_path / "acme/manifest.json").read_text()))
    assert manifest.capability_id == "acme.echo"
    assert list(manifest.operations) == ["echo", "ping"]
    assert manifest.auth_profile == "env:ACME_API_KEY"

    spec = importlib.util.spec_from_file_location(
        "acme_connector", tmp_path / "acme/connector.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    cls = module.AcmeEchoConnector
    assert issubclass(cls, Connector)
    assert cls.protocols == ("acme-echo",)
    # Generation/import registers nothing by itself.
    assert "acme-echo" not in PROTOCOLS
    conn = cls(manifest)
    assert asyncio.run(conn.validate_config()) == []
    assert asyncio.run(conn.discover())["operations"] == ["echo", "ping"]
    with pytest.raises(UAOError) as exc:  # unimplemented: refuse, never fake success
        asyncio.run(conn.invoke("echo", {}, None))
    assert exc.value.code == "not_implemented"
    with pytest.raises(UAOError) as exc:
        asyncio.run(conn.invoke("nope", {}, None))
    assert exc.value.code == "unsupported_operation"


def test_generated_test_compiles():
    files = render_connector_scaffold("acme.echo", protocol="acme-echo")
    compile(files["connector.py"], "connector.py", "exec")
    compile(files["test_connector.py"], "test_connector.py", "exec")
    assert "contract_test" in files["test_connector.py"]


@pytest.mark.parametrize("kwargs", [
    {"capability_id": "../escape", "protocol": "acme"},
    {"capability_id": "acme.echo", "protocol": "Bad Protocol"},
    {"capability_id": "acme.echo", "protocol": "acme", "operations": []},
    {"capability_id": "acme.echo", "protocol": "acme", "operations": ["run", "run"]},
    {"capability_id": "acme.echo", "protocol": "acme", "operations": ["Run"]},
    {"capability_id": "acme.echo", "protocol": "acme",
     "auth_profile": "sk-" + "live-" + "0" * 16},
    {"capability_id": "acme.echo", "protocol": "acme", "auth_profile": "env:lower"},
    {"capability_id": "acme.echo", "protocol": "acme", "kind": "not-a-kind"},
    {"capability_id": "acme.echo", "protocol": "acme", "owner": "  "},
])
def test_invalid_scaffold_inputs_rejected(kwargs):
    with pytest.raises(UAOError):
        render_connector_scaffold(**kwargs)


def test_write_refuses_overwrite_and_leaves_dest_untouched(tmp_path):
    dest = tmp_path / "acme"
    dest.mkdir()
    (dest / "connector.py").write_text("# mine\n")
    with pytest.raises(UAOError):
        write_connector_scaffold(dest, "acme.echo", protocol="acme-echo")
    assert (dest / "connector.py").read_text() == "# mine\n"
    assert not (dest / "manifest.json").exists()


def test_owner_must_be_plain_identifier():
    with pytest.raises(UAOError):
        render_connector_scaffold("acme.echo", protocol="acme", owner='x"}; import os #')
    files = render_connector_scaffold("acme.echo", protocol="acme", owner="team@example.com")
    assert json.loads(files["manifest.json"])["owner"] == "team@example.com"


def test_write_refuses_symlink_target(tmp_path):
    dest = tmp_path / "acme"
    dest.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("# outside\n")
    (dest / "connector.py").symlink_to(outside)
    with pytest.raises(UAOError):
        write_connector_scaffold(dest, "acme.echo", protocol="acme-echo")
    assert outside.read_text() == "# outside\n"


def test_generated_contract_test_is_xfail_until_implemented():
    files = render_connector_scaffold("acme.echo", protocol="acme-echo")
    assert "xfail" in files["test_connector.py"]
    assert "strict=True" in files["test_connector.py"]
