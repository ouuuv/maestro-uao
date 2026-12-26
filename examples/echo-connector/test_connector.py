"""Conformance skeleton for 'example.echo' (UAO-P04-011/P04-012).

Replace the placeholder case with a real input/expected-output pair once
``invoke`` is implemented; the probes (validate_config/health/discover)
must pass before any invoke case runs.
"""
import asyncio
import json

import pytest
from pathlib import Path

from uao.core.manifest import parse_manifest
from uao.core.registry import CapabilityRegistry
from uao.adapters.base import register_protocol
from uao.testing import ContractCase, contract_test

from connector import ExampleEchoConnector

HERE = Path(__file__).parent


def test_manifest_parses_and_probes_pass():
    manifest = parse_manifest(json.loads((HERE / "manifest.json").read_text()))
    conn = ExampleEchoConnector(manifest)
    assert asyncio.run(conn.validate_config()) == []
    assert asyncio.run(conn.health())["status"] == "unknown"  # no healthcheck implemented
    discovered = asyncio.run(conn.discover())
    assert discovered["capability_id"] == manifest.capability_id
    assert discovered["operations"] == list(manifest.operations)


def test_contract():
    manifest = parse_manifest(json.loads((HERE / "manifest.json").read_text()))
    register_protocol(ExampleEchoConnector)
    registry = CapabilityRegistry()
    registry.register(manifest)
    report = asyncio.run(contract_test(
        registry, manifest.key,
        [ContractCase('echo', {"message": "hello"}, expect_output={"echo": "hello"}),
         ContractCase('echo', {}, expect_error="INVALID_INPUT")]))
    assert report.ok, report.failed
