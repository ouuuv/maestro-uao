"""UAO-P04-012: contract_test conformance probes (discover/health/config/timeout)."""
import asyncio

import pytest

from uao import Orchestrator, parse_manifest
from uao.adapters.base import PROTOCOLS, Connector
from uao.testing import ContractCase, contract_test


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
    attrs = {"protocols": (name,),
             "invoke": lambda self, op, inp, ctx: _ok()}
    attrs.update(overrides)
    return type(f"Fake_{name}", (Connector,), attrs)


async def _ok():
    return {"text": "ok"}


CASE = [ContractCase("run", {}, expect_output={"text": "ok"})]


async def test_legit_connector_passes_probes(register_fake):
    orch, key = register_fake(_fake("conf-legit"))
    rep = await contract_test(orch.registry, key, CASE)
    assert rep.ok and rep.passed == 1 and rep.failed == []


async def test_invalid_config_fails_closed(register_fake):
    async def validate_config(self):
        return ["missing endpoint"]
    orch, key = register_fake(_fake("conf-badcfg", validate_config=validate_config))
    rep = await contract_test(orch.registry, key, CASE)
    assert not rep.ok and any("validate_config" in f and "missing endpoint" in f for f in rep.failed)


async def test_validate_config_wrong_shape_fails(register_fake):
    async def validate_config(self):
        return "all good"  # not list[str]
    orch, key = register_fake(_fake("conf-cfgshape", validate_config=validate_config))
    rep = await contract_test(orch.registry, key, CASE)
    assert not rep.ok and any("validate_config" in f for f in rep.failed)


async def test_health_down_fails_closed(register_fake):
    async def health(self):
        return {"status": "down"}
    orch, key = register_fake(_fake("conf-down", health=health))
    rep = await contract_test(orch.registry, key, CASE)
    assert not rep.ok and any("health" in f and "down" in f for f in rep.failed)


async def test_health_wrong_shape_fails(register_fake):
    async def health(self):
        return "ok"
    orch, key = register_fake(_fake("conf-healthshape", health=health))
    rep = await contract_test(orch.registry, key, CASE)
    assert not rep.ok and any("health" in f for f in rep.failed)


async def test_discover_identity_mismatch_fails(register_fake):
    async def discover(self):
        return {"capability_id": "someone.else", "version": "1.0.0", "operations": ["run"]}
    orch, key = register_fake(_fake("conf-impostor", discover=discover))
    rep = await contract_test(orch.registry, key, CASE)
    assert not rep.ok and any("discover" in f and "someone.else" in f for f in rep.failed)


async def test_discover_operations_mismatch_fails(register_fake):
    async def discover(self):
        return {"capability_id": "conf-ops.tool", "operations": ["run", "undeclared"]}
    orch, key = register_fake(_fake("conf-ops", discover=discover))
    rep = await contract_test(orch.registry, key, CASE)
    assert not rep.ok and any("discover" in f and "operations" in f for f in rep.failed)


async def test_discover_foreign_shape_without_identity_passes(register_fake):
    # A2A cards / MCP tool lists carry no capability_id: shape-only, no forced schema.
    async def discover(self):
        return {"name": "agent", "skills": [{"id": "run"}]}
    orch, key = register_fake(_fake("conf-card", discover=discover))
    rep = await contract_test(orch.registry, key, CASE)
    assert rep.ok


async def test_probe_hang_times_out_with_diagnostic(register_fake):
    async def health(self):
        await asyncio.sleep(5)
        return {"status": "ok"}
    orch, key = register_fake(_fake("conf-hang", health=health))
    rep = await contract_test(orch.registry, key, CASE, timeout=0.2)
    assert not rep.ok and any("health" in f and "timeout" in f for f in rep.failed)


async def test_invoke_timeout_matches_expect_error(register_fake):
    async def invoke(self, op, inp, ctx):
        await asyncio.sleep(5)
        return {"text": "late"}
    orch, key = register_fake(_fake("conf-slow", invoke=invoke))
    rep = await contract_test(orch.registry, key,
                              [ContractCase("run", {}, expect_error="TIMEOUT")], timeout=0.2)
    assert rep.ok and rep.passed == 1


async def test_invoke_timeout_unexpected_is_classified(register_fake):
    async def invoke(self, op, inp, ctx):
        await asyncio.sleep(5)
        return {"text": "late"}
    orch, key = register_fake(_fake("conf-slow2", invoke=invoke))
    rep = await contract_test(orch.registry, key, CASE, timeout=0.2)
    assert not rep.ok and any("timeout" in f and "unclassified" not in f for f in rep.failed)


async def test_close_failure_is_reported_not_raised(register_fake):
    async def close(self):
        raise RuntimeError("close boom")
    orch, key = register_fake(_fake("conf-close", close=close))
    rep = await contract_test(orch.registry, key, CASE)
    assert not rep.ok and any("close" in f for f in rep.failed)


async def test_check_callable_raising_is_reported(register_fake):
    def check(out):
        raise ValueError("bad check")
    orch, key = register_fake(_fake("conf-check"))
    rep = await contract_test(orch.registry, key, [ContractCase("run", {}, check=check)])
    assert not rep.ok and any("check" in f for f in rep.failed)


async def test_no_cases_fails_with_diagnostic(register_fake):
    orch, key = register_fake(_fake("conf-empty"))
    rep = await contract_test(orch.registry, key, [])
    assert not rep.ok and any("no contract cases" in f for f in rep.failed)


async def test_invalid_expect_error_fails_without_invoking(register_fake):
    calls = []

    async def invoke(self, op, inp, ctx):
        calls.append(op)
        return {"text": "ok"}
    orch, key = register_fake(_fake("conf-expect", invoke=invoke))
    rep = await contract_test(orch.registry, key,
                              [ContractCase("run", {}, expect_error="NOT_A_CATEGORY")])
    assert not rep.ok and calls == [] and any("expect_error" in f for f in rep.failed)


async def test_unknown_protocol_is_reported_not_raised():
    orch = Orchestrator()
    m = _manifest("ghost.tool", "conf-ghost-protocol")
    orch.register(m)
    rep = await contract_test(orch.registry, m.key, CASE)
    assert not rep.ok and any("protocol" in f for f in rep.failed)


async def test_probes_can_be_disabled_explicitly(register_fake):
    async def health(self):
        return {"status": "down"}
    orch, key = register_fake(_fake("conf-noprobe", health=health))
    rep = await contract_test(orch.registry, key, CASE, probes=False)
    assert rep.ok  # explicit opt-out only; default is fail-closed
