"""Universal-coordinator proof: human + device + agent through one kernel.

The example under test lives in examples/ (wrapper), not in src/uao/core:
if this passes, the three classes were coordinated by the generic kernel
contract alone. See docs/UNIVERSALITY_MATRIX.md for what this does and
does not prove (state agency/state remain a declared gap, not covered).
"""
import importlib.util
from pathlib import Path

import pytest

from uao import HumanInbox, Orchestrator

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "universal_coordinator.py"
spec = importlib.util.spec_from_file_location("universal_coordinator", EXAMPLE)
uc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uc)


async def test_human_device_agent_one_workflow_approved():
    r = await uc.run_scenario(approve=True)
    assert r["workflow_status"] == "SUCCEEDED"
    assert r["sense"]["device"] == "pump-7"
    assert r["assess"]["needs_action"] is True
    assert r["decide"]["approved"] is True
    assert r["act_status"] == "SUCCEEDED"
    assert r["device_actuations"] == 1
    assert r["human_task"] == {"status": "DONE", "responder": uc.OPERATOR,
                               "operation": "decide"}
    assert r["event_chain_verified"] is True
    assert "workflow.submitted" in r["event_types"]


async def test_human_rejection_skips_device_actuation():
    r = await uc.run_scenario(approve=False)
    assert r["workflow_status"] == "SUCCEEDED"
    assert r["decide"]["approved"] is False
    assert r["act_status"] == "SKIPPED"
    assert r["device_actuations"] == 0
    assert r["event_chain_verified"] is True


async def test_device_capability_is_tenant_bound():
    orch = Orchestrator()
    uc.build(orch, HumanInbox(), uc.PumpDevice())
    ok = await orch.invoke("device.pump-7", "read", tenant=uc.TENANT)
    assert ok.output["device"] == "pump-7"
    denied = await orch.invoke("device.pump-7", "read", tenant="other-tenant")
    assert denied.output is None
    assert denied.status.value != "SUCCEEDED"
    await orch.close()


async def test_human_decision_is_single_use():
    inbox = HumanInbox()
    orch = Orchestrator()
    uc.build(orch, inbox, uc.PumpDevice())
    import asyncio
    task = asyncio.create_task(
        orch.invoke("human.operator", "decide", {"q": 1}, tenant=uc.TENANT))
    while not inbox.items():
        await asyncio.sleep(0.005)
    item = inbox.items()[0]
    inbox.submit(item.id, {"approved": True}, uc.OPERATOR)
    assert (await task).output == {"approved": True}
    with pytest.raises(ValueError):
        inbox.submit(item.id, {"approved": True}, uc.OPERATOR)
    await orch.close()
