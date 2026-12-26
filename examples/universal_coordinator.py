"""Universal-coordinator proof example: human + device + agent, one kernel.

Run (one command, no network, no install):

    PYTHONPATH=src python examples/universal_coordinator.py

A simulated pump (device), a stateful virtual agent and a human operator are
registered as three ordinary capabilities -- same manifest contract, same
registry, same workflow DAG, same event log.  No domain code lives in the
kernel (``src/uao/core``): everything pump/agent/operator-specific is in this
file, i.e. in the wrapper, which is exactly the identity claim being tested
(see ``docs/UNIVERSALITY_MATRIX.md``).

Flow:  device.read -> agent.assess -> human.decide -> device.setpoint
The setpoint task only runs when the human decision approves it
(``when`` condition in the plan); a rejection skips actuation entirely.

Delegation limits for the human decision (documented, enforced here):
  * Scope: the decision authorizes exactly one task in exactly one workflow
    run.  It is not a standing permission and cannot be replayed into
    another run -- the inbox item is consumed once (``submit`` on a
    non-OPEN item raises) and expires after ``timeout_seconds``.
  * Identity: the responder string is recorded on the inbox item.  In this
    in-process example the responder is simulated; in a served deployment
    the responder must come from the authenticated API actor
    (``token:actor:tenant:scope+scope``), never from a request body.  Known gap: the
    responder identity is NOT yet copied into the kernel event log (see
    ``docs/UNIVERSALITY_MATRIX.md``, gaps section).
  * Audit trail: every step emits hash-chained events; the example prints
    the event types and verifies the chain before exiting.
  * Authority: coordinating a human or a device grants no authority over
    either.  The device here is a local simulator; real OT stays behind
    the read-only-by-default gateway boundary (ADR-0010/0017, BLK-03).
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from uao import EventLog, HumanInbox, Orchestrator, VirtualAgent, quick_manifest

TENANT = "ops"
OPERATOR = "operator:amina"  # simulated responder; see delegation limits above


class PumpDevice:
    """Wrapper-side device simulator. The kernel sees only a capability."""

    def __init__(self) -> None:
        self.pressure_kpa = 640.0
        self.setpoint_kpa = 600.0
        self.actuations = 0

    def read(self, _inp: Any) -> dict[str, Any]:
        return {"device": "pump-7", "pressure_kpa": self.pressure_kpa,
                "setpoint_kpa": self.setpoint_kpa}

    def setpoint(self, inp: dict[str, Any]) -> dict[str, Any]:
        self.actuations += 1
        self.setpoint_kpa = float(inp["target_kpa"])
        return {"device": "pump-7", "setpoint_kpa": self.setpoint_kpa,
                "actuations": self.actuations}


class Assessor(VirtualAgent):
    """Stateful agent: remembers how many assessments it has made."""

    async def op_assess(self, inp: dict[str, Any], ctx: Any) -> dict[str, Any]:
        self.state["assessments"] = self.state.get("assessments", 0) + 1
        over = inp["pressure_kpa"] - inp["setpoint_kpa"]
        return {"over_pressure_kpa": over, "needs_action": over > 25.0,
                "recommended_target_kpa": inp["setpoint_kpa"] - 40.0,
                "assessments_by_this_agent": self.state["assessments"]}


def build(orch: Orchestrator, inbox: HumanInbox, pump: PumpDevice) -> None:
    common = dict(publisher="example", owner="example")
    orch.register(quick_manifest(
        "device.pump-7", kind="other", protocol="python",
        operations=[{"name": "read", "idempotent": True}, {"name": "setpoint"}],
        tags=["device", "site:plant-a", "qualification:calibrated"],
        permissions={"tenants": [TENANT]},
        resource_limits={"max_concurrent": 1},
        risk_class="medium", **common), pump)
    orch.register(quick_manifest(
        "agent.assessor", kind="agent", protocol="actor",
        operations=[{"name": "assess", "idempotent": True}],
        tags=["agent", "qualification:pressure-analysis"],
        permissions={"tenants": [TENANT]}, **common), Assessor)
    orch.register(quick_manifest(
        "human.operator", kind="human", protocol="human",
        operations=[{"name": "decide", "timeout_seconds": 30}],
        tags=["human", "role:operator", "site:plant-a",
              "qualification:licensed-operator"],
        permissions={"tenants": [TENANT]}, **common), inbox)


PLAN = {"tasks": [
    {"id": "sense", "capability": "device.pump-7", "operation": "read"},
    {"id": "assess", "capability": "agent.assessor", "operation": "assess",
     "actor": "assessor-plant-a",  # virtual-agent instance id
     "input": {"$ref": "sense.output"}},
    {"id": "decide", "capability": "human.operator", "operation": "decide",
     "input": {"question": "approve setpoint change?",
               "assessment": {"$ref": "assess.output"}}},
    {"id": "act", "capability": "device.pump-7", "operation": "setpoint",
     "when": {"eq": [{"$ref": "decide.output.approved"}, True]},
     "input": {"target_kpa": {"$ref": "assess.output.recommended_target_kpa"}}},
]}


async def _simulated_operator(inbox: HumanInbox, approve: bool) -> None:
    """Stand-in for a real operator answering through the API/CLI inbox."""
    while not inbox.items():
        await asyncio.sleep(0.005)
    item = inbox.items()[0]
    inbox.submit(item.id, {"approved": approve,
                           "reason": "within delegation limits" if approve
                           else "rejected by operator"}, OPERATOR)


async def run_scenario(approve: bool = True) -> dict[str, Any]:
    orch = Orchestrator()
    inbox, pump = HumanInbox(), PumpDevice()
    build(orch, inbox, pump)
    responder = asyncio.create_task(_simulated_operator(inbox, approve))
    run = await orch.run(PLAN, tenant=TENANT, actor="coordinator")
    if not responder.done():  # workflow ended before any human task opened
        responder.cancel()
    await asyncio.gather(responder, return_exceptions=True)
    tasks = run.to_dict(include_plan=False)["tasks"]
    events = list(orch.events)
    result = {
        "workflow_status": run.status.value,
        "sense": tasks["sense"]["output"],
        "assess": tasks["assess"]["output"],
        "decide": tasks["decide"]["output"],
        "act_status": tasks["act"]["status"],
        "act": tasks["act"].get("output"),
        "device_actuations": pump.actuations,
        "human_task": {k: inbox.items(status=None)[0].to_dict()[k]
                       for k in ("status", "responder", "operation")},
        "event_types": [e.type for e in events],
        "event_chain_verified": EventLog.verify(events),
    }
    await orch.close()
    return result


async def main() -> None:
    print(json.dumps(await run_scenario(approve=True), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(main())
