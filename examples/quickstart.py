"""Maestro UAO quick start: a tool, a stateful virtual agent and a fan-out workflow.

Run:  PYTHONPATH=src python examples/quickstart.py
"""
import asyncio

from uao import Orchestrator, VirtualAgent, quick_manifest


class Counter(VirtualAgent):
    """One registered type, unlimited addressable instances (activated on demand)."""

    async def op_add(self, inp, ctx):
        self.state["n"] = self.state.get("n", 0) + inp.get("by", 1)
        return self.state["n"]


async def main() -> None:
    orch = Orchestrator()
    orch.register(quick_manifest("upper", operations=[{"name": "run", "idempotent": True}]),
                  lambda s: s.upper())
    orch.register(quick_manifest("square", operations=[{"name": "square", "idempotent": True}]),
                  lambda x: x * x)
    orch.register(quick_manifest("counter", kind="agent", protocol="actor",
                                 operations=[{"name": "add"}]), Counter)

    print((await orch.invoke("upper", "run", "hello")).output)

    # 1,000 distinct agent instances; only the hot ones occupy memory.
    await asyncio.gather(*(orch.invoke("counter", "add", {"by": 1}, actor_id=f"user-{i % 1000}")
                           for i in range(5000)))
    print("user-7 =", (await orch.invoke("counter", "add", {"by": 0}, actor_id="user-7")).output)

    run = await orch.run({"tasks": [
        {"id": "sq", "operation": "square", "for_each": {"$ref": "input.items"}, "input": "${item}"},
    ]}, inputs={"items": list(range(10))})
    print(run.status.value, run.to_dict(include_plan=False)["tasks"]["sq"]["output"])
    await orch.close()


if __name__ == "__main__":
    asyncio.run(main())
