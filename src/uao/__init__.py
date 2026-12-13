"""Maestro UAO -- Universal Adaptive Orchestrator for agents, models and tools.

Quick start::

    import asyncio
    from uao import Orchestrator, quick_manifest

    async def main():
        orch = Orchestrator()
        orch.register(quick_manifest("upper", operations=[{"name": "run", "idempotent": True}]),
                      lambda x: x.upper())
        env = await orch.invoke("upper", "run", "hello")
        print(env.output)  # HELLO

    asyncio.run(main())
"""
from .adapters import (A2AConnector, Agent, Connector, HTTPJSONConnector, HumanConnector, HumanInbox,
                       MCPStdioConnector, OpenAIChatConnector, ProcessConnector, PythonConnector, Result,
                       SecretResolver, register_protocol)
from .core.actors import ActorRuntime, VirtualAgent
from .core.context import ContextEngine, MemoryResolver, Trust
from .core.events import Event, EventLog
from .core.manifest import Manifest, parse_manifest, quick_manifest
from .core.orchestrator import Orchestrator, OrchestratorConfig, WorkflowRun
from .core.plan import Plan, TaskSpec
from .core.policy import Effect, Layer, PolicyEngine, Rule
from .core.registry import CapabilityRegistry, Query
from .core.resilience import RetryPolicy
from .core.store import MemoryStore, SQLiteStore
from .core.types import (CapabilityKind, Envelope, ErrorCategory, ExecutionStatus, LifecycleState,
                         RiskClass, TaskStatus, UAOError, WorkflowStatus)

__version__ = "0.1.0"

__all__ = [
    "A2AConnector", "ActorRuntime", "Agent", "CapabilityKind", "CapabilityRegistry", "Connector",
    "ContextEngine", "Effect", "Envelope", "ErrorCategory", "Event", "EventLog", "ExecutionStatus",
    "HTTPJSONConnector", "HumanConnector", "HumanInbox", "Layer", "LifecycleState", "MCPStdioConnector",
    "Manifest", "MemoryResolver", "MemoryStore", "OpenAIChatConnector", "Orchestrator", "OrchestratorConfig",
    "Plan", "PolicyEngine", "ProcessConnector", "PythonConnector", "Query", "Result", "RetryPolicy",
    "RiskClass", "Rule", "SQLiteStore", "SecretResolver", "TaskSpec", "TaskStatus", "Trust", "UAOError",
    "VirtualAgent", "WorkflowRun", "WorkflowStatus", "parse_manifest", "quick_manifest", "register_protocol",
]
