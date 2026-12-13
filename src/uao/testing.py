"""Contract testing for capabilities (gate INSPECTED -> TESTED)."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from .adapters.base import PROTOCOLS, Result
from .core.registry import CapabilityRegistry
from .core.schema import validate
from .core.types import ErrorCategory, InvocationContext, UAOError, new_id


@dataclass
class ContractCase:
    operation: str
    input: Any
    expect_error: str | None = None  # ErrorCategory value expected, if any
    expect_output: Any = None
    check: Any = None  # optional callable(output) -> bool


@dataclass
class ContractReport:
    key: str
    passed: int = 0
    failed: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failed and self.passed > 0

    def evidence(self) -> str:
        return f"contract-test {self.key}: {self.passed} passed, {len(self.failed)} failed"


async def contract_test(registry: CapabilityRegistry, key: str, cases: list[ContractCase],
                        timeout: float = 30) -> ContractReport:
    """Run cases directly against the connector (bypasses ACTIVE gate, used pre-activation)."""
    m = registry.manifest(key)
    cls = PROTOCOLS[m.protocol]
    conn = cls(m, factory=registry.factory(key))
    rep = ContractReport(key)
    try:
        for i, c in enumerate(cases):
            op = m.operations.get(c.operation)
            label = f"case[{i}] {c.operation}"
            if op is None:
                rep.failed.append(f"{label}: operation not declared")
                continue
            ctx = InvocationContext(new_id("trc_"), "contract-test", f"ct-{i}", "contract-test", 1,
                                    new_id(), None, "test")
            try:
                if op.input_schema and validate(c.input, op.input_schema):
                    raise UAOError(ErrorCategory.INVALID_INPUT, "input violates schema")
                out = await asyncio.wait_for(conn.invoke(c.operation, c.input, ctx), timeout)
                if isinstance(out, Result):
                    out = out.output
            except UAOError as e:
                if c.expect_error == e.category.value:
                    rep.passed += 1
                else:
                    rep.failed.append(f"{label}: unexpected error {e.category.value}: {e.safe_message[:120]}")
                continue
            except Exception as e:
                rep.failed.append(f"{label}: unclassified exception {type(e).__name__}")
                continue
            if c.expect_error:
                rep.failed.append(f"{label}: expected error {c.expect_error}, got success")
                continue
            errs = validate(out, op.output_schema) if op.output_schema else []
            if errs:
                rep.failed.append(f"{label}: output schema: {errs[0]}")
            elif c.expect_output is not None and out != c.expect_output:
                rep.failed.append(f"{label}: output mismatch")
            elif c.check is not None and not c.check(out):
                rep.failed.append(f"{label}: check failed")
            else:
                rep.passed += 1
    finally:
        await conn.close()
    return rep
