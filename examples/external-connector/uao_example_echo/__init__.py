"""Example external connector, packaged separately from the kernel.

Implements ``invoke`` for ``echo`` and ``slow`` (the latter exists so a
contract test can prove timeout classification). Everything else is an
inherited default and is declared as such by
``ExampleEchoConnector.declared_features()`` -- health reports "unknown",
cancel returns False. Registration is explicit and fail-closed: trusted
host code calls ``register_protocol(ExampleEchoConnector)``; installing or
importing this package registers nothing.
"""
from __future__ import annotations

import asyncio
from typing import Any

from uao.adapters.base import Connector
from uao.core.types import ErrorCategory, InvocationContext, UAOError

OPERATIONS = ("echo", "slow")


class ExampleEchoConnector(Connector):
    protocols = ("example-echo-external",)

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        if operation == "echo":
            if not isinstance(input, dict) or "message" not in input:
                raise UAOError(ErrorCategory.INVALID_INPUT,
                               "echo requires an object with a 'message' field",
                               code="invalid_input", retryable=False)
            return {"echo": input["message"]}
        if operation == "slow":
            seconds = input.get("seconds", 1) if isinstance(input, dict) else 1
            await asyncio.sleep(float(seconds))
            return {"echo": "slow-done"}
        raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                       f"unknown operation {operation!r}",
                       code="unsupported_operation", retryable=False)


__all__ = ["ExampleEchoConnector", "OPERATIONS"]
