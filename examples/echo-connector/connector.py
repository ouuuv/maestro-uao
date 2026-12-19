"""Custom connector for 'example.echo' (UAO-P04-011 example, implemented).

Implement ``invoke`` for each declared operation, then run the generated
conformance test. Registration is explicit and fail-closed: import this
module and call ``register_protocol(ExampleEchoConnector)`` from trusted host code only --
generating or importing this file registers nothing by itself.
"""
from __future__ import annotations

from typing import Any

from uao.adapters.base import Connector
from uao.core.types import ErrorCategory, InvocationContext, UAOError

OPERATIONS = ('echo',)


class ExampleEchoConnector(Connector):
    protocols = ('example-echo',)

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        if operation not in OPERATIONS:
            raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                           f"unknown operation {operation!r}",
                           code="unsupported_operation", retryable=False)
        if not isinstance(input, dict) or "message" not in input:
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           "echo requires an object with a 'message' field",
                           code="invalid_input", retryable=False)
        return {"echo": input["message"]}
