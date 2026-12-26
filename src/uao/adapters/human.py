"""Human-in-the-loop capability: a person is a capability like any other.

Invoking it creates an inbox item; the call completes when someone submits a
response through the API/CLI (or times out)."""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from ..core.types import ErrorCategory, InvocationContext, UAOError, new_id
from .base import Connector, register_protocol


@dataclass(slots=True)
class HumanTask:
    id: str
    capability_key: str
    operation: str
    input: Any
    task_id: str
    workflow_id: str
    created_at: float = field(default_factory=time.time)
    status: str = "OPEN"
    response: Any = None
    responder: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}


class HumanInbox:
    def __init__(self) -> None:
        self._items: dict[str, HumanTask] = {}
        self._waiters: dict[str, asyncio.Future[Any]] = {}

    def open(self, item: HumanTask) -> asyncio.Future[Any]:
        self._items[item.id] = item
        fut = asyncio.get_running_loop().create_future()
        self._waiters[item.id] = fut
        return fut

    def submit(self, item_id: str, response: Any, responder: str) -> HumanTask:
        item = self._items[item_id]
        if item.status != "OPEN":
            raise ValueError(f"human task {item_id} is {item.status}")
        item.status, item.response, item.responder = "DONE", response, responder
        fut = self._waiters.pop(item_id, None)
        if fut and not fut.done():
            fut.set_result(response)
        return item

    def items(self, status: str | None = "OPEN") -> list[HumanTask]:
        return [i for i in self._items.values() if status is None or i.status == status]


GLOBAL_INBOX = HumanInbox()


@register_protocol
class HumanConnector(Connector):
    protocols = ("human", "human-inbox")

    def __init__(self, *a: Any, inbox: HumanInbox | None = None, **kw: Any):
        super().__init__(*a, **kw)
        self.inbox = inbox or (self.factory if isinstance(self.factory, HumanInbox) else GLOBAL_INBOX)

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        item = HumanTask(new_id("hum_"), self.manifest.key, operation, input, ctx.task_id, ctx.workflow_id)
        fut = self.inbox.open(item)
        op = self.manifest.operations.get(operation)
        timeout = ctx.remaining() or (op.timeout_seconds if op else 86400)
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            item.status = "EXPIRED"
            raise UAOError(ErrorCategory.TIMEOUT, "no human response before deadline", retryable=False) from None
