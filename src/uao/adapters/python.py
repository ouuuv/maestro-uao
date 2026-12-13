"""In-process connectors: Python callables, objects and :class:`Agent` subclasses."""
from __future__ import annotations

import asyncio
import inspect
from typing import Any

from ..core.types import ErrorCategory, InvocationContext, UAOError
from .base import Connector, register_protocol


class Agent:
    """Convenience base class for in-process agents.

    Override :meth:`handle` or define ``async def op_<operation>(self, input, ctx)``.
    """

    async def handle(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        fn = getattr(self, f"op_{operation}", None)
        if fn is None:
            raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION, f"operation {operation!r} not supported",
                           retryable=False)
        res = fn(input, ctx)
        return await res if inspect.isawaitable(res) else res


@register_protocol
class PythonConnector(Connector):
    """Wraps a function, an object with per-operation methods, or an :class:`Agent`.

    CPU-bound synchronous functions can opt in to a worker thread with
    ``config: {"thread": true}`` so they never block the event loop.
    """

    protocols = ("python", "python-callable", "inproc")

    def __init__(self, *a: Any, **kw: Any):
        super().__init__(*a, **kw)
        target = self.factory
        if target is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                           f"no python factory bound for {self.manifest.key}", retryable=False)
        # A class is instantiated lazily (once per pooled connector).
        self.target = target() if inspect.isclass(target) else target
        self.threaded = bool(self.manifest.config.get("thread", False))

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        t = self.target
        if isinstance(t, Agent):
            return await t.handle(operation, input, ctx)
        if callable(t) and not hasattr(t, operation):
            fn = t
            args: tuple[Any, ...] = (input, ctx) if _arity(fn) >= 2 else (input,)
        else:
            fn = getattr(t, operation, None)
            if fn is None:
                raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                               f"operation {operation!r} not supported", retryable=False)
            args = (input, ctx) if _arity(fn) >= 2 else (input,)
        if inspect.iscoroutinefunction(fn):
            return await fn(*args)
        if self.threaded:
            return await asyncio.to_thread(fn, *args)
        res = fn(*args)
        return await res if inspect.isawaitable(res) else res


def _arity(fn: Any) -> int:
    try:
        params = [p for p in inspect.signature(fn).parameters.values()
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and p.default is p.empty]
        return len(params)
    except (TypeError, ValueError):
        return 1
