"""Connector SDK (UAO-DOC-04 §6).

Every integration -- agent, model, tool, HTTP API, MCP server, A2A agent,
CLI program or human -- implements this single contract. The orchestrator
never talks to anything else.
"""
from __future__ import annotations

import abc
import os
import re
from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable

from ..core.manifest import Manifest
from ..core.types import ErrorCategory, InvocationContext, UAOError, Usage


@dataclass(slots=True)
class Result:
    """Optional rich return value from :meth:`Connector.invoke`."""

    output: Any
    usage: Usage | None = None
    artifact_refs: list[str] | None = None
    needs_approval: bool = False


class Connector(abc.ABC):
    #: protocol identifiers this connector class serves (see ``PROTOCOLS``)
    protocols: tuple[str, ...] = ()

    def __init__(self, manifest: Manifest, *, factory: Callable[..., Any] | None = None,
                 secrets: "SecretResolver | None" = None):
        self.manifest = manifest
        self.factory = factory
        self.secrets = secrets or SecretResolver()
        self.usage = Usage()

    async def discover(self) -> dict[str, Any]:
        m = self.manifest
        return {"capability_id": m.capability_id, "version": m.version, "kind": m.kind.value,
                "operations": list(m.operations)}

    async def validate_config(self) -> list[str]:
        return []

    async def health(self) -> dict[str, Any]:
        return {"status": "ok"}

    @abc.abstractmethod
    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any | Result:
        ...

    async def stream(self, operation: str, input: Any, ctx: InvocationContext) -> AsyncIterator[Any]:
        yield await self.invoke(operation, input, ctx)

    async def cancel(self, execution_id: str) -> bool:
        return False

    async def get_status(self, execution_id: str) -> dict[str, Any]:
        return {"execution_id": execution_id, "status": "unknown"}

    async def close(self) -> None:
        return None

    def get_usage(self) -> Usage:
        return self.usage


class SecretResolver:
    """Resolves ``auth_profile`` *references* (never values) at call time.

    Supported reference forms: ``env:NAME``. Values are never logged, stored
    in the registry, or returned in errors.
    """

    def __init__(self, provider: Callable[[str], str | None] | None = None):
        self._provider = provider

    def resolve(self, ref: str | None) -> str | None:
        if not ref:
            return None
        if self._provider is not None:
            return self._provider(ref)
        if ref.startswith("env:"):
            val = os.environ.get(ref[4:])
            if val is None:
                raise UAOError(ErrorCategory.AUTHENTICATION, f"credential reference {ref!r} is not set",
                               code="credential_missing", retryable=False)
            return val
        raise UAOError(ErrorCategory.AUTHENTICATION, "unsupported credential reference",
                       code="credential_ref_invalid", retryable=False)


_REDACT = re.compile(r"(sk-[A-Za-z0-9_\-]{8,}|ghp_[A-Za-z0-9]{8,}|Bearer\s+[A-Za-z0-9._\-]+|"
                     r"AKIA[0-9A-Z]{16}|(?i:(?:api[_-]?key|token|password|secret)[\"']?\s*[:=]\s*[\"']?)[^\s\"',}]+)")


def redact(text: str) -> str:
    """Strip anything that looks like a credential from a message."""
    return _REDACT.sub("[REDACTED]", text)


PROTOCOLS: dict[str, type[Connector]] = {}


def register_protocol(cls: type[Connector]) -> type[Connector]:
    for p in cls.protocols:
        PROTOCOLS[p] = cls
    return cls
