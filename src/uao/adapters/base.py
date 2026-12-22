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


#: Server-owned secrets that must never be sent to a caller-chosen
#: endpoint, even if an operator mistakenly allow-lists them.
SERVER_SECRET_ENV = frozenset({"UAO_API_TOKENS", "UAO_EVENT_HMAC_KEY"})


class SecretResolver:
    """Resolves ``auth_profile`` *references* (never values) at call time.

    Supported reference forms: ``env:NAME``. The manifest naming ``NAME``
    proves nothing -- the registrar writes the manifest and chooses the
    endpoint -- so an ``env:`` reference resolves only when the operator
    allow-lists the name in ``UAO_AUTH_ENV_ALLOWLIST``, and server-owned
    secrets (``UAO_API_TOKENS``, ``UAO_EVENT_HMAC_KEY``) never resolve
    through a manifest at all. A trusted host-code ``provider`` callable
    is the operator's own resolution path and is not filtered here.
    Values are never logged, stored in the registry, or returned in errors.
    """

    def __init__(self, provider: Callable[[str], str | None] | None = None):
        self._provider = provider

    def resolve(self, ref: str | None) -> str | None:
        if not ref:
            return None
        if self._provider is not None:
            return self._provider(ref)
        if ref.startswith("env:"):
            name = ref[4:]
            operator_allow = {x.strip() for x in
                              os.environ.get("UAO_AUTH_ENV_ALLOWLIST", "").split(",") if x.strip()}
            if name in SERVER_SECRET_ENV or name not in operator_allow:
                raise UAOError(ErrorCategory.SECURITY_BLOCK,
                               f"credential reference {ref!r} is not operator allow-listed",
                               code="credential_ref_not_allowlisted", retryable=False)
            val = os.environ.get(name)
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

_PROTOCOL_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def register_protocol(cls: type[Connector], *, replace: bool = False) -> type[Connector]:
    """Register ``cls`` as the connector class serving ``cls.protocols``.

    Registration is fail-closed and atomic: the class must be a concrete
    :class:`Connector` subclass declaring valid, unique protocol names, and
    a name already served by a *different* class is a conflict -- never a
    silent overwrite. The pool hands the registered class each capability's
    manifest, factory and :class:`SecretResolver`, so replacing a protocol
    (e.g. ``python`` or ``http-json``) would hijack execution and credential
    resolution for every capability using it. Trusted host code that really
    intends to substitute a connector must say so explicitly:
    ``register_protocol(Cls, replace=True)`` with ``Cls`` defined *without*
    the auto-registering decorator. Re-registering the same class object
    is idempotent, but module reload is not: ``importlib.reload()``
    re-executes the module and creates a new class object, so reloading a
    decorated connector module (e.g. ``uao.adapters.python``) raises
    ``protocol_conflict`` and leaves the original registration in place --
    substitute explicitly as above, or restart the process. On any
    refusal nothing is registered.
    """
    def invalid(msg: str) -> UAOError:
        return UAOError(ErrorCategory.INVALID_INPUT, msg,
                        code="protocol_invalid", retryable=False)

    if not (isinstance(cls, type) and issubclass(cls, Connector)):
        raise invalid(f"{getattr(cls, '__name__', cls)!r} is not a Connector subclass")
    if cls.__abstractmethods__:
        raise invalid(f"{cls.__name__} does not implement "
                      f"{', '.join(sorted(cls.__abstractmethods__))}")
    protocols = cls.protocols
    if not isinstance(protocols, tuple) or not protocols:
        raise invalid(f"{cls.__name__}.protocols must be a non-empty tuple of names")
    for p in protocols:
        if not isinstance(p, str) or not _PROTOCOL_NAME.fullmatch(p):
            raise invalid(f"invalid protocol name {p!r} on {cls.__name__}")
    if len(set(protocols)) != len(protocols):
        raise invalid(f"{cls.__name__}.protocols contains duplicates")
    if not replace:
        for p in protocols:
            existing = PROTOCOLS.get(p)
            if existing is not None and existing is not cls:
                raise UAOError(ErrorCategory.SECURITY_BLOCK,
                               f"protocol {p!r} is already served by {existing.__name__}; "
                               "refusing silent replacement (pass replace=True only from "
                               "trusted host code)",
                               code="protocol_conflict", retryable=False)
    for p in protocols:
        PROTOCOLS[p] = cls
    return cls
