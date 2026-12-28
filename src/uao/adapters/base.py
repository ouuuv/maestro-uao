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


#: Optional contract methods with a base-class default. The default is a
#: declared absence, never a fabricated success: ``health`` reports
#: ``"unknown"`` (no healthcheck ran), ``cancel`` returns ``False`` (nothing
#: was cancelled), ``get_status`` reports ``"unknown"``, ``validate_config``
#: reports no problems *found by a check that does not exist*, ``stream``
#: yields the single ``invoke`` result, ``discover`` echoes the manifest,
#: and ``close`` releases nothing. Which of these a connector actually
#: implements is visible via :meth:`Connector.declared_features` and named
#: in every ``contract_test`` report (``inherited_defaults``), so a
#: connector that implements only ``invoke`` no longer looks complete.
OPTIONAL_METHODS = ("discover", "validate_config", "health", "stream",
                    "cancel", "get_status", "close")


class Connector(abc.ABC):
    #: protocol identifiers this connector class serves (see ``PROTOCOLS``)
    protocols: tuple[str, ...] = ()

    def __init__(self, manifest: Manifest, *, factory: Callable[..., Any] | None = None,
                 secrets: "SecretResolver | None" = None):
        self.manifest = manifest
        self.factory = factory
        self.secrets = secrets or SecretResolver()
        self.usage = Usage()

    @classmethod
    def declared_features(cls) -> dict[str, str]:
        """``{method: "implemented" | "default"}`` for the whole contract.

        "implemented" means the class (or an intermediate base other than
        :class:`Connector` itself) overrides the method; "default" means
        the base-class absence semantics above apply. This is a statement
        about the class, not a probe result: an override can still be
        wrong, which is what ``contract_test`` probes are for.
        """
        out = {"invoke": "implemented" if cls.invoke is not Connector.invoke else "default"}
        for name in OPTIONAL_METHODS:
            out[name] = ("implemented" if getattr(cls, name) is not getattr(Connector, name)
                         else "default")
        return out

    async def discover(self) -> dict[str, Any]:
        """Default: echo the manifest identity (no live discovery ran)."""
        m = self.manifest
        return {"capability_id": m.capability_id, "version": m.version, "kind": m.kind.value,
                "operations": list(m.operations)}

    async def validate_config(self) -> list[str]:
        """Default: no config check exists, so no problems are reported."""
        return []

    async def health(self) -> dict[str, Any]:
        """Default: ``"unknown"`` -- no healthcheck ran, so not ``"ok"``."""
        return {"status": "unknown", "detail": "no healthcheck implemented"}

    @abc.abstractmethod
    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any | Result:
        ...

    async def stream(self, operation: str, input: Any, ctx: InvocationContext) -> AsyncIterator[Any]:
        """Default: one chunk, the ``invoke`` result (not incremental)."""
        yield await self.invoke(operation, input, ctx)

    async def cancel(self, execution_id: str) -> bool:
        """Default: ``False`` -- nothing was cancelled. ``True`` may only be
        returned when the named execution was actually cancelled."""
        return False

    async def get_status(self, execution_id: str) -> dict[str, Any]:
        """Default: ``"unknown"`` -- the connector tracks no executions."""
        return {"execution_id": execution_id, "status": "unknown"}

    async def close(self) -> None:
        """Default: nothing to release."""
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


# A1378-H-014: redaction patterns. Heuristic by design (declared limit):
# a bare opaque value with no known shape and no naming context cannot
# be told from ordinary text. Order matters -- structured shapes first,
# then header lines, then key=value assignments -- and the assignment
# pattern refuses to re-consume an existing [REDACTED] marker so the
# header name survives for diagnosis.
_REDACT_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----"
    r".*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----|\Z)", re.S | re.I)
_REDACT_HEADER = re.compile(
    r"(?i)\b((?:set-)?cookie|authorization)([ \t]*:)[^\r\n]*")
# Password may itself contain "@": match greedily to the last "@" that
# is still followed by a host, so p@ss@host redacts whole while a URL
# with only a port (host:8443/path) or an "@" in the path does not.
_REDACT_DSN = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.\-]*://)[^\s/@:]*:[^\s/]*@"
    r"(?=[A-Za-z0-9.\-]+(?::\d+)?(?:[/?#\s]|$))")
_REDACT_SHAPES = re.compile(
    r"(sk-[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|"
    r"Bearer\s+[A-Za-z0-9._\-]+|Basic\s+[A-Za-z0-9+/]{8,}={0,2}|"
    r"AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]+)")
# The _ref suffix requires its separator: "secretref:llm" is a
# reference scheme, not an assignment of a secret value.
_REDACT_ASSIGN = re.compile(
    r"(?i:(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|"
    r"passwd|pwd|secret[_-]?access[_-]?key|secret|credential|"
    r"private[_-]?key|authorization|cookie|session(?:[_-]?id)?)"
    r"(?:[_-]ref)?[\"']?\s*[:=]\s*)"
    r"(?!\[REDACTED\])(?:\"[^\"]*(?:\"|$)|'[^']*(?:'|$)|[^\s\"',}]+)")


def redact(text: str) -> str:
    """Strip anything that looks like a credential from a message.

    Covers PEM private-key blocks (including a truncated block whose
    END line was cut from a snippet), DSN/URL userinfo passwords (the
    scheme and host stay for diagnosis), Cookie/Set-Cookie and
    Authorization header values, known token shapes, and
    ``name=value`` assignments for secret-named keys -- including
    ``*_ref`` names, whose free-text value cannot be told from the
    secret itself (structural dict redaction keeps a genuine
    reference such as ``vault://prod/key``).
    """
    text = _REDACT_PEM.sub("[REDACTED]", text)
    text = _REDACT_HEADER.sub(r"\1\2 [REDACTED]", text)
    text = _REDACT_DSN.sub(r"\1[REDACTED]@", text)
    text = _REDACT_SHAPES.sub("[REDACTED]", text)
    return _REDACT_ASSIGN.sub("[REDACTED]", text)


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
