"""Core API role scopes (A238-C-003, ADR-0032).

A token in the core HTTP API carries an explicit scope set bound at
startup (``token:actor:tenant:scope+scope``). There is deliberately no
wildcard or ``admin`` scope and no cross-tenant token: the catalog below
is the whole vocabulary, every route maps to exactly one scope, and a
missing scope is a 403 with an audit event, never a silent pass.

Core entry points accept ``scopes`` explicitly from the HTTP layer and
re-check them (defence in depth: the route table is not the only gate).
``scopes=None`` is the documented trusted host/operator path -- in-process
host code already has full process access, exactly like ``tenant=None``
in the registry -- and is unreachable from any token. The anonymous
loopback principal (``local``) carries every scope by the ق-2(ب) model;
that residual is declared, not an absolute closure claim.
"""
from __future__ import annotations

from .types import ErrorCategory, UAOError

READ = "read"
INVOKE = "invoke"
CAPABILITY_WRITE = "capability:write"
CAPABILITY_ACTIVATE = "capability:activate"
#: A1378-C-003: creating an inspection evidence record is its own scope,
#: distinct from activating, so an operator can separate inspector from
#: activator. Approval records reuse ``approval:decide``.
CAPABILITY_INSPECT = "capability:inspect"
APPROVAL_DECIDE = "approval:decide"
STATS_READ = "stats:read"

#: The complete scope vocabulary. ``*`` and ``admin`` are not scopes and
#: refuse startup when they appear in a token entry.
ALL_SCOPES = frozenset({
    READ, INVOKE, CAPABILITY_WRITE, CAPABILITY_ACTIVATE, CAPABILITY_INSPECT,
    APPROVAL_DECIDE, STATS_READ,
})


def require_scope(scopes: frozenset[str] | None, required: str) -> None:
    """Raise ``scope_denied`` unless ``scopes`` carries ``required``.

    ``scopes=None`` is the trusted host path and passes; an explicit set
    (every token, including the anonymous local principal) must contain
    the scope. Callers emit the audit event before/around this check so
    the denial is attributed in their own vocabulary.
    """
    if scopes is not None and required not in scopes:
        raise UAOError(ErrorCategory.AUTHORIZATION,
                       f"missing required scope {required!r}",
                       code="scope_denied", retryable=False)
