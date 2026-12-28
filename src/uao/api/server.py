"""Minimal asyncio HTTP/1.1 JSON API (no dependencies).

Endpoints
---------
GET  /health                      liveness
GET  /stats                       orchestrator statistics
GET  /metrics                     Prometheus text
GET  /capabilities?kind=&tag=&state=&q=&offset=&limit=
GET  /capabilities/{key}
POST /capabilities                {"manifest": {...}}          -> DISCOVERED (external path)
POST /capabilities/{key}/state    {"to": "DISABLED", "reason": "..."}
POST /invoke                      {"capability"|"query", "operation", "input",
                                   "approval_id"?, "idempotency_key"?, "timeout"?}
POST /workflows                   {"plan": {...}, "inputs": {...}, "deadline": s}
GET  /workflows                   list
GET  /workflows/{id}              status + tasks
POST /workflows/{id}/cancel
POST /workflows/{id}/resume
GET  /approvals                   pending approvals
POST /approvals/{id}              {"grant": true}
GET  /events?n=100&type=&workflow=

Authentication: if ``UAO_API_TOKENS`` is set
(``token:actor:tenant:scope+scope,...``) every request must carry
``Authorization: Bearer <token>``; the actor, tenant and role scopes are
derived from the token, never from the request body. A body ``tenant``
naming a different tenant than the token's is refused 403 on /invoke and
/workflows; omitting it acts on the token's tenant. Every token entry must
be exactly four non-empty parts -- a malformed entry (including the old
three-part form, an unknown/duplicate scope, or ``*``/``admin``) refuses
startup instead of being silently dropped, and there is no
wildcard/cross-tenant token and no admin scope. Binding a non-loopback
host without tokens refuses to start (fail closed, C-001) unless
``allow_anonymous=True`` is passed explicitly; loopback without tokens
starts with a warning, actor ``"local"`` and the single tenant
``"default"``.

Role scopes (A238-C-003, ADR-0032): every route except ``/health`` maps
to exactly one scope -- ``read`` (capability/workflow/approval/event
reads), ``invoke`` (``/invoke``, workflow submit/cancel/resume),
``capability:write`` (register, disable/revoke), ``capability:activate``
(upward lifecycle transitions), ``approval:decide`` and ``stats:read``
(``/stats``, ``/metrics``). A token missing the route's scope gets 403
with a ``security.scope_denied`` audit event and no state change; the
core re-checks scopes at registration, transition, approval decision,
invoke and submit. Registration by token also enforces the protocol
risk floor (execution ``high``, gated network ``medium``, ``unassessed``
not registrable), so approval cannot be evaded by self-declared risk.
Granting/rotating scopes is the deployment operator's job (edit the
token config, restart; rotate by adding then removing an entry) -- there
is no grant API and no cross-tenant administrator. Declared residual:
the anonymous loopback principal ``local`` carries every scope under
the ق-2(ب) model, so C-003 closes in token mode, not absolutely.

Token expiry and rotation (F-005): an entry may carry an optional
``;exp=<unix-seconds>`` suffix (``token:actor:tenant;exp=1893456000``);
the token is valid iff ``now < exp`` and an expired token answers 401
exactly like an unknown one (only the audit reason, ``token_expired``,
distinguishes them). Entries without the suffix never expire. The suffix
is stripped before the colon split, so it composes unchanged with a
scoped entry form whose scope field contains ':' and '+'.
Rotation needs no downtime and no restart: old and new entries for the
same actor:tenant may coexist with different expiries (overlap), and with
``UAO_API_TOKENS_FILE`` (or ``tokens_file=``) the entries live in a file
(one entry per line, or comma-separated) that is re-read when it changes
on the running server; revoking a token is rewriting the file without
it. A malformed, empty or deleted replacement never falls back to
anonymous access and never locks out the last good set -- the last good
entries stay in force, the failure is logged and audited
(``token_reload_failed``), and a later good file is picked up again.
An already-expired entry is accepted in configuration (it simply never
authenticates), so a rotation file may keep listing the old token past
its expiry; a server whose tokens have all expired is still token-mode,
never anonymous ``local``. Setting both ``UAO_API_TOKENS`` and
``UAO_API_TOKENS_FILE``, or passing both ``tokens=`` and
``tokens_file=``, refuses startup as ambiguous. The tokens file holds
bearer credentials, so on POSIX a file with any group/world permission
bit (wider than 0600) refuses startup, and a rotation replacement that
widens the mode is rejected like any other bad replacement (last good
set stays in force) -- A121-F-008, fail closed. The documented escape
for deployments whose secret mount cannot be 0600 is
``allow_insecure_token_file_permissions=True`` (or
``UAO_API_ALLOW_INSECURE_TOKEN_FILE_PERMISSIONS=1``), which starts with
a warning instead; it waives the mode check only, never parsing.

Read/control paths after creation are tenant-filtered (A23-H-003): workflow
lists, events and pending approvals show only the token tenant's, and a
workflow or approval id belonging to another tenant answers 404 -- never
403 -- so its existence is not revealed; resume checks the tenant before
resuming.

High-risk ``/invoke`` approval (A200-M-01): the first call answers
``needs_approval`` with the server-issued ``approval_id`` in provenance;
after a different actor grants it via ``POST /approvals/{id}`` (default
grant TTL 3600s), the requester echoes the identical request with
``"approval_id": "<that id>"`` in the body and the grant is consumed
exactly once. The grant is bound to the token's tenant and actor,
capability@version, operation and the canonical request digest, so the
handle alone is not a bearer token: another actor, another tenant, or an
altered request is refused with a ``failed`` envelope carrying an
``approval_*`` code (HTTP 200, like other invoke outcomes; a cross-tenant
handle answers exactly as an unknown one). A retry presenting no handle
never consumes a grant -- it answers ``needs_approval`` with the standing
handle and creates no new pending approval. Presenting a handle for a
call that needs no approval is refused explicitly, never ignored and
executed. ``task_id`` in the body is not accepted as an approval scope
(it cannot consume a grant); only the server-issued handle can. A
malformed ``approval_id`` (non-string, wrong shape, over-long) is 400. Capabilities are a shared catalog: entries whose manifest
``permissions.tenants`` restricts them to other tenants are hidden (404 by
key). ``/stats`` in token mode returns only counts attributable to the
caller's tenant (visible capabilities, workflows, pending approvals);
the global operational aggregates (pool, inflight, queued, event
sequence, idempotency entries, by_state) are not tenant-attributable and
are omitted for token callers (A1378-M-001) -- only the anonymous
operator principal (loopback, or the explicit ``allow_anonymous``
escape) sees them. ``/metrics`` remains a global
aggregate with no tenant labels under the H-007 owner decision, gated
by ``stats:read``; per-tenant metrics would need tenant labels, a
separate change. A known route shape with a wrong method answers 405
with ``Allow`` (A1378-M-007); an unknown shape answers 404, and a wrong
method on another tenant's id answers the same 405 as a missing id, so
existence is not revealed. ``POST /workflows`` with ``"wait": true``
waits at most ``workflow_wait_timeout`` seconds (constructor /
``UAO_API_WORKFLOW_WAIT_TIMEOUT``, default 60; a per-request
``wait_timeout`` may ask for less, never more) and then answers 202
with the run's current status and ``wait_timed_out`` instead of holding
the connection unboundedly (A1378-M-004). ``/events?n=`` and
``/capabilities?limit=`` must be positive integers (400 otherwise;
values above the caps are clamped as before, A1378-M-006/M-008). The
Authorization scheme is case-insensitive (``bearer`` works); the token
value itself is exact and compared in constant time (A1378-M-009). A
caller-supplied ``/invoke`` ``timeout`` is capped at
``max_invoke_timeout`` (default 300 s, ``UAO_API_MAX_INVOKE_TIMEOUT``);
the manifest operation timeout is registrar-declared and not capped.
Capability lifecycle writes are owner-gated (A238-C-002, minimal RBAC):
registering binds ``owner_tenant`` from the token's tenant (never the
manifest's caller-declared ``owner`` label; built-in/local capabilities
registered by host code belong to tenant ``"default"``), and a state
change by a non-owner tenant -- or re-registering a key / new version of
a ``capability_id`` owned by another tenant -- is refused 403 with a
``*_denied`` audit event attributed to the owner tenant (visible in the
victim's ``/events``) and one to the attempting tenant; a capability
hidden from the attempting tenant by ``permissions.tenants`` answers a
state change 404 exactly as a missing key (audit event to the owner
only), matching the single-GET hiding. Execution stays
a shared catalog. There are still no API roles beyond this ownership:
any valid token can call every endpoint, subject to the tenant and
ownership checks above.

HTTP hardening (all limits are constructor parameters, each also settable
via the ``UAO_API_*`` environment variable of the same name in capitals;
invalid values refuse startup):

* Framing is strict and checked *before* authentication: any
  ``Transfer-Encoding`` header, with any value, is refused 400 (C-005 --
  chunked request bodies are not supported, so there is no second framing
  for a smuggled request to hide in); duplicate singleton headers
  (Content-Length, Authorization, Host, Origin, ...), a non-digit or
  negative Content-Length, obs-fold and other malformed header lines are
  refused 400. The connection is closed after such a refusal.
* Pre-auth size caps (C-009): request line 8 KiB (414), at most 100
  headers, each header line 8 KiB, header block 32 KiB total (431), body
  8 MiB (413). The stream reader limit is the line cap, not the body cap,
  so a header line is never buffered unboundedly.
* Read deadlines (A51-H02): request line 10 s, header block 10 s, body
  30 s -- each an overall deadline for the phase, so dribbling bytes does
  not extend it (slowloris is cut with 408). At most 256 concurrent
  connections; excess connections get 503 immediately.
* JSON is strict (C-008): ``NaN``/``Infinity``/``-Infinity`` literals and
  overflowing exponents (``1e999``) are refused 400, and the numeric
  fields ``timeout``/``deadline``/``ttl`` must be positive and finite.
* Auth-failure rate limit (A121-F-009): in token mode, failed
  authentication (missing, unknown or expired bearer) is counted per
  source address -- IPv6 sources bucketed by /64 so rotating the host
  part does not reset the budget. After ``auth_failure_limit`` failures
  (default 20) inside ``auth_failure_window_s`` (default 60 s), further
  failures from that source answer 429 with ``Retry-After`` and an
  ``auth_rate_limited`` audit event. A request carrying a valid token is
  never punished: it succeeds from a limited source exactly as from a
  fresh one, and its success does not reset the attacker's budget.
  ``/health`` is exempt (it never authenticates). Declared residual:
  sources behind one NAT/proxy address share a failure budget (valid
  requests are unaffected), and the limit is per-process memory.
* CSRF (A51-H03, A121-F-010): only the anonymous mode needs it -- bearer
  tokens are not ambient credentials, so a cross-site page cannot attach
  one and token-mode requests are not Origin-gated. The token-mode
  bypass is intended and bounded by possession: a cross-site request
  without a valid bearer (no header, an ambient cookie, a token in the
  query/body, an attacker Host under DNS rebinding) answers 401 with no
  side effect; only a caller who already holds the token passes, and a
  browser attaching a custom Authorization header cross-site forces a
  CORS preflight this server never answers affirmatively. In anonymous mode a mutating
  request (anything but GET/HEAD/OPTIONS) is refused 403 when
  ``Sec-Fetch-Site`` is ``cross-site`` (or ``same-site`` without a valid
  Origin), or when ``Origin`` is present and is not this server's own
  loopback origin (``http://127.0.0.1:<port>`` / ``http://localhost:<port>``
  / ``http://[::1]:<port>``) or an operator-allowlisted origin
  (``allowed_origins`` / ``UAO_API_ALLOWED_ORIGINS``). A request with no
  Origin and no Sec-Fetch-Site is a non-browser client and is allowed:
  browsers always send Origin on mutating fetches and form posts, while
  curl/SDK clients send neither -- refusing them would break the local
  API for no browser-attack gain. As DNS-rebinding defence, every
  anonymous mode (loopback-bound, or ``allow_anonymous`` on a non-loopback
  bind, where an attacker Host matching an attacker Origin proves nothing)
  also requires the ``Host`` header to name a loopback host (or
  ``allowed_hosts`` / ``UAO_API_ALLOWED_HOSTS``) on this port, for every
  method, and an ``Origin`` host must likewise be loopback or allowlisted.
* Every security rejection above (and 401s, tenant mismatches and
  idempotency conflicts) emits a ``security.http_rejected`` /
  ``security.idempotency_conflict`` audit event carrying only the reason
  code, status, method, path (no query) and peer address -- never header
  values or body content. Pre-auth rejections are attributed to tenant
  ``default`` (the tenant is not yet known). Error bodies are fixed safe
  strings with no internal detail.
"""
from __future__ import annotations

import asyncio
from collections import deque
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import sys
import time
import urllib.parse
from typing import Any, Callable, Iterable

from ..core.orchestrator import APPROVAL_ID_RE, Orchestrator
from ..core.registry import Query
from ..core.scopes import (ALL_SCOPES, APPROVAL_DECIDE, CAPABILITY_ACTIVATE,
                           CAPABILITY_WRITE, INVOKE, READ, STATS_READ)
from ..core.types import ErrorCategory, LifecycleState, UAOError

MAX_BODY = 8 * 1024 * 1024

_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Headers that must appear at most once: duplicates are framing/identity
# ambiguity (request smuggling, split credentials), never legitimate here.
_SINGLETON_HEADERS = frozenset({
    "content-length", "transfer-encoding", "authorization", "host",
    "origin", "sec-fetch-site", "idempotency-key", "content-type", "expect",
})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: Route -> required scope (C-003). Every documented route except
#: /health appears exactly once; the completeness guard in
#: tests/security/test_api_scopes.py pins this against the endpoint
#: list above, so a new route without a scope fails the suite.
ROUTE_SCOPES: dict[tuple[str, str], str] = {
    ("GET", "/stats"): STATS_READ,
    ("GET", "/metrics"): STATS_READ,
    ("GET", "/capabilities"): READ,
    ("GET", "/capabilities/{key}"): READ,
    ("POST", "/capabilities"): CAPABILITY_WRITE,
    ("POST", "/capabilities/{key}/state"): CAPABILITY_ACTIVATE,  # or write, by target state
    ("POST", "/invoke"): INVOKE,
    ("POST", "/workflows"): INVOKE,
    ("GET", "/workflows"): READ,
    ("GET", "/workflows/{id}"): READ,
    ("POST", "/workflows/{id}/cancel"): INVOKE,
    ("POST", "/workflows/{id}/resume"): INVOKE,
    ("GET", "/approvals"): READ,
    ("POST", "/approvals/{id}"): APPROVAL_DECIDE,
    ("GET", "/events"): READ,
}

_DOWNWARD_STATES = frozenset({"DISABLED", "REVOKED", "QUARANTINED",
                              "REJECTED", "DEPRECATED", "ARCHIVED"})


def required_scope(method: str, parts: list[str],
                   data: dict[str, Any] | None = None) -> str | None:
    """The scope a route requires, or None for /health and unknown
    routes (which answer 404 as before, after authentication).

    The state route's scope depends on the target state: downward/safety
    transitions take ``capability:write`` (turning a capability off must
    not wait for an activator), upward ones ``capability:activate``. An
    unparseable target state maps to None so the handler answers its
    usual 400 instead of a scope refusal masking the bad input.
    """
    if parts == ["stats"] or parts == ["metrics"]:
        return STATS_READ
    if parts == ["capabilities"]:
        return READ if method == "GET" else CAPABILITY_WRITE
    if len(parts) == 2 and parts[0] == "capabilities":
        return READ
    if len(parts) == 3 and parts[0] == "capabilities" and parts[2] == "state":
        to = (data or {}).get("to")
        if to in _DOWNWARD_STATES:
            return CAPABILITY_WRITE
        if to in {st.value for st in LifecycleState}:
            return CAPABILITY_ACTIVATE
        return None
    if parts == ["invoke"]:
        return INVOKE
    if parts == ["workflows"]:
        return INVOKE if method == "POST" else READ
    if len(parts) == 2 and parts[0] == "workflows":
        return READ
    if len(parts) == 3 and parts[0] == "workflows" and parts[2] in ("cancel", "resume"):
        return INVOKE
    if parts == ["approvals"]:
        return READ
    if len(parts) == 2 and parts[0] == "approvals":
        return APPROVAL_DECIDE
    if parts == ["events"]:
        return READ
    return None


def _core_gated(method: str, parts: list[str]) -> bool:
    """Routes whose scope the core enforces after the ownership/tenant
    hiding check (state transitions, approval decisions), so another
    tenant's or a hidden id still answers 404 as a missing one."""
    return (len(parts) == 3 and parts[0] == "capabilities"
            and parts[2] == "state") or (
            len(parts) == 2 and parts[0] == "approvals" and method == "POST")


_QUERY_INT_RE = re.compile(r"^[0-9]+$")


def _query_int(raw: str) -> int | None:
    """Strict decimal query integer, or None. ``int()`` alone accepts
    ``+5``, ``1_0`` and non-ASCII digits; a pagination parameter has one
    spelling (A1378-M-006/M-008). Absurd lengths refuse, not clamp."""
    if len(raw) > 18 or not _QUERY_INT_RE.match(raw):
        return None
    return int(raw)


def _allowed_methods(parts: list[str]) -> tuple[str, ...] | None:
    """Methods a known route shape accepts, or None for an unknown shape
    (404). A known shape with any other method is 405 + Allow
    (A1378-M-007), decided on path shape alone -- before scope and
    tenant checks -- so it reveals nothing about any id in the path."""
    if parts in (["health"], ["stats"], ["metrics"], ["events"], ["approvals"]):
        return ("GET",)
    if parts in (["capabilities"], ["workflows"]):
        return ("GET", "POST")
    if len(parts) == 2 and parts[0] in ("capabilities", "workflows"):
        return ("GET",)
    if len(parts) == 3 and parts[0] == "capabilities" and parts[2] == "state":
        return ("POST",)
    if parts == ["invoke"]:
        return ("POST",)
    if len(parts) == 3 and parts[0] == "workflows" and parts[2] in ("cancel", "resume"):
        return ("POST",)
    if len(parts) == 2 and parts[0] == "approvals":
        return ("POST",)
    return None


class Principal:
    """Actor, tenant and role scopes bound to one bearer token."""

    __slots__ = ("actor", "tenant", "scopes")

    def __init__(self, actor: str, tenant: str, scopes: frozenset[str]):
        self.actor, self.tenant, self.scopes = actor, tenant, scopes


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    if not host:
        return False  # "" binds all interfaces, it is not loopback
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _Reject(Exception):
    """A security/framing rejection: fixed status, safe body, audit reason."""

    def __init__(self, status: int, reason: str, message: str):
        super().__init__(message)
        self.status, self.reason, self.message = status, reason, message


def _env_number(name: str, default: float, cast: type) -> Any:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return cast(default)
    try:
        return cast(raw)
    except ValueError:
        raise ValueError(f"{name} must be a number, got {raw!r}") from None


def _check_limit(name: str, value: Any, lo: float, hi: float) -> Any:
    # Range comparison alone rejects NaN/Infinity/huge ints; math.isfinite
    # would raise OverflowError on a huge int instead of refusing startup.
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not lo <= value <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}, got {value!r}")
    return value


#: Largest accepted ``;exp=`` value (9999-12-31T23:59:59Z). Anything beyond
#: is a typo (e.g. milliseconds pasted as seconds), not a real expiry.
_MAX_TOKEN_EXP = 253402300799


def _parse_token_entry(entry: str) -> tuple[str, int | None]:
    """Split one token entry into (entry, expires_at | None).

    The optional ``;exp=<unix-seconds>`` suffix is stripped *before* any
    colon split, so it composes with entry forms whose later fields
    contain ':' or '+' (the scoped form). Any other ';' parameter, a
    duplicate, or a non-digit / out-of-range value refuses startup:
    a silently ignored expiry would be a token that never dies.
    """
    if not isinstance(entry, str) or not entry:
        raise ValueError(
            "invalid API token entry: expected 'token:actor:tenant' with "
            "three non-empty parts and no wildcard tenant, optionally "
            "suffixed ';exp=<unix-seconds>' (UAO_API_TOKENS / tokens=...)")
    head, sep, suffix = entry.partition(";")
    if not sep:
        return entry, None
    if not head or ";" in suffix or not suffix.startswith("exp="):
        raise ValueError(
            "invalid API token entry: the only accepted suffix is a single "
            "';exp=<unix-seconds>' (UAO_API_TOKENS / tokens=...)")
    raw = suffix[4:]
    if not raw.isdigit() or not raw.isascii() or len(raw) > 12:
        raise ValueError(
            "invalid API token expiry: expected ';exp=<unix-seconds>' as "
            "plain decimal digits (UAO_API_TOKENS / tokens=...)")
    exp = int(raw)
    if not 0 < exp <= _MAX_TOKEN_EXP:
        raise ValueError(
            "invalid API token expiry: ';exp=' must be a unix time in "
            f"seconds between 1 and {_MAX_TOKEN_EXP}")
    return head, exp


def _parse_token_entries(
        entries: Iterable[str]) -> dict[str, tuple[Principal, int | None]]:
    """{token: (Principal, expires_at | None)}; malformed refuses.

    Entries are ``token:actor:tenant:scope+scope`` (ADR-0032), optionally
    suffixed ``;exp=<unix-seconds>`` (F-005). Multiple entries may share
    one actor:tenant (rotation overlap); one token value may appear only
    once, whatever its expiry.
    """
    tokens: dict[str, tuple[Principal, int | None]] = {}
    for entry in entries:
        head, exp = _parse_token_entry(entry)
        # Exactly four parts: capability scopes contain ':' themselves
        # (capability:write), so the scope field is everything after the
        # third colon, '+'-joined. Split only the first three.
        fields = head.split(":", 3)
        if len(fields) != 4 or not all(fields) or fields[2] == "*":
            raise ValueError(
                "invalid API token entry: expected exactly "
                "'token:actor:tenant:scope+scope' with four non-empty "
                "parts and no wildcard tenant, optionally suffixed "
                "';exp=<unix-seconds>' (UAO_API_TOKENS / tokens=...); "
                "the old three-part form is refused")
        token, actor, tenant, scope_field = fields
        if token.lower() in ("<generate-a-random-token>", "change-me"):
            raise ValueError(
                "example API token value refused: generate a fresh random "
                "secret instead of deploying the documented placeholder "
                "(A1378-M-020)")
        scopes = scope_field.split("+")
        if (not all(scopes) or len(set(scopes)) != len(scopes)
                or not set(scopes) <= ALL_SCOPES):
            raise ValueError(
                "invalid API token scopes: expected '+'-joined scopes "
                f"from {sorted(ALL_SCOPES)} with no duplicates and no "
                "'*'/admin wildcard in "
                "'token:actor:tenant:scope+scope' "
                "(UAO_API_TOKENS / tokens=...)")
        if token in tokens:
            raise ValueError(
                "duplicate API token entry: expected one "
                "'token:actor:tenant:scope+scope' entry per token")
        tokens[token] = (Principal(actor, tenant, frozenset(scopes)), exp)
    return tokens


def _read_token_file(
        path: str, allow_insecure_permissions: bool = False,
) -> dict[str, tuple[Principal, int | None]]:
    """Parse a tokens file: one entry per line, or comma-separated.

    Blank lines are ignored; there is no comment syntax (a '#' line is a
    malformed entry and refuses, rather than being silently skipped).
    An empty file refuses: it is never anonymous mode. On POSIX a file
    with any group/world permission bit refuses too (A121-F-008): it
    holds bearer tokens, and warn-and-continue left them readable by
    every local account. ``allow_insecure_permissions`` is the explicit
    documented escape (secret mounts that cannot be 0600); it downgrades
    the refusal to a warning and waives nothing else. The mode is read
    from the opened descriptor, so the check binds to the file actually
    parsed, not to a path swapped between stat and open.
    """
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            mode = os.fstat(fd).st_mode
            with os.fdopen(fd, encoding="utf-8") as fh:
                fd = -1  # fdopen owns the descriptor now
                text = fh.read()
        finally:
            if fd >= 0:
                os.close(fd)
    except OSError as e:
        raise ValueError(f"cannot read API tokens file {path!r}: {e}") from None
    if os.name == "posix" and mode & 0o077:
        if not allow_insecure_permissions:
            raise ValueError(
                f"API tokens file {path!r} is group/world-accessible "
                f"(mode {mode & 0o777:o}); it holds bearer tokens, "
                "chmod 600 it or pass "
                "allow_insecure_token_file_permissions=True explicitly")
        logging.getLogger("uao.api").warning(
            "API tokens file %r is group/world-accessible (mode %o); "
            "it holds bearer tokens, chmod 600 it "
            "(allow_insecure_token_file_permissions escape in force)",
            path, mode & 0o777)
    entries = [e.strip() for chunk in text.splitlines()
               for e in chunk.split(",") if e.strip()]
    if not entries:
        raise ValueError(
            f"API tokens file {path!r} contains no token entries; an "
            "empty file is not anonymous mode")
    return _parse_token_entries(entries)


class APIServer:
    def __init__(self, orch: Orchestrator, host: str = "127.0.0.1", port: int = 8700,
                 tokens: Iterable[str] | None = None, allow_anonymous: bool = False,
                 *, max_body: int | None = None, max_headers: int | None = None,
                 max_request_line: int | None = None, max_header_line: int | None = None,
                 max_headers_total: int | None = None,
                 request_line_timeout: float | None = None,
                 header_timeout: float | None = None, body_timeout: float | None = None,
                 max_connections: int | None = None,
                 allowed_origins: Iterable[str] | None = None,
                 allowed_hosts: Iterable[str] | None = None,
                 read_timeout: float | None = None,
                 write_timeout: float | None = None,
                 tokens_file: str | None = None,
                 allow_insecure_token_file_permissions: bool | None = None,
                 auth_failure_limit: int | None = None,
                 auth_failure_window_s: float | None = None,
                 workflow_wait_timeout: float | None = None,
                 max_invoke_timeout: float | None = None,
                 clock: Callable[[], float] | None = None,
                 monotonic: Callable[[], float] | None = None):
        self.orch = orch
        self.host, self.port = host, port
        # Hardening limits: explicit argument > UAO_API_* env > default.
        self.max_body = _check_limit("max_body", max_body if max_body is not None
                                     else _env_number("UAO_API_MAX_BODY", MAX_BODY, int),
                                     1024, 1 << 31)
        self.max_headers = _check_limit("max_headers", max_headers if max_headers is not None
                                        else _env_number("UAO_API_MAX_HEADERS", 100, int),
                                        1, 10_000)
        self.max_request_line = _check_limit(
            "max_request_line", max_request_line if max_request_line is not None
            else _env_number("UAO_API_MAX_REQUEST_LINE", 8192, int), 256, 1 << 20)
        self.max_header_line = _check_limit(
            "max_header_line", max_header_line if max_header_line is not None
            else _env_number("UAO_API_MAX_HEADER_LINE", 8192, int), 256, 1 << 20)
        self.max_headers_total = _check_limit(
            "max_headers_total", max_headers_total if max_headers_total is not None
            else _env_number("UAO_API_MAX_HEADERS_TOTAL", 32768, int), 1024, 1 << 22)
        self.request_line_timeout = _check_limit(
            "request_line_timeout", request_line_timeout if request_line_timeout is not None
            else _env_number("UAO_API_REQUEST_LINE_TIMEOUT", 10.0, float), 0.01, 3600)
        self.header_timeout = _check_limit(
            "header_timeout", header_timeout if header_timeout is not None
            else _env_number("UAO_API_HEADER_TIMEOUT", 10.0, float), 0.01, 3600)
        self.body_timeout = _check_limit(
            "body_timeout", body_timeout if body_timeout is not None
            else _env_number("UAO_API_BODY_TIMEOUT", 30.0, float), 0.01, 3600)
        self.max_connections = _check_limit(
            "max_connections", max_connections if max_connections is not None
            else _env_number("UAO_API_MAX_CONNECTIONS", 256, int), 1, 100_000)
        if allowed_origins is None:
            allowed_origins = [o for o in os.environ.get(
                "UAO_API_ALLOWED_ORIGINS", "").split(",") if o.strip()]
        self.allowed_origins = frozenset(self._normalise_origin(o) for o in allowed_origins)
        if allowed_hosts is None:
            allowed_hosts = [h for h in os.environ.get(
                "UAO_API_ALLOWED_HOSTS", "").split(",") if h.strip()]
        self.allowed_hosts = frozenset(h.strip().lower().rstrip(".") for h in allowed_hosts)
        self._connections = 0
        # read_timeout/write_timeout: coarse aliases (audit-238 C-004);
        # read_timeout bounds every read phase when given.
        if read_timeout is not None:
            _check_limit("read_timeout", read_timeout, 0.01, 3600)
            self.request_line_timeout = self.header_timeout = self.body_timeout = float(read_timeout)
        self.write_timeout = float(_check_limit(
            "write_timeout", write_timeout if write_timeout is not None else 30.0, 0.01, 3600))
        self._clock = clock if clock is not None else time.time
        self._monotonic = monotonic if monotonic is not None else time.monotonic
        # A121-F-008 escape: explicit argument > env > refuse. Only an
        # unambiguous 1/true opens it; anything else set in the env is a
        # configuration error, not a silent yes or no.
        if allow_insecure_token_file_permissions is None:
            raw_escape = os.environ.get(
                "UAO_API_ALLOW_INSECURE_TOKEN_FILE_PERMISSIONS", "")
            if raw_escape.strip().lower() in ("", "0", "false"):
                allow_insecure_token_file_permissions = False
            elif raw_escape.strip().lower() in ("1", "true"):
                allow_insecure_token_file_permissions = True
            else:
                raise ValueError(
                    "UAO_API_ALLOW_INSECURE_TOKEN_FILE_PERMISSIONS must be "
                    "1/true or 0/false")
        self._allow_insecure_token_file_permissions = bool(
            allow_insecure_token_file_permissions)
        # A121-F-009 per-source auth-failure budget.
        self.auth_failure_limit = int(_check_limit(
            "auth_failure_limit",
            auth_failure_limit if auth_failure_limit is not None
            else _env_number("UAO_API_AUTH_FAILURE_LIMIT", 20, int),
            1, 100_000))
        self.auth_failure_window_s = float(_check_limit(
            "auth_failure_window_s",
            auth_failure_window_s if auth_failure_window_s is not None
            else _env_number("UAO_API_AUTH_FAILURE_WINDOW_S", 60.0, float),
            0.01, 86_400))
        self._auth_failures: dict[str, deque[float]] = {}
        # A1378-M-004: cap on POST /workflows "wait": true. A per-request
        # wait_timeout may ask for less, never more than this cap.
        self.workflow_wait_timeout = float(_check_limit(
            "workflow_wait_timeout",
            workflow_wait_timeout if workflow_wait_timeout is not None
            else _env_number("UAO_API_WORKFLOW_WAIT_TIMEOUT", 60.0, float),
            0.01, 3600))
        # A1378-M-004 sibling: a caller-supplied /invoke timeout may not
        # hold a connection unboundedly either; the manifest operation
        # timeout (registrar-declared) is not capped here.
        self.max_invoke_timeout = float(_check_limit(
            "max_invoke_timeout",
            max_invoke_timeout if max_invoke_timeout is not None
            else _env_number("UAO_API_MAX_INVOKE_TIMEOUT", 300.0, float),
            0.01, 3600))
        # Token source: exactly one of tokens= / tokens_file= / the two
        # environment variables. Two sources at once is ambiguous about
        # which set rotation edits, so it refuses startup. An explicit
        # tokens= still overrides the environment, as before.
        env_file = os.environ.get("UAO_API_TOKENS_FILE", "")
        if tokens is not None and tokens_file is not None:
            raise ValueError(
                "ambiguous API token source: pass tokens= or tokens_file=, "
                "not both")
        if tokens is None and tokens_file is None and env_file \
                and os.environ.get("UAO_API_TOKENS", ""):
            raise ValueError(
                "ambiguous API token source: set UAO_API_TOKENS or "
                "UAO_API_TOKENS_FILE, not both")
        self._tokens_file = tokens_file if tokens_file is not None else (
            env_file if tokens is None and env_file else None)
        self._tokens_stamp: tuple[int, int, int, int, bytes] | None = None
        if self._tokens_file is not None:
            # Initial load failure refuses startup (fail closed); only a
            # later bad replacement keeps the last good set (see reload).
            self.tokens = _read_token_file(
                self._tokens_file,
                self._allow_insecure_token_file_permissions)
            self._tokens_stamp = self._stamp_tokens_file()
        elif tokens is None:
            env = os.environ.get("UAO_API_TOKENS", "")
            self.tokens = _parse_token_entries(env.split(",") if env else [])
        else:
            self.tokens = _parse_token_entries(list(tokens))
        # Token mode is a configuration fact, not "some token is currently
        # unexpired": an all-expired set must never degrade to anonymous.
        self._token_mode = bool(self.tokens)
        expired = sum(1 for _, exp in self.tokens.values()
                      if exp is not None and self._clock() >= exp)
        if expired:
            logging.getLogger("uao.api").warning(
                "%d of %d configured API token(s) are already expired and "
                "will not authenticate", expired, len(self.tokens))
        if allow_anonymous and not self.tokens:
            logging.getLogger("uao.api").warning(
                "allow_anonymous=True: unauthenticated access to every endpoint as actor 'local'")
        if not self.tokens and not allow_anonymous:
            if not _is_loopback(host):
                raise ValueError(
                    f"refusing to bind non-loopback host {host!r} without UAO_API_TOKENS; "
                    "set tokens or pass allow_anonymous=True explicitly (C-001)")
            logging.getLogger("uao.api").warning(
                "no UAO_API_TOKENS set: loopback-only anonymous access as actor 'local'")
        self._server: asyncio.base_events.Server | None = None

    @staticmethod
    def _normalise_origin(origin: str) -> str:
        origin = origin.strip().rstrip("/")
        url = urllib.parse.urlsplit(origin)
        if url.scheme not in ("http", "https") or not url.hostname \
                or url.username or url.password or url.path not in ("", "/") \
                or url.query or url.fragment:
            raise ValueError(f"invalid allowed origin {origin!r}: expected "
                             "'scheme://host[:port]' with no path or credentials")
        return origin.lower()

    async def start(self) -> None:
        # The reader limit bounds readline() buffering (request/header
        # lines); bodies are read with readexactly() and are not affected.
        limit = max(self.max_request_line, self.max_header_line) + 2
        self._server = await asyncio.start_server(self._handle, self.host, self.port, limit=limit)
        sock = self._server.sockets[0].getsockname()
        self.port = sock[1]

    async def serve_forever(self) -> None:
        await self.start()
        if self._server is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                           "API server failed to start",
                           code="server_start_failed", retryable=False)
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    # ------------------------------------------------------------------ audit
    def _audit(self, reason: str, status: int, method: str | None = None,
               target: str | None = None, tenant: str = "default",
               actor: str = "anonymous", peer: str | None = None) -> None:
        path = None
        if target:
            path = urllib.parse.urlsplit(target).path[:200]
            path = "".join(c if 0x20 <= ord(c) < 0x7F else "?" for c in path)
        try:
            self.orch.events.emit(
                "security.http_rejected", "uao.api", path or "-",
                tenant=tenant, actor=actor,
                data={"reason": reason, "status": status, "method": method, "peer": peer})
        except Exception:  # auditing must never mask the rejection response
            logging.getLogger("uao.api").exception("audit emit failed for %s", reason)

    # ------------------------------------------------------------- connection
    async def _readline(self, reader: asyncio.StreamReader, deadline: float,
                        max_bytes: int, *, too_long: _Reject, timeout_reason: str) -> bytes:
        loop = asyncio.get_running_loop()
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise _Reject(408, timeout_reason, "request timeout")
        try:
            line = await asyncio.wait_for(reader.readline(), remaining)
        except asyncio.TimeoutError:
            raise _Reject(408, timeout_reason, "request timeout") from None
        except (ValueError, asyncio.LimitOverrunError):
            # readline() over the stream limit: the line is longer than any
            # configured cap, so it is rejected without buffering it whole.
            raise too_long from None
        if len(line) > max_bytes:
            raise too_long
        return line

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_host = str(peer[0]) if peer else None
        if self._connections >= self.max_connections:
            self._audit("connection_limit", 503, peer=peer_host)
            try:
                await self._send(writer, 503, {"error": "service unavailable"}, close=True)
            except ConnectionError:
                pass
            finally:
                writer.close()
            return
        self._connections += 1
        loop = asyncio.get_running_loop()
        first = True
        try:
            while True:
                method = target = None
                try:
                    line = await self._readline(
                        reader, loop.time() + self.request_line_timeout,
                        self.max_request_line,
                        too_long=_Reject(414, "request_line_too_long", "request line too long"),
                        timeout_reason="request_line_timeout")
                    if not line:
                        break  # client went away / idle keep-alive closed
                    method, target, version = self._parse_request_line(line)
                    headers = await self._read_headers(reader, loop.time() + self.header_timeout)
                    n = self._content_length(headers)
                    if n > self.max_body:
                        raise _Reject(413, "body_too_large", "body too large")
                    if headers.get("expect", "").lower() == "100-continue":
                        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                        await writer.drain()
                    body = await self._read_body(reader, n, loop.time() + self.body_timeout)
                except _Reject as r:
                    if r.reason == "request_line_timeout" and not first \
                            and not getattr(reader, "_buffer", b""):
                        break  # idle keep-alive expiry: close silently
                    self._audit(r.reason, r.status, method, target, peer=peer_host)
                    await self._send(writer, r.status, {"error": r.message}, close=True,
                                     head=(method == "HEAD"))
                    break
                except (asyncio.IncompleteReadError, ConnectionError):
                    break
                first = False
                status, payload, ctype, extra = await self._route(
                    method, target, headers, body, version=version, peer=peer_host)
                close = self._wants_close(version, headers)
                await self._send(writer, status, payload, ctype, close=close,
                                 extra_headers=extra, head=(method == "HEAD"))
                if close:
                    break
        except TimeoutError:
            # Write drain deadline (C-004): close, audited as a rejection.
            self._audit("write_timeout", 408, peer=peer_host)
        except (asyncio.IncompleteReadError, ConnectionError, ValueError):
            pass
        except Exception:
            logging.getLogger("uao.api").exception("unhandled API handler error")
            try:
                await self._send(writer, 500, {"error": "internal error"}, close=True,
                                 head=(method == "HEAD"))
            except ConnectionError:
                pass
        finally:
            self._connections -= 1
            writer.close()

    @staticmethod
    def _wants_close(version: str, headers: dict[str, str]) -> bool:
        tokens = {t.strip().lower() for t in headers.get("connection", "").split(",")}
        if "close" in tokens:
            return True
        return version == "HTTP/1.0" and "keep-alive" not in tokens

    @staticmethod
    def _parse_request_line(line: bytes) -> tuple[str, str, str]:
        if not line.endswith(b"\n"):
            raise _Reject(400, "malformed_request_line", "bad request")
        text = line.rstrip(b"\r\n").decode("latin-1")
        parts = text.split(" ")
        if len(parts) != 3 or not all(parts):
            raise _Reject(400, "malformed_request_line", "bad request")
        method, target, version = parts
        if not _TOKEN_RE.match(method) or version not in ("HTTP/1.0", "HTTP/1.1") \
                or any(ord(c) < 0x21 or ord(c) == 0x7F for c in target):
            raise _Reject(400, "malformed_request_line", "bad request")
        return method, target, version

    async def _read_headers(self, reader: asyncio.StreamReader,
                            deadline: float) -> dict[str, str]:
        headers: dict[str, str] = {}
        total = count = 0
        while True:
            h = await self._readline(
                reader, deadline, self.max_header_line,
                too_long=_Reject(431, "header_line_too_long", "headers too large"),
                timeout_reason="header_timeout")
            if h in (b"\r\n", b"\n"):
                return headers
            if not h or not h.endswith(b"\n"):
                raise _Reject(400, "malformed_header", "bad request")
            total += len(h)
            count += 1
            if total > self.max_headers_total:
                raise _Reject(431, "headers_total_too_large", "headers too large")
            if count > self.max_headers:
                raise _Reject(431, "too_many_headers", "headers too large")
            text = h.rstrip(b"\r\n").decode("latin-1")
            if text[:1] in (" ", "\t"):  # obs-fold: a second framing, refused
                raise _Reject(400, "malformed_header", "bad request")
            name, sep, value = text.partition(":")
            if not sep or not _TOKEN_RE.match(name):
                raise _Reject(400, "malformed_header", "bad request")
            value = value.strip(" \t")
            if any((ord(c) < 0x20 and c != "\t") or ord(c) == 0x7F for c in value):
                raise _Reject(400, "malformed_header", "bad request")
            key = name.lower()
            if key in ("transfer-encoding", "transfer_encoding"):
                # Any value, before auth and before the body is read: this
                # server speaks Content-Length framing only (C-005).
                raise _Reject(400, "transfer_encoding", "bad request")
            if key == "content_length":  # underscore form some intermediaries rewrite
                raise _Reject(400, "malformed_header", "bad request")
            if key in _SINGLETON_HEADERS and key in headers:
                raise _Reject(400, "duplicate_header", "bad request")
            headers[key] = value

    @staticmethod
    def _content_length(headers: dict[str, str]) -> int:
        raw = headers.get("content-length")
        if raw is None:
            return 0
        if not raw.isdigit() or not raw.isascii():
            raise _Reject(400, "malformed_content_length", "bad request")
        if len(raw) > 18:  # far beyond max_body; avoid giant-int parsing
            raise _Reject(413, "body_too_large", "body too large")
        return int(raw)

    async def _read_body(self, reader: asyncio.StreamReader, n: int,
                         deadline: float) -> bytes:
        if not n:
            return b""
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise _Reject(408, "body_timeout", "request timeout")
        try:
            return await asyncio.wait_for(reader.readexactly(n), remaining)
        except asyncio.TimeoutError:
            raise _Reject(408, "body_timeout", "request timeout") from None

    async def _send(self, w: asyncio.StreamWriter, status: int, payload: Any,
                    ctype: str = "application/json", close: bool = False,
                    extra_headers: dict[str, str] | None = None,
                    head: bool = False) -> None:
        if isinstance(payload, str):
            data = payload.encode()
        else:
            try:
                data = json.dumps(payload, default=str, allow_nan=False).encode()
            except (ValueError, TypeError):
                # A non-finite or unserializable value from a capability
                # must answer a clean 500, never close with no response.
                status = 500
                data = b'{"error": "internal error"}'
        reason = {200: "OK", 201: "Created", 202: "Accepted", 400: "Bad Request",
                  401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
                  405: "Method Not Allowed", 408: "Request Timeout", 409: "Conflict",
                  413: "Payload Too Large", 414: "URI Too Long",
                  429: "Too Many Requests", 431: "Request Header Fields Too Large",
                  500: "Internal Server Error", 503: "Service Unavailable"}.get(status, "OK")
        conn = "Connection: close\r\n" if close else ""
        extra = "".join(f"{k}: {v}\r\n" for k, v in (extra_headers or {}).items())
        # HEAD answers carry the would-be Content-Length but no body
        # bytes; sending them desyncs a keep-alive client's next parse.
        w.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\n"
                f"Content-Length: {len(data)}\r\n{conn}{extra}"
                f"X-Content-Type-Options: nosniff\r\n\r\n".encode()
                + (b"" if head else data))
        await asyncio.wait_for(w.drain(), self.write_timeout)

    def _stamp_tokens_file(self) -> tuple[int, int, int, int, bytes] | None:
        """Identity, metadata and content digest of the tokens file.

        Metadata alone is not enough: a file rewritten with the same byte
        length inside one mtime pulse (4 ms on ext4, coarser elsewhere), or
        with its mtime restored, keeps ``(ino, mtime_ns, size)`` identical
        and a revoked bearer token would keep authenticating. The digest is
        what makes revocation unmissable.
        """
        try:
            st = os.stat(self._tokens_file)  # type: ignore[arg-type]
            with open(self._tokens_file, "rb") as fh:  # type: ignore[arg-type]
                digest = hashlib.sha256(fh.read()).digest()
        except OSError:
            return None
        # st_mode is in the stamp (A121-F-008): chmod 644->600 on
        # unchanged content must be seen so a fixed file is picked up,
        # and 600->644 must be seen so the widened file is rejected.
        return st.st_ino, st.st_mtime_ns, st.st_size, st.st_mode, digest

    def _reload_tokens_if_changed(self) -> None:
        """Hot rotation: re-read the tokens file when it changes.

        The whole replacement is parsed before anything swaps, and only a
        fully valid, non-empty set replaces the current one. A malformed,
        empty or deleted file keeps the last good set in force (never
        anonymous, never locked out) and is logged/audited once per
        change; a later good file is picked up again. The stamp is
        updated even on failure so one bad file is not re-audited on
        every request.
        """
        if self._tokens_file is None:
            return
        stamp = self._stamp_tokens_file()
        if stamp == self._tokens_stamp:
            return
        self._tokens_stamp = stamp
        try:
            if stamp is None:
                raise ValueError(
                    f"API tokens file {self._tokens_file!r} is missing")
            fresh = _read_token_file(
                self._tokens_file,
                self._allow_insecure_token_file_permissions)
        except ValueError as e:
            logging.getLogger("uao.api").error(
                "API token reload failed, keeping last good set: %s", e)
            self._audit("token_reload_failed", 401)
            return
        self.tokens = fresh
        logging.getLogger("uao.api").info(
            "API tokens reloaded from file: %d entr%s in force",
            len(fresh), "y" if len(fresh) == 1 else "ies")

    def _authenticate(self, headers: dict[str, str],
                      ) -> tuple[Principal | None, str | None]:
        """(Principal, None) or (None, audit reason).

        Loopback without configured tokens is the single local principal
        on tenant "default" carrying every scope (declared ق-2(ب)
        residual, ADR-0032). An expired token fails with reason
        ``token_expired`` for the audit log only; the HTTP response is
        the same 401 as an unknown token.
        """
        self._reload_tokens_if_changed()
        if not self._token_mode:
            return Principal("local", "default", ALL_SCOPES), None
        # Scheme is case-insensitive (RFC 9110, A1378-M-009); 1*SP
        # separates it from the token, whose value stays exact and may
        # not itself contain a space.
        scheme, sep, presented_token = headers.get("authorization", "").partition(" ")
        presented_token = presented_token.lstrip(" ")
        if not sep or scheme.lower() != "bearer" or not presented_token \
                or " " in presented_token:
            return None, "unauthorized"
        presented = presented_token.encode()
        now = self._clock()
        matched: Principal | None = None
        expired_match = False
        for token, (principal, exp) in self.tokens.items():
            if hmac.compare_digest(presented, token.encode()):
                if exp is None or now < exp:
                    matched = principal
                else:
                    expired_match = True
        if matched is not None:
            return matched, None
        return None, "token_expired" if expired_match else "unauthorized"

    def _principal(self, headers: dict[str, str]) -> Principal | None:
        return self._authenticate(headers)[0]

    # ------------------------------------------------------------------- CSRF
    @staticmethod
    def _split_host(host_header: str) -> tuple[str, int | None] | None:
        host = host_header.strip()
        if not host or any(c in host for c in " \t/@"):
            return None
        port: int | None = None
        if host.startswith("["):
            end = host.find("]")
            if end < 0:
                return None
            name, rest = host[1:end], host[end + 1:]
            if rest:
                if not rest.startswith(":") or not rest[1:].isdigit():
                    return None
                port = int(rest[1:])
        elif host.count(":") == 1:
            name, _, raw_port = host.partition(":")
            if not raw_port.isdigit():
                return None
            port = int(raw_port)
        elif ":" in host:  # bare IPv6 without brackets is not a Host header
            return None
        else:
            name = host
        name = name.lower().rstrip(".")
        return (name, port) if name else None

    def _host_allowed(self, hostname: str) -> bool:
        return _is_loopback(hostname) or hostname in self.allowed_hosts

    def _csrf_rejection(self, method: str, headers: dict[str, str],
                        version: str) -> str | None:
        """Reason code if this anonymous-mode request is refused, else None.
        See the module docstring for the design and its residual."""
        if self._token_mode:
            return None  # bearer tokens are not ambient; nothing to forge
        # Every anonymous mode, loopback-bound or allow_anonymous on a
        # non-loopback bind: Host must name a loopback or allowlisted host
        # on this port. Matching an attacker Origin proves nothing under
        # DNS rebinding, where both headers carry the attacker's name.
        host_header = headers.get("host")
        if host_header is None:
            if version == "HTTP/1.1":
                return "host_not_allowed"
        else:
            split = self._split_host(host_header)
            if split is None or not self._host_allowed(split[0]) \
                    or (split[1] is not None and split[1] != self.port):
                return "host_not_allowed"
        if method in _SAFE_METHODS:
            return None
        origin = headers.get("origin")
        if origin is not None and origin.strip().rstrip("/").lower() in self.allowed_origins:
            return None  # operator-allowlisted console origin
        fetch_site = headers.get("sec-fetch-site")
        if fetch_site is not None:
            fetch_site = fetch_site.strip().lower()
            if fetch_site == "cross-site":
                return "csrf_fetch_site"
            if fetch_site not in ("same-origin", "same-site", "none"):
                return "csrf_fetch_site"
            if fetch_site == "same-site" and origin is None:
                return "csrf_fetch_site"
        if origin is None:
            return None  # non-browser client; browsers always send Origin here
        url = urllib.parse.urlsplit(origin.strip())
        if url.scheme not in ("http", "https") or not url.hostname \
                or url.username or url.password or url.path not in ("", "/") \
                or url.query or url.fragment:
            return "csrf_origin"
        try:
            origin_port = url.port or (443 if url.scheme == "https" else 80)
        except ValueError:
            return "csrf_origin"
        hostname = url.hostname.lower().rstrip(".")
        if not self._host_allowed(hostname) or origin_port != self.port:
            return "csrf_origin"
        return None

    @staticmethod
    def _auth_source_key(peer: str | None) -> str:
        """Rate-limit bucket for a source address (A121-F-009).

        IPv6 sources bucket by /64: a host that can rotate its low 64
        bits must not mint a fresh failure budget per address. IPv4 is
        exact; an unparseable peer shares one bucket rather than none.
        """
        if not peer:
            return "unknown"
        try:
            ip = ipaddress.ip_address(peer)
        except ValueError:
            return "unknown"
        if isinstance(ip, ipaddress.IPv6Address):
            return str(ipaddress.ip_network(f"{peer}/64", strict=False))
        return peer

    def _record_auth_failure(self, peer: str | None) -> int | None:
        """Count one failed authentication; Retry-After seconds if limited.

        Only failures are counted and success neither counts nor clears
        the bucket, so a valid request is never punished and cannot be
        used to hand an attacker sharing the source a fresh budget.
        """
        now = self._monotonic()
        key = self._auth_source_key(peer)
        bucket = self._auth_failures.get(key)
        if bucket is None:
            if len(self._auth_failures) >= 10_000:
                # Bound memory under source rotation: drop buckets whose
                # failures have all aged out, then the stalest bucket.
                for k in [k for k, b in self._auth_failures.items()
                          if not b or now - b[-1] >= self.auth_failure_window_s]:
                    del self._auth_failures[k]
                if len(self._auth_failures) >= 10_000:
                    stalest = min(self._auth_failures,
                                  key=lambda k: self._auth_failures[k][-1])
                    del self._auth_failures[stalest]
            bucket = self._auth_failures[key] = deque()
        cutoff = now - self.auth_failure_window_s
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        bucket.append(now)
        if len(bucket) > self.auth_failure_limit:
            return max(1, math.ceil(bucket[0] + self.auth_failure_window_s - now))
        return None

    async def _route(self, method: str, target: str, headers: dict[str, str], body: bytes,
                     version: str = "HTTP/1.1", peer: str | None = None,
                     ) -> tuple[int, Any, str, dict[str, str]]:
        url = urllib.parse.urlsplit(target)
        parts = [urllib.parse.unquote(p) for p in url.path.strip("/").split("/") if p]
        # keep_blank_values: "?n=" is a malformed value (400), not an absent
        # parameter silently defaulted (A1378-M-006/M-008).
        qs = {k: v[-1] for k, v in urllib.parse.parse_qs(
            url.query, keep_blank_values=True).items()}
        csrf = self._csrf_rejection(method, headers, version)
        if csrf is not None:
            self._audit(csrf, 403, method, target, peer=peer)
            return 403, {"error": "forbidden"}, "application/json", {}
        if parts == ["health"]:
            if method != "GET":
                return (405, {"error": "method not allowed"}, "application/json",
                        {"Allow": "GET"})
            return 200, {"status": "ok"}, "application/json", {}
        principal, auth_reason = self._authenticate(headers)
        if principal is None:
            retry_after = self._record_auth_failure(peer)
            if retry_after is not None:
                self._audit("auth_rate_limited", 429, method, target, peer=peer)
                return (429, {"error": "too many failed authentication attempts"},
                        "application/json", {"Retry-After": str(retry_after)})
            self._audit(auth_reason or "unauthorized", 401, method, target,
                        peer=peer)
            return 401, {"error": "unauthorized"}, "application/json", {}
        actor, tenant, scopes = principal.actor, principal.tenant, principal.scopes
        allowed = _allowed_methods(parts)
        if allowed is not None and method not in allowed:
            self._audit("method_not_allowed", 405, method, target,
                        tenant=tenant, actor=actor, peer=peer)
            return (405, {"error": "method not allowed"}, "application/json",
                    {"Allow": ", ".join(allowed)})

        def _reject_constant(_name: str) -> Any:
            raise ValueError("non-finite JSON constant")

        def _reject_overflow(text: str) -> float:
            value = float(text)
            if not math.isfinite(value):  # e.g. 1e999
                raise ValueError("non-finite JSON number")
            return value

        def _no_duplicate_keys(pairs: list) -> dict:
            obj: dict[str, Any] = {}
            for k, v in pairs:
                if k in obj:  # first-vs-last ambiguity between parsers
                    raise ValueError("duplicate JSON key")
                obj[k] = v
            return obj

        try:
            data = json.loads(body, parse_constant=_reject_constant,
                              parse_float=_reject_overflow,
                              object_pairs_hook=_no_duplicate_keys) if body else {}
        except (json.JSONDecodeError, ValueError, RecursionError):
            self._audit("invalid_json", 400, method, target, tenant=tenant,
                        actor=actor, peer=peer)
            return 400, {"error": "invalid JSON"}, "application/json", {}
        if not isinstance(data, dict):
            self._audit("invalid_json", 400, method, target, tenant=tenant,
                        actor=actor, peer=peer)
            return 400, {"error": "invalid JSON"}, "application/json", {}
        for field in ("timeout", "deadline", "ttl", "wait_timeout"):
            value = data.get(field)
            if value is not None and (isinstance(value, bool)
                                      or not isinstance(value, (int, float))
                                      or not 0 < value <= sys.float_info.max):
                self._audit("invalid_numeric_field", 400, method, target,
                            tenant=tenant, actor=actor, peer=peer)
                return 400, {"error": f"{field} must be a positive finite number"}, \
                    "application/json", {}
        o = self.orch
        required = required_scope(method, parts, data)
        # State and approval-decide routes enforce their scope in the core
        # after the ownership/tenant hiding check, so another tenant's or
        # a hidden id still answers 404 exactly as a missing one instead
        # of a scope refusal (hiding before scope). Every other route is
        # gated here, before the handler, with no state change.
        core_gated = _core_gated(method, parts)
        if required is not None and not core_gated and required not in scopes:
            try:
                o.events.emit(
                    "security.scope_denied", "uao.api",
                    urllib.parse.urlsplit(target).path[:200],
                    tenant=tenant, actor=actor,
                    data={"action": "route", "required_scope": required,
                          "method": method, "peer": peer})
            except Exception:  # auditing must never mask the refusal
                logging.getLogger("uao.api").exception(
                    "audit emit failed for scope_denied")
            return 403, {"error": "missing required scope",
                         "scope": required}, "application/json", {}
        try:
            if parts == ["metrics"]:
                return 200, o.metrics.prometheus(), "text/plain; version=0.0.4", {}
            if parts == ["stats"]:
                tenant_counts = {
                    "capabilities": o.registry.count_visible(tenant),  # O(1), H-003
                    "workflows": sum(1 for r in o.runs() if r.tenant == tenant),
                    "pending_approvals": sum(
                        1 for a in o.policy.approvals("PENDING")
                        if a.tenant == tenant),
                }
                if self._token_mode:
                    # A1378-M-001: pool/inflight/queued/events/
                    # idempotency_entries/by_state are global aggregates
                    # no tenant may read about the others; omitted, not
                    # zeroed, so absence cannot be mistaken for a count.
                    return 200, tenant_counts, "application/json", {}
                # Anonymous operator principal only (loopback, or the
                # explicit allow_anonymous escape): global figures as-is.
                return 200, o.stats(), "application/json", {}
            if parts and parts[0] == "capabilities":
                if len(parts) == 1 and method == "GET":
                    offset = _query_int(qs.get("offset", "0"))
                    limit = _query_int(qs.get("limit", "50"))
                    if offset is None or limit is None:
                        return 400, {"error": "offset/limit must be integers"}, "application/json", {}
                    limit = min(limit, 1000)
                    if limit < 1 or offset > 10_000:
                        return 400, {"error": "offset must be 0..10000, limit >= 1"}, "application/json", {}
                    # Bounded scan (H-003): never materialize the whole registry.
                    visible, total, truncated = o.registry.search_visible(
                        tenant, kind=qs.get("kind"), tag=qs.get("tag"), state=qs.get("state"),
                        text=qs.get("q"), offset=offset, limit=limit)
                    return 200, {"items": [r.to_dict() for r in visible], "total": total,
                                 "truncated": truncated}, "application/json", {}
                if len(parts) == 1 and method == "POST":
                    # Lifecycle owner is the token's tenant, never a
                    # manifest/body-declared owner (A238-C-002).
                    rec = o.registry.register(data["manifest"], actor=actor,
                                              owner_tenant=tenant, scopes=scopes)
                    return 201, rec.to_dict(), "application/json", {}
                if len(parts) == 2 and method == "GET":
                    rec = o.registry.get(parts[1])
                    if rec.tenants is not None and tenant not in rec.tenants:
                        return 404, {"error": "capability not found"}, "application/json", {}
                    return 200, {**rec.to_dict(), "manifest": o.registry.manifest(rec.key).to_dict()}, "application/json", {}
                if len(parts) == 3 and parts[2] == "state" and method == "POST":
                    rec = o.registry.transition(parts[1], LifecycleState(data["to"]), actor=actor,
                                                tenant=tenant, scopes=scopes,
                                                reason=data.get("reason", ""),
                                                expected_revision=data.get("expected_revision"),
                                                evidence_ref=data.get("evidence_ref"),
                                                approval_ref=data.get("approval_ref"))
                    if rec.state is not LifecycleState.ACTIVE:
                        await o.pool.evict(rec.key)
                    return 200, rec.to_dict(), "application/json", {}
            if parts == ["invoke"] and method == "POST":
                if data.get("tenant", tenant) != tenant:
                    self._audit("tenant_mismatch", 403, method, target, tenant=tenant,
                                actor=actor, peer=peer)
                    return 403, {"error": "tenant is bound to the API token; "
                                          "cross-tenant access denied"}, "application/json", {}
                body_key, header_key = data.get("idempotency_key"), headers.get("idempotency-key")
                if body_key and header_key and body_key != header_key:
                    self._audit("idempotency_key_mismatch", 400, method, target,
                                tenant=tenant, actor=actor, peer=peer)
                    return 400, {"error": "conflicting idempotency keys"}, "application/json", {}
                if "approval_id" in data and (not isinstance(data["approval_id"], str)
                                              or not APPROVAL_ID_RE.match(data["approval_id"])):
                    self._audit("invalid_approval_id", 400, method, target,
                                tenant=tenant, actor=actor, peer=peer)
                    return 400, {"error": "approval_id must be a server-issued "
                                          "approval handle"}, "application/json", {}
                q = Query(**data["query"]) if data.get("query") else None
                env = await o.invoke(data.get("capability"), data.get("operation", "run"), data.get("input"),
                                     query=q, tenant=tenant, actor=actor,
                                     idempotency_key=body_key or header_key,
                                     timeout=(min(data["timeout"],
                                                  self.max_invoke_timeout)
                                              if data.get("timeout") is not None
                                              else None),
                                     actor_id=actor,
                                     scopes=scopes,
                                     approval_id=data.get("approval_id"))
                return 200, env.to_dict(), "application/json", {}
            if parts and parts[0] == "workflows":
                if len(parts) == 1 and method == "POST":
                    if data.get("tenant", tenant) != tenant:
                        self._audit("tenant_mismatch", 403, method, target, tenant=tenant,
                                    actor=actor, peer=peer)
                        return 403, {"error": "tenant is bound to the API token; "
                                              "cross-tenant access denied"}, "application/json", {}
                    if "wait" in data and not isinstance(data["wait"], bool):
                        return 400, {"error": "wait must be a bool"}, "application/json", {}
                    run = await o.submit(data["plan"], inputs=data.get("inputs"), tenant=tenant,
                                         actor=actor, deadline=data.get("deadline"), workflow_id=data.get("id"),
                                         scopes=scopes)
                    if not data.get("wait"):
                        return 202, run.to_dict(include_plan=False), "application/json", {}
                    # Bounded wait (A1378-M-004): on expiry answer 202
                    # with the current status, never an error and never
                    # an unbounded hold; the run itself is untouched.
                    wait_s = min(data.get("wait_timeout") or self.workflow_wait_timeout,
                                 self.workflow_wait_timeout)
                    try:
                        await asyncio.wait_for(run.done.wait(), wait_s)
                        timed_out = False
                    except TimeoutError:
                        timed_out = True
                    payload = run.to_dict(include_plan=False)
                    payload["wait_timed_out"] = timed_out
                    return 202, payload, "application/json", {}
                if len(parts) == 1:
                    own = [r for r in o.runs() if r.tenant == tenant]
                    return 200, {"items": [{"id": r.id, "status": r.status.value, "goal": r.plan.goal}
                                           for r in own[-500:]]}, "application/json", {}
                run = o.get_run(parts[1])
                if len(parts) == 3 and parts[2] == "resume" and method == "POST":
                    # Tenant check before resuming, from the live run or its
                    # checkpoint; another tenant's id is 404, not 403.
                    owner = run.tenant if run is not None else (
                        (o.store.get("workflow", parts[1]) or {}).get("tenant"))
                    if owner != tenant:
                        return 404, {"error": "workflow not found"}, "application/json", {}
                    run = await o.resume(parts[1])
                    return 202, run.to_dict(include_plan=False), "application/json", {}
                if run is None or run.tenant != tenant:
                    return 404, {"error": "workflow not found"}, "application/json", {}
                if len(parts) == 2:
                    return 200, run.to_dict(include_plan=qs.get("plan") == "1"), "application/json", {}
                if parts[2] == "cancel" and method == "POST":
                    return 200, {"canceled": await o.cancel(parts[1], actor)}, "application/json", {}
            if parts == ["approvals"]:  # GET only; decide via POST /approvals/{id}
                return 200, {"items": [a.to_dict() for a in o.policy.approvals("PENDING")
                                       if a.tenant == tenant]}, "application/json", {}
            if len(parts) == 2 and parts[0] == "approvals" and method == "POST":
                if not isinstance(data.get("grant"), bool):
                    return 400, {"error": "grant (bool) is required"}, "application/json", {}
                try:
                    approval = o.policy.get_approval(parts[1])
                except KeyError:
                    approval = None
                if approval is None or approval.tenant != tenant:
                    return 404, {"error": "approval not found"}, "application/json", {}
                o.approve(parts[1], actor, data["grant"], data.get("ttl", 3600),
                          scopes=scopes)
                return 200, o.policy.get_approval(parts[1]).to_dict(), "application/json", {}
            if parts == ["events"]:
                n = _query_int(qs.get("n", "100"))
                if n is None or n < 1:
                    return 400, {"error": "n must be a positive integer"}, "application/json", {}
                n = min(n, 5000)
                evs = []
                for e in o.events.iter_reverse():
                    if e.tenant != tenant:
                        continue
                    if qs.get("type") and not e.type.startswith(qs["type"]):
                        continue
                    if qs.get("workflow") and e.workflow_id != qs["workflow"]:
                        continue
                    evs.append(e)
                    if len(evs) >= n:
                        break
                evs.reverse()
                return 200, {"items": [e.to_dict() for e in evs]}, "application/json", {}
            return 404, {"error": "not found"}, "application/json", {}
        except UAOError as e:
            code = {"SECURITY_BLOCK": 403, "AUTHORIZATION": 403, "RATE_LIMITED": 429}.get(e.category.value, 400)
            if e.code in ("capability_not_found", "workflow_not_found"):
                code = 404
            if e.code == "idempotency_conflict":
                code = 409
            return code, {"error": e.info().to_dict()}, "application/json", {}
        except PermissionError:
            return 403, {"error": "forbidden"}, "application/json", {}
        except (KeyError, ValueError, TypeError):
            return 400, {"error": "bad request"}, "application/json", {}
