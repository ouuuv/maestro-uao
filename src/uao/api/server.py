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
POST /invoke                      {"capability"|"query", "operation", "input", ...}
POST /workflows                   {"plan": {...}, "inputs": {...}, "deadline": s}
GET  /workflows                   list
GET  /workflows/{id}              status + tasks
POST /workflows/{id}/cancel
POST /workflows/{id}/resume
GET  /approvals                   pending approvals
POST /approvals/{id}              {"grant": true}
GET  /events?n=100&type=&workflow=

Authentication: if ``UAO_API_TOKENS`` is set
(``token:actor:tenant,token2:actor2:tenant2``) every request must carry
``Authorization: Bearer <token>``; the actor and tenant identities are
derived from the token, never from the request body. A body ``tenant``
naming a different tenant than the token's is refused 403 on /invoke and
/workflows; omitting it acts on the token's tenant. Every token entry must
be exactly three non-empty parts -- a malformed entry refuses startup
instead of being silently dropped, and there is no wildcard/cross-tenant
token. Binding a non-loopback host without tokens refuses to start (fail
closed, C-001) unless ``allow_anonymous=True`` is passed explicitly;
loopback without tokens starts with a warning, actor ``"local"`` and the
single tenant ``"default"``.

Read/control paths after creation are tenant-filtered (A23-H-003): workflow
lists, events and pending approvals show only the token tenant's, and a
workflow or approval id belonging to another tenant answers 404 -- never
403 -- so its existence is not revealed; resume checks the tenant before
resuming. Capabilities are a shared catalog: entries whose manifest
``permissions.tenants`` restricts them to other tenants are hidden (404 by
key). ``/stats`` counts attributable to a tenant (workflows, pending
approvals, visible capabilities) are tenant-scoped, while pool/inflight/
event-sequence figures and ``/metrics`` remain global operational
aggregates with no tenant labels -- that is a deliberate decision, not an
oversight; per-tenant metrics would need tenant labels, a separate change.
Registering a capability or changing its lifecycle state still acts on the
shared catalog for any authenticated tenant: there are no API roles yet
(RBAC is a separate, later branch), so that residual is documented, not
closed here.
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import logging
import os
import urllib.parse
from typing import Any, Iterable

from ..core.orchestrator import Orchestrator
from ..core.registry import Query
from ..core.types import LifecycleState, UAOError

MAX_BODY = 8 * 1024 * 1024


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    if not host:
        return False  # "" binds all interfaces, it is not loopback
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class APIServer:
    def __init__(self, orch: Orchestrator, host: str = "127.0.0.1", port: int = 8700,
                 tokens: Iterable[str] | None = None, allow_anonymous: bool = False):
        self.orch = orch
        self.host, self.port = host, port
        if tokens is None:
            env = os.environ.get("UAO_API_TOKENS", "")
            entries = env.split(",") if env else []
        else:
            entries = list(tokens)
        self.tokens: dict[str, tuple[str, str]] = {}
        for entry in entries:
            parts = entry.split(":") if isinstance(entry, str) else []
            if len(parts) != 3 or not all(parts) or parts[2] == "*":
                raise ValueError(
                    "invalid API token entry: expected exactly "
                    "'token:actor:tenant' with three non-empty parts and no "
                    "wildcard tenant (UAO_API_TOKENS / tokens=...)")
            token, actor, tenant = parts
            if token in self.tokens:
                raise ValueError(
                    "duplicate API token entry: expected one "
                    "'token:actor:tenant' entry per token")
            self.tokens[token] = (actor, tenant)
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

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, self.port, limit=MAX_BODY)
        sock = self._server.sockets[0].getsockname()
        self.port = sock[1]

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                method, target, _ = line.decode("latin-1").split(" ", 2)
                headers: dict[str, str] = {}
                while True:
                    h = await reader.readline()
                    if h in (b"\r\n", b"\n", b""):
                        break
                    k, _, v = h.decode("latin-1").partition(":")
                    headers[k.strip().lower()] = v.strip()
                n = int(headers.get("content-length", "0") or 0)
                if n > MAX_BODY:
                    await self._send(writer, 413, {"error": "body too large"})
                    break
                body = await reader.readexactly(n) if n else b""
                status, payload, ctype = await self._route(method, target, headers, body)
                await self._send(writer, status, payload, ctype)
                if headers.get("connection", "").lower() == "close":
                    break
        except (asyncio.IncompleteReadError, ConnectionError, ValueError):
            pass
        finally:
            writer.close()

    async def _send(self, w: asyncio.StreamWriter, status: int, payload: Any, ctype: str = "application/json") -> None:
        data = payload.encode() if isinstance(payload, str) else json.dumps(payload, default=str).encode()
        reason = {200: "OK", 201: "Created", 202: "Accepted", 400: "Bad Request", 401: "Unauthorized",
                  403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 413: "Payload Too Large",
                  429: "Too Many Requests", 500: "Internal Server Error"}.get(status, "OK")
        w.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(data)}\r\n"
                f"X-Content-Type-Options: nosniff\r\n\r\n".encode() + data)
        await w.drain()

    def _principal(self, headers: dict[str, str]) -> tuple[str, str] | None:
        """(actor, tenant) bound to the bearer token; loopback without
        tokens is the single local principal on tenant "default"."""
        if not self.tokens:
            return "local", "default"
        auth = headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return None
        presented = auth[7:].encode()
        matched: tuple[str, str] | None = None
        for token, principal in self.tokens.items():
            if hmac.compare_digest(presented, token.encode()):
                matched = principal
        return matched

    async def _route(self, method: str, target: str, headers: dict[str, str], body: bytes) -> tuple[int, Any, str]:
        url = urllib.parse.urlsplit(target)
        parts = [urllib.parse.unquote(p) for p in url.path.strip("/").split("/") if p]
        qs = {k: v[-1] for k, v in urllib.parse.parse_qs(url.query).items()}
        if parts == ["health"]:
            return 200, {"status": "ok"}, "application/json"
        principal = self._principal(headers)
        if principal is None:
            return 401, {"error": "unauthorized"}, "application/json"
        actor, tenant = principal
        try:
            data = json.loads(body) if body else {}
        except json.JSONDecodeError:
            return 400, {"error": "invalid JSON"}, "application/json"
        o = self.orch
        try:
            if parts == ["metrics"]:
                return 200, o.metrics.prometheus(), "text/plain; version=0.0.4"
            if parts == ["stats"]:
                st = o.stats()
                st["workflows"] = sum(1 for r in o.runs() if r.tenant == tenant)
                st["pending_approvals"] = sum(
                    1 for a in o.policy.approvals("PENDING") if a.tenant == tenant)
                st["capabilities"] = sum(
                    1 for r in o.registry.search(limit=max(len(o.registry), 1))
                    if r.tenants is None or tenant in r.tenants)
                return 200, st, "application/json"
            if parts and parts[0] == "capabilities":
                if len(parts) == 1 and method == "GET":
                    recs = o.registry.search(kind=qs.get("kind"), tag=qs.get("tag"), state=qs.get("state"),
                                             text=qs.get("q"), offset=0,
                                             limit=max(len(o.registry), 1))
                    visible = [r for r in recs if r.tenants is None or tenant in r.tenants]
                    offset = int(qs.get("offset", 0))
                    limit = min(int(qs.get("limit", 50)), 1000)
                    return 200, {"items": [r.to_dict() for r in visible[offset:offset + limit]],
                                 "total": len(visible)}, "application/json"
                if len(parts) == 1 and method == "POST":
                    rec = o.registry.register(data["manifest"], actor=actor)
                    return 201, rec.to_dict(), "application/json"
                if len(parts) == 2 and method == "GET":
                    rec = o.registry.get(parts[1])
                    if rec.tenants is not None and tenant not in rec.tenants:
                        return 404, {"error": "capability not found"}, "application/json"
                    return 200, {**rec.to_dict(), "manifest": o.registry.manifest(rec.key).to_dict()}, "application/json"
                if len(parts) == 3 and parts[2] == "state" and method == "POST":
                    rec = o.registry.transition(parts[1], LifecycleState(data["to"]), actor=actor,
                                                reason=data.get("reason", ""),
                                                expected_revision=data.get("expected_revision"),
                                                evidence_ref=data.get("evidence_ref"),
                                                approval_ref=data.get("approval_ref"))
                    if rec.state is not LifecycleState.ACTIVE:
                        await o.pool.evict(rec.key)
                    return 200, rec.to_dict(), "application/json"
            if parts == ["invoke"] and method == "POST":
                if data.get("tenant", tenant) != tenant:
                    return 403, {"error": "tenant is bound to the API token; "
                                          "cross-tenant access denied"}, "application/json"
                q = Query(**data["query"]) if data.get("query") else None
                env = await o.invoke(data.get("capability"), data.get("operation", "run"), data.get("input"),
                                     query=q, tenant=tenant, actor=actor,
                                     idempotency_key=data.get("idempotency_key") or headers.get("idempotency-key"),
                                     timeout=data.get("timeout"), actor_id=actor)
                return 200, env.to_dict(), "application/json"
            if parts and parts[0] == "workflows":
                if len(parts) == 1 and method == "POST":
                    if data.get("tenant", tenant) != tenant:
                        return 403, {"error": "tenant is bound to the API token; "
                                              "cross-tenant access denied"}, "application/json"
                    run = await o.submit(data["plan"], inputs=data.get("inputs"), tenant=tenant,
                                         actor=actor, deadline=data.get("deadline"), workflow_id=data.get("id"))
                    if data.get("wait"):
                        await run.done.wait()
                    return 202, run.to_dict(include_plan=False), "application/json"
                if len(parts) == 1:
                    own = [r for r in o.runs() if r.tenant == tenant]
                    return 200, {"items": [{"id": r.id, "status": r.status.value, "goal": r.plan.goal}
                                           for r in own[-500:]]}, "application/json"
                run = o.get_run(parts[1])
                if len(parts) == 3 and parts[2] == "resume" and method == "POST":
                    # Tenant check before resuming, from the live run or its
                    # checkpoint; another tenant's id is 404, not 403.
                    owner = run.tenant if run is not None else (
                        (o.store.get("workflow", parts[1]) or {}).get("tenant"))
                    if owner != tenant:
                        return 404, {"error": "workflow not found"}, "application/json"
                    run = await o.resume(parts[1])
                    return 202, run.to_dict(include_plan=False), "application/json"
                if run is None or run.tenant != tenant:
                    return 404, {"error": "workflow not found"}, "application/json"
                if len(parts) == 2:
                    return 200, run.to_dict(include_plan=qs.get("plan") == "1"), "application/json"
                if parts[2] == "cancel" and method == "POST":
                    return 200, {"canceled": await o.cancel(parts[1], actor)}, "application/json"
            if parts == ["approvals"]:
                if method != "GET":  # POST here creates nothing; decide via /approvals/{id}
                    return 405, {"error": "method not allowed: GET /approvals lists pending, "
                                          "POST /approvals/{id} decides"}, "application/json"
                return 200, {"items": [a.to_dict() for a in o.policy.approvals("PENDING")
                                       if a.tenant == tenant]}, "application/json"
            if len(parts) == 2 and parts[0] == "approvals" and method == "POST":
                if not isinstance(data.get("grant"), bool):
                    return 400, {"error": "grant (bool) is required"}, "application/json"
                try:
                    approval = o.policy.get_approval(parts[1])
                except KeyError:
                    approval = None
                if approval is None or approval.tenant != tenant:
                    return 404, {"error": "approval not found"}, "application/json"
                o.approve(parts[1], actor, data["grant"], data.get("ttl", 3600))
                return 200, o.policy.get_approval(parts[1]).to_dict(), "application/json"
            if parts == ["events"]:
                n = min(int(qs.get("n", 100)), 5000)
                evs = []
                for e in reversed(list(o.events)):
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
                return 200, {"items": [e.to_dict() for e in evs]}, "application/json"
            return 404, {"error": "not found"}, "application/json"
        except UAOError as e:
            code = {"SECURITY_BLOCK": 403, "AUTHORIZATION": 403, "RATE_LIMITED": 429}.get(e.category.value, 400)
            if e.code in ("capability_not_found", "workflow_not_found"):
                code = 404
            return code, {"error": e.info().to_dict()}, "application/json"
        except PermissionError as e:
            return 403, {"error": str(e)}, "application/json"
        except (KeyError, ValueError, TypeError) as e:
            return 400, {"error": f"bad request: {type(e).__name__}: {e}"}, "application/json"
