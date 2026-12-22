"""HTTP connectors: generic JSON API, OpenAI-compatible models, and A2A agents.

All outbound requests pass through :func:`guard_url` which blocks SSRF
targets (loopback, private ranges, link-local / cloud metadata) unless the
capability's ``permissions.network`` explicitly allows them, and enforces a
host allow-list when one is declared.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ..core.types import ErrorCategory, InvocationContext, UAOError, Usage, new_id
from .base import Connector, Result, redact, register_protocol

_METADATA_HOSTS = {"metadata.google.internal", "169.254.169.254", "fd00:ec2::254"}


def guard_url(url: str, network: Any) -> None:
    """Raise SECURITY_BLOCK if ``url`` is not permitted by ``network`` policy."""
    if network == "deny":
        raise UAOError(ErrorCategory.SECURITY_BLOCK, "network access denied for this capability",
                       retryable=False)
    policy = network if isinstance(network, dict) else {}
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https"):
        raise UAOError(ErrorCategory.SECURITY_BLOCK, f"scheme {u.scheme!r} not allowed", retryable=False)
    host = (u.hostname or "").lower()
    allow = policy.get("allow")
    if allow and host not in allow:
        raise UAOError(ErrorCategory.SECURITY_BLOCK, f"host {host!r} not in allow-list", retryable=False)
    if host in _METADATA_HOSTS:
        raise UAOError(ErrorCategory.SECURITY_BLOCK, "cloud metadata endpoints are blocked", retryable=False)
    if policy.get("allow_private"):
        return
    try:
        infos = socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80))
    except socket.gaierror:
        raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, f"cannot resolve {host!r}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise UAOError(ErrorCategory.SECURITY_BLOCK, f"{host!r} resolves to a private address",
                           retryable=False)


def _category_for_status(code: int) -> ErrorCategory:
    if code == 401:
        return ErrorCategory.AUTHENTICATION
    if code == 403:
        return ErrorCategory.AUTHORIZATION
    if code in (400, 404, 405, 409, 422):
        return ErrorCategory.INVALID_INPUT
    if code == 429:
        return ErrorCategory.RATE_LIMITED
    if code in (408, 504):
        return ErrorCategory.TIMEOUT
    if code >= 500:
        return ErrorCategory.TRANSIENT_UNAVAILABLE
    return ErrorCategory.UNKNOWN


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: a 30x must never bounce a guarded request to an
    unguarded target (C-005). Callers see the 30x as an HTTP error."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                       f"redirect to {newurl!r} refused (SSRF guard)", retryable=False)


class _HTTPBase(Connector):
    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "application/json",
             "User-Agent": "maestro-uao/0.1"}
        token = self.secrets.resolve(self.manifest.auth_profile)
        if token:
            h["Authorization"] = f"Bearer {token}"
        h.update(self.manifest.config.get("headers", {}))
        return h

    async def _request(self, method: str, url: str, body: Any, timeout: float) -> Any:
        guard_url(url, (self.manifest.permissions or {}).get("network", {}))
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method, headers=self._headers())
        max_out = int((self.manifest.resource_limits or {}).get("max_output_bytes", 8 * 1024 * 1024))

        def do() -> Any:
            try:
                opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
                with opener.open(req, timeout=timeout) as resp:
                    raw = resp.read(max_out + 1)
            except urllib.error.HTTPError as e:
                snippet = redact(e.read(500).decode(errors="replace"))
                raise UAOError(_category_for_status(e.code), f"HTTP {e.code}: {snippet}",
                               code=f"http_{e.code}")
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError) as e:
                reason = getattr(e, "reason", e)
                if isinstance(reason, (socket.timeout, TimeoutError)):
                    raise UAOError(ErrorCategory.TIMEOUT, "HTTP request timed out")
                raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, redact(f"connection failed: {reason}"))
            if len(raw) > max_out:
                raise UAOError(ErrorCategory.OUTPUT_INVALID, "response too large", retryable=False)
            if not raw:
                return None
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw.decode(errors="replace")
        return await asyncio.to_thread(do)

    def _timeout(self, operation: str, ctx: InvocationContext) -> float:
        op = self.manifest.operations.get(operation)
        t = op.timeout_seconds if op else 30.0
        rem = ctx.remaining()
        return min(t, rem) if rem else t


@register_protocol
class HTTPJSONConnector(_HTTPBase):
    """POST ``{endpoint}/{operation}`` (or per-operation ``config.routes``) with JSON."""

    protocols = ("http-json", "rest", "openapi")

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        base = (self.manifest.endpoint or "").rstrip("/")
        route = self.manifest.config.get("routes", {}).get(operation, {"method": "POST", "path": f"/{operation}"})
        url = base + route.get("path", f"/{operation}")
        method = route.get("method", "POST").upper()
        if method == "GET" and isinstance(input, dict) and input:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(input)
            input = None
        return await self._request(method, url, input, self._timeout(operation, ctx))

    async def health(self) -> dict[str, Any]:
        hc = self.manifest.healthcheck or {}
        if not hc.get("path"):
            return {"status": "unknown"}
        await self._request("GET", (self.manifest.endpoint or "").rstrip("/") + hc["path"], None, 5)
        return {"status": "ok"}


@register_protocol
class OpenAIChatConnector(_HTTPBase):
    """Any OpenAI-compatible chat-completions endpoint (OpenAI, vLLM, Ollama, LM Studio, ...).

    Input: ``{"prompt": str}`` or ``{"messages": [...]}``, optional ``model``,
    ``temperature``, ``max_tokens``. Output: ``{"text", "model", "finish_reason"}``.
    """

    protocols = ("openai-chat", "model-openai")

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Result:
        if isinstance(input, str):
            input = {"prompt": input}
        msgs = input.get("messages") or [{"role": "user", "content": input.get("prompt", "")}]
        if input.get("system"):
            msgs = [{"role": "system", "content": input["system"]}, *msgs]
        body = {"model": input.get("model") or self.manifest.config.get("model"), "messages": msgs}
        for k in ("temperature", "max_tokens", "top_p", "response_format"):
            if k in input:
                body[k] = input[k]
        url = (self.manifest.endpoint or "").rstrip("/") + "/chat/completions"
        resp = await self._request("POST", url, body, self._timeout(operation, ctx))
        try:
            choice = resp["choices"][0]
            text = choice["message"].get("content") or ""
        except (KeyError, IndexError, TypeError):
            raise UAOError(ErrorCategory.OUTPUT_INVALID, "unexpected model response shape", retryable=False)
        u = resp.get("usage") or {}
        pricing = self.manifest.cost or {}
        usage = Usage(tokens_in=int(u.get("prompt_tokens", 0)), tokens_out=int(u.get("completion_tokens", 0)))
        usage.cost = (usage.tokens_in * float(pricing.get("per_1k_in", 0)) +
                      usage.tokens_out * float(pricing.get("per_1k_out", 0))) / 1000
        return Result({"text": text, "model": resp.get("model"), "finish_reason": choice.get("finish_reason")},
                      usage)


@register_protocol
class A2AConnector(_HTTPBase):
    """Agent2Agent (JSON-RPC over HTTP) client: ``message/send``, ``tasks/get``, ``tasks/cancel``."""

    protocols = ("a2a", "a2a-jsonrpc")

    async def _rpc(self, method: str, params: dict[str, Any], timeout: float) -> Any:
        resp = await self._request("POST", self.manifest.endpoint or "",
                                   {"jsonrpc": "2.0", "id": new_id(), "method": method, "params": params},
                                   timeout)
        if isinstance(resp, dict) and resp.get("error"):
            err = resp["error"]
            raise UAOError(ErrorCategory.PERMANENT_FAILURE if err.get("code", 0) != -32603
                           else ErrorCategory.TRANSIENT_UNAVAILABLE,
                           redact(f"A2A error {err.get('code')}: {err.get('message')}"))
        return resp.get("result") if isinstance(resp, dict) else resp

    async def discover(self) -> dict[str, Any]:
        base = urllib.parse.urlsplit(self.manifest.endpoint or "")
        card_url = f"{base.scheme}://{base.netloc}/.well-known/agent-card.json"
        return await self._request("GET", card_url, None, 10)

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        if isinstance(input, dict) and "parts" in input:
            parts = input["parts"]
        else:
            text = input if isinstance(input, str) else (input.get("text") if isinstance(input, dict)
                                                         and "text" in input else json.dumps(input))
            parts = [{"kind": "text", "text": text}]
        params = {"message": {"role": "user", "parts": parts, "messageId": ctx.idempotency_key,
                              "kind": "message"},
                  "metadata": {"skill": operation, "trace_id": ctx.trace_id}}
        return await self._rpc("message/send", params, self._timeout(operation, ctx))

    async def get_status(self, execution_id: str) -> dict[str, Any]:
        return await self._rpc("tasks/get", {"id": execution_id}, 10)

    async def cancel(self, execution_id: str) -> bool:
        await self._rpc("tasks/cancel", {"id": execution_id}, 10)
        return True
