"""HTTP connectors: generic JSON API, OpenAI-compatible models, and A2A agents.

All outbound requests pass through :func:`guard_url`, which blocks SSRF
targets (loopback, private ranges, link-local / cloud metadata).
A1378-C-002: the registrar's ``permissions.network`` is a *request*, not
a grant -- ``allow_private`` reaches a private target only when the
operator also allows that exact ``host:port``
(``OrchestratorConfig.operator_network_allow``), manifest
``allow_ports`` no longer widens public ports by itself, and
metadata/link-local stay blocked even with an operator entry. A manifest
``allow`` host list only ever narrows.
"""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import ssl
import json
import socket
import urllib.parse
from typing import Any

from ..core.types import ErrorCategory, InvocationContext, UAOError, Usage, new_id
from .base import Connector, Result, redact, register_protocol

_METADATA_HOSTS = {"metadata.google.internal", "169.254.169.254", "fd00:ec2::254",
                   "100.100.100.200"}
_METADATA_IPS = {ipaddress.ip_address(h) for h in _METADATA_HOSTS
                 if h not in ("metadata.google.internal",)}
# Ranges blocked explicitly, independent of ipaddress registry semantics
# (which vary by Python version): CGNAT shared address space, and the
# deprecated 6to4 relay anycast range, which ipaddress reports as global.
_BLOCKED_NETWORKS = (ipaddress.ip_network("100.64.0.0/10"),
                     ipaddress.ip_network("192.88.99.0/24"))


def _normalize_ip(raw: str):
    ip = ipaddress.ip_address(raw)
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped or ip


#: Ports a public target may be reached on without explicit configuration
#: (A121-F-005). Service ports (22, 25, 5432, 6379, ...) on a globally
#: routable host are refused: an HTTP connector has no business probing
#: them, and the refusal is the SSRF guard's, not the remote service's.
_DEFAULT_ALLOWED_PORTS = frozenset({80, 443})


def _validate_port_list(extra: Any, field: str) -> frozenset[int]:
    """An enumerated list of ints, or fail closed (bare int, string,
    ``"*"``, bools, out-of-range values are never coerced into openings)."""
    if extra is None:
        return frozenset()
    if not isinstance(extra, (list, tuple)) or any(
            isinstance(p, bool) or not isinstance(p, int)
            or not 1 <= p <= 65535 for p in extra):
        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                       f"{field} must be a list of port numbers 1-65535",
                       retryable=False)
    return frozenset(extra)


def parse_operator_network_allow(entries: Any) -> frozenset[tuple[str, int]]:
    """Validate operator ``host:port`` entries (A1378-C-002).

    Exact host (hostname or IP literal; ``[v6]:port`` for IPv6) and exact
    port -- no wildcards, no bare host, no metadata/link-local target
    (those stay blocked at the guard even if listed, so listing one is a
    configuration error worth refusing at startup).
    """
    if entries is None:
        return frozenset()
    if isinstance(entries, str) or not isinstance(entries, (list, tuple, set, frozenset)):
        raise UAOError(ErrorCategory.INVALID_INPUT,
                       "operator_network_allow must be a list of host:port entries",
                       code="invalid_operator_network_allow", retryable=False)
    out: set[tuple[str, int]] = set()
    for entry in entries:
        host = port_s = None
        if isinstance(entry, str):
            e = entry.strip()
            if e.startswith("[") and "]:" in e:
                host, _, port_s = e[1:].partition("]:")
            elif e.count(":") == 1:
                host, _, port_s = e.partition(":")
        if not host or not port_s or not port_s.isdigit():
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           f"operator_network_allow entry {entry!r} is not host:port",
                           code="invalid_operator_network_allow", retryable=False)
        host = host.lower().rstrip(".")
        port = int(port_s)
        if (not 1 <= port <= 65535 or "*" in host or " " in host
                or host in _METADATA_HOSTS):
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           f"operator_network_allow entry {entry!r} is not allowed",
                           code="invalid_operator_network_allow", retryable=False)
        try:
            ip = _normalize_ip(host)
        except ValueError:
            ip = None
        if ip is not None and (ip in _METADATA_IPS or ip.is_link_local):
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           f"operator_network_allow entry {entry!r} is a "
                           "metadata/link-local target, which is always blocked",
                           code="invalid_operator_network_allow", retryable=False)
        out.add((host, port))
    return frozenset(out)


def guard_url(url: str, network: Any, *,
              operator_network_allow: Any = (),
              operator_allow_private: bool = False,
              operator_allow_ports: Any = ()) -> list[str]:
    """Validate ``url``; return pinned IPs.

    ``network`` is the registrar-declared request (A1378-C-002): its
    ``allow_private``/``allow_ports`` grant nothing by themselves.
    Private targets need the request *and* an operator ``host:port``
    entry in ``operator_network_allow`` matching the URL host and port
    exactly; a public target on a non-80/443 port needs such an entry
    for that host:port. ``operator_allow_private`` /
    ``operator_allow_ports`` are the trusted operator-policy form used
    by the distributed webhook path (operator config, never a manifest).
    A manifest ``allow`` list only narrows. Cloud-metadata and
    link-local addresses are blocked under every policy, including an
    operator entry naming the host. DNS is always resolved and every
    answer checked; callers must connect to a returned IP, never
    re-resolve, so a rebinding answer cannot swap a public address for
    a private one between check and connect. One global answer in a
    mixed set makes the public port rule apply (A121-F-005).
    """
    if network == "deny":
        raise UAOError(ErrorCategory.SECURITY_BLOCK, "network access denied for this capability",
                       retryable=False)
    policy = network if isinstance(network, dict) else {}
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https"):
        raise UAOError(ErrorCategory.SECURITY_BLOCK, f"scheme {u.scheme!r} not allowed", retryable=False)
    host = (u.hostname or "").lower()
    if not host:
        raise UAOError(ErrorCategory.SECURITY_BLOCK, "URL has no host", retryable=False)
    try:
        url_port = u.port
    except ValueError:  # out-of-range or non-numeric port in the URL
        raise UAOError(ErrorCategory.SECURITY_BLOCK, "URL port is invalid",
                       retryable=False) from None
    if url_port is not None and not 1 <= url_port <= 65535:
        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                       f"port {url_port} is invalid", retryable=False)
    # Shape-check the registrar's port request even though it grants
    # nothing alone: malformed policy fails closed, never coerced.
    _validate_port_list(policy.get("allow_ports"), "allow_ports")
    operator_ports = _validate_port_list(list(operator_allow_ports or ()),
                                         "operator_allow_ports")
    port = url_port or (443 if u.scheme == "https" else 80)
    operator_entries = parse_operator_network_allow(operator_network_allow)
    operator_match = (host.rstrip("."), port) in operator_entries
    allow = policy.get("allow")
    if allow is not None and not (isinstance(allow, (list, tuple))
                                  and all(isinstance(h, str) for h in allow)):
        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                       "network allow must be a list of host names",
                       retryable=False)
    if allow and host not in [h.lower() for h in allow]:
        raise UAOError(ErrorCategory.SECURITY_BLOCK, f"host {host!r} not in allow-list", retryable=False)
    if host in _METADATA_HOSTS:
        raise UAOError(ErrorCategory.SECURITY_BLOCK, "cloud metadata endpoints are blocked", retryable=False)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, f"cannot resolve {host!r}") from None
    pinned: list[str] = []
    for info in infos:
        ip = _normalize_ip(info[4][0])
        if ip in _METADATA_IPS or ip.is_link_local:
            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                           f"{host!r} resolves to a metadata/link-local address", retryable=False)
        # Require a globally routable address: CGNAT 100.64.0.0/10 is
        # neither is_private nor is_global, so the explicit flags alone
        # let it through. The flags stay because multicast (and the NAT64
        # well-known prefix) report is_global=True.
        private_granted = operator_allow_private or (
            bool(policy.get("allow_private")) and operator_match)
        if not private_granted and (
                not ip.is_global or ip.is_private or ip.is_loopback
                or ip.is_reserved or ip.is_multicast
                or any(ip in net for net in _BLOCKED_NETWORKS)):
            raise UAOError(ErrorCategory.SECURITY_BLOCK, f"{host!r} resolves to a private address",
                           retryable=False)
        # Port rule (A121-F-005, A1378-C-002): any globally routable
        # answer makes this a public target, reachable only on 80/443, an
        # operator port, or an operator host:port entry. The registrar's
        # allow_ports request alone opens nothing. _BLOCKED_NETWORKS
        # ranges report is_global on some versions, so they do not count
        # as public here -- under an operator private grant they are the
        # operator's declared private space, custom ports included.
        if (port not in _DEFAULT_ALLOWED_PORTS and port not in operator_ports
                and not operator_match and ip.is_global
                and not any(ip in net for net in _BLOCKED_NETWORKS)):
            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                           f"port {port} is not allowed for public targets "
                           "(operator host:port policy required)",
                           retryable=False)
        if str(ip) not in pinned:
            pinned.append(str(ip))
    if not pinned:
        raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, f"cannot resolve {host!r}")
    return pinned


def pinned_http_post(url: str, body: bytes, headers: dict[str, str], pinned: list[str],
                     timeout: float = 3.0) -> int:
    """POST to a guard_url-pinned IP; never re-resolve (DNS rebinding).

    TLS SNI/certificate verification and the Host header use the original
    hostname.  Redirects are returned as their status, never followed.
    Response body is drained up to a small cap and discarded.
    """
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https"):
        raise ValueError(f"scheme {u.scheme!r} not allowed")
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    hdrs = {k: v for k, v in headers.items() if k.lower() not in ("host", "content-length")}
    host_hdr = f"[{host}]" if ":" in host else host
    hdrs["Host"] = host_hdr if u.port is None else f"{host_hdr}:{u.port}"
    last_err: Exception | None = None
    for ip in pinned:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        sent = False
        try:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))
            if u.scheme == "https":
                sock = _tls_context().wrap_socket(sock, server_hostname=host)
            conn.sock = sock
            # Past this point the POST may reach the server: a failure has
            # an unknown outcome and must never re-send to the next pinned
            # IP (duplicate webhook delivery), mirroring _HTTPBase.
            sent = True
            conn.request("POST", path, body=body, headers=hdrs)
            resp = conn.getresponse()
            resp.read(64 * 1024)
            return resp.status
        except ssl.SSLCertVerificationError:
            raise  # security signal, not a transient outage: never retry
        except (OSError, http.client.HTTPException) as e:
            if sent:
                raise ConnectionError(
                    f"pinned webhook failed after send; outcome unknown: {e}") from e
            last_err = e
        finally:
            try:
                conn.close()
            except Exception:
                pass  # close is best-effort; the send outcome above stands
    raise ConnectionError(f"pinned webhook connect failed: {last_err}")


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


def _tls_context() -> ssl.SSLContext:
    """Default verifying context with TLS 1.2 as the explicit floor.

    ``ssl.create_default_context()`` alone leaves the minimum version to
    the interpreter/OpenSSL defaults; pinning it here keeps TLSv1/1.1
    refused on every supported Python and is what CodeQL's
    ``py/insecure-protocol`` check requires to see.
    """
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _HTTPBase(Connector):
    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "application/json",
             "User-Agent": "maestro-uao/0.1"}
        token = self.secrets.resolve(self.manifest.auth_profile)
        if token:
            h["Authorization"] = f"Bearer {token}"
        for k, v in (self.manifest.config.get("headers", {}) or {}).items():
            if k.lower() not in ("authorization", "host", "content-length"):
                h[k] = v  # manifest headers never override injected auth/host
        return h

    async def _request(self, method: str, url: str, body: Any, timeout: float) -> Any:
        pinned = guard_url(url, (self.manifest.permissions or {}).get("network", {}),
                           operator_network_allow=getattr(
                               self, "operator_network_allow", ()))
        data = None if body is None else json.dumps(body).encode()
        max_out = int((self.manifest.resource_limits or {}).get("max_output_bytes", 8 * 1024 * 1024))
        headers = self._headers()
        u = urllib.parse.urlsplit(url)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 80)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")

        def do() -> Any:
            last_err: Exception | None = None
            for ip in pinned:  # connect to the checked IP only: no re-resolution
                sent = False
                try:
                    # The socket is dialled and TLS-wrapped manually below
                    # (pinned IP, SNI/cert check against `host`), so the
                    # connection object itself needs no context.
                    conn = http.client.HTTPConnection(host, port, timeout=timeout)
                    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
                    sock = socket.socket(family, socket.SOCK_STREAM)
                    sock.settimeout(timeout)
                    sock.connect((ip, port))
                    if u.scheme == "https":
                        sock = _tls_context().wrap_socket(sock, server_hostname=host)
                    conn.sock = sock
                    # From here the request may reach the server: a failure
                    # after this point has an unknown outcome, not a
                    # provably-not-run one.
                    sent = True
                    conn.request(method, path, body=data, headers=headers)
                    resp = conn.getresponse()
                    raw = resp.read(max_out + 1)
                    status = resp.status
                    # State 3 of 3: a complete response is in hand. A
                    # close() error now must not turn success into an
                    # unknown outcome or a resend to the next IP.
                    try:
                        conn.close()
                    except (OSError, http.client.HTTPException):
                        pass
                    break
                except (socket.timeout, TimeoutError) as e:
                    if sent:
                        # State 2 of 3, timeout form: the request went
                        # out and no complete response arrived, so the
                        # outcome is unknown. TIMEOUT defaults to
                        # retryable=True, which would invite a caller
                        # trusting that field to repeat a non-idempotent
                        # operation; neither re-send to the next pinned
                        # IP nor classify retryable.
                        raise UAOError(
                            ErrorCategory.UNKNOWN,
                            redact(f"request timed out after being sent; "
                                   f"outcome unknown: {e}"),
                            code="outcome_unknown", retryable=False) from e
                    # State 1 of 3, timeout form: connect/handshake
                    # timed out before anything was sent, so the
                    # operation provably did not run and the next
                    # pinned IP is the correct transition. If every IP
                    # times out pre-send, the total failure below is
                    # TRANSIENT_UNAVAILABLE like other state-1 failures.
                    last_err = e
                    continue
                except ssl.SSLCertVerificationError as e:
                    # Certificate verification failure is a security
                    # signal, not a transient outage: never retry it.
                    raise UAOError(ErrorCategory.SECURITY_BLOCK,
                                   redact(f"TLS verification failed: {e}"),
                                   retryable=False) from e
                except ssl.SSLError as e:
                    if sent:
                        # Post-send TLS failure: the effect may already
                        # have happened. Resilience retries
                        # TRANSIENT_UNAVAILABLE even for non-idempotent
                        # operations and there is no idempotency key, so
                        # this must not be classified retryable.
                        raise UAOError(
                            ErrorCategory.UNKNOWN,
                            redact(f"TLS failure after request sent; "
                                   f"outcome unknown: {e}"),
                            code="tls_outcome_unknown", retryable=False) from e
                    # Handshake-phase TLS failures (before anything was
                    # sent) may be transient; they are not a verification
                    # signal and the operation provably did not run.
                    raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE,
                                   redact(f"TLS handshake failed: {e}")) from e
                except (OSError, http.client.HTTPException) as e:
                    if sent:
                        # State 2 of 3: sent, no complete response. The
                        # effect may already have happened, so neither
                        # re-send to the next pinned IP nor classify
                        # retryable: resilience retries
                        # TRANSIENT_UNAVAILABLE even for non-idempotent
                        # operations and there is no idempotency key.
                        raise UAOError(
                            ErrorCategory.UNKNOWN,
                            redact(f"connection failed after request sent; "
                                   f"outcome unknown: {e}"),
                            code="outcome_unknown", retryable=False) from e
                    # State 1 of 3: nothing was sent; the next pinned
                    # IP is a correct transition.
                    last_err = e
                    continue
            else:
                raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE,
                               redact(f"connection failed: {last_err}"))
            if 300 <= status < 400:  # redirects refused, never followed (C-005)
                raise UAOError(ErrorCategory.SECURITY_BLOCK,
                               f"redirect (HTTP {status}) refused (SSRF guard)", retryable=False)
            if status >= 400:
                snippet = redact(raw[:500].decode(errors="replace"))
                raise UAOError(_category_for_status(status), f"HTTP {status}: {snippet}",
                               code=f"http_{status}")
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
            raise UAOError(ErrorCategory.OUTPUT_INVALID, "unexpected model response shape", retryable=False) from None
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
