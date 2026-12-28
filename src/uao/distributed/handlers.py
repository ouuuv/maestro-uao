"""Built-in capability handlers for worker nodes.

Handlers receive a :class:`TaskContext`. External side effects must use
``ctx.idempotency_key`` so that a retried or re-routed task does not repeat the
effect (DOC-03 §8.3). Endpoints/secrets never come from task input: they are
worker-local configuration (no SSRF via task payloads, no secrets in manifests).
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from ..core.limit_bootstrap import wrap as _wrap_limits


class HandlerError(Exception):
    def __init__(self, message: str, *, category: str = "transient", retryable: bool | None = None):
        super().__init__(message)
        self.category = category
        self.retryable = category in ("transient", "timeout", "rate_limited", "unavailable") \
            if retryable is None else retryable


_B64_TOKEN = re.compile(rb"[A-Za-z0-9+/=_-]{16,}")


def reject_revealed_artifact(data: bytes, revealed, name: str = "", media_type: str = "") -> None:
    """Refuse an artifact upload carrying a value revealed to the handler (review 3.2, UAO-X04-001).

    The artifact store is unencrypted and downloadable, so a resolved secret must never be
    persisted through it -- the same guarantee UAO-X09-006 (#20) gives handler output, errors and
    checkpoints via ``ctx.revealed``. Checked here (before the upload callback) and again in
    ``Worker._put_artifact`` (before any request), so bypassing ``TaskContext.put_artifact``
    does not bypass the guard. The name/media type travel to the control plane too, so they are
    checked as well. Besides the raw UTF-8 bytes this catches simple encodings -- UTF-16, hex,
    base64/base64url (padded or not, any alignment via token decoding) -- with encoded forms
    only for values long enough that a match cannot plausibly be coincidence. It is not a
    defence against compression/encryption/deliberate obfuscation. The error never contains
    the value or the payload.
    """
    data = bytes(data)
    haystacks = (data, str(name).encode(errors="ignore"), str(media_type).encode(errors="ignore"))
    raws = [v.encode() if isinstance(v, str) else bytes(v)
            for v in (revealed or ()) if isinstance(v, (str, bytes, bytearray)) and v]
    for raw in raws:
        needles = [raw]
        if len(raw) >= 4:
            needles += [raw.decode(errors="ignore").encode("utf-16-le"),
                        raw.decode(errors="ignore").encode("utf-16-be"),
                        raw.hex().encode(), raw.hex().upper().encode()]
        if len(raw) >= 6:  # base64 needle is then >= 8 chars: no plausible coincidence
            for enc in (base64.b64encode(raw), base64.urlsafe_b64encode(raw)):
                needles += [enc, enc.rstrip(b"=")]
        if any(n and any(n in h for h in haystacks) for n in needles):
            raise HandlerError("artifact contains a revealed secret value; upload refused",
                               category="permanent", retryable=False)
    long_raws = [r for r in raws if len(r) >= 8]
    if long_raws:  # base64/hex of a larger blob containing the value (any alignment/offset)
        for token in _B64_TOKEN.findall(data):
            try:
                decoded = base64.b64decode(token.translate(bytes.maketrans(b"-_", b"+/"))
                                           + b"=" * (-len(token) % 4), validate=False)
            except (binascii.Error, ValueError):
                continue
            if any(r in decoded for r in long_raws):
                raise HandlerError("artifact contains a revealed secret value; upload refused",
                                   category="permanent", retryable=False)


class TaskContext:
    def __init__(self, task: dict, checkpoint_cb: Callable[["TaskContext", Any], None] | None = None,
                 secret_provider: Any = None):
        self.task = task
        self._secrets = secret_provider
        self.revealed: set[str] = set()  # values handed to the handler; scrubbed from everything it reports
        self.input = task.get("input") or {}
        self.idempotency_key: str = task["idempotency_key"]
        self.attempt: int = task.get("attempt", 1)
        self.checkpoint = task.get("checkpoint")
        self.cancelled = threading.Event()
        self.lease_lost = threading.Event()
        self._cb = checkpoint_cb

    def save_checkpoint(self, state: Any) -> None:
        self.checkpoint = state
        if self._cb:
            self._cb(self, state)

    def secret(self, field: str, *, provider: str | None = None) -> str:
        """Resolve the secret reference in ``input[field]`` via the worker-local provider (ADR-0028).

        Only ``*_ref`` fields are resolvable, the value is never stored in the task, and any failure is
        a non-retryable ``permanent`` error (retrying cannot grant access). ``provider`` names the
        external provider the value will be sent to; the grant must list it (see SecretProvider)."""
        from .secret_provider import SecretError
        if not field.endswith("_ref"):
            raise HandlerError(f"secret field {field!r} must end with _ref", category="permanent", retryable=False)
        if self._secrets is None:
            raise HandlerError("no secret provider configured on this worker", category="permanent",
                               retryable=False)
        try:
            value = self._secrets.resolve(self.input.get(field), tenant_id=self.task.get("tenant_id", ""),
                                          capability=self.task.get("capability", ""),
                                          task_id=self.task.get("task_id", ""), provider=provider)
        except SecretError as e:
            raise HandlerError(f"secret {e.reason}: {e}", category="permanent", retryable=False) from None
        self.revealed.add(value)
        return value

    def sleep(self, seconds: float) -> None:
        if self.cancelled.wait(seconds):
            raise HandlerError("canceled", category="canceled", retryable=False)

    def put_artifact(self, name: str, data: bytes, media_type: str = "application/octet-stream") -> dict:
        """Upload an artifact for this task through the node's current lease (UAO-X04-001, ADR-0029)."""
        if not isinstance(data, (bytes, bytearray)):
            raise HandlerError("artifact data must be bytes", category="permanent", retryable=False)
        reject_revealed_artifact(bytes(data), self.revealed, name, media_type)
        cb = getattr(self, "artifact_cb", None)
        if cb is None:
            raise HandlerError("artifact upload unavailable in this context", category="permanent", retryable=False)
        return cb(self, name, bytes(data), media_type)


# ---------------------------------------------------------------- simple handlers
def echo(ctx: TaskContext) -> Any:
    return {"echo": ctx.input, "attempt": ctx.attempt}


def sleep(ctx: TaskContext) -> Any:
    ctx.sleep(float(ctx.input.get("seconds", 0.1)))
    return {"slept": ctx.input.get("seconds", 0.1)}


def flaky(ctx: TaskContext) -> Any:
    """Fails transiently until attempt > fail_times (exercise retry)."""
    if ctx.attempt <= int(ctx.input.get("fail_times", 1)):
        raise HandlerError(f"transient failure on attempt {ctx.attempt}", category="transient")
    return {"ok": True, "attempt": ctx.attempt}


def fail(ctx: TaskContext) -> Any:
    raise HandlerError(ctx.input.get("message", "permanent failure"), category=ctx.input.get("category", "permanent"),
                       retryable=False)


def compute(ctx: TaskContext) -> Any:
    values = ctx.input.get("values") or []
    return {"sum": sum(float(v) for v in values), "count": len(values)}


def steps(ctx: TaskContext) -> Any:
    """Long task with checkpoints: resumes from the last saved step after re-routing."""
    total = int(ctx.input.get("steps", 5))
    start = int((ctx.checkpoint or {}).get("done", 0))
    for i in range(start, total):
        ctx.sleep(float(ctx.input.get("step_s", 0.2)))
        ctx.save_checkpoint({"done": i + 1})
    return {"done": total, "resumed_from": start}


# ---------------------------------------------------------------- side-effect handlers (test sinks)
def _sink(path: str) -> sqlite3.Connection:
    c = sqlite3.connect(path, timeout=30, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS effects (id INTEGER PRIMARY KEY AUTOINCREMENT, idem_key TEXT, task TEXT,"
              " node TEXT, at REAL)")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_idem ON effects(idem_key) WHERE idem_key IS NOT NULL")
    return c


def _sink_path() -> str:
    p = os.environ.get("UAO_EFFECT_SINK")
    if not p:
        raise HandlerError("UAO_EFFECT_SINK not configured on this worker", category="permanent", retryable=False)
    return p


def _sink_retry(fn: Callable[[], Any]) -> Any:
    for i in range(50):
        try:
            return fn()
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) or i == 49:
                raise HandlerError(f"effect target unavailable: {e}", category="transient") from None
            time.sleep(0.05)
    raise HandlerError("effect target unavailable", category="transient")  # unreachable: loop raises on i == 49


def effect_idempotent(ctx: TaskContext) -> Any:
    """External effect protected by the idempotency key: duplicates are absorbed by the target system."""
    ctx.sleep(float(ctx.input.get("delay_s", 0)))
    return _sink_retry(lambda: _effect_idem(ctx))


def _effect_idem(ctx: TaskContext) -> Any:
    c = _sink(_sink_path())
    try:
        c.execute("INSERT OR IGNORE INTO effects(idem_key, task, node, at) VALUES (?,?,?,?)",
                  (ctx.idempotency_key, ctx.task["task_id"], os.environ.get("UAO_NODE_LABEL", ""), time.time()))
    finally:
        c.close()
    return {"applied": ctx.idempotency_key[:12]}


def effect_raw(ctx: TaskContext) -> Any:
    """External effect WITHOUT dedupe (non-idempotent): used to show why such tasks need reconciliation."""
    ctx.sleep(float(ctx.input.get("delay_s", 0)))
    return _sink_retry(lambda: _effect_raw(ctx))


def _effect_raw(ctx: TaskContext) -> Any:
    c = _sink(_sink_path())
    try:
        c.execute("INSERT INTO effects(idem_key, task, node, at) VALUES (NULL,?,?,?)",
                  (ctx.task["task_id"], os.environ.get("UAO_NODE_LABEL", ""), time.time()))
    finally:
        c.close()
    return {"applied": True}


# ---------------------------------------------------------------- model provider
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: urllib would otherwise resend Authorization to the redirect target,
    including a different origin. A provider that needs a new URL must be reconfigured worker-side."""

    def redirect_request(self, *a: Any, **k: Any) -> None:
        return None


def _model_opener(with_key: bool) -> urllib.request.OpenerDirector:
    """Opener for model.chat. With a key, proxies are disabled entirely (``ProxyHandler({})``):
    ``build_opener`` otherwise adds a ProxyHandler from the ambient ``http_proxy``/``https_proxy``
    environment, and with ``no_proxy`` not covering loopback the Bearer key would be sent in clear
    text to that proxy on the http-loopback path. The ban covers https too: CONNECT would keep the
    key inside TLS, but the destination, timing and availability of a credential-bearing request
    would still depend on an intermediary the grant never named. Ambient proxy config is not part
    of the grant, so a key-bearing request goes directly to the configured endpoint or fails;
    a deployment that requires an egress proxy needs explicit, grant-bound configuration, not
    environment inheritance. Keyless calls keep the default (proxy-aware) opener."""
    if with_key:
        return urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(_NoRedirect)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_key_endpoint(provider: str, url: str) -> None:
    """Fail closed before a credential is even resolved: Bearer keys only travel over https,
    except plain http to a loopback endpoint (local model servers in tests/development)."""
    u = urllib.parse.urlsplit(url)
    if u.username or u.password or not u.hostname:
        raise HandlerError(f"model provider {provider!r} endpoint must not carry credentials and must "
                           "name a host", category="permanent", retryable=False)
    if u.scheme == "https" or (u.scheme == "http" and _is_loopback(u.hostname)):
        return
    raise HandlerError(f"model provider {provider!r} endpoint must use https (http is allowed only for "
                       "loopback) when an api_key_ref is sent", category="permanent", retryable=False)


def model_chat(ctx: TaskContext) -> Any:
    """OpenAI-compatible chat call. Provider endpoints come from worker env UAO_MODEL_ENDPOINTS (JSON name->url).

    The task may name a provider, but it cannot redirect a credential: with ``api_key_ref`` the secret
    grant must list that provider (ADR-0028), the endpoint must be https (http only for loopback),
    redirects are refused so Authorization can never be forwarded to another origin, and ambient
    proxy environment variables are ignored so the key never transits an unnamed intermediary."""
    try:
        endpoints = json.loads(os.environ.get("UAO_MODEL_ENDPOINTS", "{}"))
    except ValueError:
        endpoints = None
    if not isinstance(endpoints, dict):
        raise HandlerError("UAO_MODEL_ENDPOINTS is not a JSON object of provider name to URL",
                           category="permanent", retryable=False)
    provider = ctx.input.get("provider", "primary")
    url = endpoints.get(provider) if isinstance(provider, str) else None
    if not isinstance(url, str) or not url:
        raise HandlerError(f"model provider {str(provider)[:64]!r} not configured on this worker",
                           category="permanent", retryable=False)
    body = json.dumps({"model": ctx.input.get("model", "default"),
                       "messages": ctx.input.get("messages") or [{"role": "user", "content": str(ctx.input)}]}).encode()
    headers = {"Content-Type": "application/json", "Idempotency-Key": ctx.idempotency_key}
    with_key = "api_key_ref" in ctx.input
    if with_key:  # provider credential from the worker-local secret provider (ADR-0028)
        _check_key_endpoint(provider, url)
        headers["Authorization"] = "Bearer " + ctx.secret("api_key_ref", provider=provider)
    req = urllib.request.Request(url.rstrip("/") + "/chat/completions", data=body, headers=headers)
    opener = _model_opener(with_key)
    try:
        with opener.open(req, timeout=float(ctx.input.get("timeout_s", 10))) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        cat = "rate_limited" if e.code == 429 else ("unavailable" if e.code >= 500 else "permanent")
        raise HandlerError(f"model provider {provider} HTTP {e.code}", category=cat) from None
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise HandlerError(f"model provider {provider} unreachable: {type(e).__name__}", category="unavailable") from None
    return {"provider": provider, "content": data["choices"][0]["message"]["content"]}


def model_chat_secondary(ctx: TaskContext) -> Any:
    ctx.input = {**ctx.input, "provider": "secondary"}
    return model_chat(ctx)


# ---------------------------------------------------------------- isolated execution of untrusted code
#: Caller-declared sandbox memory is capped (A1378-H-008): the task input
#: names ``memory_mb``, so without a ceiling the caller could inflate
#: both RLIMIT_AS and the tmpfs bound tied to it without limit. The
#: operator may lower/raise the ceiling via UAO_SANDBOX_MAX_MEMORY_MB.
MAX_SANDBOX_MEMORY_MB = 4096
_DEFAULT_SANDBOX_MEMORY_MB = 256


def _sandbox_memory_bytes(raw: Any) -> int:
    """Validated, capped sandbox memory budget in bytes.

    Malformed values fail closed with a handler error instead of an
    uncaught conversion crash or a silently widened bound.
    """
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) \
            or not math.isfinite(raw) or raw <= 0:
        raise HandlerError("memory_mb must be a positive number",
                           category="permanent", retryable=False)
    cap = MAX_SANDBOX_MEMORY_MB
    env_cap = os.environ.get("UAO_SANDBOX_MAX_MEMORY_MB", "")
    if env_cap:
        try:
            parsed = int(env_cap)
        except ValueError:
            parsed = 0
        if parsed <= 0:  # operator typo must not silently widen the cap
            raise HandlerError("UAO_SANDBOX_MAX_MEMORY_MB is not a positive integer",
                               category="permanent", retryable=False)
        cap = parsed
    return int(min(raw, cap) * 1024 * 1024)


def sandbox_command(argv: list[str],
                    tmpfs_bytes: int = _DEFAULT_SANDBOX_MEMORY_MB * 1024 * 1024) -> list[str]:
    """Build an isolation wrapper: no network, read-only system, private /tmp, no host home. Fail closed.

    ``--size`` bounds the tmpfs to the memory budget (A1378-H-008):
    RLIMIT_AS does not touch tmpfs pages, so an unbounded tmpfs let
    sandboxed code write host RAM far beyond ``memory_mb``.
    """
    if isinstance(tmpfs_bytes, bool) or not isinstance(tmpfs_bytes, int) \
            or tmpfs_bytes <= 0:
        raise HandlerError("tmpfs size bound must be a positive byte count",
                           category="permanent", retryable=False)
    bwrap = shutil.which("bwrap")
    if bwrap:
        cmd = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
               "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev",
               "--size", str(tmpfs_bytes), "--tmpfs", "/dev/shm",
               "--size", str(tmpfs_bytes), "--tmpfs", "/tmp",
               "--chdir", "/tmp", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin"]
        for d in ("/bin", "/lib", "/lib64", "/sbin"):
            if os.path.islink(d):
                cmd += ["--symlink", os.readlink(d), d]
            elif os.path.isdir(d):
                cmd += ["--ro-bind", d, d]
        if os.path.isdir("/etc/alternatives"):
            cmd += ["--ro-bind", "/etc/alternatives", "/etc/alternatives"]
        # Last, after every bind: the bwrap root and /dev are writable
        # tmpfs mounts themselves, so bounding /tmp alone is bypassed
        # by writing to / or /dev (A1378-H-008). /tmp and /dev/shm
        # submounts stay writable within their bounds (aggregate
        # tmpfs <= 2x the memory budget).
        cmd += ["--remount-ro", "/dev", "--remount-ro", "/"]
        return cmd + ["--"] + argv
    # No unshare fallback (C-006): it shares the host filesystem and
    # environment, so it is not isolation for untrusted code. Fail closed.
    raise HandlerError("no isolation mechanism (bwrap) available; refusing to run untrusted code",
                       category="security", retryable=False)


def sandbox(ctx: TaskContext) -> Any:
    argv = ctx.input.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise HandlerError("argv must be a non-empty list of strings", category="permanent", retryable=False)
    try:
        timeout = min(60.0, float(ctx.input.get("timeout_s", 10)))
    except (TypeError, ValueError):
        raise HandlerError("timeout_s must be a number",
                           category="permanent", retryable=False) from None
    if not math.isfinite(timeout) or timeout <= 0:
        raise HandlerError("timeout_s must be positive",
                           category="permanent", retryable=False)
    mem = _sandbox_memory_bytes(ctx.input.get("memory_mb", _DEFAULT_SANDBOX_MEMORY_MB))

    # rlimits are applied by a single-threaded wrapper process inside the
    # sandbox, not preexec_fn (deadlock risk between fork and exec in a
    # multithreaded worker). The wrapper interpreter must exist inside the
    # bound /usr layout; fail closed otherwise.
    python = next((c for c in ("/usr/bin/python3", "/bin/python3")
                   if os.path.isfile(c) and os.access(c, os.X_OK)), None)
    if python is None:
        raise HandlerError("no python3 in sandbox layout for limit wrapper; refusing",
                           category="security", retryable=False)
    wrapped = _wrap_limits(python, {"as": mem, "cpu": int(timeout) + 1,
                                     "fsize": 16 * 1024 * 1024}, argv)
    cmd = sandbox_command(wrapped, tmpfs_bytes=mem)
    try:
        p = subprocess.run(cmd, input=(ctx.input.get("stdin") or "").encode(), capture_output=True, timeout=timeout,
                           env={"PATH": "/usr/bin:/bin"})
    except subprocess.TimeoutExpired:
        raise HandlerError("sandboxed process timed out", category="timeout", retryable=False) from None
    return {"exit_code": p.returncode, "stdout": p.stdout[-65536:].decode(errors="replace"),
            "stderr": p.stderr[-8192:].decode(errors="replace"), "isolation": os.path.basename(cmd[0])}


def artifact_write(ctx: TaskContext) -> Any:
    """Store ``input.content`` (text) as an artifact named ``input.name``; returns its id and digest."""
    meta = ctx.put_artifact(str(ctx.input.get("name", "output.txt")), str(ctx.input.get("content", "")).encode(),
                            str(ctx.input.get("media_type", "text/plain")))
    return {"artifact_id": meta["artifact_id"], "sha256": meta["sha256"], "size": meta["size"]}


BUILTIN_HANDLERS: dict[str, Callable[[TaskContext], Any]] = {
    "echo": echo, "sleep": sleep, "flaky": flaky, "fail": fail, "compute": compute, "steps": steps,
    "effect.idempotent": effect_idempotent, "effect.raw": effect_raw,
    "model.chat": model_chat, "model.chat.secondary": model_chat_secondary, "sandbox.exec": sandbox,
    "artifact.write": artifact_write,
}
