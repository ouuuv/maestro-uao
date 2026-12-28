"""Model Context Protocol client over stdio (JSON-RPC 2.0, newline-delimited).

Each MCP *tool* becomes an *operation* of the capability. The server process
is started lazily on first use, kept warm by the pool, and shut down when the
pool evicts the connector -- so thousands of registered MCP servers cost
nothing until they are actually called.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import tempfile
from typing import Any

from ..core.manifest import Manifest, parse_manifest
from ..core.types import ErrorCategory, InvocationContext, UAOError
from .base import Connector, redact, register_protocol

PROTOCOL_VERSION = "2025-06-18"


@register_protocol
class MCPStdioConnector(Connector):
    protocols = ("mcp-stdio", "mcp")

    def __init__(self, *a: Any, **kw: Any):
        super().__init__(*a, **kw)
        self._proc: asyncio.subprocess.Process | None = None
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._next = 0
        self._reader: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()
        self.server_info: dict[str, Any] = {}
        self._pin_dir: tempfile.TemporaryDirectory | None = None

    async def _ensure(self) -> None:
        if self._proc and self._proc.returncode is None:
            return
        async with self._lock:
            if self._proc and self._proc.returncode is None:
                return
            ep = self.manifest.entrypoint or {}
            raw_cmd = ep.get("command", [])
            if not raw_cmd:
                raise UAOError(ErrorCategory.PERMANENT_FAILURE, "MCP entrypoint.command missing", retryable=False)
            # MCP stdio is host command execution, identical in kind to the
            # process connector: same allow-list/content pin (rechecked at
            # spawn, so a script edited after approval is refused), same
            # operator pass_env allow-list, same bwrap-or-refuse isolation.
            # A1378-M-013: the verified bytes are copied to a private dir
            # kept for the server's lifetime; the copy is what executes.
            from ..core.registry import pin_process_command
            from .process import _isolate, limit_spec, operator_pass_env
            pin_dir = tempfile.TemporaryDirectory(prefix="uao-pin-")
            pinned_cmd = pin_process_command(raw_cmd, ep, pin_dir.name)
            if pinned_cmd is None:
                pin_dir.cleanup()
                raise UAOError(ErrorCategory.SECURITY_BLOCK,
                               "MCP entrypoint.command is not allow-listed/content-pinned",
                               code="command_not_allowlisted", retryable=False)
            pinned_path = next(c for c in pinned_cmd if c.startswith(pin_dir.name + os.sep))
            try:
                cmd = [sys.executable if c == "{python}" else c for c in pinned_cmd]
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
                env.update(operator_pass_env(ep))
                # A1378-M-015 sibling: MCP spawn carried no rlimits at all.
                # fsize/nofile apply; cpu/as do not -- their manifest values
                # are per-invocation budgets and this server is long-lived
                # (declared residual, not a silent gap).
                lim = self.manifest.resource_limits or {}
                spec = limit_spec({"max_file_mb": lim["max_file_mb"]}
                                  if "max_file_mb" in lim else {})
                from ..core.limit_bootstrap import wrap as _wrap_limits
                wrapped = _wrap_limits(sys.executable, spec, cmd) if spec else cmd
                exec_cmd = _isolate(
                    wrapped, env, bind_cmd=[sys.executable],
                    pinned_map={pinned_path: "/uao-pinned/" + os.path.basename(pinned_path)})
                self._proc = await asyncio.create_subprocess_exec(
                    *exec_cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL, env=env, limit=16 * 1024 * 1024)
                self._pin_dir = pin_dir
                self._reader = asyncio.create_task(self._read_loop())
                init = await self._call("initialize", {
                    "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                    "clientInfo": {"name": "maestro-uao", "version": "0.1.0"}}, timeout=15)
                self.server_info = init or {}
                await self._notify("notifications/initialized", {})
            except BaseException:
                # Explicit cleanup, not the TemporaryDirectory finalizer;
                # a half-initialized server must not be reused by the
                # next _ensure as if initialize had succeeded.
                if self._reader:
                    self._reader.cancel()
                    self._reader = None
                if self._proc and self._proc.returncode is None:
                    self._proc.kill()
                    await self._proc.wait()
                self._proc = None
                pin_dir.cleanup()
                self._pin_dir = None
                raise

    async def _read_loop(self) -> None:
        if not self._proc or not self._proc.stdout:
            # Explicit guard (A121-F-011): a bare assertion statement
            # would vanish under -O, leaving pending callers hanging.
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(UAOError(
                        ErrorCategory.TRANSIENT_UNAVAILABLE,
                        "MCP server process is not connected",
                        code="mcp_not_connected"))
            self._pending.clear()
            return
        try:
            while True:
                line = await self._proc.stdout.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                fut = self._pending.pop(msg.get("id"), None) if "id" in msg else None
                if fut and not fut.done():
                    if "error" in msg:
                        fut.set_exception(UAOError(ErrorCategory.PERMANENT_FAILURE,
                                                   redact(f"MCP error: {msg['error'].get('message')}"),
                                                   retryable=False))
                    else:
                        fut.set_result(msg.get("result"))
        finally:
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE, "MCP server exited"))
            self._pending.clear()

    async def _send(self, msg: dict[str, Any]) -> None:
        if not self._proc or not self._proc.stdin:
            raise UAOError(ErrorCategory.TRANSIENT_UNAVAILABLE,
                           "MCP server process is not connected",
                           code="mcp_not_connected")
        self._proc.stdin.write((json.dumps(msg) + "\n").encode())
        await self._proc.stdin.drain()

    async def _notify(self, method: str, params: dict[str, Any]) -> None:
        await self._send({"jsonrpc": "2.0", "method": method, "params": params})

    async def _call(self, method: str, params: dict[str, Any], timeout: float = 30) -> Any:
        self._next += 1
        rid = self._next
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        await self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            self._pending.pop(rid, None)
            raise UAOError(ErrorCategory.TIMEOUT, f"MCP {method} timed out") from None

    async def list_tools(self) -> list[dict[str, Any]]:
        await self._ensure()
        res = await self._call("tools/list", {})
        return list((res or {}).get("tools", []))

    async def discover(self) -> dict[str, Any]:
        return {"server": self.server_info, "tools": await self.list_tools()}

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        await self._ensure()
        op = self.manifest.operations.get(operation)
        timeout = ctx.remaining() or (op.timeout_seconds if op else 30)
        res = await self._call("tools/call", {"name": operation, "arguments": input or {}}, timeout)
        res = res or {}
        if res.get("isError"):
            text = " ".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, redact(f"tool error: {text[:300]}"), retryable=False)
        if "structuredContent" in res:
            return res["structuredContent"]
        texts = [c.get("text", "") for c in res.get("content", []) if c.get("type") == "text"]
        return {"text": "\n".join(texts), "content": res.get("content", [])}

    async def close(self) -> None:
        if self._proc and self._proc.returncode is None:
            try:
                self._proc.stdin and self._proc.stdin.close()
                await asyncio.wait_for(self._proc.wait(), 2)
            except (asyncio.TimeoutError, ProcessLookupError):
                self._proc.kill()
                await self._proc.wait()
        if self._reader:
            self._reader.cancel()
        self._proc = None
        if self._pin_dir is not None:
            self._pin_dir.cleanup()
            self._pin_dir = None


async def manifest_from_mcp(command: list[str], capability_id: str, *, version: str,
                            owner: str, risk_class: str = "unassessed", **extra: Any) -> Manifest:
    """Introspect an MCP server and generate a manifest (one operation per tool)."""
    entrypoint: dict[str, Any] = {"command": command}
    # Content-pin what the trusted caller asked to introspect, so the probe
    # and the generated manifest satisfy the same command gate as any MCP
    # capability; a script changed afterwards no longer matches.
    if len(command) >= 2 and command[0] in ("{python}", sys.executable) \
            and not command[1].startswith("-") and os.path.isfile(command[1]):
        with open(command[1], "rb") as f:
            entrypoint["script_sha256"] = hashlib.sha256(f.read()).hexdigest()
    elif command and os.path.isfile(command[0]):
        with open(command[0], "rb") as f:
            entrypoint["command_sha256"] = hashlib.sha256(f.read()).hexdigest()
    probe = parse_manifest({
        "manifest_version": "1.0", "capability_id": capability_id, "name": capability_id,
        "description": "probe", "kind": "tool", "version": version, "publisher": "mcp",
        "source": {"type": "internal"}, "protocol": "mcp-stdio", "entrypoint": entrypoint,
        "operations": [{"name": "_probe"}], "permissions": {}, "resource_limits": {},
        "risk_class": "low", "owner": owner})
    conn = MCPStdioConnector(probe)
    try:
        tools = await conn.list_tools()
        info = conn.server_info.get("serverInfo", {})
    finally:
        await conn.close()
    return parse_manifest({
        "manifest_version": "1.0", "capability_id": capability_id,
        "name": extra.pop("name", info.get("name", capability_id)),
        "description": extra.pop("description", f"MCP server {info.get('name', capability_id)}"),
        "kind": extra.pop("kind", "tool"), "version": version, "publisher": extra.pop("publisher", "mcp"),
        "source": extra.pop("source", {"type": "internal"}), "protocol": "mcp-stdio",
        "entrypoint": entrypoint,
        "operations": [{"name": t["name"], "input_schema": t.get("inputSchema") or {},
                        "output_schema": t.get("outputSchema") or {}} for t in tools],
        "permissions": extra.pop("permissions", {}), "resource_limits": extra.pop("resource_limits", {}),
        "risk_class": risk_class, "owner": owner, "tags": extra.pop("tags", ["mcp"]), **extra})
