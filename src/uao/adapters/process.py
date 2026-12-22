"""Sandboxed process connector: ``process-json-stdio``.

Protocol: the program receives one JSON object ``{"operation", "input"}`` on
stdin and must write one JSON value to stdout. Isolation measures applied:

* clean environment (no inherited credentials), private temp working dir;
* hard wall-clock timeout with process-group kill;
* POSIX rlimits for CPU seconds, address space and open files (when available);
* stdout capped at ``resource_limits.max_output_bytes``.

This is process-level isolation. For untrusted, high-risk code combine it with a
container/microVM runtime (see docs/adr/0004-isolation.md).
"""
from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
import tempfile
from typing import Any

from ..core.types import ErrorCategory, InvocationContext, UAOError
from .base import Connector, redact, register_protocol

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX
    resource = None  # type: ignore[assignment]


@register_protocol
class ProcessConnector(Connector):
    protocols = ("process-json-stdio", "cli-json")

    def _limits(self) -> dict[str, Any]:
        return self.manifest.resource_limits or {}

    def _preexec(self):  # pragma: no cover - runs in child
        lim = self._limits()

        def apply() -> None:
            os.setsid()
            if resource is None:
                return
            if "cpu_seconds" in lim:
                s = int(lim["cpu_seconds"])
                resource.setrlimit(resource.RLIMIT_CPU, (s, s + 1))
            if "memory_mb" in lim:
                b = int(lim["memory_mb"]) * 1024 * 1024
                try:
                    resource.setrlimit(resource.RLIMIT_AS, (b, b))
                except (ValueError, OSError):
                    pass
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        return apply

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        ep = self.manifest.entrypoint or {}
        cmd = ep.get("command")
        if not cmd or not isinstance(cmd, list):
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, "entrypoint.command missing", retryable=False)
        from ..core.registry import process_command_allowed
        if not process_command_allowed(cmd):
            raise UAOError(ErrorCategory.SECURITY_BLOCK, "entrypoint.command is not allow-listed",
                           code="command_not_allowlisted", retryable=False)
        cmd = [sys.executable if c == "{python}" else c for c in cmd]
        op = self.manifest.operations.get(operation)
        timeout = ctx.remaining() or (op.timeout_seconds if op else 30.0)
        max_out = int(self._limits().get("max_output_bytes", 4 * 1024 * 1024))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
               "UAO_TRACE_ID": ctx.trace_id, "UAO_TASK_ID": ctx.task_id}
        for k in ep.get("pass_env", []):  # explicit, reviewed allow-list only
            if k in os.environ:
                env[k] = os.environ[k]
        payload = json.dumps({"operation": operation, "input": input}).encode()
        with tempfile.TemporaryDirectory(prefix="uao-proc-") as wd:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE, cwd=ep.get("cwd") or wd, env=env,
                    preexec_fn=self._preexec() if os.name == "posix" else None)
            except FileNotFoundError:
                raise UAOError(ErrorCategory.PERMANENT_FAILURE, "executable not found", retryable=False)
            try:
                out, err = await asyncio.wait_for(proc.communicate(payload), timeout=timeout)
            except asyncio.TimeoutError:
                _kill(proc)
                await proc.wait()
                raise UAOError(ErrorCategory.TIMEOUT, f"process exceeded {timeout:.1f}s")
            except asyncio.CancelledError:
                _kill(proc)
                raise
        if len(out) > max_out:
            raise UAOError(ErrorCategory.OUTPUT_INVALID, f"output exceeds {max_out} bytes", retryable=False)
        if proc.returncode != 0:
            tail = redact(err.decode(errors="replace")[-300:])
            cat = ErrorCategory.TRANSIENT_UNAVAILABLE if proc.returncode == 75 else ErrorCategory.PERMANENT_FAILURE
            raise UAOError(cat, f"process exited {proc.returncode}: {tail}")
        try:
            return json.loads(out.decode() or "null")
        except json.JSONDecodeError:
            raise UAOError(ErrorCategory.OUTPUT_INVALID, "process did not emit valid JSON", retryable=False)


def _kill(proc: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, AttributeError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass
