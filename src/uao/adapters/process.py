"""Sandboxed process connector: ``process-json-stdio``.

Protocol: the program receives one JSON object ``{"operation", "input"}`` on
stdin and must write one JSON value to stdout. Isolation measures applied:

* clean environment (no inherited credentials), private temp working dir;
* hard wall-clock timeout with process-group kill;
* POSIX rlimits for CPU seconds, address space, open files and file size;
* stdout capped at ``resource_limits.max_output_bytes``.

This is process-level isolation. For untrusted, high-risk code combine it with a
container/microVM runtime (see docs/adr/0004-isolation.md).
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from typing import Any

from ..core.limit_bootstrap import DEFAULT_FSIZE_BYTES
from ..core.limit_bootstrap import wrap as _wrap_limits
from ..core.sandbox import bwrap_layout as _shared_bwrap_layout
from ..core.types import ErrorCategory, InvocationContext, UAOError
from .base import Connector, redact, register_protocol

def limit_spec(limits: dict[str, Any] | None) -> dict[str, Any]:
    """rlimits for the wrapper process (no preexec_fn: it can deadlock
    between fork and exec in a multithreaded process).

    ``fsize`` is always present (A1378-M-015): the shared
    ``DEFAULT_FSIZE_BYTES`` the distributed sandbox handler already
    enforced, overridable per manifest via ``max_file_mb`` -- a
    malformed override fails closed instead of silently dropping the
    bound. ``as`` carries no best-effort flag (A1378-M-016): if
    RLIMIT_AS cannot be applied the wrapper dies before exec and the
    invocation fails, never runs silently unlimited.
    """
    lim = limits or {}
    spec: dict[str, Any] = {"setsid": True, "nofile": 256}
    if os.name != "posix":
        return {}

    def positive_mb(key: str) -> int:
        # A malformed budget fails closed: int() truncation of a
        # negative/huge value would otherwise reach setrlimit as an
        # effectively-unlimited bound (the kernel accepts negative
        # RLIMIT_AS as a huge unsigned value) -- M-016's silent gap
        # through the value itself rather than the failure path.
        v = lim[key]
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(v) or v <= 0:
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           f"resource_limits.{key} must be a positive number",
                           code="resource_limit_invalid", retryable=False)
        return int(v * 1024 * 1024)

    if "cpu_seconds" in lim:
        cpu = lim["cpu_seconds"]
        if isinstance(cpu, bool) or not isinstance(cpu, (int, float)) \
                or not math.isfinite(cpu) or cpu <= 0:
            raise UAOError(ErrorCategory.INVALID_INPUT,
                           "resource_limits.cpu_seconds must be a positive number",
                           code="resource_limit_invalid", retryable=False)
        # RLIMIT_CPU is whole seconds; a sub-second budget truncating to
        # 0 would SIGXCPU the child at exec instead of bounding it.
        spec["cpu"] = [max(1, int(cpu)), max(1, int(cpu)) + 1]
    if "memory_mb" in lim:
        spec["as"] = positive_mb("memory_mb")
    spec["fsize"] = positive_mb("max_file_mb") if "max_file_mb" in lim \
        else DEFAULT_FSIZE_BYTES
    return spec


@register_protocol
class ProcessConnector(Connector):
    protocols = ("process-json-stdio", "cli-json")

    def _limits(self) -> dict[str, Any]:
        return self.manifest.resource_limits or {}

    def _limit_spec(self) -> dict[str, Any]:
        return limit_spec(self._limits())

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        ep = self.manifest.entrypoint or {}
        cmd = ep.get("command")
        if not cmd or not isinstance(cmd, list):
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, "entrypoint.command missing", retryable=False)
        from ..core.registry import pin_process_command
        # A1378-M-013: verify the digest and copy those exact bytes into a
        # private dir; the copy is what gets bound and executed, so
        # swapping the original file after the check changes nothing.
        pin_dir = tempfile.TemporaryDirectory(prefix="uao-pin-")
        pinned_cmd = pin_process_command(cmd, ep, pin_dir.name)
        if pinned_cmd is None:
            pin_dir.cleanup()
            raise UAOError(ErrorCategory.SECURITY_BLOCK, "entrypoint.command is not allow-listed",
                           code="command_not_allowlisted", retryable=False)
        pinned_path = next(c for c in pinned_cmd if c.startswith(pin_dir.name + os.sep))
        try:
            cmd = [sys.executable if c == "{python}" else c for c in pinned_cmd]
            op = self.manifest.operations.get(operation)
            timeout = ctx.remaining() or (op.timeout_seconds if op else 30.0)
            max_out = int(self._limits().get("max_output_bytes", 4 * 1024 * 1024))
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
                   "UAO_TRACE_ID": ctx.trace_id, "UAO_TASK_ID": ctx.task_id}
            env.update(operator_pass_env(ep))
            payload = json.dumps({"operation": operation, "input": input}).encode()
        except BaseException:
            pin_dir.cleanup()  # explicit, not the finalizer
            raise
        with pin_dir, tempfile.TemporaryDirectory(prefix="uao-proc-") as wd:
            spec = self._limit_spec()
            wrapped = _wrap_limits(sys.executable, spec, cmd) if spec else cmd
            exec_cmd = _isolate(
                wrapped, env, bind_cmd=[sys.executable],
                pinned_map={pinned_path: "/uao-pinned/" + os.path.basename(pinned_path)})
            try:
                proc = await asyncio.create_subprocess_exec(
                    *exec_cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE, cwd=wd, env=env)
            except FileNotFoundError:
                raise UAOError(ErrorCategory.PERMANENT_FAILURE, "executable not found", retryable=False) from None
            try:
                out, err = await asyncio.wait_for(
                    _communicate_capped(proc, payload, max_out), timeout=timeout)
            except _OutputTooLarge:
                _kill(proc)
                await proc.wait()
                raise UAOError(ErrorCategory.OUTPUT_INVALID,
                               f"output exceeds {max_out} bytes", retryable=False) from None
            except asyncio.TimeoutError:
                _kill(proc)
                await proc.wait()
                raise UAOError(ErrorCategory.TIMEOUT, f"process exceeded {timeout:.1f}s") from None
            except asyncio.CancelledError:
                _kill(proc)
                raise
        if proc.returncode != 0:
            tail = redact(err.decode(errors="replace")[-300:])
            cat = ErrorCategory.TRANSIENT_UNAVAILABLE if proc.returncode == 75 else ErrorCategory.PERMANENT_FAILURE
            raise UAOError(cat, f"process exited {proc.returncode}: {tail}")
        try:
            return json.loads(out.decode() or "null")
        except json.JSONDecodeError:
            raise UAOError(ErrorCategory.OUTPUT_INVALID, "process did not emit valid JSON", retryable=False) from None



class _OutputTooLarge(Exception):
    pass


_STDERR_CAP = 64 * 1024


async def _communicate_capped(proc: asyncio.subprocess.Process, payload: bytes,
                              max_out: int) -> tuple[bytes, bytes]:
    """communicate() with caps enforced *while* reading (A200-M-02).

    ``proc.communicate()`` buffers all of stdout and stderr in memory before
    any length check, so a process printing gigabytes exhausts the host
    before the cap is consulted.  Here stdout is capped at ``max_out``:
    one byte over kills the process group and the pipes are drained and
    discarded to EOF before ``_OutputTooLarge`` is raised.  Draining --
    not cancelling the readers -- is load-bearing: a cancelled
    ``StreamReader.read`` leaves its transport paused by flow control, so
    EOF is never delivered and the caller's ``proc.wait()`` deadlocks
    (reproduced locally).  stderr keeps only a bounded tail.
    """
    if not proc.stdin or not proc.stdout or not proc.stderr:
        raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                       "process was spawned without stdin/stdout/stderr pipes",
                       code="process_pipes_missing", retryable=False)
    over = False

    async def feed() -> None:
        try:
            proc.stdin.write(payload)  # type: ignore[union-attr]
            await proc.stdin.drain()  # type: ignore[union-attr]
        except (BrokenPipeError, ConnectionResetError):
            pass  # child exited before reading stdin; output cap decides
        finally:
            try:
                proc.stdin.close()  # type: ignore[union-attr]
            except Exception:
                pass  # stdin already closed/broken; readers drain to EOF

    async def read_out() -> bytes:
        nonlocal over
        chunks: list[bytes] = []
        total = 0
        while True:
            # read(n) waits for n bytes or EOF, so size the read to trip
            # the cap on the first byte over it, not after 64 KiB.
            want = 65536 if over else max(1, min(65536, max_out + 1 - total))
            chunk = await proc.stdout.read(want)  # type: ignore[union-attr]
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if over:
                continue  # drain and discard until the killed process ends
            if total > max_out:
                over = True
                chunks.clear()
                _kill(proc)
                continue
            chunks.append(chunk)

    async def read_err() -> bytes:
        tail = bytearray()
        while True:
            chunk = await proc.stderr.read(65536)  # type: ignore[union-attr]
            if not chunk:
                return bytes(tail)
            tail += chunk
            if len(tail) > _STDERR_CAP:
                del tail[:len(tail) - _STDERR_CAP]

    tasks = [asyncio.create_task(feed()), asyncio.create_task(read_out()),
             asyncio.create_task(read_err())]
    try:
        _, out, err = await asyncio.gather(*tasks)
    except BaseException:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # A cancelled reader can leave its transport paused; resume so the
        # EOF after the caller's kill reaches proc.wait().
        for stream in (proc.stdout, proc.stderr):
            transport = getattr(stream, "_transport", None)
            if transport is not None:
                try:
                    transport.resume_reading()
                except Exception:
                    pass  # transport already gone; the cap error stands
        raise
    await proc.wait()
    if over:
        raise _OutputTooLarge
    return out, err


def operator_pass_env(ep: dict[str, Any]) -> dict[str, str]:
    """Manifest-declared ``pass_env`` filtered by the operator allow-list.

    Shared by process and MCP-stdio execution: the manifest is
    registrar-written, so naming a variable proves nothing -- only names
    in ``UAO_PROCESS_PASS_ENV_ALLOWLIST`` may pass into the child.
    """
    operator_allow = {x.strip() for x in
                      os.environ.get("UAO_PROCESS_PASS_ENV_ALLOWLIST", "").split(",") if x.strip()}
    out: dict[str, str] = {}
    for k in ep.get("pass_env", []) or []:
        if k not in operator_allow:
            raise UAOError(ErrorCategory.SECURITY_BLOCK,
                           f"pass_env {k!r} is not operator allow-listed",
                           code="pass_env_not_allowlisted", retryable=False)
        if k in os.environ:
            out[k] = os.environ[k]
    return out


_BWRAP_USABLE: bool | None = None


def _bwrap_layout() -> list[str]:
    """Rootfs layout shared by the usability probe and ``_isolate``.

    The single definition lives in :mod:`uao.core.sandbox` and is shared
    with the distributed sandbox handler (A1378-M-014: narrowed /usr
    binds, no whole-/usr exposure); probe and isolate must build the
    same rootfs, so both take it from there.
    """
    return _shared_bwrap_layout()


def _bwrap_usable(bwrap: str) -> bool:
    global _BWRAP_USABLE
    if _BWRAP_USABLE is None:
        true = "/usr/bin/true" if os.path.exists("/usr/bin/true") else "/bin/true"
        try:
            _BWRAP_USABLE = subprocess.run(
                [bwrap, *_bwrap_layout(), "--clearenv", "--", true],
                capture_output=True, timeout=10).returncode == 0
        except Exception as e:  # probe failure = isolation unavailable; never silent
            logging.getLogger("uao.process").warning(
                "bwrap usability probe failed (%s); sandbox unavailable", type(e).__name__)
            _BWRAP_USABLE = False
    return _BWRAP_USABLE


def _isolate(cmd: list[str], env: dict[str, str], bind_cmd: list[str] | None = None,
             pinned_map: dict[str, str] | None = None) -> list[str]:
    """Wrap in bwrap (no network, narrowed /usr binds, private /tmp, cleared env).

    Without bwrap the process would run on the host with full filesystem
    access, so refuse -- unless the operator explicitly declares these
    capabilities trusted host code via UAO_PROCESS_TRUSTED_HOST_EXEC=1.
    ``pinned_map`` maps a private pinned-content copy (A1378-M-013) to
    its sandbox path: the copy is ro-bound there and argv elements naming
    the host copy are rewritten, so the sandbox executes the verified
    bytes. In trusted-host mode argv keeps the host copy path, which is
    the same verified bytes.
    """
    bwrap = shutil.which("bwrap")
    if bwrap and not _bwrap_usable(bwrap):
        bwrap = None  # present but user namespaces disabled: not isolation
    if not bwrap:
        if os.environ.get("UAO_PROCESS_TRUSTED_HOST_EXEC") == "1":
            return cmd
        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                       "no bwrap isolation available; refusing host execution "
                       "(set UAO_PROCESS_TRUSTED_HOST_EXEC=1 only for trusted code)",
                       code="isolation_unavailable", retryable=False)
    wrapped = [bwrap, "--die-with-parent", "--new-session",
               "--cap-drop", "ALL", *_bwrap_layout(),
               "--chdir", "/tmp", "--clearenv"]
    for k, v in env.items():
        wrapped += ["--setenv", k, v]
    for host_path, sandbox_path in (pinned_map or {}).items():
        wrapped += ["--ro-bind", host_path, sandbox_path]
        cmd = [sandbox_path if c == host_path else c for c in cmd]
    # ro-bind the interpreter/script/binary at their own paths if outside /usr
    for i, path in enumerate(bind_cmd if bind_cmd is not None else cmd[:2]):
        if path in (pinned_map or {}):
            continue
        if os.path.isabs(path) and not path.startswith("/usr/") and os.path.exists(path):
            # interpreter: bind its prefix (stdlib/venv); script/binary: the file
            target = os.path.dirname(os.path.dirname(path)) if i == 0 or path == sys.executable else path
            if target and target != "/" and os.path.isdir(target):
                wrapped += ["--ro-bind", target, target]
            else:
                wrapped += ["--ro-bind", path, path]
    # bwrap sets PWD to the sandbox cwd at exec time, after --clearenv
    # and even --unsetenv, so it must be stripped by the exec'd program.
    # Resolve env explicitly and refuse if absent: a guessed absolute
    # path would stay green in argv tests yet break execution where
    # that path does not exist.
    env_bin = _find_env()
    if env_bin is None:
        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                       "no env binary found to strip PWD inside bwrap; "
                       "refusing isolation with an inexact environment",
                       code="isolation_unavailable", retryable=False)
    if not env_bin.startswith(("/usr/", "/bin/")):
        # Outside the bound layout: bind the resolved binary itself.
        wrapped += ["--ro-bind", env_bin, env_bin]
    return wrapped + ["--", env_bin, "-u", "PWD"] + cmd


def _find_env(candidates=None) -> str | None:
    """Resolved, executable env binary, or None. Never a guessed path.

    Trust order matters: this binary is exec'd inside the sandbox ahead of
    the digest-pinned command, so the system locations are tried before a
    PATH lookup -- a planted ``env`` at the front of the server's PATH must
    not become that program. ``shutil.which`` is only a fallback for hosts
    with no system env. Only a regular file qualifies: ``X_OK`` alone
    passes on a directory, which would fail late and obscurely at exec.
    ``candidates`` is injectable so tests guard this behaviour directly
    instead of faking ``isfile`` for the literal system paths, which a
    symlinked system env (realpath elsewhere) bypasses.
    """
    if candidates is None:
        candidates = ("/usr/bin/env", "/bin/env", shutil.which("env"))
    for cand in candidates:
        if cand and os.path.isabs(cand):
            real = os.path.realpath(cand)
            if os.path.isfile(real) and os.access(real, os.X_OK):
                return real
    return None


def _kill(proc: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, AttributeError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass
