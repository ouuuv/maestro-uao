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
import logging
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from typing import Any

from ..core.limit_bootstrap import wrap as _wrap_limits
from ..core.types import ErrorCategory, InvocationContext, UAOError
from .base import Connector, redact, register_protocol

#: tmpfs bound for the sandbox ``/tmp`` when the manifest declares no
#: ``memory_mb`` (A1378-H-008). RLIMIT_AS does not touch tmpfs pages, so
#: an unbounded ``--tmpfs /tmp`` let a sandboxed process write host RAM
#: far beyond its memory budget. The bound is the declared budget when
#: present, this finite default otherwise -- never unbounded.
DEFAULT_TMPFS_BYTES = 256 * 1024 * 1024


def tmpfs_bytes_for_limits(limits: dict[str, Any] | None) -> int:
    """Sandbox tmpfs size bound tied to the declared ``memory_mb``.

    A malformed budget fails closed instead of silently widening or
    dropping the bound: the manifest is registrar-written, so a
    non-numeric, boolean, non-finite or non-positive value is refused.
    """
    lim = limits or {}
    if "memory_mb" not in lim:
        return DEFAULT_TMPFS_BYTES
    mb = lim["memory_mb"]
    if isinstance(mb, bool) or not isinstance(mb, (int, float)) \
            or not math.isfinite(mb) or mb <= 0:
        raise UAOError(ErrorCategory.INVALID_INPUT,
                       "resource_limits.memory_mb must be a positive number",
                       code="resource_limit_invalid", retryable=False)
    return max(1, int(mb * 1024 * 1024))


@register_protocol
class ProcessConnector(Connector):
    protocols = ("process-json-stdio", "cli-json")

    def _limits(self) -> dict[str, Any]:
        return self.manifest.resource_limits or {}

    def _limit_spec(self) -> dict[str, Any]:
        """rlimits for the wrapper process (no preexec_fn: it can deadlock
        between fork and exec in a multithreaded process)."""
        lim = self._limits()
        spec: dict[str, Any] = {"setsid": True, "nofile": 256}
        if os.name != "posix":
            return {}
        if "cpu_seconds" in lim:
            cpu = int(lim["cpu_seconds"])
            spec["cpu"] = [cpu, cpu + 1]
        if "memory_mb" in lim:
            spec["as"] = tmpfs_bytes_for_limits(lim)  # validates; same budget
            spec["as_best_effort"] = True
        return spec

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        ep = self.manifest.entrypoint or {}
        cmd = ep.get("command")
        if not cmd or not isinstance(cmd, list):
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, "entrypoint.command missing", retryable=False)
        from ..core.registry import process_command_allowed
        if not process_command_allowed(cmd, ep):
            raise UAOError(ErrorCategory.SECURITY_BLOCK, "entrypoint.command is not allow-listed",
                           code="command_not_allowlisted", retryable=False)
        cmd = [sys.executable if c == "{python}" else c for c in cmd]
        op = self.manifest.operations.get(operation)
        timeout = ctx.remaining() or (op.timeout_seconds if op else 30.0)
        max_out = int(self._limits().get("max_output_bytes", 4 * 1024 * 1024))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
               "UAO_TRACE_ID": ctx.trace_id, "UAO_TASK_ID": ctx.task_id}
        env.update(operator_pass_env(ep))
        payload = json.dumps({"operation": operation, "input": input}).encode()
        with tempfile.TemporaryDirectory(prefix="uao-proc-") as wd:
            spec = self._limit_spec()
            wrapped = _wrap_limits(sys.executable, spec, cmd) if spec else cmd
            exec_cmd = _isolate(wrapped, env, bind_cmd=[sys.executable, *cmd[:2]],
                                tmpfs_bytes=tmpfs_bytes_for_limits(self._limits()))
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


def _bwrap_layout(tmpfs_bytes: int = DEFAULT_TMPFS_BYTES) -> list[str]:
    """Rootfs layout shared by the usability probe and ``_isolate``.

    On merged-usr systems /bin, /lib, /lib64 and /sbin are symlinks into
    /usr; a probe that binds only /usr and execs /bin/true fails there
    even though isolation would work, pushing operators toward the
    trusted-host-exec override. Probe and isolate must build the same
    rootfs, so both take it from here. ``--size`` bounds the tmpfs
    (A1378-H-008) and must immediately precede ``--tmpfs``.
    """
    if isinstance(tmpfs_bytes, bool) or not isinstance(tmpfs_bytes, int) \
            or tmpfs_bytes <= 0:
        raise UAOError(ErrorCategory.INVALID_INPUT,
                       "tmpfs size bound must be a positive byte count",
                       code="resource_limit_invalid", retryable=False)
    # /dev/shm gets the same bound: unbounded it is the same host-RAM
    # write as /tmp under another name (aggregate tmpfs <= 2x budget).
    args = ["--unshare-all", "--ro-bind", "/usr", "/usr",
            "--proc", "/proc", "--dev", "/dev",
            "--size", str(tmpfs_bytes), "--tmpfs", "/dev/shm",
            "--size", str(tmpfs_bytes), "--tmpfs", "/tmp"]
    for d in ("/bin", "/lib", "/lib64", "/sbin"):
        if os.path.islink(d):
            args += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            args += ["--ro-bind", d, d]
    if os.path.isdir("/etc/alternatives"):
        args += ["--ro-bind", "/etc/alternatives", "/etc/alternatives"]
    return args


#: Applied last, after every bind (binds may need mountpoints created
#: under ``/``): the bwrap root and ``/dev`` are themselves writable
#: tmpfs mounts, so without this the size bound on /tmp is bypassed by
#: writing to ``/`` or ``/dev`` directly (A1378-H-008). Submounts
#: (/tmp, /dev/shm) stay writable within their bounds.
_BWRAP_REMOUNT_RO = ["--remount-ro", "/dev", "--remount-ro", "/"]


def _bwrap_usable(bwrap: str) -> bool:
    global _BWRAP_USABLE
    if _BWRAP_USABLE is None:
        true = "/usr/bin/true" if os.path.exists("/usr/bin/true") else "/bin/true"
        try:
            _BWRAP_USABLE = subprocess.run(
                [bwrap, *_bwrap_layout(), "--clearenv", *_BWRAP_REMOUNT_RO,
                 "--", true],
                capture_output=True, timeout=10).returncode == 0
        except Exception as e:  # probe failure = isolation unavailable; never silent
            logging.getLogger("uao.process").warning(
                "bwrap usability probe failed (%s); sandbox unavailable", type(e).__name__)
            _BWRAP_USABLE = False
    return _BWRAP_USABLE


def _isolate(cmd: list[str], env: dict[str, str], bind_cmd: list[str] | None = None,
             tmpfs_bytes: int = DEFAULT_TMPFS_BYTES) -> list[str]:
    """Wrap in bwrap (no network, read-only /usr, private /tmp, cleared env).

    Without bwrap the process would run on the host with full filesystem
    access, so refuse -- unless the operator explicitly declares these
    capabilities trusted host code via UAO_PROCESS_TRUSTED_HOST_EXEC=1.
    The script/binary itself is ro-bound at its own path; its content was
    already digest-checked against the approved manifest.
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
               "--cap-drop", "ALL", *_bwrap_layout(tmpfs_bytes),
               "--chdir", "/tmp", "--clearenv"]
    for k, v in env.items():
        wrapped += ["--setenv", k, v]
    # ro-bind the interpreter/script/binary at their own paths if outside /usr
    for i, path in enumerate(bind_cmd if bind_cmd is not None else cmd[:2]):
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
    return wrapped + _BWRAP_REMOUNT_RO + ["--", env_bin, "-u", "PWD"] + cmd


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
