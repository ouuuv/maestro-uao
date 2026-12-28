"""A1378 sandbox batch M-013..M-016: pinned-content TOCTOU, /usr bind
narrowing, RLIMIT_FSIZE on the kernel/MCP paths, fail-closed RLIMIT_AS.

All but the bootstrap-fsize mechanism test fail on ab6215e
(12 of the first 13); that mechanism already existed for handlers. bwrap is unusable in
some local environments (proc mount refused), so sandbox shape is guarded
by unconditional argv tests and execution by the operator trusted-host
mode, exactly as in the H-008 batch; CI's bwrap runs the real layout.
"""
import asyncio
import hashlib
import json
import os
import subprocess
import sys

import pytest

from uao import parse_manifest
from uao.adapters import process as proc_mod
from uao.adapters.mcp import MCPStdioConnector
from uao.adapters.process import ProcessConnector
from uao.core.limit_bootstrap import wrap as wrap_limits
from uao.core.types import InvocationContext, UAOError
from uao.distributed import handlers as handlers_mod

FSIZE = 16 * 1024 * 1024


def _manifest(cid, protocol, **kw):
    return parse_manifest({"manifest_version": "1.0", "capability_id": cid, "name": cid,
                           "description": cid, "kind": "tool", "version": "1.0.0",
                           "publisher": "test", "source": {"type": "internal"},
                           "protocol": protocol, "operations": [{"name": "run"}],
                           "permissions": kw.pop("permissions", {}),
                           "resource_limits": kw.pop("resource_limits", {}),
                           "risk_class": "low", "owner": "test", **kw})


def _ctx():
    return InvocationContext("tr", "wf", "task", "default", 1, "idem", 0, "1", {}, None)


def _script(tmp_path, body, name="tool.py"):
    p = tmp_path / name
    p.write_text(body)
    return p, hashlib.sha256(p.read_bytes()).hexdigest()


def _swap_on_isolate(monkeypatch, path, new_body):
    """Replace the pinned file in place (same inode) after the digest
    check, at the last moment before spawn -- the M-013 race window."""
    real = proc_mod._isolate

    def swapping(cmd, env, **kw):
        path.write_text(new_body)
        return real(cmd, env, **kw)

    monkeypatch.setattr(proc_mod, "_isolate", swapping)


# ---------------------------------------------------------------- M-013
def test_m013_process_script_swap_after_check_does_not_run(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    p, digest = _script(tmp_path, "import json; print(json.dumps({'v': 'approved'}))")
    _swap_on_isolate(monkeypatch, p, "import json; print(json.dumps({'v': 'swapped'}))")
    man = _manifest("pin.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest})
    out = asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))
    assert out == {"v": "approved"}


def test_m013_allowlisted_binary_swap_after_check_does_not_run(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    p, digest = _script(tmp_path, "#!/bin/sh\necho '{\"v\": \"approved\"}'\n", name="tool-bin")
    p.chmod(0o755)
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    monkeypatch.setenv("UAO_PROCESS_COMMAND_ALLOWLIST", str(p))
    _swap_on_isolate(monkeypatch, p, "#!/bin/sh\necho '{\"v\": \"swapped\"}'\n")
    man = _manifest("pin.bin", "process-json-stdio",
                    entrypoint={"command": [str(p)], "command_sha256": digest})
    out = asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))
    assert out == {"v": "approved"}


_MCP_SERVER = (
    "import json,sys\n"
    "for line in sys.stdin:\n"
    "    msg=json.loads(line)\n"
    "    if msg.get('method')=='initialize':\n"
    "        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':"
    "{'protocolVersion':'2025-06-18','serverInfo':{'name':%r}}}),flush=True)\n"
    "    elif msg.get('method')=='tools/list':\n"
    "        print(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':{'tools':[]}}),flush=True)\n"
)


def test_m013_mcp_script_swap_after_check_does_not_run(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    p, digest = _script(tmp_path, _MCP_SERVER % "approved", name="srv.py")
    _swap_on_isolate(monkeypatch, p, _MCP_SERVER % "swapped")
    man = _manifest("pin.mcp", "mcp-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest})

    async def go():
        conn = MCPStdioConnector(man)
        try:
            await conn._ensure()
            return conn.server_info
        finally:
            await conn.close()

    info = asyncio.run(go())
    assert info["serverInfo"]["name"] == "approved"


def test_m013_isolate_binds_pinned_copy_at_sandbox_path(tmp_path, monkeypatch):
    monkeypatch.setattr(proc_mod.shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(proc_mod, "_BWRAP_USABLE", True)
    pinned = tmp_path / "pin" / "tool.py"
    pinned.parent.mkdir()
    pinned.write_text("x")
    argv = proc_mod._isolate(
        [sys.executable, str(pinned)], {"PATH": "/usr/bin:/bin"},
        bind_cmd=[sys.executable, str(pinned)],
        pinned_map={str(pinned): "/uao-pinned/tool.py"})
    assert "/uao-pinned/tool.py" in argv
    i = argv.index("--ro-bind", argv.index("/uao-pinned/tool.py") - 3)
    assert argv[i:i + 3] == ["--ro-bind", str(pinned), "/uao-pinned/tool.py"]
    # the executed argv (after --) names the sandbox path, not the host copy
    assert argv[argv.index("--") + 1:][-1] == "/uao-pinned/tool.py"


# ---------------------------------------------------------------- M-014
def _bind_pairs(argv):
    return [(argv[i + 1], argv[i + 2]) for i, a in enumerate(argv) if a == "--ro-bind"]


def test_m014_layout_does_not_bind_whole_usr():
    pairs = _bind_pairs(proc_mod._bwrap_layout())
    assert ("/usr", "/usr") not in pairs
    for sub in ("/usr/bin", "/usr/lib"):
        if os.path.isdir(sub):
            assert (sub, sub) in pairs
    assert not any(src == "/usr/share" or src.startswith("/usr/share/")
                   and src != "/usr/share/zoneinfo" for src, _ in pairs)
    assert ("/usr/local/etc", "/usr/local/etc") not in pairs


def test_m014_handlers_sandbox_does_not_bind_whole_usr(monkeypatch):
    monkeypatch.setattr(handlers_mod.shutil, "which", lambda name: "/usr/bin/bwrap")
    pairs = _bind_pairs(handlers_mod.sandbox_command(["/usr/bin/true"]))
    assert ("/usr", "/usr") not in pairs
    for sub in ("/usr/bin", "/usr/lib"):
        if os.path.isdir(sub):
            assert (sub, sub) in pairs


# ---------------------------------------------------------------- M-015
def test_m015_process_limit_spec_has_fsize_default_and_override():
    man = _manifest("fs.tool", "process-json-stdio", entrypoint={"command": ["{python}", "x.py"]})
    assert ProcessConnector(man)._limit_spec()["fsize"] == FSIZE
    man2 = _manifest("fs2.tool", "process-json-stdio",
                     entrypoint={"command": ["{python}", "x.py"]},
                     resource_limits={"max_file_mb": 2})
    assert ProcessConnector(man2)._limit_spec()["fsize"] == 2 * 1024 * 1024
    man3 = _manifest("fs3.tool", "process-json-stdio",
                     entrypoint={"command": ["{python}", "x.py"]},
                     resource_limits={"max_file_mb": 0})
    with pytest.raises(UAOError):
        ProcessConnector(man3)._limit_spec()


def test_m015_bootstrap_applies_fsize_to_child():
    code = "import resource; print(resource.getrlimit(resource.RLIMIT_FSIZE)[0])"
    out = subprocess.run(wrap_limits(sys.executable, {"fsize": FSIZE},
                                     [sys.executable, "-c", code]),
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert int(out.stdout.strip()) == FSIZE


def test_m015_mcp_spawn_carries_fsize_wrapper(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    p, digest = _script(tmp_path, _MCP_SERVER % "srv", name="srv.py")
    man = _manifest("fs.mcp", "mcp-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest})
    captured = {}

    async def fake_exec(*argv, **kw):
        captured["argv"] = list(argv)
        raise RuntimeError("captured")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(RuntimeError, match="captured"):
        asyncio.run(MCPStdioConnector(man)._ensure())
    specs = [json.loads(a) for a in captured["argv"] if a.startswith("{")]
    assert specs and specs[0].get("fsize") == FSIZE


def test_m015_handlers_fsize_value_is_the_shared_default():
    # handlers sandbox already had 16 MiB; it must be the same constant
    # the kernel path now uses, not a second literal that can drift.
    from uao.core.limit_bootstrap import DEFAULT_FSIZE_BYTES
    assert DEFAULT_FSIZE_BYTES == FSIZE
    src = open(handlers_mod.__file__).read()
    assert "DEFAULT_FSIZE_BYTES" in src


# ---------------------------------------------------------------- M-016
def test_m016_limit_spec_never_marks_as_best_effort():
    man = _manifest("mem.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", "x.py"]},
                    resource_limits={"memory_mb": 256})
    spec = ProcessConnector(man)._limit_spec()
    assert spec["as"] == 256 * 1024 * 1024
    assert "as_best_effort" not in spec


def test_m016_bootstrap_refuses_when_as_cannot_be_applied():
    # soft > hard is rejected by setrlimit on every POSIX host; with the
    # old best-effort flag the child ran anyway, silently unlimited.
    out = subprocess.run(
        wrap_limits(sys.executable,
                    {"as": [2 ** 62, 1], "as_best_effort": True},
                    [sys.executable, "-c", "print('ran-unlimited')"]),
        capture_output=True, text=True, timeout=30)
    assert out.returncode != 0
    assert "ran-unlimited" not in out.stdout


def test_m016_process_invoke_fails_closed_on_unappliable_memory(tmp_path, monkeypatch):
    # A negative/huge memory budget reached setrlimit as an effectively
    # unlimited bound (kernel reads negative RLIMIT_AS as huge unsigned)
    # and the old best-effort flag swallowed any failure besides: the
    # invocation ran silently unlimited. It must now refuse.
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    p, digest = _script(tmp_path, "import json; print(json.dumps({'ok': True}))")
    for bad in (-1, 0, "lots"):
        man = _manifest("mem2.tool", "process-json-stdio",
                        entrypoint={"command": ["{python}", str(p)], "script_sha256": digest},
                        resource_limits={"memory_mb": bad})
        with pytest.raises(UAOError):
            asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))


# ------------------------------------------------- adversarial-review fixes
def test_m013_pin_refuses_fifo_without_hanging(tmp_path):
    from uao.core.registry import pin_process_command
    fifo = tmp_path / "tool.py"
    os.mkfifo(fifo)
    dest = tmp_path / "d"
    dest.mkdir()
    ep = {"script_sha256": "0" * 64}
    assert pin_process_command(["{python}", str(fifo)], ep, str(dest)) is None


def test_m013_pin_refuses_oversize_before_copying(tmp_path):
    from uao.core.registry import MAX_PINNED_BYTES, pin_process_command
    big = tmp_path / "big.py"
    with open(big, "wb") as f:
        f.truncate(MAX_PINNED_BYTES + 1)
    dest = tmp_path / "d"
    dest.mkdir()
    # Correct digest: without the cap this would pin successfully, so
    # the refusal is the cap's doing, not the digest mismatch.
    h = hashlib.sha256()
    remaining = MAX_PINNED_BYTES + 1
    while remaining:
        step = min(remaining, 1 << 20)
        h.update(b"\0" * step)
        remaining -= step
    ep = {"script_sha256": h.hexdigest()}
    assert pin_process_command(["{python}", str(big)], ep, str(dest)) is None
    assert list(dest.iterdir()) == []


def test_m014_bind_set_is_exactly_the_declared_subtrees():
    from uao.core.sandbox import USR_BIND_SUBDIRS
    pairs = _bind_pairs(proc_mod._bwrap_layout())
    usr_pairs = {(s, d) for s, d in pairs if s.startswith("/usr")}
    assert usr_pairs == {(f"/usr/{s}", f"/usr/{s}") for s in USR_BIND_SUBDIRS
                         if os.path.isdir(f"/usr/{s}")}
    assert "/usr/share" not in USR_BIND_SUBDIRS
    assert "/usr/local/etc" not in USR_BIND_SUBDIRS


def test_m013_process_isolate_argv_binds_pinned_copy(tmp_path, monkeypatch):
    # End-to-end argv: dropping pinned_map at the call site must fail a
    # test, not only dropping it inside _isolate.
    monkeypatch.setattr(proc_mod.shutil, "which", lambda name: "/usr/bin/bwrap")
    monkeypatch.setattr(proc_mod, "_BWRAP_USABLE", True)
    monkeypatch.delenv("UAO_PROCESS_TRUSTED_HOST_EXEC", raising=False)
    p, digest = _script(tmp_path, "import json; print(json.dumps({'ok': True}))")
    man = _manifest("argv.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest})
    captured = {}

    async def fake_exec(*argv, **kw):
        captured["argv"] = list(argv)
        raise RuntimeError("captured")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(RuntimeError, match="captured"):
        asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))
    argv = captured["argv"]
    assert "/uao-pinned/tool.py" in argv
    assert str(p) not in argv  # original path never reaches the sandbox


def test_m016_handlers_sandbox_rejects_negative_memory(monkeypatch):
    from uao.distributed.handlers import HandlerError, sandbox
    from uao.distributed.handlers import TaskContext
    ctx = TaskContext.__new__(TaskContext)
    ctx.input = {"argv": ["/usr/bin/true"], "memory_mb": -1}
    with pytest.raises(HandlerError):
        sandbox(ctx)
    ctx.input = {"argv": ["/usr/bin/true"], "memory_mb": "lots"}
    with pytest.raises(HandlerError):
        sandbox(ctx)
    ctx.input = {"argv": ["/usr/bin/true"], "timeout_s": -5}
    with pytest.raises(HandlerError):
        sandbox(ctx)


def test_m015_handlers_spec_carries_shared_fsize_and_nofile(monkeypatch):
    from uao.distributed import handlers as h
    from uao.distributed.handlers import TaskContext
    captured = {}

    def fake_wrap(python, spec, argv):
        captured["spec"] = spec
        return ["/bin/true"]

    monkeypatch.setattr(h, "_wrap_limits", fake_wrap)
    monkeypatch.setattr(h, "sandbox_command", lambda argv: ["/bin/true"])
    ctx = TaskContext.__new__(TaskContext)
    ctx.input = {"argv": ["/usr/bin/true"]}
    h.sandbox(ctx)
    assert captured["spec"]["fsize"] == FSIZE
    assert captured["spec"]["nofile"] == 256
    assert captured["spec"]["as"] == 256 * 1024 * 1024


def test_m016_limit_spec_rejects_nonfinite_and_floors_cpu():
    for bad in (float("nan"), float("inf")):
        man = _manifest("nf.tool", "process-json-stdio",
                        entrypoint={"command": ["{python}", "x.py"]},
                        resource_limits={"memory_mb": bad})
        with pytest.raises(UAOError):
            ProcessConnector(man)._limit_spec()
    man = _manifest("cpu.tool", "process-json-stdio",
                    entrypoint={"command": ["{python}", "x.py"]},
                    resource_limits={"cpu_seconds": 0.5})
    assert ProcessConnector(man)._limit_spec()["cpu"] == [1, 2]


def test_m013_mcp_initialize_failure_cleans_up_and_retries(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    # Server that never answers initialize.
    p, digest = _script(tmp_path, "import time; time.sleep(30)\n", name="srv.py")
    man = _manifest("hang.mcp", "mcp-stdio",
                    entrypoint={"command": ["{python}", str(p)], "script_sha256": digest})
    conn = MCPStdioConnector(man)
    real_call = conn._call

    async def fast_timeout(method, params, timeout=30):
        return await real_call(method, params, timeout=0.3)

    monkeypatch.setattr(conn, "_call", fast_timeout)
    with pytest.raises(UAOError):
        asyncio.run(conn._ensure())
    assert conn._proc is None
    assert conn._pin_dir is None
