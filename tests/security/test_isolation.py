"""Quarantined execution: no network, no host home, read-only system (B-12.9)."""
import shutil
import socket
import threading

import pytest

from uao.distributed.handlers import HandlerError, sandbox, sandbox_command

def _bwrap_usable() -> bool:
    if not shutil.which("bwrap"):
        return False
    import subprocess
    try:
        return subprocess.run(sandbox_command(["/bin/true"]), capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _bwrap_usable(),
                                reason="bwrap missing or user namespaces disabled (quarantine gate UNTESTED here)")


class Ctx:
    def __init__(self, inp):
        self.input = inp


def run(argv, **kw):
    return sandbox(Ctx({"argv": argv, **kw}))


def test_sandbox_runs_and_reports_isolation():
    r = run(["/bin/sh", "-c", "echo hi"])
    assert r["exit_code"] == 0 and r["stdout"].strip() == "hi" and r["isolation"] == "bwrap"


def test_no_network_even_to_loopback_listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    threading.Thread(target=lambda: srv.accept(), daemon=True).start()
    code = ("import socket,sys\ns=socket.socket();s.settimeout(2)\n"
            f"try:\n s.connect(('127.0.0.1',{port}));print('CONNECTED')\nexcept OSError as e:\n print('BLOCKED',e)")
    r = run(["/usr/bin/python3", "-c", code])
    assert "BLOCKED" in r["stdout"] and "CONNECTED" not in r["stdout"]
    r = run(["/usr/bin/python3", "-c", "import socket\ntry:\n socket.getaddrinfo('example.com',443);print('DNS')\n"
                                       "except OSError:\n print('NODNS')"])
    assert "NODNS" in r["stdout"]
    srv.close()


def test_host_home_and_secrets_not_visible_and_system_readonly():
    r = run(["/bin/sh", "-c", "ls /home 2>&1; ls /root 2>&1; echo x > /usr/evil 2>&1; echo rc=$?; "
                              "env | grep -c -i token || true"])
    out = r["stdout"]
    assert "agent_b" not in out and "user" not in out.split("rc=")[0].split()
    assert "rc=0" not in out
    assert out.strip().endswith("0")  # no token-like env vars leaked


def test_resource_limits_kill_runaway():
    r = run(["/usr/bin/python3", "-c", "x = bytearray(1024*1024*1024); print('ALLOC')"], memory_mb=128)
    assert "ALLOC" not in r["stdout"] and r["exit_code"] != 0
    with pytest.raises(HandlerError):
        run(["/bin/sh", "-c", "sleep 5"], timeout_s=0.5)


def test_fails_closed_without_isolation(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(HandlerError) as e:
        sandbox_command(["/bin/true"])
    assert e.value.category == "security"
