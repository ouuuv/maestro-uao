"""preexec_fn removal (audit 214, Kas decision 2026-12-24).

``preexec_fn`` runs Python code between fork and exec; in a multithreaded
process that can deadlock on locks held by other threads at fork time.
Both call sites (kernel process connector, distributed sandbox handler)
must apply rlimits/setsid from a single-threaded wrapper process instead,
with no isolation or limit regression, and concurrent invocations from
many threads must not deadlock.
"""
import asyncio
import pathlib
import threading


from uao import Orchestrator, OrchestratorConfig, RetryPolicy, parse_manifest

SRC = pathlib.Path(__file__).resolve().parents[2] / "src" / "uao"


def test_no_preexec_fn_in_threaded_paths():
    for rel in ("adapters/process.py", "distributed/handlers.py"):
        text = (SRC / rel).read_text()
        assert "preexec_fn=" not in text and "preexec_fn)" not in text, rel


def _manifest():
    from conftest import FIXTURES
    return parse_manifest({
        "manifest_version": "1.0", "capability_id": "proc.tool", "name": "proc.tool",
        "description": "proc.tool", "kind": "tool", "version": "1.0.0",
        "publisher": "test", "source": {"type": "internal"},
        "protocol": "process-json-stdio",
        "operations": [{"name": "reverse"}, {"name": "limits"}],
        "permissions": {}, "resource_limits": {"memory_mb": 512, "cpu_seconds": 5},
        "risk_class": "low", "owner": "test",
        "entrypoint": {"command": ["{python}", str(FIXTURES / "proc_tool.py")],
                       "script_sha256": "c6db5440c33f4f63902f28ec8816b6f698f33a184b9156d4854b9980860e44b7"}})


async def test_process_connector_limits_still_applied(monkeypatch):
    from uao.adapters.process import _bwrap_usable
    import shutil
    if not (shutil.which("bwrap") and _bwrap_usable(shutil.which("bwrap"))):
        monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    orch = Orchestrator(config=OrchestratorConfig(
        retry=RetryPolicy(max_attempts=1, base_delay=0.001)))
    orch.register(_manifest())
    out = (await orch.invoke("proc.tool", "limits", {})).output
    assert out["nofile"] == 256
    assert out["cpu"] == 5
    assert out["as_mb"] == 512
    assert out["sid_is_pid"] is True


def test_concurrent_invocations_from_many_threads_do_not_deadlock(monkeypatch):
    from uao.adapters.process import _bwrap_usable
    import shutil
    if not (shutil.which("bwrap") and _bwrap_usable(shutil.which("bwrap"))):
        monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    orch = Orchestrator(config=OrchestratorConfig(
        retry=RetryPolicy(max_attempts=1, base_delay=0.001)))
    orch.register(_manifest())
    results, errors = [], []

    def work(i):
        try:
            env = asyncio.run(orch.invoke("proc.tool", "reverse", {"text": str(i)}))
            results.append(env.output)
        except Exception as e:  # noqa: BLE001 - collected and asserted below
            errors.append(e)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(24)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert not any(t.is_alive() for t in threads), "deadlock: threads still running"
    assert errors == []
    assert sorted(r["text"] for r in results) == sorted(str(i)[::-1] for i in range(24))
