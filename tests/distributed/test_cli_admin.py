"""UAO-X05-002: the unified ``uao`` CLI runs the distributed runtime and administers it end to end.

Control plane and worker are started *through the CLI* as real OS processes; every admin command is
a real subprocess talking HTTP to the control plane. Runs on SQLite and, when UAO_TEST_PG_DSN is set,
PostgreSQL (``dsn`` fixture).
"""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from uao.distributed.harness import wait_for

PY = [sys.executable, "-m", "uao.cli"]


def run_cli(*args, env=None, check_json=True, timeout=60):
    p = subprocess.run([*PY, *args], capture_output=True, text=True, env=env, timeout=timeout)
    out = None
    if check_json and p.stdout.strip():
        out = json.loads(p.stdout)
    return p.returncode, out, p.stderr


@pytest.fixture
def stack(dsn, tmp_path):
    procs, logs = [], []
    tok = tmp_path / "admin.token"
    ready = tmp_path / "cp.url"
    log = open(tmp_path / "cp.log", "ab")
    logs.append(log)
    procs.append(subprocess.Popen([*PY, "control-plane", "--db", dsn, "--port", "0", "--member", "cp-1",
                                   "--partitions", "4", "--partition-ttl", "2", "--node-ttl", "4",
                                   "--bootstrap-token-file", str(tok), "--ready-file", str(ready)],
                                  stdout=log, stderr=log))
    url = wait_for(lambda: ready.exists() and ready.read_text(), 30, msg="control plane ready")
    env = {k: v for k, v in os.environ.items() if not k.startswith("UAO_")}
    env.update(UAO_CP=url, UAO_TOKEN_FILE=str(tok))

    def start_worker(enroll_file):
        node = tmp_path / "w.node"
        wlog = open(tmp_path / "w.log", "ab")
        logs.append(wlog)
        procs.append(subprocess.Popen([*PY, "worker", "--cp", url, "--state-dir", str(tmp_path / "w-state"),
                                       "--enroll-token-file", str(enroll_file), "--capabilities", "echo,sleep,fail",
                                       "--heartbeat", "0.5", "--poll-wait", "0.5", "--ready-file", str(node)],
                                      stdout=wlog, stderr=wlog))
        return wait_for(lambda: node.exists() and node.read_text(), 30, msg="worker ready")

    yield {"url": url, "env": env, "tmp": tmp_path, "dsn": dsn, "start_worker": start_worker}
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    for f in logs:
        f.close()


def test_cli_runs_and_administers_the_cluster(stack):
    env, tmp = stack["env"], stack["tmp"]
    rc, out, _ = run_cli("health", env=env)
    assert rc == 0 and out["health"]["ok"] and out["ready"]["ready"]
    rc, out, _ = run_cli("whoami", env=env)
    assert rc == 0 and out["tenant_id"] == "*" and "platform_admin" in out["roles"]

    # enrollment token: written 0600, never printed, never overwritten
    enroll = tmp / "acme.enroll"
    rc, out, _ = run_cli("enrollment", "create", "--tenant", "acme", "--out", str(enroll), env=env)
    secret = enroll.read_text()
    assert rc == 0 and out["token_file"] == str(enroll) and "token" not in out
    assert stat.S_IMODE(enroll.stat().st_mode) == 0o600 and secret and secret not in json.dumps(out)
    rc, _, err = run_cli("enrollment", "create", "--tenant", "acme", "--out", str(enroll), env=env)
    assert rc == 2 and "refusing to overwrite" in err and enroll.read_text() == secret

    node_id = stack["start_worker"](enroll)
    wait_for(lambda: any(n["node_id"] == node_id and n["status"] == "ACTIVE"
                         for n in run_cli("nodes", "list", "--tenant", "acme", env=env)[1]), 30, msg="node active")

    # a tenant user token; the workflow runs on the CLI-started worker
    alice = tmp / "alice.token"
    rc, out, _ = run_cli("tokens", "create", "--tenant", "acme", "--principal", "alice", "--roles", "submitter",
                         "--out", str(alice), env=env)
    assert rc == 0 and stat.S_IMODE(alice.stat().st_mode) == 0o600 and alice.read_text() not in json.dumps(out)
    uenv = dict(env, UAO_TOKEN_FILE=str(alice))
    wf = tmp / "wf.json"
    wf.write_text(json.dumps({"name": "cli-e2e", "tasks": [
        {"name": "a", "capability": "echo", "input": {"x": 1}},
        {"name": "b", "capability": "sleep", "input": {"seconds": 0.05}, "deps": ["a"]}]}))
    rc, out, _ = run_cli("workflows", "submit", str(wf), "--wait", "--wait-timeout", "60", env=uenv)
    assert rc == 0 and out["status"] == "SUCCEEDED"
    wid = out["workflow_id"]
    rc, out, _ = run_cli("workflows", "get", wid, env=uenv)
    assert rc == 0 and out["workflow_id"] == wid and out["status"] == "SUCCEEDED"
    rc, out, _ = run_cli("workflows", "list", "--status", "SUCCEEDED", env=uenv)
    assert rc == 0 and wid in json.dumps(out)

    # a failing workflow: --wait reports it with exit code 1 (negative result, not an error)
    wf.write_text(json.dumps({"name": "cli-fail", "tasks": [
        {"name": "f", "capability": "fail", "input": {}, "max_attempts": 1}]}))
    rc, out, _ = run_cli("workflows", "submit", str(wf), "--wait", "--wait-timeout", "60", env=uenv)
    assert rc == 1 and out["status"] == "FAILED"

    # authorization stays server-side: a submitter cannot drain nodes or mint tokens
    rc, _, err = run_cli("nodes", "drain", node_id, env=uenv)
    assert rc == 3 and json.loads(err)["status"] == 403
    rc, _, err = run_cli("tokens", "create", "--tenant", "acme", "--principal", "mallory", "--roles",
                         "tenant_admin", "--out", str(tmp / "m.token"), env=uenv)
    assert rc == 3 and json.loads(err)["status"] == 403 and not (tmp / "m.token").exists()

    # platform views and the audit chain
    rc, out, _ = run_cli("cluster", env=env)
    assert rc == 0
    rc, out, _ = run_cli("audit", "verify", env=env)
    assert rc == 0 and out["ok"] is True and out["records"] > 0
    rc, out, _ = run_cli("audit", "list", "--limit", "5", env=env)
    assert rc == 0
    rc, out, _ = run_cli("nodes", "drain", node_id, env=env)
    assert rc == 0
    wait_for(lambda: any(n["node_id"] == node_id and n["status"] in ("DRAINING", "OFFLINE", "DRAINED")
                         for n in run_cli("nodes", "list", "--tenant", "acme", env=env)[1]), 30, msg="draining")

    # backup through the same CLI
    bdir = tmp / "backup"
    rc, out, _ = run_cli("backup", "create", "--dsn", stack["dsn"], "--dir", str(bdir), env=env)
    assert rc == 0 and out["ok"] and out["rows"] > 0
    rc, out, _ = run_cli("backup", "verify", "--dir", str(bdir), env=env)
    assert rc == 0 and out["ok"] and out["corrupt_tables"] == []


def test_cli_connection_and_usage_errors(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("UAO_")}
    rc, _, err = run_cli("cluster", env=env)
    assert rc == 2 and "UAO_CP" in err  # no control plane configured
    rc, _, err = run_cli("cluster", "--cp", "http://127.0.0.1:9", "--retries", "0", "--timeout", "1", env=env)
    assert rc == 4 and json.loads(err)["error"] == "unreachable"
    rc, _, err = run_cli("cluster", "--cp", "http://127.0.0.1:9", "--token-file", str(tmp_path / "missing"), env=env)
    assert rc == 2 and "token file" in err
    # a token is never accepted on the command line (it would leak via ps / shell history)
    rc, _, err = run_cli("cluster", "--cp", "http://127.0.0.1:9", "--token", "abc", env=env, check_json=False)
    assert rc == 2 and "unrecognized arguments: --token" in err  # not abbreviated to --token-file
    # connection options are accepted after the action of a command group, too
    rc, _, err = run_cli("nodes", "list", "--cp", "http://127.0.0.1:9", "--retries", "0", "--timeout", "1", env=env)
    assert rc == 4 and json.loads(err)["error"] == "unreachable"
    rc, out, _ = run_cli("worker", "--help", env=env, check_json=False)
    assert rc == 0
