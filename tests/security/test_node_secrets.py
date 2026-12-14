"""Worker-local secret provider (UAO-X09-006, ADR-0028): grants, denials, unsafe policies and no leaks.

Secret values are generated per test run (never committed). Positive and negative authorization paths
are both covered: allowed tenant+capability resolves; wrong tenant, wrong capability, unknown or
malformed references are denied non-retryably; unsafe files/policies fail closed; and a revealed value
never reaches task output, error messages, the worker buffer, or any control-plane table.
"""
import http.server
import json
import logging
import os
import secrets as _s
import sqlite3
import threading
from pathlib import Path

import pytest

from uao.distributed.db import Database
from uao.distributed.handlers import HandlerError, TaskContext
from uao.distributed.harness import LocalCluster, fresh_database
from uao.distributed.secret_provider import SecretError, SecretPolicyError, SecretProvider, scrub
from uao.distributed.service import Config


def _value() -> str:
    return "pw-" + _s.token_hex(12)


def _setup(tmp_path: Path, secrets: dict, files: dict | None = None) -> Path:
    d = tmp_path / "secrets"
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    for name, content in (files or {}).items():
        p = d / name
        p.write_text(content + "\n")
        os.chmod(p, 0o600)
    pol = d / "policy.json"
    pol.write_text(json.dumps({"version": 1, "secrets": secrets}))
    os.chmod(pol, 0o600)
    return pol


GRANT = {"tenants": ["acme"], "capabilities": ["use_secret"]}


# ---------------------------------------------------------------- provider unit tests
def test_grant_resolves_only_for_allowed_tenant_and_capability(tmp_path):
    v = _value()
    prov = SecretProvider(str(_setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": v})))
    assert prov.resolve("secretref:db", tenant_id="acme", capability="use_secret") == v
    for kw, reason in (({"tenant_id": "beta", "capability": "use_secret"}, "tenant_denied"),
                       ({"tenant_id": "acme", "capability": "echo"}, "capability_denied")):
        with pytest.raises(SecretError) as e:
            prov.resolve("secretref:db", **kw)
        assert e.value.reason == reason and v not in str(e.value)
    for ref, reason in (("secretref:nope", "unknown_secret"), ("vault://acme/db", "unsupported_ref"), (v, "unsupported_ref"),
                        (None, "unsupported_ref"), ("secretref:../db", "unknown_secret"), ("secretref:", "unknown_secret")):
        with pytest.raises(SecretError) as e:
            prov.resolve(ref, tenant_id="acme", capability="use_secret")
        assert e.value.reason == reason, ref
    assert prov.stats == {"granted": 1, "denied": 8, "unavailable": 0}


def test_env_source_is_limited_to_the_named_variable(tmp_path):
    v = _value()
    env = {"UAO_SECRET_ERP": v, "UAO_NODE_TOKEN": "must-not-leak"}
    prov = SecretProvider(str(_setup(tmp_path, {"erp": {"env": "UAO_SECRET_ERP", **GRANT},
                                                "gone": {"env": "UAO_SECRET_GONE", **GRANT}})), environ=env)
    assert prov.resolve("secretref:erp", tenant_id="acme", capability="use_secret") == v
    with pytest.raises(SecretError) as e:
        prov.resolve("secretref:gone", tenant_id="acme", capability="use_secret")
    assert e.value.reason == "unavailable"
    for ref in ("env:UAO_NODE_TOKEN", "secretref:UAO_NODE_TOKEN"):  # a task cannot name arbitrary variables
        with pytest.raises(SecretError):
            prov.resolve(ref, tenant_id="acme", capability="use_secret")


@pytest.mark.parametrize("spec, msg", [
    ({"file": "x", "tenants": ["*"], "capabilities": ["c"]}, "wildcard"),
    ({"file": "x", "tenants": ["acme"], "capabilities": ["*"]}, "wildcard"),
    ({"file": "x", "tenants": [], "capabilities": ["c"]}, "non-empty"),
    ({"file": "x", "capabilities": ["c"]}, "non-empty"),
    ({"file": "/etc/passwd", "tenants": ["a"], "capabilities": ["c"]}, "relative"),
    ({"file": "../outside", "tenants": ["a"], "capabilities": ["c"]}, "relative"),
    ({"file": "x", "env": "X", "tenants": ["a"], "capabilities": ["c"]}, "exactly one"),
    ({"env": "lower-case", "tenants": ["a"], "capabilities": ["c"]}, "upper-case"),
    ({"file": "x", "tenants": ["a"], "capabilities": ["c"], "value": "inline"}, "unknown fields"),
])
def test_malformed_policy_is_refused(tmp_path, spec, msg):
    with pytest.raises(SecretPolicyError, match=msg):
        SecretProvider(str(_setup(tmp_path, {"s": spec})))


def test_policy_and_directory_must_be_private(tmp_path):
    pol = _setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": _value()})
    os.chmod(pol, 0o644)
    with pytest.raises(SecretPolicyError, match="group/other"):
        SecretProvider(str(pol))
    os.chmod(pol, 0o600)
    os.chmod(pol.parent, 0o755)
    with pytest.raises(SecretPolicyError, match="secrets directory"):
        SecretProvider(str(pol))
    os.chmod(pol.parent, 0o700)
    SecretProvider(str(pol))  # private again -> accepted
    with pytest.raises(SecretPolicyError, match="version"):
        (pol.parent / "bad.json").write_text("{}")
        os.chmod(pol.parent / "bad.json", 0o600)
        SecretProvider(str(pol.parent / "bad.json"))


def test_unsafe_secret_files_are_refused_and_rotation_takes_effect(tmp_path):
    v1, v2 = _value(), _value()
    outside = tmp_path / "outside.txt"
    outside.write_text("host-file")
    os.chmod(outside, 0o600)
    pol = _setup(tmp_path, {"db": {"file": "db.txt", **GRANT}, "link": {"file": "link.txt", **GRANT},
                            "loose": {"file": "loose.txt", **GRANT}, "missing": {"file": "missing.txt", **GRANT}},
                 {"db.txt": v1, "loose.txt": _value()})
    os.symlink(outside, pol.parent / "link.txt")
    os.chmod(pol.parent / "loose.txt", 0o644)
    prov = SecretProvider(str(pol))
    for name, reason in (("link", "unsafe_secret"), ("loose", "unsafe_secret"), ("missing", "unavailable")):
        with pytest.raises(SecretError) as e:
            prov.resolve(f"secretref:{name}", tenant_id="acme", capability="use_secret")
        assert e.value.reason == reason, name
    assert prov.resolve("secretref:db", tenant_id="acme", capability="use_secret") == v1
    (pol.parent / "db.txt").write_text(v2)
    assert prov.resolve("secretref:db", tenant_id="acme", capability="use_secret") == v2


def test_decisions_are_logged_by_name_never_by_value(tmp_path, caplog):
    v = _value()
    prov = SecretProvider(str(_setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": v})))
    with caplog.at_level(logging.INFO, logger="uao.worker.secrets"):
        prov.resolve("secretref:db", tenant_id="acme", capability="use_secret", task_id="t-1")
        with pytest.raises(SecretError):
            prov.resolve("secretref:db", tenant_id="beta", capability="use_secret", task_id="t-2")
    text = caplog.text
    assert "granted" in text and "tenant_denied" in text and "'db'" in text and "t-2" in text
    assert v not in text


def test_task_context_secret_requires_ref_field_and_provider(tmp_path):
    v = _value()
    prov = SecretProvider(str(_setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": v})))
    task = {"task_id": "t", "tenant_id": "acme", "capability": "use_secret", "idempotency_key": "k",
            "input": {"db_ref": "secretref:db", "db": "secretref:db"}}
    ctx = TaskContext(task, secret_provider=prov)
    assert ctx.secret("db_ref") == v and ctx.revealed == {v}
    with pytest.raises(HandlerError, match="must end with _ref"):
        ctx.secret("db")
    with pytest.raises(HandlerError, match="no secret provider") as e:
        TaskContext(task).secret("db_ref")
    assert e.value.retryable is False and e.value.category == "permanent"
    denied = TaskContext({**task, "tenant_id": "beta"}, secret_provider=prov)
    with pytest.raises(HandlerError, match="tenant_denied") as e:
        denied.secret("db_ref")
    assert e.value.retryable is False and denied.revealed == set()


def test_scrub_replaces_every_occurrence_recursively():
    v = _value()
    out, n = scrub({"a": f"x{v}y{v}", "b": [v, {"c": (1, v)}], v: 2, "n": 3}, {v})
    assert v not in json.dumps(out) and n == 5 and out["n"] == 3 and out["b"][0] == "[REDACTED]"
    assert scrub({"a": "x"}, set()) == ({"a": "x"}, 0)


# ---------------------------------------------------------------- end to end through the control plane
@pytest.fixture
def cl(tmp_path):
    c = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path),
                     config=Config(partitions=2, partition_ttl=2.0, node_ttl=4.0, retry_base_s=0.05))
    yield c
    c.close()


def _leaky(ctx):
    v = ctx.secret("db_ref")
    if ctx.input.get("explode"):
        raise RuntimeError(f"cannot connect with password {v}")
    ctx.save_checkpoint({"dsn": f"postgres://u:{v}@db"})
    return {"length": len(v), "echo": v, "nested": [f"pw={v}"]}


def _all_rows(dsn: str) -> str:
    db = Database(dsn)
    tables = [r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")]
    return json.dumps({t: [dict(r) for r in db.query(f"SELECT * FROM {t}")] for t in tables}, default=str)


def test_end_to_end_grant_deny_and_no_leak(cl, tmp_path):
    v = _value()
    pol = _setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": v})
    a = cl.token("acme", ["tenant_admin"])
    b = cl.token("beta", ["tenant_admin"])
    wa = cl.worker("acme", ["use_secret"], handlers={"use_secret": _leaky}, secrets_policy=str(pol))
    wb = cl.worker("beta", ["use_secret"], handlers={"use_secret": _leaky}, secrets_policy=str(pol))
    ok = a.post("/v1/workflows", {"name": "ok", "tasks": [
        {"name": "t", "capability": "use_secret", "input": {"db_ref": "secretref:db"}}]})["workflow_id"]
    boom = a.post("/v1/workflows", {"name": "boom", "tasks": [
        {"name": "t", "capability": "use_secret", "input": {"db_ref": "secretref:db", "explode": True}}]})["workflow_id"]
    denied = b.post("/v1/workflows", {"name": "denied", "tasks": [
        {"name": "t", "capability": "use_secret", "input": {"db_ref": "secretref:db"}}]})["workflow_id"]
    wf = cl.wait_workflow(a, ok)
    assert wf["status"] == "SUCCEEDED"
    out = wf["tasks"][0]["output"]
    assert out == {"length": len(v), "echo": "[REDACTED]", "nested": ["pw=[REDACTED]"]}
    fb = cl.wait_workflow(a, boom)
    assert fb["status"] == "FAILED"
    fd = cl.wait_workflow(b, denied)
    assert fd["status"] == "FAILED"
    td = Database(cl.dsn).query("SELECT * FROM attempts WHERE task_id=?", (fd["tasks"][0]["task_id"],))
    assert len(td) == 1, "a denied secret must not be retried"
    assert "tenant_denied" in json.dumps(td, default=str)
    assert wa.stats["secret_values_scrubbed"] >= 4 and wb.stats["secret_values_scrubbed"] == 0
    assert wa.secrets.stats["granted"] == 2 and wb.secrets.stats["denied"] == 1
    # the value is nowhere: API responses, every control-plane table, both worker buffers
    assert v not in json.dumps([wf, fb, fd, a.get("/v1/events"), a.get("/v1/audit")])
    assert v not in _all_rows(cl.dsn)
    for w in (wa, wb):
        c = sqlite3.connect(w.buf_path)
        assert v not in json.dumps(c.execute("SELECT * FROM reports").fetchall())
        c.close()


def test_worker_refuses_to_start_with_unsafe_policy(cl, tmp_path):
    pol = _setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": _value()})
    os.chmod(pol, 0o644)
    with pytest.raises(SecretPolicyError):
        cl.worker("acme", ["use_secret"], handlers={"use_secret": _leaky}, secrets_policy=str(pol))


def test_model_chat_sends_the_resolved_key_only_to_the_configured_provider(cl, tmp_path, monkeypatch):
    v = _value()
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.headers.get("Authorization"))
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            body = json.dumps({"choices": [{"message": {"content": "hi"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)  # test-only, stopped below
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("UAO_MODEL_ENDPOINTS", json.dumps({"primary": f"http://127.0.0.1:{srv.server_port}"}))
        pol = _setup(tmp_path, {"llm": {"file": "llm.key", "tenants": ["acme"], "capabilities": ["model.chat"]}},
                     {"llm.key": v})
        a = cl.token("acme", ["tenant_admin"])
        cl.worker("acme", ["model.chat"], secrets_policy=str(pol))
        wid = a.post("/v1/workflows", {"name": "m", "tasks": [
            {"name": "t", "capability": "model.chat", "input": {"api_key_ref": "secretref:llm", "messages": []}}]}
        )["workflow_id"]
        wf = cl.wait_workflow(a, wid)
        assert wf["status"] == "SUCCEEDED" and wf["tasks"][0]["output"]["content"] == "hi"
        assert seen == [f"Bearer {v}"]
        assert v not in _all_rows(cl.dsn)
    finally:
        srv.shutdown()
        srv.server_close()
