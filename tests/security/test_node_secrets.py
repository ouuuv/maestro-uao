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
from uao.distributed.handlers import HandlerError, TaskContext, _check_key_endpoint, model_chat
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
    os.chmod(pol, 0o640)
    with pytest.raises(SecretPolicyError, match="group/other"):
        SecretProvider(str(pol))
    os.chmod(pol, 0o600)
    os.chmod(pol.parent, 0o750)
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
    os.chmod(pol.parent / "loose.txt", 0o640)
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
    os.chmod(pol, 0o640)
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
        pol = _setup(tmp_path, {"llm": {"file": "llm.key", "tenants": ["acme"], "capabilities": ["model.chat"],
                                        "providers": ["primary"]}},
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


# ---------------------------------------------------------------- scrub of non-JSON types (review fix a)
class _Box:
    def __init__(self, v):
        self.v = v

    def __str__(self):
        return f"box({self.v})"


def test_scrub_covers_bytes_sets_and_arbitrary_objects():
    v = _value()
    out, n = scrub({"b": f"pw={v}".encode(), "ba": bytearray(v.encode()), "s": {v, "ok"},
                    "f": frozenset([v]), "o": _Box(v), v.encode(): 1, (v,): 2,
                    "nested": [{"deep": {v}}], "plain": [1, "x", None, True]}, {v})
    blob = json.dumps(out, allow_nan=False)  # strict JSON: no default=str anywhere downstream
    assert v not in blob and n == 8
    assert out["b"] == "pw=[REDACTED]" and out["s"] == ["[REDACTED]", "ok"] and out["f"] == ["[REDACTED]"]
    assert out["o"] == "box([REDACTED])" and out["plain"] == [1, "x", None, True]
    # normalization also applies with nothing revealed, so ordinary non-JSON output stays bufferable
    out, n = scrub({"b": b"hi", "s": {2, 1}, "o": _Box("z"), "nan": float("nan")}, set())
    assert out == {"b": "hi", "s": [1, 2], "o": "box(z)", "nan": None} and n == 0
    cyc = []
    cyc.append(cyc)
    out, _ = scrub({"c": cyc}, {v})
    assert out == {"c": ["[circular omitted]"]} and v not in json.dumps(out)


def _leaky_types(ctx):
    v = ctx.secret("db_ref")
    ctx.save_checkpoint({"raw": v.encode(), "s": {v}})
    return {"b": f"pw={v}".encode(), "s": {v, "ok"}, "f": frozenset([v]), "o": _Box(v), "plain": [1, "x"]}


def test_secret_in_bytes_set_or_object_never_reaches_buffer_checkpoint_or_outbox(cl, tmp_path):
    v = _value()
    pol = _setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": v})
    a = cl.token("acme", ["tenant_admin"])
    w = cl.worker("acme", ["use_secret", "plain_types"],
                  handlers={"use_secret": _leaky_types,
                            "plain_types": lambda ctx: {"b": b"hi", "s": {2, 1}}},
                  secrets_policy=str(pol))
    wid = a.post("/v1/workflows", {"name": "types", "tasks": [
        {"name": "t", "capability": "use_secret", "input": {"db_ref": "secretref:db"}},
        {"name": "p", "capability": "plain_types", "input": {}}]})["workflow_id"]
    wf = cl.wait_workflow(a, wid)
    assert wf["status"] == "SUCCEEDED"
    outs = {t["name"]: t["output"] for t in wf["tasks"]}
    assert outs["t"] == {"b": "pw=[REDACTED]", "s": ["[REDACTED]", "ok"], "f": ["[REDACTED]"],
                         "o": "box([REDACTED])", "plain": [1, "x"]}
    assert outs["p"] == {"b": "hi", "s": [1, 2]}  # the normal non-JSON path still works
    db = Database(cl.dsn)
    for table in ("tasks", "attempts", "effects", "outbox", "dead_letters", "audit"):
        assert v not in json.dumps([dict(r) for r in db.query(f"SELECT * FROM {table}")], default=str), table
    assert v not in _all_rows(cl.dsn)
    c = sqlite3.connect(w.buf_path)
    payloads = [r[0] for r in c.execute("SELECT payload FROM reports").fetchall()]
    c.close()
    assert payloads and all(v not in p for p in payloads)


# ---------------------------------------------------------------- provider binding / transport (review fix b)
def test_provider_binding_is_enforced_by_the_grant(tmp_path):
    v = _value()
    pol = _setup(tmp_path, {"llm": {"file": "llm.key", "tenants": ["acme"], "capabilities": ["model.chat"],
                                    "providers": ["primary"]},
                            "db": {"file": "db.txt", **GRANT}},
                 {"llm.key": v, "db.txt": v})
    prov = SecretProvider(str(pol))
    kw = {"tenant_id": "acme", "capability": "model.chat"}
    assert prov.resolve("secretref:llm", provider="primary", **kw) == v
    for provider in ("other", None):  # wrong provider, or no provider context at all
        with pytest.raises(SecretError) as e:
            prov.resolve("secretref:llm", provider=provider, **kw)
        assert e.value.reason == "provider_denied" and v not in str(e.value)
    with pytest.raises(SecretError) as e:  # an unbound key is never sent to any provider
        prov.resolve("secretref:db", tenant_id="acme", capability="use_secret", provider="primary")
    assert e.value.reason == "provider_denied"
    for spec in ({"file": "x", "tenants": ["a"], "capabilities": ["c"], "providers": ["*"]},
                 {"file": "x", "tenants": ["a"], "capabilities": ["c"], "providers": []}):
        with pytest.raises(SecretPolicyError):
            SecretProvider(str(_setup(tmp_path, {"s": spec})))


def test_key_endpoint_scheme_rules():
    for url in ("https://api.example.com/v1", "http://127.0.0.1:11434", "http://[::1]:11434",
                "http://localhost:11434"):
        _check_key_endpoint("primary", url)  # accepted: https anywhere, http only on loopback
    for url in ("http://api.example.com/v1", "http://203.0.113.10/v1", "ftp://127.0.0.1/",
                "https://user:pass@api.example.com/", "https:///no-host"):
        with pytest.raises(HandlerError, match="https|credentials"):
            _check_key_endpoint("primary", url)


def _recording_server(seen, redirect_to=None):
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.headers.get("Authorization"))
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if redirect_to:
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = json.dumps({"choices": [{"message": {"content": "hi"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)  # test-only, stopped by the caller
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_model_chat_refuses_other_provider_plain_http_and_redirect(tmp_path, monkeypatch):
    v = _value()
    seen_a, seen_b = [], []
    srv_b = _recording_server(seen_b)  # the "other origin" a redirect would leak the key to
    srv_a = _recording_server(seen_a, redirect_to=f"http://127.0.0.1:{srv_b.server_port}/chat/completions")
    try:
        base = f"http://127.0.0.1:{srv_a.server_port}"
        pol = _setup(tmp_path, {"llm": {"file": "llm.key", "tenants": ["acme"], "capabilities": ["model.chat"],
                                        "providers": ["primary"]},
                                "free": {"file": "free.key", "tenants": ["acme"],
                                         "capabilities": ["model.chat"]}},
                     {"llm.key": v, "free.key": v})
        prov = SecretProvider(str(pol))

        def ctx(provider, ref="secretref:llm"):
            task = {"task_id": "t", "tenant_id": "acme", "capability": "model.chat", "idempotency_key": "k",
                    "input": {"provider": provider, "api_key_ref": ref, "messages": []}}
            return TaskContext(task, secret_provider=prov)

        monkeypatch.setenv("UAO_MODEL_ENDPOINTS", json.dumps({"primary": base, "other": base}))
        c = ctx("other")  # task tries to redirect the primary-bound key to another configured provider
        with pytest.raises(HandlerError, match="provider_denied"):
            model_chat(c)
        assert seen_a == [] and c.revealed == set()
        c = ctx("primary", ref="secretref:free")  # unbound key: refused before any request
        with pytest.raises(HandlerError, match="provider_denied"):
            model_chat(c)
        assert seen_a == [] and c.revealed == set()
        monkeypatch.setenv("UAO_MODEL_ENDPOINTS", json.dumps({"primary": "http://203.0.113.10:9"}))
        c = ctx("primary")  # plain http off-loopback: refused before the key is even resolved
        with pytest.raises(HandlerError, match="https"):
            model_chat(c)
        assert c.revealed == set()
        monkeypatch.setenv("UAO_MODEL_ENDPOINTS", json.dumps({"primary": base}))
        with pytest.raises(HandlerError, match="HTTP 302"):  # redirect refused, key not forwarded
            model_chat(ctx("primary"))
        assert seen_a == [f"Bearer {v}"] and seen_b == []
    finally:
        for srv in (srv_a, srv_b):
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------- non-UTF-8 secret file (review fix c)
def test_non_utf8_secret_file_is_refused_with_a_stable_reason(tmp_path):
    pol = _setup(tmp_path, {"db": {"file": "db.txt", **GRANT}}, {"db.txt": "placeholder"})
    (pol.parent / "db.txt").write_bytes(b"\xff\xfe\x00binary")
    os.chmod(pol.parent / "db.txt", 0o600)
    prov = SecretProvider(str(pol))
    with pytest.raises(SecretError) as e:
        prov.resolve("secretref:db", tenant_id="acme", capability="use_secret")
    assert e.value.reason == "unsafe_secret" and "UTF-8" in str(e.value)
    assert "binary" not in str(e.value) and prov.stats["denied"] == 1


# ---------------------------------------------------------------- env proxy must not see the key (review fix d)
def test_model_chat_key_never_goes_through_env_proxy(tmp_path, monkeypatch):
    """build_opener() would add a ProxyHandler from http_proxy: with no_proxy not covering
    loopback, the Bearer key would be sent in clear text to the proxy. The key path must
    connect directly, for http loopback and https alike (ambient proxy config is not part
    of the grant)."""
    import urllib.request

    from uao.distributed.handlers import _model_opener

    # Even with a proxy in the environment, the key-path opener (http loopback and https alike)
    # carries no effective ProxyHandler: ProxyHandler({}) suppresses the env-derived one.
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    key_proxies = [h.proxies for h in _model_opener(True).handlers
                   if isinstance(h, urllib.request.ProxyHandler)]
    assert all(not proxies for proxies in key_proxies)
    env_proxies = [h.proxies for h in _model_opener(False).handlers
                   if isinstance(h, urllib.request.ProxyHandler)]
    assert any(env_proxies)  # sanity: the env proxy really would have been picked up by default

    v = _value()
    seen_target, seen_proxy = [], []
    target = _recording_server(seen_target)
    proxy = _recording_server(seen_proxy)  # would happily answer, and record the key, if used
    try:
        monkeypatch.setenv("UAO_MODEL_ENDPOINTS",
                           json.dumps({"primary": f"http://127.0.0.1:{target.server_port}"}))
        for var in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
            monkeypatch.setenv(var, f"http://127.0.0.1:{proxy.server_port}")
        for var in ("no_proxy", "NO_PROXY"):
            monkeypatch.setenv(var, "")  # loopback NOT exempted: the reviewer's exact setup
        pol = _setup(tmp_path, {"llm": {"file": "llm.key", "tenants": ["acme"],
                                        "capabilities": ["model.chat"], "providers": ["primary"]}},
                     {"llm.key": v})
        task = {"task_id": "t", "tenant_id": "acme", "capability": "model.chat",
                "idempotency_key": "k",
                "input": {"provider": "primary", "api_key_ref": "secretref:llm", "messages": []}}
        out = model_chat(TaskContext(task, secret_provider=SecretProvider(str(pol))))
        assert out["content"] == "hi"
        assert seen_target == [f"Bearer {v}"]  # reached the configured endpoint directly
        assert seen_proxy == []  # and never the ambient proxy
    finally:
        for srv in (target, proxy):
            srv.shutdown()
            srv.server_close()


# ---------------------------------------------------------------- key collisions / NaN consistency (review fix e)
def test_scrub_and_redact_do_not_silently_drop_colliding_keys():
    from uao.distributed.secrets import redact

    out, _ = scrub({"a": 1, b"a": 2, "a#2": 3}, set())
    assert sorted(out.values()) == [1, 2, 3] and out["a"] == 1  # nothing dropped, first keeps the name
    out, _ = scrub({1: "x", "1": "y"}, set())  # distinct in Python, same JSON key
    assert sorted(out.values()) == ["x", "y"] and len(json.loads(json.dumps(out, allow_nan=False))) == 2
    out = redact({"a": 1, b"a": 2})
    assert sorted(out.values()) == [1, 2] and out["a"] == 1


def test_nan_is_consistent_across_scrub_redact_and_db_dumps():
    from uao.distributed.db import dumps
    from uao.distributed.secrets import redact

    nan, inf = float("nan"), float("inf")
    assert scrub({"x": nan, "y": [inf, -inf]}, set())[0] == {"x": None, "y": [None, None]}
    assert redact({"x": nan, "y": [inf], nan: 1}) == {"x": None, "y": [None], None: 1}
    assert json.loads(dumps(redact({"x": nan}))) == {"x": None}
    with pytest.raises(ValueError):  # strict JSON backstop: never store NaN/Infinity literals
        dumps({"x": nan})


def test_non_finite_json_constants_are_rejected_at_the_http_boundary(cl):
    from uao.distributed.http import HTTPError

    a = cl.token("acme", ["tenant_admin"])
    with pytest.raises(HTTPError) as e:  # NaN is not JSON: 400, not stored, not a 500
        a.post("/v1/workflows", {"name": "nan", "tasks": [
            {"name": "t", "capability": "echo", "input": {"x": float("nan")}}]})
    assert e.value.status == 400 and e.value.code == "invalid_json"
