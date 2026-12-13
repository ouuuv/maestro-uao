"""Tenant isolation, privilege escalation, secret leakage, SSRF (B-12.9)."""
import json

import pytest

from uao.distributed.db import Database
from uao.distributed.harness import LocalCluster
from uao.distributed.http import Client, HTTPError
from uao.distributed.service import Config

SECRET = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2"


@pytest.fixture
def cl(tmp_path):
    from uao.distributed.harness import fresh_database
    c = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path),
                     config=Config(partitions=2, partition_ttl=2.0, node_ttl=4.0, retry_base_s=0.05,
                                   allow_private_webhooks=False))
    yield c
    c.close()


def status(fn):
    try:
        fn()
    except HTTPError as e:
        return e.status, e.code
    return 200, "ok"


def test_tenant_isolation(cl):
    a = cl.token("acme", ["tenant_admin"])
    b = cl.token("globex", ["tenant_admin"])
    cl.worker("acme", ["echo"])
    wid = a.post("/v1/workflows", {"name": "x", "tasks": [{"name": "t", "capability": "echo"}]})["workflow_id"]
    cl.wait_workflow(a, wid)
    assert status(lambda: b.get(f"/v1/workflows/{wid}"))[0] == 404
    assert status(lambda: b.post(f"/v1/workflows/{wid}/cancel", {}))[0] == 404
    tid = a.get(f"/v1/workflows/{wid}")["tasks"][0]["task_id"]
    assert status(lambda: b.get(f"/v1/tasks/{tid}"))[0] == 404
    assert all(w["workflow_id"] != wid for w in b.get("/v1/workflows"))
    assert b.get("/v1/nodes") == [] and len(a.get("/v1/nodes")) == 1
    node = a.get("/v1/nodes")[0]["node_id"]
    assert status(lambda: b.post(f"/v1/admin/nodes/{node}/drain", {}))[0] == 404
    assert all(e.get("tenant") in ("globex", None) for e in b.get("/v1/events")["events"])
    assert all(r["tenant_id"] in ("globex", None) for r in b.get("/v1/audit"))
    # a tenant admin cannot mint tokens or enrollment tokens for another tenant
    assert status(lambda: b.post("/v1/admin/tokens", {"tenant_id": "acme", "roles": ["submitter"]}))[0] in (403, 404)
    assert status(lambda: b.post("/v1/admin/enrollment-tokens", {"tenant_id": "acme"}))[0] in (403, 404)
    # tenant B's worker never receives tenant A's work
    wb = cl.worker("globex", ["echo"])
    wid2 = a.post("/v1/workflows", {"name": "y", "tasks": [{"name": "t", "capability": "echo"}]})["workflow_id"]
    cl.wait_workflow(a, wid2)
    t = a.get(f"/v1/workflows/{wid2}")["tasks"][0]
    assert t.get("node_id") != wb.node_id


def test_privilege_escalation_blocked(cl):
    sub = cl.token("acme", ["submitter"])
    ta = cl.token("acme", ["tenant_admin"])
    assert status(lambda: sub.post("/v1/admin/tokens", {"roles": ["tenant_admin"]})) == (403, "forbidden")
    assert status(lambda: ta.post("/v1/admin/tokens", {"roles": ["platform_admin"]})) == (403, "privilege_escalation")
    assert status(lambda: ta.post("/v1/admin/tenants/acme/quotas", {"max_running": 1}))[0] == 403
    assert status(lambda: sub.post("/v1/approvals/nope/decide", {"decision": "approve"}))[0] in (403, 404)
    viewer = cl.token("acme", ["viewer"])
    assert status(lambda: viewer.post("/v1/workflows", {"name": "x", "tasks": []}))[0] == 403
    assert status(lambda: Client(cl.urls, "uaot_" + "x" * 40, retries=0).get("/v1/whoami"))[0] == 401
    assert status(lambda: Client(cl.urls, None, retries=0).get("/v1/workflows"))[0] == 401


def test_node_token_cannot_use_admin_or_user_api(cl):
    w = cl.worker("acme", ["echo"])
    node = Client(cl.urls, w.token, retries=0)
    for call in (lambda: node.post("/v1/admin/tokens", {"roles": ["submitter"]}),
                 lambda: node.post("/v1/workflows", {"name": "x", "tasks": [{"name": "t", "capability": "echo"}]}),
                 lambda: node.get("/v1/audit"),
                 lambda: node.post("/v1/admin/enrollment-tokens", {})):
        assert status(call)[0] in (401, 403)


def test_enrollment_cannot_escalate_labels(cl):
    w = cl.worker("acme", ["echo"], pool="edge", labels={"site": "riyadh-1"}, trust="untrusted")
    # the worker process self-reports wider labels; they must not become placement labels
    tok = cl.enrollment("acme", "edge", {"site": "riyadh-1"}, "untrusted")
    r = Client(cl.urls, None).post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["echo"],
                                                        "labels": {"site": "jeddah-2", "trust": "trusted",
                                                                   "pool": "secure", "data_scopes": "pii"}})
    assert r["labels"]["site"] == "riyadh-1" and r["labels"]["trust"] == "untrusted" and r["labels"]["pool"] == "edge"
    assert "data_scopes" not in r["labels"]
    # single-use enrollment token
    assert status(lambda: Client(cl.urls, None, retries=0).post("/v1/nodes/enroll", {"enrollment_token": tok}))[0] \
        in (401, 403)
    assert w.node_id


def test_secrets_never_persisted(cl):
    a = cl.token("acme", ["tenant_admin"])
    cl.worker("acme", ["echo"])
    for inp in ({"api_key": SECRET}, {"note": f"use {SECRET} please"}, {"password": "hunter2-very-secret"},
                {"nested": [{"authorization": "Bearer abc.def"}]}):
        assert status(lambda: a.post("/v1/workflows", {"name": "s", "tasks": [
            {"name": "t", "capability": "echo", "input": inp}]})) == (422, "inline_secret_rejected")
    # references are fine; and a handler that *outputs* a secret gets it redacted before persistence
    wid = a.post("/v1/workflows", {"name": "s", "description": f"leak {SECRET}", "tasks": [
        {"name": "t", "capability": "echo", "input": {"api_key_ref": "vault://acme/model", "text": "hello"}}]}
    )["workflow_id"]
    cl.wait_workflow(a, wid)
    svc = cl.cps[0].svc
    tid = a.get(f"/v1/workflows/{wid}")["tasks"][0]["task_id"]
    t = svc.db.query_one("SELECT * FROM tasks WHERE task_id=?", (tid,))
    assert "vault://acme/model" in t["input"]
    for name, obj in (("workflow", a.get(f"/v1/workflows/{wid}")), ("events", a.get("/v1/events")),
                      ("audit", a.get("/v1/audit"))):
        blob = json.dumps(obj)
        assert SECRET not in blob and "hunter2-very-secret" not in blob, (name, blob[:3000])
    # a (buggy or compromised) handler that returns a secret: the output is redacted before persistence
    cl.worker("acme", ["leaky"], handlers={"leaky": lambda ctx: {"result": "ok", "token": "t0p", "log": SECRET}})
    wid2 = a.post("/v1/workflows", {"name": "l", "tasks": [{"name": "t", "capability": "leaky"}]})["workflow_id"]
    out = cl.wait_workflow(a, wid2)["tasks"][0]["output"]
    assert out["result"] == "ok" and out["token"] == "[REDACTED]" and SECRET not in json.dumps(out)
    db = Database(cl.dsn)
    for table in ("workflows", "tasks", "outbox", "audit", "attempts", "spans", "effects"):
        dump = json.dumps([dict(r) for r in db.query(f"SELECT * FROM {table}")], default=str)
        assert SECRET not in dump and "hunter2-very-secret" not in dump, table
    # tokens are stored hashed only
    tok = a.token
    for table in ("api_tokens", "nodes", "enrollment_tokens", "audit"):
        assert tok not in json.dumps([dict(r) for r in db.query(f"SELECT * FROM {table}")], default=str)


@pytest.mark.parametrize("url", ["http://127.0.0.1:9/hook", "http://169.254.169.254/latest/meta-data",
                                 "http://localhost/x", "http://[::1]/x", "file:///etc/passwd",
                                 "http://10.0.0.5/x", "gopher://example.com/"])
def test_webhook_ssrf_blocked(cl, url):
    a = cl.token("acme", ["tenant_admin"])
    assert status(lambda: a.post("/v1/subscriptions", {"url": url}))[0] in (400, 403, 422)
