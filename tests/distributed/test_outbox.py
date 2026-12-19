"""Outbox -> webhook delivery, DLQ, replay, inbox dedupe, SSRF guard (B-6.C, B-12.7)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from uao.distributed.auth import Principal
from uao.distributed.db import Database
from uao.distributed.harness import wait_for
from uao.distributed.outbox import Inbox, create_subscription, verify_signature
from uao.distributed.http import HTTPError


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        srv = self.server
        srv.received.append((dict(self.headers), body))
        code = srv.codes.pop(0) if srv.codes else srv.default
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def receiver(default=200, codes=None):
    s = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    s.received, s.codes, s.default = [], list(codes or []), default
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def test_webhook_signed_at_least_once_and_inbox_dedupe(cluster, monkeypatch):
    monkeypatch.setenv("UAO_HOOK_SECRET", "s3cr3t-value-for-test")
    rx = receiver(codes=[500, 200])  # first delivery attempt fails -> retried
    c = cluster.token("acme", ["tenant_admin"])
    c.post("/v1/subscriptions", {"url": f"http://127.0.0.1:{rx.server_port}/hook", "topics": ["workflow.*"],
                                 "secret_ref": "env:UAO_HOOK_SECRET"})
    cluster.worker("acme", ["echo"])
    wid = c.post("/v1/workflows", {"name": "w", "tasks": [{"name": "a", "capability": "echo"}]})["workflow_id"]
    cluster.wait_workflow(c, wid)
    # wait for both the success event and the retried duplicate of the failed first
    # attempt (relay backoff may deliver the duplicate after the success event)
    def _dup_and_succeeded():
        ids = [json.loads(b)["id"] for _, b in rx.received]
        types = [json.loads(b)["type"] for _, b in rx.received]
        return len(ids) > len(set(ids)) and "uao.workflow.succeeded" in types
    wait_for(_dup_and_succeeded, 15)
    secret = b"s3cr3t-value-for-test"
    for h, b in rx.received:
        assert verify_signature(secret, b, h)
        assert not verify_signature(b"wrong", b, h)
    events = [json.loads(b) for _, b in rx.received]
    ids = [e["id"] for e in events]
    assert len(ids) > len(set(ids)), "first attempt failed so one event was delivered twice (at-least-once)"
    processed = []
    inbox = Inbox(Database(cluster.dsn), "billing")
    for e in events:
        inbox.process(e, processed.append)
    assert len(processed) == len(set(ids)), "inbox makes processing effectively-once"
    assert all(b"s3cr3t" not in b for _, b in rx.received)
    rx.shutdown()


def test_dead_letter_and_replay(cluster):
    rx = receiver(default=500)
    c = cluster.token("acme", ["tenant_admin"])
    c.post("/v1/subscriptions", {"url": f"http://127.0.0.1:{rx.server_port}/hook", "topics": ["workflow.submitted"]})
    c.post("/v1/workflows", {"name": "w", "tasks": [{"name": "a", "capability": "echo"}]})
    dl = wait_for(lambda: [d for d in c.get("/v1/dlq") if d["source"] == "webhook"], 20, msg="dead letter")
    assert len(rx.received) == 6
    rx.default = 200
    c.post(f"/v1/dlq/{dl[0]['id']}/replay")
    wait_for(lambda: len(rx.received) == 7, 15)
    assert not [d for d in c.get("/v1/dlq") if d["source"] == "webhook"]
    rx.shutdown()


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data", "http://127.0.0.1:9/x",
                                 "http://10.0.0.5/hook", "file:///etc/passwd", "http://metadata.google.internal/"])
def test_webhook_ssrf_blocked(tmp_path, url):
    from uao.distributed.migrations import migrate
    db = Database(str(tmp_path / "s.db"))
    migrate(db)
    p = Principal("user", "u", "acme", ("tenant_admin",))
    with pytest.raises(Exception) as e:
        create_subscription(db, p, url=url, topics=["*"], secret_ref=None, allow_private=False)
    assert "block" in str(e.value).lower() or "not allowed" in str(e.value).lower() or "private" in str(e.value).lower()


def test_raw_secret_refused_in_subscription(cluster):
    c = cluster.token("acme", ["tenant_admin"])
    with pytest.raises(HTTPError) as e:
        c.post("/v1/subscriptions", {"url": "http://127.0.0.1:1/x", "topics": ["*"], "secret_ref": "hunter2"})
    assert e.value.status == 400
