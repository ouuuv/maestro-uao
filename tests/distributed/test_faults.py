"""Infrastructure fault injection: state store outage, model provider outage (B-12.6)."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from uao.distributed.harness import LocalCluster, TCPProxy, wait_for
from uao.distributed.http import Client, HTTPError


def test_state_store_outage_fail_closed_then_recovers(pg_dsn, tmp_path):
    u = urlsplit(pg_dsn)
    proxy = TCPProxy(u.hostname, u.port)
    via_proxy = pg_dsn.replace(f":{u.port}/", f":{proxy.port}/")
    cl = LocalCluster(via_proxy, str(tmp_path))
    try:
        c = cl.token("acme", ["submitter"])
        cl.worker("acme", ["sleep", "echo"])
        wid = c.post("/v1/workflows", {"name": "x", "tasks": [
            {"name": "a", "capability": "sleep", "input": {"seconds": 1.5}, "timeout_s": 30},
            {"name": "b", "capability": "echo", "deps": ["a"]}]})["workflow_id"]
        wait_for(lambda: c.get(f"/v1/workflows/{wid}")["tasks"][0]["status"] == "RUNNING", 15)
        proxy.cut()
        time.sleep(0.5)
        nc = Client(cl.urls, c.token, retries=0)
        with pytest.raises(HTTPError) as e:
            nc.post("/v1/workflows", {"name": "y", "tasks": [{"name": "a", "capability": "echo"}]})
        assert e.value.status == 503 and e.value.code == "state_store_unavailable"
        ready = Client(cl.urls, retries=0)
        with pytest.raises(HTTPError) as e:
            ready.get("/readyz")
        assert e.value.status == 503
        assert all(not cp.svc.leases.held for cp in cl.cps), "no decisions without the store"
        time.sleep(2.0)  # task finishes during the outage; worker buffers the report
        proxy.restore()
        w = cl.wait_workflow(c, wid, timeout=60)
        assert w["status"] == "SUCCEEDED"
        assert ready.get("/readyz")["ready"] is True
    finally:
        cl.close()
        proxy.close()


class FakeModel(BaseHTTPRequestHandler):
    status = 200
    calls: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).calls.append((self.server.server_port, self.headers.get("Idempotency-Key"), json.loads(body)))
        code = self.server.code
        payload = {"choices": [{"message": {"content": f"ok from {self.server.server_port}"}}]} if code == 200 else \
            {"error": "unavailable"}
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def model_server(code):
    s = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
    s.code = code
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def test_model_provider_outage_falls_back(cluster, monkeypatch):
    primary, secondary = model_server(503), model_server(200)
    monkeypatch.setenv("UAO_MODEL_ENDPOINTS", json.dumps({
        "primary": f"http://127.0.0.1:{primary.server_port}/v1",
        "secondary": f"http://127.0.0.1:{secondary.server_port}/v1"}))
    c = cluster.token("acme", ["submitter"])
    cluster.worker("acme", ["model.chat", "model.chat.secondary"])
    wid = c.post("/v1/workflows", {"name": "summarise", "tasks": [
        {"name": "llm", "capability": "model.chat", "max_attempts": 2,
         "input": {"messages": [{"role": "user", "content": "hi"}]},
         "fallback": {"capability": "model.chat.secondary"}}]})["workflow_id"]
    w = cluster.wait_workflow(c, wid)
    t = w["tasks"][0]
    assert w["status"] == "SUCCEEDED" and t["output"]["provider"] == "secondary"
    ports = [p for p, _, _ in FakeModel.calls]
    assert ports.count(primary.server_port) == 2 and ports.count(secondary.server_port) == 1
    assert all(k for _, k, _ in FakeModel.calls), "idempotency key propagated to the provider"
    primary.shutdown()
    secondary.shutdown()
