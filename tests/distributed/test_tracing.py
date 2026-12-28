"""W3C trace context propagated from client through control plane to worker spans (NFR-OBS, ADR-0012)."""
from uao.distributed.harness import wait_for
from uao.distributed.tracing import parse_traceparent, to_otlp_json

TP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


def test_trace_propagates_to_worker_spans_and_otlp(cluster):
    c = cluster.token("acme", ["submitter"])
    cluster.worker("acme", ["echo"])
    wid = c.post("/v1/workflows", {"name": "t", "tasks": [{"name": "a", "capability": "echo"},
                                                            {"name": "b", "capability": "echo", "deps": ["a"]}]},
                 headers={"traceparent": TP})["workflow_id"]
    cluster.wait_workflow(c, wid)
    trace_id = TP.split("-")[1]
    spans = wait_for(lambda: (lambda s: s if len([x for x in s if x["name"].startswith("task ")]) >= 2 else None)(
        c.get(f"/v1/traces/{trace_id}")["spans"]), 15, msg="worker spans")
    assert all(s["trace_id"] == trace_id for s in spans)
    assert {s["tenant_id"] for s in spans if s["name"].startswith("task ")} == {"acme"}
    otlp = to_otlp_json(spans)
    assert otlp["resourceSpans"] and otlp["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"] == trace_id
    # other tenants cannot read this trace's tenant spans
    other = cluster.token("globex", ["submitter"])
    assert all(s["tenant_id"] != "acme" for s in other.get(f"/v1/traces/{trace_id}")["spans"])
    # malformed traceparent -> fresh root, never trusted blindly
    assert parse_traceparent("00-" + "0" * 32 + "-00f067aa0ba902b7-01") is None
    assert parse_traceparent("garbage") is None
    # metrics endpoint exposes Prometheus text
    import urllib.request
    req = urllib.request.Request(cluster.urls[0] + "/metrics",
                                 headers={"Authorization": f"Bearer {cluster.admin_token}"})
    body = urllib.request.urlopen(req).read().decode()
    assert "uao_" in body and "# TYPE" in body
