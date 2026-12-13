"""Control-plane extension wiring the enterprise model into every replica (B-7)."""
from __future__ import annotations

from typing import Any

from ..distributed.auth import require, scope_tenant
from . import executors, humans, model, templates


class EnterpriseExtension:
    def install(self, cp: Any) -> None:
        svc = cp.svc
        svc.native_executors["entity."] = executors.executor
        svc.native_validators["entity."] = executors.validate_spec
        svc.native_executors["human."] = humans.executor
        svc.native_validators["human."] = humans.validate_spec
        svc.part_hooks.append(lambda part: humans.part_hook(svc, part))
        r, P = cp.router.add, cp.principal

        def body(q: Any) -> dict:
            return q.body if isinstance(q.body, dict) else {}

        r("GET", "/v1/entity-types", lambda q: (P(q), model.schemas())[1])
        r("GET", "/v1/entities", lambda q: model.query(
            svc, P(q), etype=q.q("etype"), tenant_id=q.q("tenant_id"),
            where={k[2:]: v[0] for k, v in q.query.items() if k.startswith("a.")} or None))
        r("PUT", "/v1/entities/{etype}/{ekey}", lambda q: model.put(
            svc, P(q), q.params["etype"], q.params["ekey"], body(q).get("attrs"),
            expected_version=body(q).get("expected_version"), tenant_id=body(q).get("tenant_id"),
            merge=bool(body(q).get("merge"))))
        r("GET", "/v1/entities/{etype}/{ekey}", lambda q: model.get(
            svc, P(q), q.params["etype"], q.params["ekey"], q.q("tenant_id")))
        r("POST", "/v1/entities/{etype}/{ekey}/links", lambda q: (201, model.link(
            svc, P(q), f"{q.params['etype']}/{q.params['ekey']}", str(body(q).get("rel") or ""),
            str(body(q).get("dst") or ""), body(q).get("tenant_id"))))
        r("GET", "/v1/entities/{etype}/{ekey}/links", lambda q: model.links(
            svc, P(q), f"{q.params['etype']}/{q.params['ekey']}", q.q("tenant_id")))
        r("GET", "/v1/human-tasks", lambda q: humans.inbox(
            svc, P(q), tenant_id=q.q("tenant_id"), mine=q.q("all") != "1", status=q.q("status")))
        r("POST", "/v1/human-tasks/{htask_id}/{action}", lambda q: humans.act(
            svc, P(q), q.params["htask_id"], q.params["action"], reason=str(body(q).get("reason") or ""),
            output=body(q).get("output")))
        r("GET", "/v1/templates", lambda q: (P(q), templates.describe())[1])

        def instantiate(q: Any) -> Any:
            p = P(q)
            b = body(q)
            tenant = scope_tenant(p, b.get("tenant_id"))
            require(p, "workflow.submit", tenant)
            spec = templates.instantiate(q.params["name"], b.get("params"))
            spec["tenant_id"] = tenant
            return 201, {**svc.submit(p, spec, trace_id=cp._traced(q)), "template": q.params["name"]}
        r("POST", "/v1/templates/{name}/instantiate", instantiate)
