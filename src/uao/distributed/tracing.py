"""W3C Trace Context propagation and durable spans (ADR-0012).

Spans are buffered and flushed to the ``spans`` table by the control plane loop;
workers post their spans to ``/v1/spans``. ``to_otlp_json`` renders a trace in
the OTLP/JSON shape so it can be forwarded to an OpenTelemetry collector.
"""
from __future__ import annotations

import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator

from .db import Database, dumps, loads

_TP = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


@dataclass
class SpanContext:
    trace_id: str
    span_id: str
    flags: str = "01"

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{self.flags}"


def parse_traceparent(value: str | None) -> SpanContext | None:
    if not value:
        return None
    m = _TP.match(value.strip().lower())
    if not m or m.group(1) == "0" * 32 or m.group(2) == "0" * 16:
        return None
    return SpanContext(m.group(1), m.group(2), m.group(3))


def _rid(n: int) -> str:
    return os.urandom(n).hex()


class Tracer:
    def __init__(self, db: Database | None, service: str):
        self.db = db
        self.service = service
        self._buf: list[dict] = []
        self._lock = threading.Lock()

    def new_root(self) -> SpanContext:
        return SpanContext(_rid(16), _rid(8))

    @contextmanager
    def span(self, name: str, parent: SpanContext | str | None = None, *, tenant_id: str | None = None,
             **attrs: Any) -> Iterator[SpanContext]:
        if isinstance(parent, str):
            parent = parse_traceparent(parent)
        ctx = SpanContext(parent.trace_id if parent else _rid(16), _rid(8))
        start = time.time()
        status = "OK"
        try:
            yield ctx
        except BaseException as e:
            status = f"ERROR:{type(e).__name__}"
            raise
        finally:
            self.add({"span_id": ctx.span_id, "trace_id": ctx.trace_id, "parent_id": parent.span_id if parent else None,
                      "name": name, "service": self.service, "start_at": start, "end_at": time.time(),
                      "status": status, "attrs": attrs, "tenant_id": tenant_id})

    def add(self, span: dict) -> None:
        with self._lock:
            self._buf.append(span)
            if len(self._buf) > 10_000:
                self._buf = self._buf[-10_000:]

    def ingest(self, spans: list[dict], *, tenant_id: str, service_hint: str) -> None:
        for s in spans:
            if not (isinstance(s, dict) and _hex(s.get("trace_id"), 32) and _hex(s.get("span_id"), 16)):
                continue
            self.add({"span_id": s["span_id"], "trace_id": s["trace_id"], "parent_id": s.get("parent_id"),
                      "name": str(s.get("name", "span"))[:200], "service": service_hint,
                      "start_at": float(s.get("start_at") or 0), "end_at": float(s.get("end_at") or 0),
                      "status": str(s.get("status", "OK"))[:100], "attrs": s.get("attrs") or {},
                      "tenant_id": None if tenant_id == "*" else tenant_id})

    def drain(self) -> list[dict]:
        with self._lock:
            out, self._buf = self._buf, []
        return out

    def flush(self) -> int:
        spans = self.drain()
        if not spans or self.db is None:
            return 0
        with self.db.tx() as c:
            for s in spans:
                if c.execute("SELECT 1 FROM spans WHERE span_id=?", (s["span_id"],)).one():
                    continue
                c.execute("INSERT INTO spans(span_id, trace_id, parent_id, name, service, start_at, end_at, status,"
                          " attrs, tenant_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (s["span_id"], s["trace_id"], s["parent_id"], s["name"], s["service"], s["start_at"],
                           s["end_at"], s["status"], dumps(s["attrs"]), s["tenant_id"]))
        return len(spans)


def _hex(v: Any, n: int) -> bool:
    return isinstance(v, str) and len(v) == n and all(ch in "0123456789abcdef" for ch in v)


def to_otlp_json(spans: list[dict]) -> dict:
    """Render spans as an OTLP/JSON ExportTraceServiceRequest."""
    by_service: dict[str, list[dict]] = {}
    for s in spans:
        attrs = loads(s.get("attrs"), {}) if not isinstance(s.get("attrs"), dict) else s["attrs"]
        by_service.setdefault(s.get("service") or "uao", []).append({
            "traceId": s["trace_id"], "spanId": s["span_id"], "parentSpanId": s.get("parent_id") or "",
            "name": s["name"], "kind": 1,
            "startTimeUnixNano": str(int(float(s["start_at"]) * 1e9)),
            "endTimeUnixNano": str(int(float(s["end_at"]) * 1e9)),
            "attributes": [{"key": k, "value": {"stringValue": str(v)}} for k, v in attrs.items()],
            "status": {"code": 1 if str(s.get("status", "OK")) == "OK" else 2}})
    return {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": svc}}]},
                               "scopeSpans": [{"scope": {"name": "uao"}, "spans": ss}]}
                              for svc, ss in by_service.items()]}
