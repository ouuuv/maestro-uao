"""OT gateway - a separate process between the control plane and field devices (B-8, ADR-0017).

Safety properties (each enforced *here*, independently of the control plane):

1. **Read-only by default.** ``writes_enabled`` is false unless configured; only tags with a
   ``write`` allowlist entry (min/max/max_step) can ever be written. Unknown tags are refused.
2. **Dual approval verified locally.** Every ``ot.write`` must carry a control-plane grant
   (HMAC) bound to the task, lease epoch, node, site and the exact command hash, with
   approvals by two *different* people holding ``facility_owner`` and ``safety_officer``.
   Each grant is single-use (persisted in the journal, so replay fails across restarts).
3. **Interlocks against live state** (``require`` / ``block_if``) plus a **digital-twin
   prediction** of the change over a horizon (temperature/pressure/vibration envelope and
   no predicted trip). Any failure refuses the write; nothing is written partially.
4. **Read-back verification** after each write; mismatch is reported as a failure.
5. **Local stop** on a localhost-only operator API (``/local/stop``): sets the PLC e-stop on
   every device and latches the gateway (all writes refused) - works with the control plane
   down; the latch survives restarts and is cleared only by a local reset.
6. **No OT secrets in logs.** Device passwords are resolved from ``file:``/``env:`` refs into
   memory only; a log filter and the journal scrubber replace them, and handler errors never
   include them. Only outbound connections to the control plane are made.

Run::

    python -m uao.ot.gateway --config gateway.json
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ..distributed import grants
from ..distributed.handlers import HandlerError, TaskContext
from .modbus import Client, ModbusError
from .twin import DigitalTwin

log = logging.getLogger("uao.ot.gateway")

SIM_LINE_TAGS: dict[str, dict] = {
    "speed_setpoint": {"kind": "hr", "addr": 0, "scale": 1, "twin": "speed_setpoint"},
    "speed": {"kind": "hr", "addr": 1, "scale": 1, "twin": "speed"},
    "temp_setpoint": {"kind": "hr", "addr": 2, "scale": 10, "twin": "temp_setpoint"},
    "temperature": {"kind": "hr", "addr": 3, "scale": 10, "twin": "temperature"},
    "pressure": {"kind": "hr", "addr": 4, "scale": 100, "twin": "pressure"},
    "vibration": {"kind": "hr", "addr": 5, "scale": 100, "twin": "vibration"},
    "trip_code": {"kind": "hr", "addr": 6, "scale": 1, "twin": "trip_code"},
    "produced": {"kind": "hr", "addr": 7, "scale": 1},
    "estop": {"kind": "coil", "addr": 0, "twin": "estop"},
    "guard_closed": {"kind": "coil", "addr": 1, "twin": "guard_closed"},
    "heater_on": {"kind": "coil", "addr": 2, "twin": "heater_on"},
    "running": {"kind": "coil", "addr": 3},
}

DEFAULT_INTERLOCKS = [
    {"name": "not_tripped", "type": "require", "tags": {"trip_code": 0, "estop": False}},
    {"name": "guard_closed", "type": "require", "tags": {"guard_closed": True}},
    {"name": "not_overheated", "type": "block_if", "tag": "temperature", "op": ">", "value": 90.0},
    {"name": "twin_envelope", "type": "twin", "horizon_s": 40.0,
     "max": {"temperature": 95.0, "pressure": 3.0, "vibration": 4.5}},
]


def _log_safe(value: Any, limit: int = 200) -> str:
    """Render a (possibly caller-supplied) value for a single log line: no CR/LF, bounded length."""
    text = str(value).replace("\r", "\\r").replace("\n", "\\n")
    return text[:limit]


class SecretScrubber(logging.Filter):
    def __init__(self, secrets: list[str]):
        super().__init__()
        self.secrets = [s for s in secrets if s]

    def scrub(self, text: str) -> str:
        for s in self.secrets:
            text = text.replace(s, "***")
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.scrub(record.getMessage())
        record.args = ()
        return True


def resolve_ref(ref: str | None) -> str | None:
    if not ref:
        return None
    if ref.startswith("file:"):
        return Path(ref[5:]).read_text().strip()
    if ref.startswith("env:"):
        v = os.environ.get(ref[4:])
        if v is None:
            raise RuntimeError(f"secret env {ref[4:]} not set")
        return v
    raise RuntimeError("secret refs must be file:<path> or env:<NAME> (inline secrets are not accepted)")


class Refused(HandlerError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}", category="forbidden", retryable=False)
        self.code = code


class OTGateway:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.site: str = cfg["site"]
        self.gateway_id: str = cfg.get("gateway_id", "ot-gw")
        self.writes_enabled = bool(cfg.get("writes_enabled", False))
        self.remote_stop_enabled = bool(cfg.get("remote_stop_enabled", True))
        self.state_dir = Path(cfg.get("state_dir") or ".")
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.devices: dict[str, dict] = {}
        self.clients: dict[str, Client] = {}
        self._passwords: dict[str, str | None] = {}
        for name, d in (cfg.get("devices") or {}).items():
            self._passwords[name] = resolve_ref(d.get("password_ref"))
            self.devices[name] = {"tags": d.get("tags") or SIM_LINE_TAGS,
                                  "interlocks": d.get("interlocks", DEFAULT_INTERLOCKS)}
            self.clients[name] = Client(d.get("host", "127.0.0.1"), int(d["port"]), int(d.get("unit", 1)),
                                        timeout=float(d.get("timeout_s", 2.0)))
        self.grant_keys = [k for k in (resolve_ref(r) for r in cfg.get("grant_key_refs") or []) if k]
        self.grant_keys_b = [k.encode() for k in self.grant_keys]
        self.scrubber = SecretScrubber([p for p in self._passwords.values() if p] + self.grant_keys)
        log.addFilter(self.scrubber)
        self.twin = DigitalTwin()
        self._jlock = threading.Lock()
        self._journal = self.state_dir / "ot_journal.jsonl"
        self._latch_file = self.state_dir / "local_stop.json"
        self.used_grants: set[str] = set()
        self._prev_hash = "0" * 64
        self._load_journal()
        self.worker: Any = None
        self.local_srv: ThreadingHTTPServer | None = None
        self._operator_key = resolve_ref((cfg.get("local_api") or {}).get("operator_key_ref"))
        self._dev_locks = {n: threading.Lock() for n in self.devices}

    # ------------------------------------------------------------------ journal (append-only, hash chained)
    def _load_journal(self) -> None:
        if not self._journal.exists():
            return
        for line in self._journal.read_text().splitlines():
            e = json.loads(line)
            self._prev_hash = e["hash"]
            if e.get("grant"):
                self.used_grants.add(e["grant"])

    def journal(self, kind: str, **data: Any) -> dict:
        with self._jlock:
            e = {"at": time.time(), "gateway": self.gateway_id, "site": self.site, "kind": kind,
                 **json.loads(self.scrubber.scrub(json.dumps(data, default=str)))}
            e["prev"] = self._prev_hash
            e["hash"] = hashlib.sha256((self._prev_hash + json.dumps(e, sort_keys=True)).encode()).hexdigest()
            self._prev_hash = e["hash"]
            with open(self._journal, "a") as f:
                f.write(json.dumps(e, sort_keys=True) + "\n")
        summary = " ".join(f"{k}={_log_safe(e.get(k))}" for k in ("device", "tag", "value", "result") if k in e)
        log.info("ot %s %s", _log_safe(kind), summary)
        return e

    def verify_journal(self) -> bool:
        prev = "0" * 64
        for line in self._journal.read_text().splitlines() if self._journal.exists() else []:
            e = json.loads(line)
            h = e.pop("hash")
            if e["prev"] != prev or hashlib.sha256((prev + json.dumps(e, sort_keys=True)).encode()).hexdigest() != h:
                return False
            prev = h
        return True

    # ------------------------------------------------------------------ device access
    @property
    def latched(self) -> dict | None:
        return json.loads(self._latch_file.read_text()) if self._latch_file.exists() else None

    def _tag(self, device: str, tag: str) -> dict:
        if device not in self.devices:
            raise Refused("unknown_device", f"device {device!r} is not configured on this gateway")
        spec = self.devices[device]["tags"].get(tag)
        if spec is None:
            raise Refused("unknown_tag", f"tag {tag!r} is not configured for {device}")
        return spec

    def _read_tag(self, device: str, tag: str) -> Any:
        spec = self._tag(device, tag)
        cl = self.clients[device]
        if spec["kind"] == "coil":
            return cl.read_coils(int(spec["addr"]))[0]
        return cl.read_holding(int(spec["addr"]))[0] / float(spec.get("scale", 1))

    def read(self, device: str, tags: list[str] | None = None) -> dict:
        names = list(tags or self.devices.get(device, {}).get("tags", {}))
        try:
            return {t: self._read_tag(device, t) for t in names}
        except (OSError, ConnectionError, ModbusError) as e:
            raise HandlerError(f"device_unavailable: {device}: {type(e).__name__}", category="unavailable") from None

    def _write_raw(self, device: str, tag: str, value: Any) -> None:
        spec = self._tag(device, tag)
        cl = self.clients[device]
        pw = self._passwords.get(device)
        if pw:
            cl.unlock(pw)
        if spec["kind"] == "coil":
            cl.write_coil(int(spec["addr"]), bool(value))
        else:
            cl.write_register(int(spec["addr"]), int(round(float(value) * float(spec.get("scale", 1)))))

    # ------------------------------------------------------------------ safety evaluation
    def evaluate(self, device: str, tag: str, value: Any, live: dict) -> list[dict]:
        """Return the interlock results; raises Refused on the first failing one (all are recorded)."""
        spec = self._tag(device, tag)
        wr = spec.get("write")
        results: list[dict] = []

        def fail(name: str, why: str) -> None:
            results.append({"name": name, "ok": False, "why": why})
            raise Refused("interlock", f"{name}: {why}")

        if not wr:
            fail("allowlist", f"{tag} is not writable (no allowlist entry)")
        if spec["kind"] == "coil":
            if not isinstance(value, bool):
                fail("allowlist", "coil value must be boolean")
            if "allowed" in wr and value not in wr["allowed"]:
                fail("allowlist", f"value {value} not allowed")
        else:
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                fail("allowlist", "value must be numeric")
            if not float(wr["min"]) <= float(value) <= float(wr["max"]):
                fail("allowlist", f"{value} outside [{wr['min']}, {wr['max']}]")
            cur = live.get(tag)
            if wr.get("max_step") is not None and cur is not None and abs(float(value) - float(cur)) > float(wr["max_step"]):
                fail("rate_limit", f"change {cur}->{value} exceeds max_step {wr['max_step']}")
        results.append({"name": "allowlist", "ok": True})
        for il in self.devices[device]["interlocks"]:
            if il.get("applies_to") and tag not in il["applies_to"]:
                continue
            if il["type"] == "require":
                bad = {k: live.get(k) for k, v in il["tags"].items() if live.get(k) != v}
                if bad:
                    fail(il["name"], f"requires {il['tags']}, live {bad}")
            elif il["type"] == "block_if":
                v = live.get(il["tag"])
                op = il.get("op", ">")
                hit = v is not None and ((op == ">" and v > il["value"]) or (op == "<" and v < il["value"]) or
                                         (op == "==" and v == il["value"]))
                if hit:
                    fail(il["name"], f"{il['tag']}={v} {op} {il['value']}")
            elif il["type"] == "twin":
                field = spec.get("twin")
                if not field:
                    fail(il["name"], f"{tag} has no twin model; refusing unmodelled write")
                observed = {spec2["twin"]: live[t] for t, spec2 in self.devices[device]["tags"].items()
                            if spec2.get("twin") and t in live}
                pred = self.twin.predict(observed, {field: value}, horizon_s=float(il.get("horizon_s", 30)))
                over = {k: pred["peak"][k] for k, lim in il["max"].items() if pred["peak"].get(k, 0) > lim}
                if pred["tripped"]:
                    over["trip"] = pred["final"]["trip_code"]
                if over:
                    fail(il["name"], f"twin predicts envelope breach {over} within {pred['horizon_s']}s")
                results.append({"name": il["name"], "ok": True, "peak": pred["peak"], "bias": pred["bias"]})
                continue
            results.append({"name": il["name"], "ok": True})
        return results

    # ------------------------------------------------------------------ worker handlers
    def h_read(self, ctx: TaskContext) -> dict:
        inp = ctx.input or {}
        device = str(inp.get("device") or "")
        tags = inp.get("tags") or None
        for t in tags or []:
            self._tag(device, t)
        if inp.get("settle_s"):
            ctx.sleep(min(5.0, float(inp["settle_s"])))
        with self._dev_locks.get(device, threading.Lock()):
            vals = self.read(device, tags)
        return {"device": device, "site": self.site, "values": vals, "at": time.time(), "gateway": self.gateway_id}

    def h_write(self, ctx: TaskContext) -> dict:
        inp = ctx.input or {}
        device, tag, value = str(inp.get("device") or ""), str(inp.get("tag") or ""), inp.get("value")
        task = ctx.task
        base = {"device": device, "tag": tag, "value": value, "task_id": task["task_id"]}
        try:
            if not self.writes_enabled:
                raise Refused("read_only", "gateway is read-only (writes_enabled=false)")
            if self.latched:
                raise Refused("local_stop_active", "local stop is latched; a local reset is required")
            try:
                body = grants.verify(self.grant_keys_b, task.get("grant"), task_id=task["task_id"],
                                     lease_epoch=int(task["lease_epoch"]), capability="ot.write", payload=inp,
                                     node_id=self.worker.node_id if self.worker else None, site=self.site)
            except grants.GrantError as e:
                raise Refused("grant_" + e.code, str(e)) from None
            gkey = f"{body['task_id']}:{body['lease_epoch']}:{body['approval_id']}"
            if gkey in self.used_grants:
                raise Refused("grant_replay", "grant already used")
            with self._dev_locks[device] if device in self._dev_locks else threading.Lock():
                self._tag(device, tag)
                live = self.read(device)
                checks = self.evaluate(device, tag, value, live)
                self.used_grants.add(gkey)  # consumed before the write: never applied twice
                self.journal("write.attempt", **base, grant=gkey, approval_id=body["approval_id"],
                             approvers=body["decisions"], previous=live.get(tag), interlocks=checks)
                try:
                    self._write_raw(device, tag, value)
                    readback = self._read_tag(device, tag)
                except (OSError, ConnectionError, ModbusError) as e:
                    self.journal("write.failed", **base, error=type(e).__name__)
                    raise HandlerError(f"device_error: {type(e).__name__}: {e}", category="unavailable",
                                       retryable=False) from None
            ok = (readback == value) if isinstance(value, bool) else abs(float(readback) - float(value)) < 1e-6 + \
                1.0 / float(self._tag(device, tag).get("scale", 1))
            self.journal("write.applied" if ok else "write.readback_mismatch", **base, readback=readback)
            if not ok:
                raise HandlerError(f"readback_mismatch: wrote {value}, read {readback}", category="permanent",
                                   retryable=False)
            return {"applied": True, "device": device, "tag": tag, "value": value, "previous": live.get(tag),
                    "readback": readback, "interlocks": checks, "approval_id": body["approval_id"],
                    "approvers": [d["by"] for d in body["decisions"]], "gateway": self.gateway_id}
        except Refused as e:
            self.journal("write.refused", **base, code=e.code, why=str(e))
            raise

    def h_stop(self, ctx: TaskContext) -> dict:
        inp = ctx.input or {}
        if not self.remote_stop_enabled:
            raise Refused("remote_stop_disabled", "remote stop disabled on this gateway; use the local stop")
        device = str(inp.get("device") or "")
        self._tag(device, "estop")
        self._write_raw(device, "estop", True)
        self.journal("stop.remote", device=device, task_id=ctx.task["task_id"], reason=str(inp.get("reason", ""))[:200])
        return {"stopped": True, "device": device, "estop": self._read_tag(device, "estop")}

    # ------------------------------------------------------------------ local stop (independent of the CP)
    def local_stop(self, reason: str, operator: str = "local") -> dict:
        self._latch_file.write_text(json.dumps({"at": time.time(), "reason": reason[:200], "by": operator}))
        out = {}
        for name in self.devices:
            try:
                self._write_raw(name, "estop", True)
                out[name] = "stopped"
            except Exception as e:  # report and keep stopping the other devices
                out[name] = f"error: {type(e).__name__}"
        self.journal("stop.local", reason=reason[:200], operator=operator, devices=out)
        return {"latched": True, "devices": out}

    def local_reset(self, operator: str = "local") -> dict:
        out = {}
        for name in self.devices:
            try:
                self._write_raw(name, "estop", False)
                out[name] = "reset"
            except ModbusError as e:
                out[name] = f"refused: {e}"
        if all(v == "reset" for v in out.values()):
            self._latch_file.unlink(missing_ok=True)
        self.journal("reset.local", operator=operator, devices=out)
        return {"latched": self.latched is not None, "devices": out}

    def start_local_api(self, host: str = "127.0.0.1", port: int = 0) -> int:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise RuntimeError("the local stop API binds to loopback only")
        gw = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def _auth(self) -> bool:
                key = self.headers.get("x-operator-key") or ""
                return bool(gw._operator_key) and hmac.compare_digest(key, gw._operator_key or "")

            def _send(self, code: int, obj: dict) -> None:
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                if self.path != "/local/status":
                    self._send(404, {"error": "not_found"})
                    return
                vals = {}
                for d in gw.devices:
                    try:
                        vals[d] = gw.read(d)
                    except HandlerError as e:
                        vals[d] = {"error": str(e)}
                self._send(200, {"site": gw.site, "writes_enabled": gw.writes_enabled, "latched": gw.latched,
                                 "devices": vals})

            def do_POST(self) -> None:
                if not self._auth():
                    self._send(401, {"error": "operator_key_required"})
                    return
                b = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
                if self.path == "/local/stop":
                    self._send(200, gw.local_stop(str(b.get("reason") or "local stop"),
                                                  str(b.get("operator") or "local")))
                elif self.path == "/local/reset":
                    self._send(200, gw.local_reset(str(b.get("operator") or "local")))
                else:
                    self._send(404, {"error": "not_found"})

        self.local_srv = ThreadingHTTPServer((host, port), H)
        threading.Thread(target=self.local_srv.serve_forever, daemon=True).start()
        return self.local_srv.server_address[1]

    # ------------------------------------------------------------------ control-plane connection
    def handlers(self) -> dict:
        return {"ot.read": self.h_read, "ot.write": self.h_write, "ot.stop": self.h_stop}

    def connect(self, worker_cfg: Any) -> Any:
        from ..distributed.worker import Worker
        worker_cfg.handlers = {**worker_cfg.handlers, **self.handlers()}
        worker_cfg.capabilities = sorted(set(worker_cfg.capabilities or self.handlers()))
        self.worker = Worker(worker_cfg)
        self.journal("gateway.connected", node_id=self.worker.node_id, writes_enabled=self.writes_enabled)
        return self.worker

    def close(self) -> None:
        if self.local_srv:
            self.local_srv.shutdown()
            self.local_srv.server_close()
        for c in self.clients.values():
            c.close()


def main(argv: list[str] | None = None) -> int:
    from ..distributed.worker import WorkerConfig
    ap = argparse.ArgumentParser(prog="uao ot-gateway")
    ap.add_argument("--config", required=True)
    ap.add_argument("--ready-file")
    a = ap.parse_args(argv)
    logging.basicConfig(level=os.environ.get("UAO_LOG_LEVEL", "INFO"))
    cfg = json.loads(Path(a.config).read_text())
    gw = OTGateway(cfg)
    la = cfg.get("local_api") or {}
    lport = gw.start_local_api(la.get("host", "127.0.0.1"), int(la.get("port", 0)))
    info: dict = {"local_api_port": lport, "site": gw.site}
    cpc = cfg.get("control_plane")
    if cpc:
        wc = WorkerConfig(cp_urls=cpc["urls"], state_dir=str(gw.state_dir / "worker"),
                          enrollment_token=resolve_ref(cpc.get("enrollment_token_ref")),
                          capabilities=cpc.get("capabilities") or ["ot.read", "ot.write", "ot.stop"],
                          max_concurrency=int(cpc.get("concurrency", 2)),
                          ca=cpc.get("ca"), cert=cpc.get("cert"), key=cpc.get("key"))
        w = gw.connect(wc)
        info["node_id"] = w.node_id
        threading.Thread(target=w.run, daemon=True).start()
    if a.ready_file:
        Path(a.ready_file).write_text(json.dumps(info))
    print(json.dumps(info), flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    if gw.worker:
        gw.worker.drain_and_stop()
    gw.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
