"""Reproducible OT testbed: simulated PLC(s) + control plane + separate gateway (tests, demos, evidence).

Everything runs locally; the device password and the grant key are random per testbed and
written to 0600 files that the gateway resolves through ``file:`` refs (never inline).
"""
from __future__ import annotations

import os
import secrets
import tempfile
from typing import Any

from ..distributed.harness import LocalCluster
from ..distributed.service import Config
from ..distributed.worker import WorkerConfig
from .gateway import OTGateway
from .modbus import Server
from .plc_sim import SimulatedPLC

SITE = "riyadh-1"


def _secret_file(d: str, name: str, value: str) -> str:
    path = os.path.join(d, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value)
    return path


class OTTestbed:
    def __init__(self, dsn: str, workdir: str, *, lines: tuple[str, ...] = ("line1",), writes_enabled: bool = True,
                 extensions: list[Any] | None = None, gateway_overrides: dict | None = None, replicas: int = 1):
        self.workdir = workdir
        self.secret_dir = tempfile.mkdtemp(dir=workdir, prefix="secrets-")
        self.device_password = "plc-" + secrets.token_urlsafe(12)
        self.grant_key = secrets.token_hex(32)
        self.operator_key = secrets.token_urlsafe(16)
        pw_file = _secret_file(self.secret_dir, "plc.pw", self.device_password)
        key_file = _secret_file(self.secret_dir, "grant.key", self.grant_key)
        op_file = _secret_file(self.secret_dir, "operator.key", self.operator_key)
        self.plcs: dict[str, SimulatedPLC] = {}
        self.servers: dict[str, Server] = {}
        for ln in lines:
            plc = SimulatedPLC().start()
            self.plcs[ln] = plc
            self.servers[ln] = Server(plc, port=0, password=self.device_password).start()
        cfg = Config(partitions=4, partition_ttl=2.0, node_ttl=4.0, retry_base_s=0.05, allow_private_webhooks=True,
                     outbox_backoff_s=0.02, ot_grant_key=self.grant_key.encode())
        from ..enterprise.api import EnterpriseExtension
        self.cluster = LocalCluster(dsn, workdir, config=cfg, replicas=replicas,
                                    extensions=extensions if extensions is not None else [EnterpriseExtension])
        self.gw_cfg = {
            "site": SITE, "gateway_id": "gw-" + SITE, "writes_enabled": writes_enabled,
            "state_dir": tempfile.mkdtemp(dir=workdir, prefix="gw-"),
            "grant_key_refs": [f"file:{key_file}"],
            "local_api": {"operator_key_ref": f"file:{op_file}"},
            "devices": {ln: {"host": "127.0.0.1", "port": self.servers[ln].port, "password_ref": f"file:{pw_file}",
                             "tags": _tags()} for ln in lines},
        }
        self.gw_cfg.update(gateway_overrides or {})
        self.gateway = self._start_gateway()

    def _start_gateway(self) -> OTGateway:
        gw = OTGateway(self.gw_cfg)
        self.local_port = gw.start_local_api()
        tok = self.cluster.enrollment("acme", pool="ot", labels={"site": SITE}, trust="ot")
        wc = WorkerConfig(cp_urls=self.cluster.urls, state_dir=os.path.join(gw.state_dir, "worker"),
                          enrollment_token=tok, capabilities=["ot.read", "ot.write", "ot.stop"], max_concurrency=2,
                          poll_wait_s=0.3, heartbeat_s=0.5, forward_s=0.2)
        w = gw.connect(wc).start_background()
        self.cluster.workers.append(w)
        return gw

    def restart_gateway(self) -> OTGateway:
        if self.gateway.worker:
            self.gateway.worker.kill()
        self.gateway.close()
        gw = OTGateway(self.gw_cfg)
        self.local_port = gw.start_local_api()
        self.gateway = gw
        return gw

    def people(self) -> dict:
        c = self.cluster
        site = {"sites": [SITE]}
        return {"operator": c.token("acme", ["ot_operator", "submitter"], "omar.operator", site),
                "owner": c.token("acme", ["facility_owner"], "fatima.owner", site),
                "safety": c.token("acme", ["safety_officer"], "sami.safety", site),
                "both": c.token("acme", ["facility_owner", "safety_officer"], "badr.both", site),
                "viewer": c.token("acme", ["viewer"], "vera.viewer")}

    def close(self) -> None:
        try:
            self.cluster.close()
        finally:
            self.gateway.close()
            for s in self.servers.values():
                s.stop()
            for p in self.plcs.values():
                p.stop()


def _tags() -> dict:
    from .gateway import SIM_LINE_TAGS
    tags = {k: dict(v) for k, v in SIM_LINE_TAGS.items()}
    tags["speed_setpoint"]["write"] = {"min": 0, "max": 1500, "max_step": 600}
    tags["temp_setpoint"]["write"] = {"min": 20, "max": 80, "max_step": 30}
    tags["heater_on"]["write"] = {"allowed": [True, False]}
    return tags
