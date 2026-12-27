"""Test/ops harness: local clusters (in-process or real processes) and a fault-injecting TCP proxy.

Used by the distributed test-suite and the load benchmark. Real processes are
started with ``python -m uao.distributed.controlplane`` / ``...worker`` so the
tests exercise the same entry points operators run.
"""
from __future__ import annotations

import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from . import identity as identity_mod
from .controlplane import ControlPlane, bootstrap_admin
from .db import Database
from ..core.types import ErrorCategory, UAOError
from .http import Client
from .service import Config
from .worker import Worker, WorkerConfig

SRC = str(Path(__file__).resolve().parents[2])


def fresh_database(base_dsn: str | None, workdir: str) -> str:
    """Return a DSN for an empty database: a new PostgreSQL database or a SQLite file."""
    if base_dsn and base_dsn.startswith("postgresql"):
        import psycopg
        name = "uao_t_" + uuid.uuid4().hex[:10]
        with psycopg.connect(base_dsn, autocommit=True) as c:
            c.execute(f"CREATE DATABASE {name}")
        return base_dsn.rsplit("/", 1)[0] + "/" + name
    return os.path.join(workdir, f"state-{uuid.uuid4().hex[:6]}.db")


def wait_for(pred, timeout: float = 30.0, interval: float = 0.1, msg: str = "condition") -> Any:
    end = time.time() + timeout
    last = None
    while time.time() < end:
        last = pred()
        if last:
            return last
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {msg} (last={last!r})")


class _PersonKeys:
    """Test persons with real generated keys: safety/approver tokens go through the
    same enrollment + person-proof path as production (no bypass flag)."""

    _key_cache: dict[tuple[str, str], tuple[str, dict, dict]] = {}

    def __init__(self, admin: Client):
        self.admin = admin
        self._people: dict[tuple[str, str], tuple[str, dict]] = {}

    def mint(self, tenant: str, roles: list[str], principal: str, attrs: dict | None) -> dict:
        key = (tenant, principal)
        if key not in self._people:
            import hashlib
            person_id = "per-" + hashlib.sha256(f"{tenant}:{principal}".encode()).hexdigest()[:16]
            # Key material is cached per test person across clusters in this
            # process (RSA keygen is ~1s); enrollment still happens per cluster.
            cached = self._key_cache.get(key)
            if cached is None:
                public, private = identity_mod.generate_keypair()
                self._key_cache[key] = (person_id, public, private)
            else:
                person_id, public, private = cached
            stmt = {"action": "person.enroll", "tenant_id": tenant, "person_id": person_id,
                    "principal": principal, "public_key": public}
            proof = identity_mod.new_proof(private, stmt)
            self.admin.post("/v1/admin/persons", {"tenant_id": tenant, "person_id": person_id,
                                                  "principal": principal, "public_key": public,
                                                  "proof": proof})
            self._people[key] = (person_id, private)
        person_id, private = self._people[key]
        ttl_s = identity_mod.SAFETY_TOKEN_DEFAULT_TTL_S
        stmt = {"action": "token.create", "tenant_id": tenant, "person_id": person_id,
                "principal": principal, "roles": sorted(roles), "attrs": attrs or {}, "ttl_s": ttl_s}
        proof = identity_mod.new_proof(private, stmt)
        return self.admin.post("/v1/admin/tokens",
                               {"tenant_id": tenant, "principal": principal, "roles": roles,
                                "attrs": attrs, "person_id": person_id, "ttl_s": ttl_s, "proof": proof})


class LocalCluster:
    """Control-plane replicas as threads in this process; workers as threads (fast tests)."""

    def __init__(self, dsn: str, workdir: str, *, replicas: int = 1, config: Config | None = None,
                 relay_poster: Any = None, extensions: list[Any] | None = None, tick_s: float = 0.05):
        self.dsn, self.workdir = dsn, workdir
        self.cfg = config or Config(partitions=4, partition_ttl=2.0, node_ttl=4.0, retry_base_s=0.05,
                                    allow_private_webhooks=True, outbox_backoff_s=0.02)
        self.admin_token = bootstrap_admin(Database(dsn), partitions=self.cfg.partitions)
        self.cps = [ControlPlane(Database(dsn), member_id=f"cp-{i}", config=self.cfg, tick_s=tick_s,
                                 relay_poster=relay_poster, extensions=[f() for f in extensions or []]).start()
                    for i in range(replicas)]
        self.admin = Client([c.url for c in self.cps], self.admin_token)
        self._persons = _PersonKeys(self.admin)
        self.workers: list[Worker] = []
        wait_for(lambda: sum(len(c.svc.leases.held) for c in self.cps) == self.cfg.partitions, 15, msg="partitions")

    @property
    def urls(self) -> list[str]:
        return [c.url for c in self.cps]

    def token(self, tenant: str, roles: list[str], principal: str = "user", attrs: dict | None = None) -> Client:
        if set(roles) & identity_mod.PROOF_REQUIRED_ROLES:
            r = self._persons.mint(tenant, roles, principal, attrs)
        else:
            r = self.admin.post("/v1/admin/tokens", {"tenant_id": tenant, "principal": principal, "roles": roles,
                                                     "attrs": attrs})
        return Client(self.urls, r["token"])

    def enrollment(self, tenant: str, pool: str = "default", labels: dict | None = None, trust: str = "standard",
                   max_uses: int = 1) -> str:
        return self.admin.post("/v1/admin/enrollment-tokens", {"tenant_id": tenant, "pool": pool, "labels": labels,
                                                               "trust": trust, "max_uses": max_uses})["token"]

    def worker(self, tenant: str, capabilities: list[str], *, pool: str = "default", labels: dict | None = None,
               trust: str = "standard", concurrency: int = 2, version: str | None = None, **kw: Any) -> Worker:
        tok = self.enrollment(tenant, pool, labels, trust)
        kw = {"poll_wait_s": 0.3, "heartbeat_s": 0.5, "forward_s": 0.2, **kw}  # fast defaults, overridable
        cfg = WorkerConfig(cp_urls=self.urls, state_dir=tempfile.mkdtemp(dir=self.workdir, prefix="w-"),
                           enrollment_token=tok, capabilities=capabilities, max_concurrency=concurrency, **kw)
        if version:
            cfg.version = version
        w = Worker(cfg).start_background()
        self.workers.append(w)
        return w

    def wait_workflow(self, client: Client, wid: str, timeout: float = 30.0,
                      statuses: tuple[str, ...] = ("SUCCEEDED", "FAILED", "CANCELED")) -> dict:
        return wait_for(lambda: (lambda w: w if w["status"] in statuses else None)(client.get(f"/v1/workflows/{wid}")),
                        timeout, 0.1, msg=f"workflow {wid} in {statuses}")

    def close(self) -> None:
        for w in self.workers:
            w.kill()
        for c in self.cps:
            try:
                c.stop()
            except Exception:
                pass  # best-effort teardown in tests


class ProcCluster:
    """Real OS processes for control-plane replicas and workers."""

    def __init__(self, dsn: str, workdir: str, *, partitions: int = 8, partition_ttl: float = 2.0,
                 node_ttl: float = 4.0, env: dict | None = None):
        self.dsn, self.workdir = dsn, workdir
        self.partitions, self.partition_ttl, self.node_ttl = partitions, partition_ttl, node_ttl
        self.env = {**os.environ, "PYTHONPATH": SRC + os.pathsep + os.environ.get("PYTHONPATH", ""),
                    **(env or {})}
        self.procs: dict[str, subprocess.Popen] = {}
        self.urls: dict[str, str] = {}
        tokfile = os.path.join(workdir, "admin.token")
        self.admin_token = bootstrap_admin(Database(dsn), tokfile, partitions=partitions)
        self.admin: Client | None = None

    def start_cp(self, name: str, extra: list[str] | None = None) -> str:
        ready = os.path.join(self.workdir, f"{name}.url")
        with open(os.path.join(self.workdir, f"{name}.log"), "ab") as log:  # the child keeps its own fd
            p = subprocess.Popen([sys.executable, "-m", "uao.distributed.controlplane", "--db", self.dsn, "--port",
                                  "0", "--member", name, "--partitions", str(self.partitions),
                                  "--partition-ttl", str(self.partition_ttl), "--node-ttl", str(self.node_ttl),
                                  "--ready-file", ready, *(extra or [])],
                                 env=self.env, stdout=log, stderr=log)
        self.procs[name] = p
        url = wait_for(lambda: Path(ready).exists() and Path(ready).read_text(), 30, msg=f"{name} ready")
        self.urls[name] = url
        self.admin = Client(list(self.urls.values()), self.admin_token, retries=4)
        return url

    def enrollment(self, tenant: str, pool: str = "default", labels: dict | None = None, max_uses: int = 1) -> str:
        if self.admin is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                           "admin client unavailable: start a control plane first",
                           code="harness_admin_unavailable", retryable=False)
        return self.admin.post("/v1/admin/enrollment-tokens", {"tenant_id": tenant, "pool": pool, "labels": labels,
                                                               "max_uses": max_uses})["token"]

    def start_worker(self, name: str, tenant: str, capabilities: list[str], *, cp_urls: list[str] | None = None,
                     pool: str = "default", labels: dict | None = None, concurrency: int = 2,
                     version: str | None = None, env: dict | None = None, state_dir: str | None = None) -> str:
        state = state_dir or os.path.join(self.workdir, f"{name}-state")
        tokf = os.path.join(self.workdir, f"{name}.enroll")
        if not os.path.exists(os.path.join(state, "identity.json")):
            Path(tokf).write_text(self.enrollment(tenant, pool, labels))
        ready = os.path.join(self.workdir, f"{name}.node")
        if os.path.exists(ready):
            os.unlink(ready)
        args = [sys.executable, "-m", "uao.distributed.worker", "--cp", ",".join(cp_urls or self.urls.values()),
                "--state-dir", state, "--enroll-token-file", tokf, "--capabilities", ",".join(capabilities),
                "--concurrency", str(concurrency), "--heartbeat", "0.5", "--poll-wait", "0.5", "--ready-file", ready]
        if version:
            args += ["--version", version]
        with open(os.path.join(self.workdir, f"{name}.log"), "ab") as log:
            p = subprocess.Popen(args, env={**self.env, "UAO_NODE_LABEL": name, **(env or {})}, stdout=log,
                                 stderr=log)
        self.procs[name] = p
        return wait_for(lambda: Path(ready).exists() and Path(ready).read_text(), 30, msg=f"{name} enrolled")

    def signal(self, name: str, sig: int) -> None:
        self.procs[name].send_signal(sig)

    def kill(self, name: str) -> None:
        p = self.procs[name]
        p.send_signal(signal.SIGKILL)
        p.wait(10)

    def client(self, tenant: str, roles: list[str], principal: str = "user") -> Client:
        if self.admin is None:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                           "admin client unavailable: start a control plane first",
                           code="harness_admin_unavailable", retryable=False)
        if set(roles) & identity_mod.PROOF_REQUIRED_ROLES:
            if not hasattr(self, "_persons"):
                self._persons = _PersonKeys(self.admin)
            r = self._persons.mint(tenant, roles, principal, None)
        else:
            r = self.admin.post("/v1/admin/tokens", {"tenant_id": tenant, "principal": principal, "roles": roles})
        return Client(list(self.urls.values()), r["token"], retries=4)

    def close(self) -> None:
        for p in self.procs.values():
            if p.poll() is None:
                try:
                    p.send_signal(signal.SIGCONT)
                    p.send_signal(signal.SIGKILL)
                    p.wait(10)
                except Exception:
                    pass  # process already gone


class TCPProxy:
    """Forwarding TCP proxy that can be cut to simulate a network partition (connections are reset)."""

    def __init__(self, target_host: str, target_port: int, listen_port: int = 0):
        self.target = (target_host, target_port)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen_port))
        self.sock.listen(128)
        self.port = self.sock.getsockname()[1]
        self.enabled = threading.Event()
        self.enabled.set()
        self._conns: list[socket.socket] = []
        self._lock = threading.Lock()
        self._closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def cut(self) -> None:
        self.enabled.clear()
        with self._lock:
            for c in self._conns:
                try:
                    c.close()
                except Exception:
                    pass  # socket already closed
            self._conns.clear()

    def restore(self) -> None:
        self.enabled.set()

    def close(self) -> None:
        self._closed = True
        self.cut()
        self.sock.close()

    def _accept(self) -> None:
        while not self._closed:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            if not self.enabled.is_set():
                client.close()
                continue
            try:
                upstream = socket.create_connection(self.target, timeout=5)
            except OSError:
                client.close()
                continue
            with self._lock:
                self._conns += [client, upstream]
            threading.Thread(target=self._pipe, args=(client, upstream), daemon=True).start()

    def _pipe(self, a: socket.socket, b: socket.socket) -> None:
        try:
            while self.enabled.is_set():
                r, _, _ = select.select([a, b], [], [], 0.2)
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        raise OSError
                    (b if s is a else a).sendall(data)
        except Exception:
            pass  # connection torn down by cut()/close(): expected in partition tests
        finally:
            for s in (a, b):
                try:
                    s.close()
                except Exception:
                    pass  # socket already closed
