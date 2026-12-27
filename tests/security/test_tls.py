"""mTLS between workers/clients and the control plane (B-11 transport security)."""
import shutil
import ssl
import subprocess
import tempfile

import pytest

from uao.distributed.controlplane import ControlPlane, bootstrap_admin
from uao.distributed.db import Database
from uao.distributed.harness import fresh_database, wait_for
from uao.distributed.http import Client
from uao.distributed.service import Config
from uao.distributed.worker import Worker, WorkerConfig

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not available")


def _sh(*a, cwd):
    subprocess.run(list(a), cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki():
    d = tempfile.mkdtemp(prefix="agent_b_pki_")
    # RFC 5280-conformant extensions: Python >= 3.13 enables VERIFY_X509_STRICT by default
    _sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
        "-days", "1", "-subj", "/CN=uao-test-ca", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash", cwd=d)
    with open(f"{d}/san.ext", "w") as f:
        f.write("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n"
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    for name in ("server", "client"):
        _sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr",
            "-subj", f"/CN=uao-{name}", cwd=d)
        _sh("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", f"{name}.pem", "-days", "1", "-extfile", "san.ext", cwd=d)
    # a client certificate from a different (untrusted) CA
    _sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "rogue.key", "-out", "rogue.pem",
        "-days", "1", "-subj", "/CN=rogue", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash", cwd=d)
    return d


def test_mtls_control_plane_and_worker(pki, tmp_path):
    dsn = fresh_database(None, str(tmp_path))
    cfg = Config(partitions=2, partition_ttl=2.0)
    admin = bootstrap_admin(Database(dsn), partitions=2)
    cp = ControlPlane(Database(dsn), config=cfg, tick_s=0.05,
                      tls={"cert": f"{pki}/server.pem", "key": f"{pki}/server.key",
                           "client_ca": f"{pki}/ca.pem"}).start()
    try:
        assert cp.url.startswith("https://")
        good = Client(cp.url, admin, ca=f"{pki}/ca.pem", cert=f"{pki}/client.pem", key=f"{pki}/client.key")
        wait_for(lambda: len(cp.svc.leases.held) == 2, 10)
        assert good.get("/v1/whoami")["tenant_id"] == "*"
        # no client certificate -> handshake rejected
        with pytest.raises((ConnectionError, ssl.SSLError, OSError)):
            Client(cp.url, admin, ca=f"{pki}/ca.pem", retries=0).get("/v1/whoami")
        # client certificate from an untrusted CA -> rejected
        with pytest.raises((ConnectionError, ssl.SSLError, OSError)):
            Client(cp.url, admin, ca=f"{pki}/ca.pem", cert=f"{pki}/rogue.pem", key=f"{pki}/rogue.key",
                   retries=0).get("/v1/whoami")
        # server not trusted by client (no CA given) -> rejected (no silent downgrade)
        with pytest.raises((ConnectionError, ssl.SSLError, OSError)):
            Client(cp.url, admin, cert=f"{pki}/client.pem", key=f"{pki}/client.key", retries=0).get("/healthz")
        # worker over mTLS end to end
        tok = good.post("/v1/admin/enrollment-tokens", {"tenant_id": "acme"})["token"]
        w = Worker(WorkerConfig(cp_urls=[cp.url], state_dir=str(tmp_path / "w"), enrollment_token=tok,
                                capabilities=["echo"], poll_wait_s=0.3, heartbeat_s=0.5, forward_s=0.2,
                                ca=f"{pki}/ca.pem", cert=f"{pki}/client.pem", key=f"{pki}/client.key"))
        w.start_background()
        try:
            sub = Client(cp.url, good.post("/v1/admin/tokens", {"tenant_id": "acme", "roles": ["submitter"]})["token"],
                         ca=f"{pki}/ca.pem", cert=f"{pki}/client.pem", key=f"{pki}/client.key")
            wid = sub.post("/v1/workflows", {"name": "tls", "tasks": [{"name": "a", "capability": "echo",
                                                                        "input": {"m": 1}}]})["workflow_id"]
            wf = wait_for(lambda: (lambda x: x if x["status"] == "SUCCEEDED" else None)(
                sub.get(f"/v1/workflows/{wid}")), 20)
            assert wf["status"] == "SUCCEEDED"
        finally:
            w.kill()
    finally:
        cp.stop()


def _ping_server(pki, **tls_kw):
    from uao.distributed.http import Router, make_server, serve_in_thread
    router = Router()
    router.add("GET", "/ping", lambda req: {"ok": True})
    tls = {"cert": f"{pki}/server.pem", "key": f"{pki}/server.key",
           "client_ca": f"{pki}/ca.pem", **tls_kw}
    srv = make_server("127.0.0.1", 0, router, tls=tls)
    serve_in_thread(srv)
    return srv, srv.server_address[1]


def _ping_client(pki, port):
    return Client(f"https://127.0.0.1:{port}", ca=f"{pki}/ca.pem",
                  cert=f"{pki}/client.pem", key=f"{pki}/client.key",
                  timeout=2.0, retries=0)


def test_idle_tls_socket_does_not_block_accept(pki):
    """A1378-C-005: one TCP connection that never sends ClientHello must
    not freeze the accept loop for later (mTLS) clients."""
    import socket
    import time
    srv, port = _ping_server(pki)
    idle = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        t0 = time.monotonic()
        assert _ping_client(pki, port).get("/ping") == {"ok": True}
        assert time.monotonic() - t0 < 1.5
    finally:
        idle.close()
        srv.shutdown()
        srv.server_close()


def test_garbage_handshake_does_not_block_accept(pki):
    """A1378-C-005: a non-TLS byte stream to the TLS port is dropped in
    its own handler thread; the server keeps accepting."""
    import socket
    srv, port = _ping_server(pki)
    bad = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        bad.sendall(b"GET /ping HTTP/1.0\r\n\r\n")
        assert _ping_client(pki, port).get("/ping") == {"ok": True}
        assert _ping_client(pki, port).get("/ping") == {"ok": True}
    finally:
        bad.close()
        srv.shutdown()
        srv.server_close()


def test_idle_tls_handshake_times_out_and_closes(pki):
    """A1378-C-005: the deferred handshake itself is bounded; an idle
    connection is closed by the server after the handshake timeout."""
    import socket
    srv, port = _ping_server(pki, handshake_timeout=0.5)
    idle = socket.create_connection(("127.0.0.1", port), timeout=2)
    try:
        idle.settimeout(3)
        assert idle.recv(1) == b""  # server closed it, not the client
        assert _ping_client(pki, port).get("/ping") == {"ok": True}
    finally:
        idle.close()
        srv.shutdown()
        srv.server_close()
