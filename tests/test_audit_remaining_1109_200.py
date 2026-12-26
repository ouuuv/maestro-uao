"""A1109/A200 remaining items: H-005/H-008 identity, H-007 revocation,
H-003 bounded scans, webhook pinning, A200-M-02 output cap, A200-M-04
event-chain anchoring, A1109-H-004 self-approval mutation coverage.

Fail-before on main d4e011d: the identity mint/decide tests reproduce the
single-actor bypass (see a1109-prep design doc); the rest name the exact
path each fix closes.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.server
import json
import threading
import time

import pytest

from uao import EventLog, Orchestrator, parse_manifest, quick_manifest
from uao.adapters.http import pinned_http_post
from uao.adapters.process import ProcessConnector
from uao.core.registry import CapabilityRegistry
from uao.core.types import InvocationContext, LifecycleState, UAOError
from uao.distributed import identity as identity_mod
from uao.distributed.harness import LocalCluster, fresh_database
from uao.distributed.http import Client, HTTPError
from uao.distributed.outbox import _http_post
from uao.enterprise.api import EnterpriseExtension

TENANT = "acme"
SITE = "riyadh-1"


@pytest.fixture(scope="module")
def keys():
    return {name: identity_mod.generate_keypair() for name in ("fatima", "sami", "mallory")}


@pytest.fixture
def cluster(tmp_path):
    cl = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path),
                      extensions=[EnterpriseExtension])
    yield cl
    cl.close()


@pytest.fixture
def tenant_admin(cluster):
    return cluster.token(TENANT, ["tenant_admin"], "mallory.admin")


def _enroll(cluster, keys, name, principal, person_id=None):
    public, private = keys[name]
    person_id = person_id or f"per-{name}"
    stmt = {"action": "person.enroll", "tenant_id": TENANT, "person_id": person_id,
            "principal": principal, "public_key": public}
    r = cluster.admin.post("/v1/admin/persons",
                           {"tenant_id": TENANT, "person_id": person_id, "principal": principal,
                            "public_key": public, "proof": identity_mod.new_proof(private, stmt)})
    return person_id, private, r


def _mint_safety(minter: Client, person_id, principal, roles, private, attrs=None):
    attrs = attrs or {"sites": [SITE]}
    ttl = identity_mod.SAFETY_TOKEN_DEFAULT_TTL_S
    stmt = {"action": "token.create", "tenant_id": TENANT, "person_id": person_id,
            "principal": principal, "roles": sorted(roles), "attrs": attrs, "ttl_s": ttl}
    proof = identity_mod.new_proof(private, stmt)
    r = minter.post("/v1/admin/tokens",
                    {"tenant_id": TENANT, "principal": principal, "roles": roles, "attrs": attrs,
                     "person_id": person_id, "ttl_s": ttl, "proof": proof})
    return Client(minter.urls, r["token"]), r, proof


# --------------------------------------------------------------------- H-005
def test_h005_tenant_admin_cannot_mint_safety_token_without_person_proof(cluster, tenant_admin):
    for role, victim in (("facility_owner", "fatima.owner"), ("safety_officer", "sami.safety")):
        with pytest.raises(HTTPError) as e:
            tenant_admin.post("/v1/admin/tokens",
                              {"tenant_id": TENANT, "principal": victim, "roles": [role],
                               "attrs": {"sites": [SITE]}})
        assert e.value.status == 403 and e.value.code == "person_proof_required"
    # platform admin has no exemption either
    with pytest.raises(HTTPError) as e:
        cluster.admin.post("/v1/admin/tokens",
                           {"tenant_id": TENANT, "principal": "fatima.owner",
                            "roles": ["facility_owner"], "attrs": {"sites": [SITE]}})
    assert e.value.status == 403


def test_h005_enrollment_is_outside_tenant_admin_control(cluster, tenant_admin, keys):
    public, private = keys["fatima"]
    stmt = {"action": "person.enroll", "tenant_id": TENANT, "person_id": "per-fake",
            "principal": "fatima.owner", "public_key": public}
    with pytest.raises(HTTPError) as e:
        tenant_admin.post("/v1/admin/persons",
                          {"tenant_id": TENANT, "person_id": "per-fake", "principal": "fatima.owner",
                           "public_key": public, "proof": identity_mod.new_proof(private, stmt)})
    assert e.value.status == 403


def test_h005_enrolled_person_proof_mints_and_binds(cluster, tenant_admin, keys):
    person_id, private, _ = _enroll(cluster, keys, "fatima", "fatima.owner")
    client, r, proof = _mint_safety(tenant_admin, person_id, "fatima.owner",
                                    ["facility_owner"], private)
    me = client.get("/v1/whoami")
    assert me["id"] == "fatima.owner" and me["person_id"] == person_id
    assert "facility_owner" in me["roles"]
    # replaying the same proof is refused
    with pytest.raises(HTTPError) as e:
        tenant_admin.post("/v1/admin/tokens",
                          {"tenant_id": TENANT, "principal": "fatima.owner",
                           "roles": ["facility_owner"], "attrs": {"sites": [SITE]},
                           "person_id": person_id,
                           "ttl_s": identity_mod.SAFETY_TOKEN_DEFAULT_TTL_S, "proof": proof})
    assert e.value.status == 409 and e.value.code == "proof_replayed"
    # changing roles/sites after signing invalidates the proof
    stmt = {"action": "token.create", "tenant_id": TENANT, "person_id": person_id,
            "principal": "fatima.owner", "roles": ["facility_owner"],
            "attrs": {"sites": [SITE]}, "ttl_s": identity_mod.SAFETY_TOKEN_DEFAULT_TTL_S}
    proof2 = identity_mod.new_proof(private, stmt)
    with pytest.raises(HTTPError) as e:
        tenant_admin.post("/v1/admin/tokens",
                          {"tenant_id": TENANT, "principal": "fatima.owner",
                           "roles": ["facility_owner", "safety_officer"],
                           "attrs": {"sites": [SITE, "other-site"]}, "person_id": person_id,
                           "ttl_s": identity_mod.SAFETY_TOKEN_DEFAULT_TTL_S, "proof": proof2})
    assert e.value.status == 403 and e.value.code == "proof_invalid"
    # another person's key does not prove this person
    _, mallory_private = keys["mallory"]
    proof3 = identity_mod.new_proof(mallory_private, stmt)
    with pytest.raises(HTTPError) as e:
        tenant_admin.post("/v1/admin/tokens",
                          {"tenant_id": TENANT, "principal": "fatima.owner",
                           "roles": ["facility_owner"], "attrs": {"sites": [SITE]},
                           "person_id": person_id,
                           "ttl_s": identity_mod.SAFETY_TOKEN_DEFAULT_TTL_S, "proof": proof3})
    assert e.value.status == 403
    # person_id cannot be rebound to a different principal/key
    public2, private2 = keys["sami"]
    stmt4 = {"action": "person.enroll", "tenant_id": TENANT, "person_id": person_id,
             "principal": "sami.safety", "public_key": public2}
    with pytest.raises(HTTPError) as e:
        cluster.admin.post("/v1/admin/persons",
                           {"tenant_id": TENANT, "person_id": person_id, "principal": "sami.safety",
                            "public_key": public2, "proof": identity_mod.new_proof(private2, stmt4)})
    assert e.value.status == 409


def test_h005_service_token_cannot_hold_safety_or_approver(cluster, tenant_admin):
    with pytest.raises(HTTPError) as e:
        tenant_admin.post("/v1/admin/tokens",
                          {"tenant_id": TENANT, "principal": "svc:bot", "roles": ["safety_officer"],
                           "kind": "service"})
    assert e.value.status == 403
    r = tenant_admin.post("/v1/admin/tokens",
                          {"tenant_id": TENANT, "principal": "svc:bot", "roles": ["viewer"],
                           "kind": "service"})
    me = Client(tenant_admin.urls, r["token"]).get("/v1/whoami")
    assert me["token_kind"] == "service" and me["person_id"] is None


def test_h005_legacy_safety_token_is_denied_safety_roles(cluster, tenant_admin):
    """A pre-fix token row (no person_id) loses safety roles at authentication."""
    from uao.distributed.secrets import new_token, token_hash
    raw = new_token('uaot')
    db = cluster.cps[0].db
    with db.tx(lock=True) as c:
        c.execute("INSERT INTO api_tokens(token_hash, token_id, tenant_id, principal, roles, attrs,"
                  " created_at) VALUES (?,?,?,?,?,?,?)",
                  (token_hash(raw), "tok_legacy1", TENANT, "legacy.owner",
                   json.dumps(["facility_owner", "viewer"]), json.dumps({"sites": [SITE]}), time.time()))
    me = Client(cluster.urls, raw).get("/v1/whoami")
    assert "facility_owner" not in me["roles"] and "approval.decide" not in me["permissions"]


# --------------------------------------------------------------------- H-008
def _ot_approval(cluster, requested_by="omar.operator"):
    svc = cluster.cps[0].svc
    with svc.db.tx(lock=True) as c:
        created = svc.create_approval(
            c, tenant=TENANT, subject_type="task", subject_id="task-ot-1",
            command={"capability": "ot.write", "input": {"device": "line1"}},
            required={"roles": ["facility_owner", "safety_officer"], "distinct_roles": True,
                      "strict_roles": True, "site": SITE},
            requested_by=requested_by, reason="ot.write dual approval")
    return created["approval_id"]


def test_h008_single_actor_cannot_complete_dual_approval(cluster, tenant_admin, keys):
    # The attacker is one tenant_admin. It cannot mint either identity...
    for role, victim in (("facility_owner", "alice.owner"), ("safety_officer", "alice.safety")):
        with pytest.raises(HTTPError):
            tenant_admin.post("/v1/admin/tokens",
                              {"tenant_id": TENANT, "principal": victim, "roles": [role],
                               "attrs": {"sites": [SITE]}})
    # ...and even one real enrolled person holding both roles (two tokens,
    # two names would need two enrollments) cannot decide twice.
    person_id, private, _ = _enroll(cluster, keys, "fatima", "fatima.owner")
    owner, _, _ = _mint_safety(tenant_admin, person_id, "fatima.owner", ["facility_owner"], private)
    both, _, _ = _mint_safety(tenant_admin, person_id, "fatima.owner",
                              ["facility_owner", "safety_officer"], private)
    aid = _ot_approval(cluster)
    assert owner.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})["status"] == "PENDING"
    with pytest.raises(HTTPError) as e:
        both.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
    assert e.value.status == 409  # same person_id already decided


def test_h008_two_enrolled_persons_complete_dual_approval(cluster, tenant_admin, keys):
    f_id, f_priv, _ = _enroll(cluster, keys, "fatima", "fatima.owner")
    s_id, s_priv, _ = _enroll(cluster, keys, "sami", "sami.safety")
    owner, _, _ = _mint_safety(tenant_admin, f_id, "fatima.owner", ["facility_owner"], f_priv)
    safety, _, _ = _mint_safety(tenant_admin, s_id, "sami.safety", ["safety_officer"], s_priv)
    aid = _ot_approval(cluster)
    assert owner.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})["status"] == "PENDING"
    done = safety.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
    assert done["status"] == "APPROVED"
    assert {d["person_id"] for d in done["decisions"]} == {f_id, s_id}
    # requester who is an enrolled person cannot approve with a second token
    aid2 = _ot_approval(cluster, requested_by="fatima.owner")
    with pytest.raises(HTTPError) as e:
        owner.post(f"/v1/approvals/{aid2}/decide", {"decision": "approve"})
    assert e.value.status == 403


# --------------------------------------------------------------------- H-007
def test_h007_token_revocation_writer(cluster, tenant_admin):
    r = tenant_admin.post("/v1/admin/tokens",
                          {"tenant_id": TENANT, "principal": "victim", "roles": ["viewer"]})
    victim = Client(cluster.urls, r["token"])
    assert victim.get("/v1/whoami")["id"] == "victim"
    # another tenant's admin sees it as missing
    other = cluster.token("globex", ["tenant_admin"], "other.admin")
    with pytest.raises(HTTPError) as e:
        other.post(f"/v1/admin/tokens/{r['token_id']}/revoke", {})
    assert e.value.status == 404
    assert tenant_admin.post(f"/v1/admin/tokens/{r['token_id']}/revoke", {})["revoked"] is True
    with pytest.raises(HTTPError) as e:
        victim.get("/v1/whoami")
    assert e.value.status == 401


def test_h007_tenant_disable_enable_writer(cluster, tenant_admin):
    user = cluster.token(TENANT, ["viewer"], "vera")
    with pytest.raises(HTTPError) as e:  # tenant admin cannot disable its own tenant
        tenant_admin.post(f"/v1/admin/tenants/{TENANT}/disable", {})
    assert e.value.status == 403
    cluster.admin.post(f"/v1/admin/tenants/{TENANT}/disable", {})
    with pytest.raises(HTTPError) as e:
        user.get("/v1/whoami")
    assert e.value.status == 403 and e.value.code == "tenant_disabled"
    cluster.admin.post(f"/v1/admin/tenants/{TENANT}/enable", {})
    assert user.get("/v1/whoami")["id"] == "vera"


def test_h007_node_and_enrollment_revocation(cluster, tenant_admin):
    from uao.distributed.auth import authenticate, AuthError
    from uao.distributed.secrets import token_hash
    db = cluster.cps[0].db
    node_raw = "uaon_" + "x" * 32
    with db.tx(lock=True) as c:
        c.execute("INSERT INTO nodes(node_id, tenant_id, token_hash, pool, labels, capabilities,"
                  " status, registered_at) VALUES (?,?,?,?,?,?,?,?)",
                  ("node-1", TENANT, token_hash(node_raw), "default", "{}", "[]", "READY", time.time()))
    assert authenticate(db, f"Bearer {node_raw}").id == "node-1"
    tenant_admin.post("/v1/admin/nodes/node-1/revoke", {})
    with pytest.raises(AuthError):
        authenticate(db, f"Bearer {node_raw}")
    enr = cluster.admin.post("/v1/admin/enrollment-tokens",
                             {"tenant_id": TENANT, "pool": "default", "max_uses": 5})
    cluster.admin.post(f"/v1/admin/enrollment-tokens/{enr['token_id']}/revoke", {})
    row = db.query_one("SELECT max_uses, uses FROM enrollment_tokens WHERE token_id=?",
                       (enr["token_id"],))
    assert row["max_uses"] == row["uses"]


def test_h007_person_disable_revokes_tokens(cluster, tenant_admin, keys):
    person_id, private, _ = _enroll(cluster, keys, "fatima", "fatima.owner")
    client, _, _ = _mint_safety(tenant_admin, person_id, "fatima.owner", ["facility_owner"], private)
    assert client.get("/v1/whoami")["person_id"] == person_id
    with pytest.raises(HTTPError):  # tenant admin cannot disable persons
        tenant_admin.post(f"/v1/admin/persons/{person_id}/disable", {"tenant_id": TENANT})
    out = cluster.admin.post(f"/v1/admin/persons/{person_id}/disable", {"tenant_id": TENANT})
    assert out["tokens_revoked"] >= 1
    with pytest.raises(HTTPError) as e:
        client.get("/v1/whoami")
    assert e.value.status == 401


# --------------------------------------------------------------------- H-003
def _reg(registry, cid, tenants=None):
    m = quick_manifest(cid, tags=["t"])
    if tenants is not None:
        m.permissions = {"tenants": tenants}
    return registry.register(m, actor="alice", owner_tenant="default")


def test_h003_count_visible_and_bounded_search():
    reg = CapabilityRegistry()
    for i in range(50):
        _reg(reg, f"cap{i}")
    for i in range(10):
        _reg(reg, f"acme{i}", tenants=["acme"])
    for i in range(5):
        _reg(reg, f"globex{i}", tenants=["globex"])
    assert reg.count_visible("acme") == 60
    assert reg.count_visible("globex") == 55
    assert reg.count_visible("nobody") == 50
    items, total, truncated = reg.search_visible("acme", limit=10)
    assert (len(items), total, truncated) == (10, 60, False)
    items, total, truncated = reg.search_visible("acme", tag="t", limit=5, scan_limit=20)
    assert truncated is True and total <= 20 and len(items) == 5
    items, total, truncated = reg.search_visible("acme", text="acme", limit=100)
    assert total == 10 and not truncated
    assert all("globex" not in r.key for r in items)


# --------------------------------------------------------------------- webhook pinning
def test_webhook_poster_requires_pinned_ips():
    with pytest.raises(ValueError):
        _http_post("http://example.com/hook", b"{}", {})
    with pytest.raises(ValueError):
        _http_post("http://example.com/hook", b"{}", {}, pinned=[])


def test_pinned_http_post_connects_to_pinned_ip_not_dns():
    seen = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen["host"] = self.headers.get("Host")
            seen["body"] = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # example.invalid does not resolve; success proves no re-resolution,
        # and Host/SNI identity stays the original hostname.
        code = pinned_http_post(f"http://example.invalid:{srv.server_port}/hook",
                                b'{"x":1}', {"Content-Type": "application/json"}, ["127.0.0.1"])
        assert code == 204
        assert seen["host"] == f"example.invalid:{srv.server_port}"
        assert seen["body"] == b'{"x":1}'
    finally:
        srv.shutdown()


# --------------------------------------------------------------------- A200-M-02
def _proc_manifest(tmp_path, body, max_out):
    p = tmp_path / "tool.py"
    p.write_text(body)
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    return parse_manifest({"manifest_version": "1.0", "capability_id": "proc.tool", "name": "p",
                           "description": "p", "kind": "tool", "version": "1.0.0", "publisher": "t",
                           "source": {"type": "internal"}, "protocol": "process-json-stdio",
                           "operations": [{"name": "run"}], "permissions": {},
                           "resource_limits": {"max_output_bytes": max_out},
                           "risk_class": "low", "owner": "test",
                           "entrypoint": {"command": ["{python}", str(p)],
                                          "script_sha256": digest}})


def _ctx():
    return InvocationContext("tr", "wf", "task", "default", 1, "idem", 0, "1", {}, None)


def test_m02_stdout_cap_enforced_while_reading(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    # 1 MiB of output against a 1 KiB cap, then the process sleeps: the
    # streaming cap must kill it at once.  A buffering communicate() would
    # wait for EOF and hit the invocation timeout instead -- that is what
    # distinguishes the two, and what the cap mutant fails.
    man = _proc_manifest(tmp_path, "import sys, time\nfor _ in range(16):\n"
                                   "    sys.stdout.write('x' * 65536)\n"
                                   "sys.stdout.flush()\ntime.sleep(30)\n", 1024)
    start = time.time()
    with pytest.raises(UAOError) as e:
        asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))
    assert e.value.category.value == "OUTPUT_INVALID"
    assert time.time() - start < 10


def test_m02_stderr_tail_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setenv("UAO_PROCESS_TRUSTED_HOST_EXEC", "1")
    man = _proc_manifest(tmp_path, "import sys; sys.stderr.write('e' * 5000000); sys.exit(3)", 4096)
    with pytest.raises(UAOError) as e:
        asyncio.run(ProcessConnector(man).invoke("run", {}, _ctx()))
    assert len(str(e.value)) < 1000  # only the bounded tail is surfaced


# --------------------------------------------------------------------- A200-M-04
def test_m04_prefix_deletion_fails_verify():
    log = EventLog()
    for i in range(4):
        log.emit("x", "test", str(i))
    evs = list(log)
    assert EventLog.verify(evs)
    assert not EventLog.verify(evs[1:])          # deleted prefix
    assert not EventLog.verify(evs[:2] + evs[3:])  # deleted middle
    assert not EventLog.verify([])
    anchor = (evs[1].seq, evs[1].hash)
    assert EventLog.verify(evs[2:], anchor=anchor)       # explicit window anchor
    assert not EventLog.verify(evs[3:], anchor=anchor)   # gap after anchor
    assert EventLog.verify([], anchor=log.checkpoint())


# --------------------------------------------------------------------- H-004 mutation coverage
def test_h004_registrar_cannot_self_approve_with_valid_refs():
    """Kills the self_approval mutant: refs are fully valid, so only the
    registrar check can refuse.  (The pre-existing test used planted refs,
    which the digest check refused even with the guard disabled.)"""
    orch = Orchestrator()
    rec = orch.registry.register(
        parse_manifest({"manifest_version": "1.0", "capability_id": "http.tool", "name": "h",
                        "description": "h", "kind": "tool", "version": "1.0.0", "publisher": "t",
                        "source": {"type": "internal"}, "protocol": "http-json",
                        "endpoint": "https://api.example.com", "operations": [{"name": "run"}],
                        "permissions": {"network": {"allow_private": True}},
                        "resource_limits": {}, "risk_class": "low", "owner": "test"}),
        actor="alice")
    digest = orch.registry.manifest(rec.key).digest
    for to in (LifecycleState.QUARANTINED, LifecycleState.INSPECTED):
        orch.registry.transition(rec.key, to, actor="alice")
    with pytest.raises(UAOError) as e:
        orch.registry.transition(rec.key, LifecycleState.TESTED, actor="alice",
                                 evidence_ref=f"ev:{digest}")
    assert e.value.code == "self_approval"
    orch.registry.transition(rec.key, LifecycleState.TESTED, actor="bob",
                             evidence_ref=f"ev:{digest}")
    with pytest.raises(UAOError) as e:
        orch.registry.transition(rec.key, LifecycleState.APPROVED, actor="alice",
                                 approval_ref=f"ap:{digest}")
    assert e.value.code == "self_approval"
    orch.registry.transition(rec.key, LifecycleState.APPROVED, actor="bob",
                             approval_ref=f"ap:{digest}")
    with pytest.raises(UAOError) as e:
        orch.registry.transition(rec.key, LifecycleState.ACTIVE, actor="alice",
                                 approval_ref=f"ap:{digest}")
    assert e.value.code == "self_approval"


# ------------------------------------------------- hostile-pass regressions
def test_h005_svc_name_cannot_be_relabelled_into_approver(cluster, tenant_admin):
    # svc: principal without kind=service, and invented kinds, must not
    # unlock approver/admin roles or a false "human" label.
    for body in ({"tenant_id": TENANT, "principal": "svc:bot", "roles": ["approver"]},
                 {"tenant_id": TENANT, "principal": "svc:bot", "roles": ["tenant_admin"]},
                 {"tenant_id": TENANT, "principal": "mallory", "roles": ["viewer"],
                  "kind": "bootstrap"},
                 {"tenant_id": TENANT, "principal": "mallory", "roles": ["approver"],
                  "kind": "human"},
                 {"tenant_id": TENANT, "principal": "mallory", "roles": ["viewer"],
                  "ttl_s": "forever"}):
        with pytest.raises(HTTPError) as e:
            tenant_admin.post("/v1/admin/tokens", body)
        assert e.value.status in (400, 403), body


def test_h008_requester_person_blocks_own_approval_under_alias(cluster, tenant_admin, keys):
    person_id, private, _ = _enroll(cluster, keys, "fatima", "fatima.owner")
    owner, _, _ = _mint_safety(tenant_admin, person_id, "fatima.owner", ["facility_owner"], private)
    svc = cluster.cps[0].svc
    with svc.db.tx(lock=True) as c:
        created = svc.create_approval(
            c, tenant=TENANT, subject_type="task", subject_id="task-ot-2",
            command={"capability": "ot.write", "input": {"device": "line1"}},
            required={"roles": ["facility_owner", "safety_officer"], "distinct_roles": True,
                      "strict_roles": True, "site": SITE},
            requested_by="alias.operator", requested_by_person_id=person_id,
            reason="ot.write dual approval")
    row = svc.db.query_one("SELECT requested_by_person_id FROM approvals WHERE approval_id=?",
                           (created["approval_id"],))
    assert row["requested_by_person_id"] == person_id  # stored, not dropped
    with pytest.raises(HTTPError) as e:
        owner.post(f"/v1/approvals/{created['approval_id']}/decide", {"decision": "approve"})
    assert e.value.status == 403


def test_h005_enrollment_proof_replay_refused_even_when_already_enrolled(cluster, keys):
    public, private = keys["fatima"]
    stmt = {"action": "person.enroll", "tenant_id": TENANT, "person_id": "per-fatima",
            "principal": "fatima.owner", "public_key": public}
    proof = identity_mod.new_proof(private, stmt)
    body = {"tenant_id": TENANT, "person_id": "per-fatima", "principal": "fatima.owner",
            "public_key": public, "proof": proof}
    cluster.admin.post("/v1/admin/persons", body)
    with pytest.raises(HTTPError) as e:
        cluster.admin.post("/v1/admin/persons", body)  # same nonce again
    assert e.value.status == 409 and e.value.code == "proof_replayed"


def test_webhook_pinned_post_never_resends_after_send():
    import socket as _socket
    hits = []
    srv = _socket.socket()
    srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def accept_and_drop():
        srv.settimeout(5)
        try:
            while True:
                conn, _ = srv.accept()
                hits.append(conn.recv(65536))
                conn.close()  # request received, no response: outcome unknown
        except OSError:
            pass

    threading.Thread(target=accept_and_drop, daemon=True).start()
    try:
        with pytest.raises(ConnectionError, match="outcome unknown"):
            pinned_http_post(f"http://example.invalid:{port}/hook", b"{}", {},
                             ["127.0.0.1", "127.0.0.1"], timeout=2.0)
        time.sleep(0.3)
        assert len(hits) == 1  # second pinned IP never re-sent to
    finally:
        srv.close()


def test_h008_same_person_under_other_name_already_decided(cluster, tenant_admin, keys):
    """Kills the decide() person-compare mutant: the recorded decision is
    under a different principal name, so only person_id can refuse."""
    person_id, private, _ = _enroll(cluster, keys, "fatima", "fatima.owner")
    owner, _, _ = _mint_safety(tenant_admin, person_id, "fatima.owner", ["facility_owner"], private)
    aid = _ot_approval(cluster)
    svc = cluster.cps[0].svc
    with svc.db.tx(lock=True) as c:
        c.execute("UPDATE approvals SET decisions=? WHERE approval_id=?",
                  (json.dumps([{"by": "renamed.alias", "person_id": person_id,
                                "role": "safety_officer", "decision": "approve"}]), aid))
    with pytest.raises(HTTPError) as e:
        owner.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
    assert e.value.status == 409


def test_audit_chain_material_is_redacted_in_every_field(tmp_path):
    """CodeQL py/weak-sensitive-data-hashing on #63: the audit chain hash is
    integrity over the stored record, not password storage -- so no field of
    that record may carry a secret into storage or into the hash material.
    detail was redacted; actor/action/tenant/target were not."""
    from uao.distributed import audit
    from uao.distributed.db import Database
    from uao.distributed.migrations import migrate
    db = Database(fresh_database(None, str(tmp_path)))
    migrate(db, partitions=1)
    secret = "hunter2-very-secret"
    audit.record(db, actor=f"password={secret}", action="token.create",
                 tenant_id="acme", target=f"uaot_{'A' * 32}",
                 detail={"password": secret, "principal": "fatima.owner"})
    row = db.query_one("SELECT actor, action, tenant_id, target, detail FROM audit")
    assert secret not in json.dumps(row)
    assert "uaot_" not in row["target"]
    assert row["action"] == "token.create" and row["tenant_id"] == "acme"
    assert audit.verify(db)["ok"]


def test_audit_chain_legacy_records_still_verify(tmp_path):
    """Records written in the pre-HMAC sha256 chain format keep verifying;
    new appends chain onto them in the MAC format."""
    from uao.distributed import audit
    from uao.distributed.db import Database, dumps
    from uao.distributed.migrations import migrate
    db = Database(fresh_database(None, str(tmp_path)))
    migrate(db, partitions=1)
    at = 1700000000.0
    legacy = audit._legacy_digest(audit.GENESIS, at, "acme", "fatima.owner",
                                  "token.create", "tid-1", dumps({"roles": []}))
    with db.tx(lock=True) as c:
        c.execute("INSERT INTO audit(at, tenant_id, actor, action, target, detail, prev_hash, hash)"
                  " VALUES (?,?,?,?,?,?,?,?)",
                  (at, "acme", "fatima.owner", "token.create", "tid-1",
                   dumps({"roles": []}), audit.GENESIS, legacy))
        c.execute("UPDATE audit_head SET hash=?, seq=seq+1 WHERE id=1", (legacy,))
    audit.record(db, actor="fatima.owner", action="token.revoke",
                 tenant_id="acme", target="tid-1", detail={})
    assert audit.verify(db) == {"ok": True, "records": 2, "broken_at": None}
