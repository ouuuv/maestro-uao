"""A1378 C-003/C-004: fabricated lifecycle evidence + approver alias minting.

C-003 (kernel): a second actor typing a string containing the (public)
manifest digest must not move a gated capability to TESTED/APPROVED/ACTIVE.
Only a server-issued evidence record -- created by a distinct actor holding
the kind's scope, bound to key+digest+tenant, single-use -- counts.

C-004 (distributed): ``approver`` joins the person-proof roles. A tenant
admin cannot mint an approver alias, a pre-fix legacy approver token loses
the role at authentication, and an approver-role approval can only be
granted by an enrolled person distinct from an enrolled-person requester.
"""
from __future__ import annotations

import asyncio
import json
import time
import urllib.error
import urllib.request

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.core.types import LifecycleState as L, UAOError
from uao.distributed import identity as identity_mod
from uao.distributed.harness import LocalCluster, fresh_database
from uao.distributed.http import Client, HTTPError

TENANT = "acme"


def _gated(orch: Orchestrator, cap_id: str = "gated-net", actor: str = "alice",
           tenant: str = TENANT):
    man = quick_manifest(cap_id, protocol="http-json", risk_class="medium",
                         entrypoint={"url": "http://127.0.0.1:9/"})
    rec = orch.registry.register(man, actor=actor, owner_tenant=tenant)
    for to in (L.QUARANTINED, L.INSPECTED):
        orch.registry.transition(rec.key, to, actor=actor, tenant=tenant)
    return rec


# --------------------------------------------------------------------- C-003
def test_fabricated_evidence_ref_rejected():
    """The A1378 probe verbatim: bob (second actor, same tenant) invents
    evidence/approval strings containing the digest. No inspection happened."""
    orch = Orchestrator()
    rec = _gated(orch)
    digest = orch.registry.manifest(rec.key).digest
    with pytest.raises(UAOError) as e:
        orch.registry.transition(rec.key, L.TESTED, actor="bob", tenant=TENANT,
                                 evidence_ref=f"fabricated-no-inspection {digest}")
    assert e.value.code == "evidence_required"
    assert orch.registry.get(rec.key).state is L.INSPECTED
    assert orch.registry.get(rec.key).evidence_ref == ""


def test_server_record_lifecycle_end_to_end():
    orch = Orchestrator()
    rec = _gated(orch)
    ev = orch.registry.record_evidence(rec.key, "inspection", actor="bob",
                                       tenant=TENANT, note="contract tests pass")
    assert ev["record_id"].startswith("ev_") and ev["actor"] == "bob"
    assert ev["digest"] == orch.registry.manifest(rec.key).digest
    orch.registry.transition(rec.key, L.TESTED, actor="bob", tenant=TENANT,
                             evidence_ref=ev["record_id"])
    digest = orch.registry.manifest(rec.key).digest
    with pytest.raises(UAOError):  # fabricated approval string still refused
        orch.registry.transition(rec.key, L.APPROVED, actor="carol", tenant=TENANT,
                                 approval_ref=f"fabricated-no-review {digest}")
    ap = orch.registry.record_evidence(rec.key, "approval", actor="carol",
                                       tenant=TENANT, note="reviewed")
    orch.registry.transition(rec.key, L.APPROVED, actor="carol", tenant=TENANT,
                             approval_ref=ap["record_id"])
    orch.registry.transition(rec.key, L.ACTIVE, actor="carol", tenant=TENANT)
    got = orch.registry.get(rec.key)
    assert got.state is L.ACTIVE
    assert got.evidence_ref == ev["record_id"] and got.approval_ref == ap["record_id"]
    # Reactivation after DISABLED relies on the recorded approval, and a
    # fabricated replacement ref is refused rather than silently stored.
    orch.registry.transition(rec.key, L.DISABLED, actor="carol", tenant=TENANT)
    with pytest.raises(UAOError):
        orch.registry.transition(rec.key, L.ACTIVE, actor="carol", tenant=TENANT,
                                 approval_ref=f"fabricated {digest}")
    orch.registry.transition(rec.key, L.ACTIVE, actor="carol", tenant=TENANT)
    assert orch.registry.get(rec.key).approval_ref == ap["record_id"]


def test_evidence_record_binding_and_single_use():
    orch = Orchestrator()
    rec = _gated(orch, "gated-a")
    other = _gated(orch, "gated-b")
    # Registrar cannot create the record that approves their own capability.
    with pytest.raises(UAOError) as e:
        orch.registry.record_evidence(rec.key, "inspection", actor="alice", tenant=TENANT)
    assert e.value.code == "self_approval"
    # Approval records cannot be pre-created before TESTED.
    with pytest.raises(UAOError):
        orch.registry.record_evidence(rec.key, "approval", actor="carol", tenant=TENANT)
    ev = orch.registry.record_evidence(rec.key, "inspection", actor="bob", tenant=TENANT)
    # A record bound to gated-a does not move gated-b, whoever presents it.
    with pytest.raises(UAOError):
        orch.registry.transition(other.key, L.TESTED, actor="bob", tenant=TENANT,
                                 evidence_ref=ev["record_id"])
    # Only the record's creator may spend it.
    with pytest.raises(UAOError):
        orch.registry.transition(rec.key, L.TESTED, actor="mallory", tenant=TENANT,
                                 evidence_ref=ev["record_id"])
    orch.registry.transition(rec.key, L.TESTED, actor="bob", tenant=TENANT,
                             evidence_ref=ev["record_id"])
    # Consumed: the same id cannot be replayed as approval evidence.
    with pytest.raises(UAOError):
        orch.registry.transition(rec.key, L.APPROVED, actor="bob", tenant=TENANT,
                                 approval_ref=ev["record_id"])
    # Cross-tenant record creation answers as ownership refusal, no record.
    with pytest.raises(UAOError):
        orch.registry.record_evidence(other.key, "inspection", actor="bob",
                                      tenant="globex")


@pytest.mark.parametrize("bad_ref", [123, ["ev_x"], {"id": "ev_x"}, "", None])
def test_malformed_evidence_ref_is_client_error(bad_ref):
    orch = Orchestrator()
    rec = _gated(orch)
    with pytest.raises(UAOError):
        orch.registry.transition(rec.key, L.TESTED, actor="bob", tenant=TENANT,
                                 evidence_ref=bad_ref)
    assert orch.registry.get(rec.key).state is L.INSPECTED


def test_evidence_record_scopes_enforced_in_core():
    orch = Orchestrator()
    rec = _gated(orch)
    with pytest.raises(UAOError) as e:  # activate scope is not inspect scope
        orch.registry.record_evidence(
            rec.key, "inspection", actor="bob", tenant=TENANT,
            scopes=frozenset({"capability:activate"}))
    assert e.value.code == "scope_denied"
    ev = orch.registry.record_evidence(
        rec.key, "inspection", actor="bob", tenant=TENANT,
        scopes=frozenset({"capability:inspect"}))
    orch.registry.transition(rec.key, L.TESTED, actor="bob", tenant=TENANT,
                             evidence_ref=ev["record_id"],
                             scopes=frozenset({"capability:activate"}))
    with pytest.raises(UAOError) as e:  # inspect scope is not approval scope
        orch.registry.record_evidence(
            rec.key, "approval", actor="carol", tenant=TENANT,
            scopes=frozenset({"capability:inspect"}))
    assert e.value.code == "scope_denied"


def _call(base, method, path, body=None, token=None):
    req = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


async def test_fabricated_evidence_rejected_over_http():
    orch = Orchestrator()
    tokens = [
        "tok-alice:alice:acme:read+capability:write+capability:activate",
        "tok-bob:bob:acme:read+capability:activate+capability:inspect+approval:decide",
        "tok-carol:carol:globex:read+capability:inspect",
    ]
    srv = APIServer(orch, port=0, tokens=tokens)
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        man = quick_manifest("gated-http", protocol="http-json", risk_class="medium",
                             entrypoint={"url": "http://127.0.0.1:9/"}).to_dict()
        code, _ = await asyncio.to_thread(_call, base, "POST", "/capabilities",
                                          {"manifest": man}, "tok-alice")
        assert code == 201
        key = "gated-http@1.0.0"
        for to in ("QUARANTINED", "INSPECTED"):
            code, _ = await asyncio.to_thread(
                _call, base, "POST", f"/capabilities/{key}/state", {"to": to}, "tok-alice")
            assert code == 200
        digest = orch.registry.manifest(key).digest
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/capabilities/{key}/state",
            {"to": "TESTED", "evidence_ref": f"fabricated {digest}"}, "tok-bob")
        assert code == 403
        # Cross-tenant evidence creation is refused; no record is issued.
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/capabilities/{key}/evidence",
            {"kind": "inspection", "note": "x"}, "tok-carol")
        assert code in (403, 404)
        # The real path: bob records, then spends, both records.
        code, ev = await asyncio.to_thread(
            _call, base, "POST", f"/capabilities/{key}/evidence",
            {"kind": "inspection", "note": "checked"}, "tok-bob")
        assert code == 201 and ev["record_id"].startswith("ev_")
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/capabilities/{key}/state",
            {"to": "TESTED", "evidence_ref": ev["record_id"]}, "tok-bob")
        assert code == 200
        code, ap = await asyncio.to_thread(
            _call, base, "POST", f"/capabilities/{key}/evidence",
            {"kind": "approval", "note": "ok"}, "tok-bob")
        assert code == 201
        code, _ = await asyncio.to_thread(
            _call, base, "POST", f"/capabilities/{key}/state",
            {"to": "APPROVED", "approval_ref": ap["record_id"]}, "tok-bob")
        assert code == 200
        code, body = await asyncio.to_thread(
            _call, base, "POST", f"/capabilities/{key}/state",
            {"to": "ACTIVE"}, "tok-bob")
        assert code == 200 and body["state"] == "ACTIVE"
    finally:
        await srv.stop()
        await orch.close()


# --------------------------------------------------------------------- C-004
@pytest.fixture
def cluster(tmp_path):
    cl = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path))
    yield cl
    cl.close()


@pytest.fixture(scope="module")
def keys():
    return {n: identity_mod.generate_keypair() for n in ("tina", "olga")}


def _enroll(cluster, keys, name, principal):
    public, private = keys[name]
    person_id = f"per-{name}"
    stmt = {"action": "person.enroll", "tenant_id": TENANT, "person_id": person_id,
            "principal": principal, "public_key": public}
    cluster.admin.post("/v1/admin/persons",
                       {"tenant_id": TENANT, "person_id": person_id, "principal": principal,
                        "public_key": public, "proof": identity_mod.new_proof(private, stmt)})
    return person_id, private


def _mint_person(minter, person_id, principal, roles, private):
    stmt = {"action": "token.create", "tenant_id": TENANT, "person_id": person_id,
            "principal": principal, "roles": sorted(roles), "attrs": {}, "ttl_s": None}
    proof = identity_mod.new_proof(private, stmt)
    r = minter.post("/v1/admin/tokens",
                    {"tenant_id": TENANT, "principal": principal, "roles": roles,
                     "attrs": {}, "person_id": person_id, "proof": proof})
    return Client(minter.urls, r["token"]), r


def _approval(cluster, requested_by, requested_by_person_id=None, roles=("approver",)):
    svc = cluster.cps[0].svc
    with svc.db.tx(lock=True) as c:
        created = svc.create_approval(
            c, tenant=TENANT, subject_type="task", subject_id="task-1",
            command={"capability": "pay", "input": {}},
            required={"roles": list(roles), "count": 1},
            requested_by=requested_by,
            requested_by_person_id=requested_by_person_id)
    return created["approval_id"]


def test_minted_alias_cannot_approve_own_request(cluster):
    """The A1378 probe: tina (tenant_admin+submitter) mints tina-alt approver."""
    tina = cluster.token(TENANT, ["tenant_admin", "submitter"], principal="tina")
    with pytest.raises(HTTPError) as e:
        tina.post("/v1/admin/tokens",
                  {"tenant_id": TENANT, "principal": "tina-alt", "roles": ["approver"]})
    assert e.value.status == 403 and e.value.code == "person_proof_required"
    # Platform admin has no exemption either.
    with pytest.raises(HTTPError) as e:
        cluster.admin.post("/v1/admin/tokens",
                           {"tenant_id": TENANT, "principal": "tina-alt",
                            "roles": ["approver"]})
    assert e.value.status == 403 and e.value.code == "person_proof_required"
    # Relabelling the alias a service token does not unlock it.
    with pytest.raises(HTTPError):
        tina.post("/v1/admin/tokens",
                  {"tenant_id": TENANT, "principal": "svc:alt", "roles": ["approver"],
                   "kind": "service"})


def test_legacy_approver_token_loses_role(cluster):
    """A pre-fix token row (approver, no person) is denied the role and
    cannot decide, even for someone else's request."""
    from uao.distributed.secrets import new_token, token_hash
    raw = new_token("uaot")
    db = cluster.cps[0].db
    with db.tx(lock=True) as c:
        c.execute("INSERT INTO api_tokens(token_hash, token_id, tenant_id, principal, roles,"
                  " attrs, created_at) VALUES (?,?,?,?,?,?,?)",
                  (token_hash(raw), "tok_legacy_appr", TENANT, "tina-alt",
                   json.dumps(["approver"]), json.dumps({}), time.time()))
    alias = Client(cluster.urls, raw)
    me = alias.get("/v1/whoami")
    assert "approver" not in me["roles"]
    assert "approval.decide" not in me["permissions"]
    aid = _approval(cluster, requested_by="tina")
    with pytest.raises(HTTPError) as e:
        alias.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
    assert e.value.status == 403


def test_two_enrolled_persons_approve_and_self_is_refused(cluster, keys):
    tina_admin = cluster.token(TENANT, ["tenant_admin"], principal="tina.admin")
    tina_id, tina_priv = _enroll(cluster, keys, "tina", "tina")
    olga_id, olga_priv = _enroll(cluster, keys, "olga", "olga")
    tina, _ = _mint_person(tina_admin, tina_id, "tina",
                           ["submitter", "approver"], tina_priv)
    olga, _ = _mint_person(tina_admin, olga_id, "olga", ["approver"], olga_priv)
    # Distinct enrolled requester + approver: works.
    aid = _approval(cluster, requested_by="tina", requested_by_person_id=tina_id)
    with pytest.raises(HTTPError) as e:  # same person, second token role
        tina.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
    assert e.value.status == 403 and e.value.code == "separation_of_duties"
    done = olga.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
    assert done["status"] == "APPROVED"
    assert done["decisions"][0]["person_id"] == olga_id
    # Legacy (person-less) requester: an approver-role grant is refused
    # fail-closed, because the requester cannot be distinguished from the
    # approver's second name. Rejection (safe direction) still works.
    aid2 = _approval(cluster, requested_by="legacy-tina")
    with pytest.raises(HTTPError) as e:
        olga.post(f"/v1/approvals/{aid2}/decide", {"decision": "approve"})
    assert e.value.status == 403 and e.value.code == "person_proof_required"
    rejected = olga.post(f"/v1/approvals/{aid2}/decide", {"decision": "reject"})
    assert rejected["status"] == "REJECTED"


def test_custom_role_alias_cannot_grant_approval(cluster):
    """Sibling path: approval required role tenant_admin (alias-mintable)
    must not let a minted alias grant the minter's request."""
    tina = cluster.token(TENANT, ["tenant_admin", "submitter"], principal="tina")
    alias = cluster.token(TENANT, ["tenant_admin"], principal="tina-alt")
    aid = _approval(cluster, requested_by="tina", roles=("tenant_admin",))
    with pytest.raises(HTTPError) as e:
        alias.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
    assert e.value.status == 403 and e.value.code == "person_proof_required"
    # Direct self-decide by the (person-less) requester is refused too.
    with pytest.raises(HTTPError):
        tina.post(f"/v1/approvals/{aid}/decide", {"decision": "approve"})
