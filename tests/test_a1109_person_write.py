"""A1109 H-009: Person identity fields need ``entity.person.write``.

Creating a Person, or changing ``principal``/``roles``/``site``/``manager``,
requires the new permission (held by ``tenant_admin`` via its ``entity.*``
prefix and by ``platform_admin`` via ``*``; ``submitter``'s exact
``entity.write`` does not cover it). Rewriting the current value is not a
change and stays allowed. ``principal`` is unique per tenant on
creation/change; an empty/absent principal never collides (it is rejected
by the schema's required-field check instead).
"""
import pytest

from uao.distributed.auth import Principal
from uao.distributed.harness import LocalCluster, fresh_database
from uao.distributed.http import HTTPError
from uao.enterprise.api import EnterpriseExtension

TENANT = "acme"
PERSON_A = {"name": "A Person", "principal": "a.person", "roles": ["engineer"],
            "skills": ["welding"], "site": "riyadh-1", "manager": "p-boss", "available": True}


@pytest.fixture
def ent(tmp_path):
    cl = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path),
                      extensions=[EnterpriseExtension])
    adm = cl.token(TENANT, ["tenant_admin"], "admin.acme")
    adm.put("/v1/entities/Person/p-boss", {"attrs": {"name": "Boss", "principal": "boss.person"}})
    adm.put("/v1/entities/Person/p-other", {"attrs": {"name": "Other", "principal": "other.person"}})
    adm.put("/v1/entities/Person/p-a", {"attrs": dict(PERSON_A)})
    sub = cl.token(TENANT, ["submitter"], "sara.submitter")
    yield cl, adm, sub
    cl.close()


def test_permission_reachability():
    assert Principal("user", "a", TENANT, ("tenant_admin",)).can("entity.person.write")
    assert Principal("user", "a", "*", ("platform_admin",)).can("entity.person.write")
    assert not Principal("user", "a", TENANT, ("submitter",)).can("entity.person.write")


def test_submitter_cannot_create_person(ent):
    _cl, adm, sub = ent
    with pytest.raises(HTTPError) as e:
        sub.put("/v1/entities/Person/p-fabricated",
                {"attrs": {"name": "Fabricated", "principal": "fabricated.person"}})
    assert e.value.status == 403 and e.value.code == "forbidden"
    with pytest.raises(HTTPError) as e:
        adm.get("/v1/entities/Person/p-fabricated")
    assert e.value.status == 404


@pytest.mark.parametrize("field,value", [
    ("principal", "mallory.person"),
    ("roles", ["safety_officer"]),
    ("site", "jeddah-2"),
    ("manager", "p-other"),
    ("manager", None),  # removing a sensitive field is a change too
])
def test_submitter_cannot_change_sensitive_fields(ent, field, value):
    _cl, adm, sub = ent
    with pytest.raises(HTTPError) as e:
        sub.put("/v1/entities/Person/p-a", {"attrs": {field: value}, "merge": True})
    assert e.value.status == 403 and e.value.code == "forbidden"
    assert adm.get("/v1/entities/Person/p-a")["attrs"] == PERSON_A


def test_submitter_can_change_non_sensitive_fields(ent):
    _cl, adm, sub = ent
    r = sub.put("/v1/entities/Person/p-a",
                {"attrs": {"skills": ["welding", "inspection"], "available": False}, "merge": True})
    assert sorted(r["changed"]) == ["available", "skills"]
    attrs = adm.get("/v1/entities/Person/p-a")["attrs"]
    assert attrs["skills"] == ["welding", "inspection"] and attrs["available"] is False
    assert attrs["principal"] == "a.person" and attrs["roles"] == ["engineer"]


def test_rewriting_same_sensitive_values_is_not_a_change(ent):
    _cl, adm, sub = ent
    same = {k: PERSON_A[k] for k in ("principal", "roles", "site", "manager")}
    r = sub.put("/v1/entities/Person/p-a", {"attrs": same, "merge": True})
    assert r["changed"] == []
    # same sensitive values alongside a real non-sensitive change also passes
    r = sub.put("/v1/entities/Person/p-a", {"attrs": {**same, "skills": ["inspection"]}, "merge": True})
    assert r["changed"] == ["skills"]
    # a full (non-merge) rewrite carrying the current sensitive values passes too
    current = adm.get("/v1/entities/Person/p-a")["attrs"]
    r = sub.put("/v1/entities/Person/p-a", {"attrs": {**current, "name": "A Renamed"}})
    assert r["changed"] == ["name"]


def test_tenant_admin_can_create_and_change_sensitive_fields(ent):
    _cl, adm, _sub = ent
    adm.put("/v1/entities/Person/p-new",
            {"attrs": {"name": "New", "principal": "new.person", "roles": ["engineer"]}})
    for field, value in [("principal", "renamed.person"), ("roles", ["qa_inspector"]),
                         ("site", "jeddah-2"), ("manager", "p-other")]:
        r = adm.put("/v1/entities/Person/p-new", {"attrs": {field: value}, "merge": True})
        assert r["changed"] == [field]
    attrs = adm.get("/v1/entities/Person/p-new")["attrs"]
    assert attrs == {"name": "New", "principal": "renamed.person", "roles": ["qa_inspector"],
                     "site": "jeddah-2", "manager": "p-other"}


def test_principal_collision_on_create_and_change_is_refused(ent):
    cl, adm, sub = ent
    with pytest.raises(HTTPError) as e:  # creation colliding with p-a
        adm.put("/v1/entities/Person/p-clone",
                {"attrs": {"name": "Clone", "principal": "a.person"}})
    assert e.value.status == 409 and e.value.code == "duplicate_principal"
    with pytest.raises(HTTPError) as e:  # change colliding with p-a
        adm.put("/v1/entities/Person/p-other",
                {"attrs": {"principal": "a.person"}, "merge": True})
    assert e.value.status == 409 and e.value.code == "duplicate_principal"
    assert adm.get("/v1/entities/Person/p-other")["attrs"]["principal"] == "other.person"
    with pytest.raises(HTTPError) as e:  # the refused creation left nothing behind
        adm.get("/v1/entities/Person/p-clone")
    assert e.value.status == 404
    # a submitter gets the permission refusal, not the collision answer
    with pytest.raises(HTTPError) as e:
        sub.put("/v1/entities/Person/p-clone",
                {"attrs": {"name": "Clone", "principal": "a.person"}})
    assert e.value.status == 403
    # the same principal in another tenant is not a collision
    other = cl.token("globex", ["tenant_admin"], "admin.globex")
    other.put("/v1/entities/Person/p-a", {"attrs": {"name": "A Elsewhere", "principal": "a.person"}})


@pytest.mark.parametrize("attrs", [{"name": "No Principal", "principal": ""}, {"name": "No Principal"}])
def test_empty_or_absent_principal_never_collides(ent, attrs):
    _cl, adm, _sub = ent
    for ekey in ("p-empty-1", "p-empty-2"):
        with pytest.raises(HTTPError) as e:
            adm.put(f"/v1/entities/Person/{ekey}", {"attrs": attrs})
        # rejected as invalid (principal is required), never as a collision
        assert e.value.status == 400 and e.value.code == "invalid_entity"


def test_person_create_via_workflow_fails_terminally_not_poison(ent):
    # The workflow execution actor is a submitter, so entity.create Person is
    # refused at execution; that refusal must finish the task FAILED, not
    # raise past the native executor and spin the control loop forever.
    from uao.distributed.harness import wait_for
    _cl, adm, _sub = ent
    wid = adm.post("/v1/workflows", {"name": "mk-person", "tasks": [
        {"name": "mk", "capability": "entity.create",
         "input": {"etype": "Person", "ekey": "p-via-wf",
                   "attrs": {"name": "Via Workflow", "principal": "via.wf"}}}]}
    )["workflow_id"]
    w = wait_for(lambda: (lambda x: x if x["status"] in ("FAILED", "SUCCEEDED", "CANCELED") else None)(
        adm.get(f"/v1/workflows/{wid}")), 20, 0.1, msg="workflow terminal")
    assert w["status"] == "FAILED"
    with pytest.raises(HTTPError) as e:
        adm.get("/v1/entities/Person/p-via-wf")
    assert e.value.status == 404
