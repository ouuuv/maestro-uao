"""A1378-M-022 second depth + M-034 targeted principal lookup.

Each guard here is exercised through at least two independent paths so that
disabling it breaks more than one test (the audit's killed mutants each broke
exactly one under -x). tools/mutation_check.py verifies that depth.
M-034: the uniqueness check must stay per-tenant, must not collide a Person
with itself, and must find the owner without scanning/parsing every Person.
"""
import pytest

from uao import Orchestrator, quick_manifest
from uao.core.types import UAOError
from uao.distributed.db import Database, dumps
from uao.distributed.harness import LocalCluster, fresh_database
from uao.distributed.http import HTTPError
from uao.distributed.migrations import migrate
from uao.enterprise.api import EnterpriseExtension

TENANT = "acme"


@pytest.fixture
def ent(tmp_path):
    cl = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path),
                      extensions=[EnterpriseExtension])
    adm = cl.token(TENANT, ["tenant_admin"], "admin.acme")
    adm.put("/v1/entities/Person/p-a", {"attrs": {"name": "A", "principal": "a.person"}})
    adm.put("/v1/entities/Person/p-b", {"attrs": {"name": "B", "principal": "b.person"}})
    yield cl, adm
    cl.close()


# --- principal uniqueness: create path, merge-update path, tenant scope ------

def test_duplicate_principal_on_create_rejected(ent):
    _cl, adm = ent
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Person/p-c", {"attrs": {"name": "C", "principal": "a.person"}})
    assert e.value.status == 409 and e.value.code == "duplicate_principal"
    with pytest.raises(HTTPError) as e:
        adm.get("/v1/entities/Person/p-c")
    assert e.value.status == 404  # nothing was written


def test_duplicate_principal_on_merge_update_rejected(ent):
    _cl, adm = ent
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Person/p-b",
                {"attrs": {"principal": "a.person"}, "merge": True})
    assert e.value.status == 409 and e.value.code == "duplicate_principal"
    assert adm.get("/v1/entities/Person/p-b")["attrs"]["principal"] == "b.person"


def test_same_principal_in_other_tenant_allowed(ent):
    cl, _adm = ent
    other = cl.token("globex", ["tenant_admin"], "admin.globex")
    # different ekey on purpose: same-ekey would be excluded by ekey<>? even
    # if the tenant filter were dropped, hiding a tenant-scope mutant
    out = other.put("/v1/entities/Person/p-a2", {"attrs": {"name": "A2", "principal": "a.person"}})
    assert out["attrs"]["principal"] == "a.person"
    third = cl.token("initech", ["tenant_admin"], "admin.initech")
    out = third.put("/v1/entities/Person/p-a3", {"attrs": {"name": "A3", "principal": "a.person"}})
    assert out["attrs"]["principal"] == "a.person"


def test_rewriting_own_principal_is_not_a_collision(ent):
    _cl, adm = ent
    out = adm.put("/v1/entities/Person/p-a",
                  {"attrs": {"name": "A renamed", "principal": "a.person"}})
    assert out["attrs"]["name"] == "A renamed"


def test_principal_with_like_wildcards_matches_exactly(ent):
    # A principal containing SQL wildcard characters must match literally:
    # 'a_person' must not collide with the existing 'a.person' via '_'/'%'.
    _cl, adm = ent
    adm.put("/v1/entities/Person/p-w", {"attrs": {"name": "W", "principal": "a_person"}})
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Person/p-w2", {"attrs": {"name": "W2", "principal": "a_person"}})
    assert e.value.code == "duplicate_principal"


# --- M-034: expression index exists and the lookup uses it (SQLite) ----------

def test_principal_expression_index_created_and_used(tmp_path):
    db = Database(str(tmp_path / "idx.db"))
    assert 5 in migrate(db, partitions=2)
    assert migrate(db, partitions=2) == []  # idempotent
    names = {r["name"] for r in db.query(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='entities'")}
    assert "ix_entities_person_principal" in names
    with db.tx() as c:
        for i in range(50):
            c.execute("INSERT INTO entities(entity_id, tenant_id, etype, ekey, attrs,"
                      " created_at, updated_at, version) VALUES (?,?,?,?,?,?,?,1)",
                      (f"ent_{i}", TENANT, "Person", f"p-{i}",
                       dumps({"name": f"P{i}", "principal": f"p{i}.person"}), 0, 0))
    from uao.enterprise.model import _PRINCIPAL_EXPR
    plan = db.query(
        "EXPLAIN QUERY PLAN SELECT ekey FROM entities WHERE tenant_id=? AND etype='Person'"
        f" AND ekey<>? AND {_PRINCIPAL_EXPR['sqlite']}=? ORDER BY ekey LIMIT 1",
        (TENANT, "p-new", "p49.person"))
    detail = " ".join(str(r.get("detail", "")) for r in plan)
    assert "ix_entities_person_principal" in detail, detail


# --- inline secrets in entity attrs: declared field and extension field ------

def test_inline_secret_in_entity_rejected(ent):
    _cl, adm = ent
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Person/p-s",
                {"attrs": {"name": "S", "principal": "s.person", "api_key": "whatever"}})
    assert e.value.status == 422 and e.value.code == "inline_secret_rejected"


def test_inline_secret_in_extension_field_rejected(ent):
    _cl, adm = ent
    fake = "sk-" + "a" * 24  # composed, never a literal credential shape in tree
    with pytest.raises(HTTPError) as e:
        adm.put("/v1/entities/Person/p-s",
                {"attrs": {"name": "S", "principal": "s.person", "_note": fake}})
    assert e.value.status == 422 and e.value.code == "inline_secret_rejected"


# --- duplicate capability: register path and register_many path ---------------

def test_duplicate_capability_key_refused():
    orch = Orchestrator()
    manifest = quick_manifest("cap-dup", operations=[{"name": "go"}])
    orch.register(manifest, lambda x: x)
    with pytest.raises(UAOError) as e:
        orch.register(manifest, lambda x: x)
    assert e.value.code == "duplicate_capability"


def test_duplicate_capability_via_register_many_refused():
    orch = Orchestrator()
    manifest = quick_manifest("cap-dup-many", operations=[{"name": "go"}])
    orch.registry.register_many([manifest], activate=True, factory=lambda x: x)
    with pytest.raises(UAOError) as e:
        orch.registry.register_many([manifest], activate=True, factory=lambda x: x)
    assert e.value.code == "duplicate_capability"


def test_same_principal_other_tenant_via_merge_update_allowed(ent):
    cl, _adm = ent
    other = cl.token("globex", ["tenant_admin"], "admin.globex")
    other.put("/v1/entities/Person/p-x", {"attrs": {"name": "X", "principal": "x.person"}})
    out = other.put("/v1/entities/Person/p-x",
                    {"attrs": {"principal": "a.person"}, "merge": True})
    assert out["attrs"]["principal"] == "a.person"


def test_malformed_person_attrs_do_not_wedge_index_or_lookup(tmp_path):
    """Raw-restore residue: a Person row with non-JSON attrs must not wedge
    V5 creation/maintenance or later Person writes (total expressions)."""
    db = Database(str(tmp_path / "bad.db"))
    migrate(db, partitions=2)
    with db.tx() as c:
        c.execute("DROP INDEX ix_entities_person_principal")
        c.execute("DELETE FROM schema_migrations WHERE version=5")
        c.execute("INSERT INTO entities(entity_id, tenant_id, etype, ekey, attrs,"
                  " created_at, updated_at, version) VALUES ('ent_bad',?,'Person','p-bad',"
                  "'not-json',0,0,1)", (TENANT,))
    assert migrate(db, partitions=2) == [5]  # index builds over the bad row
    with db.tx() as c:  # and index maintenance tolerates another bad row
        c.execute("INSERT INTO entities(entity_id, tenant_id, etype, ekey, attrs,"
                  " created_at, updated_at, version) VALUES ('ent_bad2',?,'Person','p-bad2',"
                  "'{broken',0,0,1)", (TENANT,))


def test_postgresql_lookup_takes_advisory_lock_first():
    """PG concurrency: free principal = no row to lock, so claimants of the
    same (tenant, principal) serialize on an advisory lock before lookup.
    No PG locally: fake cursor pins SQL order and the escaped parameter."""
    from uao.enterprise.model import _principal_owner
    calls = []

    class FakeCursor:
        dialect = "postgresql"

        def execute(self, sql, params=()):
            calls.append((sql, params))
            return self

        def one(self):
            return None

    assert _principal_owner(FakeCursor(), TENANT, "p-new", 'a"b.person', " FOR UPDATE") is None
    assert "pg_advisory_xact_lock" in calls[0][0]
    assert calls[0][1] == (TENANT, 'a"b.person')
    assert "substring(attrs from" in calls[1][0]
    assert calls[1][1] == (TENANT, "p-new", 'a\\"b.person')  # JSON-escaped capture form
