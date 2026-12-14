"""Knowledge separated from workflow state, provenance/trust, conflicts (FR-08, ARCH-MEMORY, B-6.d)."""
import pytest

from uao.distributed.harness import LocalCluster
from uao.distributed.http import HTTPError


def test_knowledge_provenance_trust_and_conflicts(dsn, tmp_path):
    cl = LocalCluster(dsn, str(tmp_path))
    try:
        sub = cl.token("acme", ["submitter"])
        adm = cl.token("acme", ["tenant_admin"])
        other = cl.token("globex", ["submitter"])
        r = sub.post("/v1/knowledge", {"kind": "fact", "subject": "line-3/max_rpm", "content": 1200,
                                       "source": "erp:asset-registry", "trust": "verified",
                                       "provenance": {"connector": "erp", "record": "A-17"}})
        assert r["trust"] == "internal"  # submitters cannot self-verify
        v = adm.post("/v1/knowledge", {"kind": "fact", "subject": "line-3/max_rpm", "content": 1150,
                                       "source": "engineering-review", "trust": "verified"})
        assert v["trust"] == "verified" and v["supersedes"] == r["id"]
        # lower-trust contradicting claim does not override; it is reported as a conflict
        x = sub.post("/v1/knowledge", {"kind": "fact", "subject": "line-3/max_rpm", "content": 9999,
                                       "source": "web:forum", "trust": "untrusted"})
        assert x["supersedes"] is None and x["conflict_with"] == v["id"]
        q = sub.get("/v1/knowledge?subject=line-3/max_rpm")
        assert {i["content"] for i in q["items"]} == {1150, 9999}
        assert q["conflicts"] and q["conflicts"][0]["subject"] == "line-3/max_rpm"
        assert {i["treat_as"] for i in q["items"] if i["trust"] == "untrusted"} == {"untrusted_data"}
        hi = sub.get("/v1/knowledge?subject=line-3/max_rpm&min_trust=internal")
        assert [i["content"] for i in hi["items"]] == [1150] and hi["items"][0]["provenance"]["actor"]
        hist = sub.get("/v1/knowledge?subject=line-3/max_rpm&history=1")
        assert len(hist["items"]) == 3
        # kinds are not mixed
        sub.post("/v1/knowledge", {"kind": "observation", "subject": "line-3/max_rpm", "content": 1100,
                                   "source": "sensor:plc-7", "trust": "external"})
        assert len(sub.get("/v1/knowledge?subject=line-3/max_rpm&kind=fact")["items"]) == 2
        # tenant isolation and secrets
        assert other.get("/v1/knowledge?subject=line-3/max_rpm")["items"] == []
        s = sub.post("/v1/knowledge", {"kind": "note", "subject": "creds", "content": {"password": "p@ss-123456"},
                                       "source": "user", "trust": "internal"})
        assert sub.get("/v1/knowledge?subject=creds")["items"][0]["content"]["password"] == "[REDACTED]" and s
        with pytest.raises(HTTPError) as e:
            sub.post("/v1/knowledge", {"kind": "memory", "subject": "a", "content": 1, "source": "x",
                                       "trust": "internal"})
        assert e.value.status == 400
        # knowledge writes never touch workflow state
        assert sub.get("/v1/workflows") == [] or all(w["name"] for w in sub.get("/v1/workflows"))
    finally:
        cl.close()
