"""A1378-M-028: property-style tests with the standard library only.

No hypothesis/atheris: adding a dependency is an owner decision, declared in
the PR body and not smuggled in. What is executable without it is seeded,
deterministic random testing: fixed seeds, bounded cases, invariants stated
as properties, and failure output that names the seed and case index so a
failure reproduces exactly. Declared limit vs hypothesis: no shrinking, no
coverage-guided generation, no stateful shrinking -- a failure here is a
reproducible case, not a minimal one.
"""
import copy
import random

import pytest

from uao.core.manifest import parse_manifest
from uao.core.types import UAOError
from uao.distributed.db import dumps, loads
from uao.distributed.harness import LocalCluster, fresh_database
from uao.distributed.http import HTTPError
from uao.enterprise.api import EnterpriseExtension

SEED = 1378_028


def _valid_manifest() -> dict:
    return {"manifest_version": "1.0", "capability_id": "prop.tool", "name": "prop",
            "description": "property test manifest", "kind": "tool", "version": "1.0.0",
            "publisher": "bench", "source": {"type": "internal"}, "protocol": "python",
            "operations": [{"name": "go", "idempotent": True, "timeout_seconds": 5}],
            "permissions": {}, "resource_limits": {}, "risk_class": "low", "owner": "bench"}


_JUNK = [None, True, 0, -1, 1e999, float("nan"), "", "x" * 500, [], {}, [None],
         {"nested": []}, "latest", "../../etc", "a b", "\x00", "💥", 2**80]


def test_parse_manifest_mutations_never_crash_unclassified():
    """Property: any mutation either parses to a sane Manifest or raises
    UAOError -- never an unclassified exception escaping the parser."""
    rng = random.Random(SEED)
    base = _valid_manifest()
    parsed = rejected = 0
    for case in range(400):
        data = copy.deepcopy(base)
        for _ in range(rng.randint(1, 3)):
            key = rng.choice(list(data))
            action = rng.choice(["replace", "delete", "replace"])
            if action == "delete":
                data.pop(key, None)
            else:
                data[key] = copy.deepcopy(rng.choice(_JUNK))
        try:
            manifest = parse_manifest(data)
        except UAOError:
            rejected += 1
            continue
        except Exception as exc:  # the property: classified errors only
            raise AssertionError(f"seed={SEED} case={case} unclassified {exc!r} for {data!r}") from exc
        parsed += 1
        assert manifest.capability_id and manifest.operations
        assert manifest.version.strip().lower() != "latest"
    assert parsed and rejected  # both sides of the property were exercised


def test_parse_manifest_valid_roundtrip_is_stable():
    manifest = parse_manifest(_valid_manifest())
    assert manifest.capability_id == "prop.tool"
    assert set(manifest.operations) == {"go"}


def _random_json(rng: random.Random, depth: int = 0):
    choices = ["none", "bool", "int", "float", "str"] + ([] if depth > 2 else ["list", "dict"])
    kind = rng.choice(choices)
    if kind == "none":
        return None
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "int":
        return rng.randint(-10**12, 10**12)
    if kind == "float":
        return rng.uniform(-1e6, 1e6)
    if kind == "str":
        return "".join(rng.choice("abc XYZ_-.%\"'\\💥") for _ in range(rng.randint(0, 20)))
    if kind == "list":
        return [_random_json(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {f"k{i}_{rng.randint(0, 999)}": _random_json(rng, depth + 1)
            for i in range(rng.randint(0, 4))}


def test_dumps_loads_roundtrip_property():
    """Property: strict-JSON dumps/loads is the identity on JSON values."""
    rng = random.Random(SEED + 1)
    for case in range(300):
        value = _random_json(rng)
        assert loads(dumps(value)) == value, f"seed={SEED + 1} case={case}"


def test_dumps_rejects_non_finite_and_non_json():
    for bad in (float("nan"), float("inf"), {"x": float("-inf")}, b"bytes", {1, 2}):
        with pytest.raises((ValueError, TypeError)):
            dumps(bad)


def test_distributed_http_rejects_non_finite_json_numbers(tmp_path):
    """Real distributed HTTP plane: NaN/Infinity/1e999 bodies are 400
    invalid_json, never inf floats reaching strict-JSON persistence.
    (The kernel API already guarded parse_float; the distributed plane
    guarded only parse_constant until this batch.)"""
    import urllib.error
    import urllib.request
    cl = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path))
    try:
        url = cl.urls[0] + "/v1/entities/Person/p-x"
        for body in (b'{"x": NaN}', b'{"x": Infinity}', b'{"x": 1e999}'):
            req = urllib.request.Request(url, data=body, method="PUT",
                                         headers={"Content-Type": "application/json"})
            with pytest.raises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(req, timeout=5)
            assert e.value.code == 400
            assert b"invalid_json" in e.value.read()
    finally:
        cl.close()


def test_principal_uniqueness_matches_oracle(tmp_path):
    """Stateful property: random Person writes agree with a dict oracle --
    a write succeeds iff its principal is free or already its own (M-034
    targeted lookup must preserve the old scan's semantics exactly)."""
    rng = random.Random(SEED + 2)
    cl = LocalCluster(fresh_database(None, str(tmp_path)), str(tmp_path),
                      extensions=[EnterpriseExtension])
    try:
        adm = cl.token("acme", ["tenant_admin"], "admin.acme")
        oracle: dict[str, str] = {}  # ekey -> principal
        for case in range(60):
            ekey = f"p-{rng.randint(0, 7)}"
            principal = f"person-{rng.randint(0, 5)}"
            holder = next((k for k, v in oracle.items() if v == principal), None)
            expect_ok = holder is None or holder == ekey
            try:
                adm.put(f"/v1/entities/Person/{ekey}",
                        {"attrs": {"name": ekey, "principal": principal}})
                ok = True
            except HTTPError as e:
                assert e.code == "duplicate_principal", f"case={case} {e.code}"
                ok = False
            assert ok == expect_ok, f"seed={SEED + 2} case={case} {ekey} {principal} oracle={oracle}"
            if ok:
                oracle[ekey] = principal
    finally:
        cl.close()
