"""A238-C-002 (minimal RBAC): capability lifecycle ownership.

Before this fix any authenticated tenant could disable another tenant's
capability via ``POST /capabilities/{key}/state`` (200, manifest ``owner``
was the caller-declared label ``"local"``, and no event reached the
victim: registry events were attributed to tenant ``"default"``).

Model pinned here:

* Every capability has an authoritative ``owner_tenant`` bound at
  registration from the registrant's identity (the API token's tenant),
  never from the manifest's caller-declared ``owner`` label.
  Capabilities registered by trusted host code (built-ins, fleet loader,
  importer, ``register_many``) belong to tenant ``"default"`` unless the
  host provisions them for a tenant explicitly.
* A state change (or pin / factory rebind / health reset) by a non-owner
  tenant is refused 403 in the core registry, not only in HTTP; the
  capability is untouched and stays invocable.
* A refused attempt emits ``capability.state_change_denied`` audit
  events: one attributed to the owner tenant (visible in the victim's
  ``/events``) and one to the attempting tenant. Successful state
  changes are attributed to the owner tenant too.
* Re-registering a key -- or any new version of a ``capability_id`` --
  owned by another tenant is refused 403 (no version-shadowing hijack);
  the owner re-registering the same key keeps the duplicate error.
* A1378-C-001 supersedes the shared catalog: visibility/invocation are
  owner-or-explicitly-listed-or-operator-shared, fail-closed. A
  capability hidden from the attempting tenant answers a state change
  exactly as a missing key (404, no owner named, denied event to the
  owner only), matching the single-GET hiding; a visible-but-not-owned
  (e.g. operator-shared) capability is 403.
* Documented exception: in-process calls that pass no tenant
  (``tenant=None``) are the trusted host/operator path (importer gates,
  fleet loader, tests) -- host code already has full process access.
  The HTTP layer always passes the token's tenant.
"""
import asyncio
import json
import urllib.error
import urllib.request

import pytest

from uao import Orchestrator, quick_manifest
from uao.api import APIServer
from uao.core.registry import CapabilityRegistry
from uao.core.types import ErrorCategory, LifecycleState, UAOError

TOKENS = ["tok-a:alice:tenant-a:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-b:bob:tenant-b:read+invoke+capability:write+capability:activate+approval:decide+stats:read", "tok-local:local:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read"]


def _call(base, method, path, body=None, token=None):
    req = urllib.request.Request(
        base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


async def _serve(orch):
    srv = APIServer(orch, port=0, tokens=TOKENS)
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"

    async def call(*a, **kw):
        return await asyncio.to_thread(_call, base, *a, **kw)
    return srv, call


async def _events(call, token, type_prefix="capability"):
    code, body = await call("GET", f"/events?n=500&type={type_prefix}", token=token)
    assert code == 200
    return json.loads(body)["items"]


async def test_cross_tenant_disable_denied_404_and_victim_still_invocable():
    orch = Orchestrator()
    orch.register(quick_manifest("a-tool"), lambda s: s.upper(),
                  owner_tenant="tenant-a")
    srv, call = await _serve(orch)
    try:
        code, body = await call("POST", "/capabilities/a-tool@1.0.0/state",
                                {"to": "DISABLED", "reason": "sabotage"},
                                token="tok-b")
        # Hidden from tenant-b (A1378-C-001): answers as missing, no owner.
        assert code == 404, body
        assert "tenant-a" not in body
        # Untouched and still invocable by the owner.
        code, body = await call("GET", "/capabilities/a-tool@1.0.0", token="tok-a")
        rec = json.loads(body)
        assert rec["state"] == "ACTIVE" and rec["owner_tenant"] == "tenant-a"
        code, body = await call("POST", "/invoke",
                                {"capability": "a-tool", "input": "hi"},
                                token="tok-a")
        assert json.loads(body)["output"] == "HI"
        # Audit: the victim sees the denied attempt in its own /events;
        # the attempter's /events must not confirm the hidden capability.
        denied_a = [e for e in await _events(call, "tok-a")
                    if e["type"] == "capability.state_change_denied"]
        assert len(denied_a) == 1
        assert denied_a[0]["tenant"] == "tenant-a"
        assert denied_a[0]["subject"] == "a-tool@1.0.0"
        assert denied_a[0]["actor"] == "bob"
        assert denied_a[0]["data"]["attempted_by_tenant"] == "tenant-b"
        assert denied_a[0]["data"]["owner_tenant"] == "tenant-a"
        assert denied_a[0]["data"]["to"] == "DISABLED"
        denied_b = [e for e in await _events(call, "tok-b")
                    if e["type"] == "capability.state_change_denied"]
        assert denied_b == []
        # The owner can still disable its own capability, and that state
        # change is attributed to the owner tenant (not "default", and
        # not visible to tenant-b).
        code, _ = await call("POST", "/capabilities/a-tool@1.0.0/state",
                             {"to": "DISABLED", "reason": "maintenance"},
                             token="tok-a")
        assert code == 200
        changed_a = [e for e in await _events(call, "tok-a")
                     if e["type"] == "capability.state_changed"]
        assert changed_a and changed_a[-1]["tenant"] == "tenant-a"
        assert changed_a[-1]["data"]["to"] == "DISABLED"
        changed_b = [e for e in await _events(call, "tok-b")
                     if e["type"] == "capability.state_changed"]
        assert changed_b == []
    finally:
        await srv.stop()
        await orch.close()


async def test_api_registration_binds_owner_tenant_from_token_not_manifest():
    orch = Orchestrator()
    srv, call = await _serve(orch)
    try:
        man = quick_manifest("a-api-tool").to_dict()
        man["owner"] = "tenant-b"  # caller-declared label: must not bind ownership
        code, body = await call("POST", "/capabilities", {"manifest": man},
                                token="tok-a")
        assert code == 201, body
        rec = json.loads(body)
        assert rec["owner_tenant"] == "tenant-a"
        # B cannot move A's freshly registered capability; it is hidden
        # from B, so the refusal answers as missing (A1378-C-001).
        code, _ = await call("POST", "/capabilities/a-api-tool@1.0.0/state",
                             {"to": "QUARANTINED"}, token="tok-b")
        assert code == 404
        # B cannot re-register A's key, nor shadow the id with a new version.
        code, _ = await call("POST", "/capabilities", {"manifest": man},
                             token="tok-b")
        assert code == 403
        man2 = quick_manifest("a-api-tool", version="2.0.0").to_dict()
        code, _ = await call("POST", "/capabilities", {"manifest": man2},
                             token="tok-b")
        assert code == 403
        # The victim is told about the registration attempts.
        denied = [e for e in await _events(call, "tok-a")
                  if e["type"] == "capability.registration_denied"]
        assert len(denied) == 2
        assert all(e["data"]["attempted_by_tenant"] == "tenant-b" for e in denied)
        # Owner: same key is still the immutable-version duplicate error,
        # a new version of its own id registers fine, lifecycle works.
        code, _ = await call("POST", "/capabilities", {"manifest": man},
                             token="tok-a")
        assert code == 400
        code, body = await call("POST", "/capabilities", {"manifest": man2},
                                token="tok-a")
        assert code == 201 and json.loads(body)["owner_tenant"] == "tenant-a"
        code, _ = await call("POST", "/capabilities/a-api-tool@1.0.0/state",
                             {"to": "QUARANTINED"}, token="tok-a")
        assert code == 200
    finally:
        await srv.stop()
        await orch.close()


async def test_builtin_default_owned_shared_but_not_tenant_disableable():
    orch = Orchestrator()
    # Operator explicitly shares the built-in (A1378-C-001); without
    # shared=True it would be visible to tenant "default" only.
    orch.register(quick_manifest("upper"), lambda s: s.upper(), shared=True)
    srv, call = await _serve(orch)
    try:
        code, body = await call("GET", "/capabilities/upper@1.0.0", token="tok-b")
        assert json.loads(body)["owner_tenant"] == "default"
        # Operator-shared: B may invoke it...
        code, body = await call("POST", "/invoke",
                                {"capability": "upper", "input": "hi"},
                                token="tok-b")
        assert json.loads(body)["output"] == "HI"
        # ...but may not disable a capability it does not own.
        code, _ = await call("POST", "/capabilities/upper@1.0.0/state",
                             {"to": "DISABLED"}, token="tok-b")
        assert code == 403
        code, body = await call("POST", "/invoke",
                                {"capability": "upper", "input": "hi"},
                                token="tok-b")
        assert json.loads(body)["output"] == "HI"
        # The documented owner (tenant "default", e.g. loopback local) can.
        code, _ = await call("POST", "/capabilities/upper@1.0.0/state",
                             {"to": "DISABLED"}, token="tok-local")
        assert code == 200
    finally:
        await srv.stop()
        await orch.close()


def test_core_transition_ownership_enforced_in_registry():
    reg = CapabilityRegistry()
    rec = reg.register(quick_manifest("core-tool"), activate=True,
                       owner_tenant="tenant-a", actor="alice")
    assert rec.owner_tenant == "tenant-a" and rec.state is LifecycleState.ACTIVE
    with pytest.raises(UAOError) as exc:
        reg.transition(rec.key, LifecycleState.DISABLED, actor="bob",
                       tenant="tenant-b", reason="sabotage")
    # Hidden from tenant-b: answers as missing, naming no owner.
    assert exc.value.code == "capability_not_found"
    assert "tenant-a" not in exc.value.safe_message
    assert reg.get(rec.key).state is LifecycleState.ACTIVE
    with pytest.raises(UAOError):
        reg.disable(rec.key, actor="bob", tenant="tenant-b")
    with pytest.raises(UAOError):
        reg.pin("core-tool", "1.0.0", tenant="tenant-b")
    with pytest.raises(UAOError):
        reg.bind_factory(rec.key, lambda s: "hijacked", tenant="tenant-b")
    with pytest.raises(UAOError):
        reg.reset_health(rec.key, tenant="tenant-b")
    denied = [e for e in reg.events if e.type.endswith("_denied")]
    # Hidden from tenant-b (A1378-C-001): denied events go to the owner
    # only, per refused mutation (2 state changes + pin/bind/reset).
    assert {e.tenant for e in denied} == {"tenant-a"}
    assert len([e for e in denied if e.tenant == "tenant-a"]) == 5
    assert {e.data["action"] for e in denied} == {
        "state_change", "pin", "bind_factory", "reset_health"}
    # Owner path and the documented trusted-host exception (tenant=None)
    # both still work.
    reg.pin("core-tool", "1.0.0", tenant="tenant-a")
    reg.transition(rec.key, LifecycleState.DISABLED, actor="alice",
                   tenant="tenant-a")
    reg.transition(rec.key, LifecycleState.ACTIVE, actor="system")  # host path
    changed = [e for e in reg.events if e.type == "capability.state_changed"]
    assert changed and all(e.tenant == "tenant-a" for e in changed
                           if e.data.get("reason") != "trusted registration")


def test_core_registration_collision_and_version_shadow_denied():
    reg = CapabilityRegistry()
    reg.register(quick_manifest("owned"), owner_tenant="tenant-a", actor="alice")
    with pytest.raises(UAOError) as exc:  # same key, other tenant
        reg.register(quick_manifest("owned"), owner_tenant="tenant-b", actor="bob")
    assert exc.value.category is ErrorCategory.AUTHORIZATION
    with pytest.raises(UAOError) as exc:  # new version shadowing the id
        reg.register(quick_manifest("owned", version="9.9.9"),
                     owner_tenant="tenant-b", actor="bob")
    assert exc.value.category is ErrorCategory.AUTHORIZATION
    assert "owned@9.9.9" not in reg
    with pytest.raises(UAOError) as exc:  # owner, same key: duplicate, unchanged
        reg.register(quick_manifest("owned"), owner_tenant="tenant-a", actor="alice")
    assert exc.value.code == "duplicate_capability"
    rec = reg.register(quick_manifest("owned", version="2.0.0"),
                       owner_tenant="tenant-a", actor="alice")
    assert rec.owner_tenant == "tenant-a"
    denied = [e for e in reg.events
              if e.type == "capability.registration_denied"
              and e.tenant == "tenant-a"]
    assert len(denied) == 2
    # Built-in/local registration defaults to the documented owner.
    assert reg.register(quick_manifest("builtin")).owner_tenant == "default"
    n = reg.register_many([quick_manifest("bulk-1"), quick_manifest("bulk-2")],
                          activate=True, owner_tenant="tenant-a")
    assert n == 2 and reg.get("bulk-1@1.0.0").owner_tenant == "tenant-a"


async def test_hidden_restricted_capability_state_change_answers_404_like_missing():
    orch = Orchestrator()
    orch.register(quick_manifest("a-secret", permissions={"tenants": ["tenant-a"]}),
                  lambda s: s, owner_tenant="tenant-a")
    orch.register(quick_manifest("shared-ab",
                                 permissions={"tenants": ["tenant-a", "tenant-b"]}),
                  lambda s: s, owner_tenant="tenant-a")
    srv, call = await _serve(orch)
    try:
        # Hidden from tenant-b: GET is 404, and the state path must not
        # become an existence/owner oracle (403 naming tenant-a).
        code, _ = await call("GET", "/capabilities/a-secret@1.0.0", token="tok-b")
        assert code == 404
        code, body = await call("POST", "/capabilities/a-secret@1.0.0/state",
                                {"to": "DISABLED"}, token="tok-b")
        assert code == 404, body
        assert "tenant-a" not in body
        assert json.loads(body)["error"]["code"] == "capability_not_found"
        code_missing, body_missing = await call(
            "POST", "/capabilities/nope-tool@1.0.0/state",
            {"to": "DISABLED"}, token="tok-b")
        assert code_missing == 404
        assert json.loads(body_missing)["error"]["code"] == "capability_not_found"
        # Untouched; the owner still sees the denied attempt, the
        # attempter gets no copy that would confirm the capability.
        assert orch.registry.get("a-secret@1.0.0").state is LifecycleState.ACTIVE
        denied_a = [e for e in await _events(call, "tok-a")
                    if e["type"] == "capability.state_change_denied"
                    and e["subject"] == "a-secret@1.0.0"]
        assert len(denied_a) == 1
        assert denied_a[0]["data"]["attempted_by_tenant"] == "tenant-b"
        denied_b = [e for e in await _events(call, "tok-b")
                    if e["subject"] == "a-secret@1.0.0"]
        assert denied_b == []
        # Registering a shadow version of the hidden id is refused
        # without naming the owner (the refusal itself is inherent to
        # collision handling; the owner name is not).
        code, body = await call(
            "POST", "/capabilities",
            {"manifest": quick_manifest("a-secret", version="2.0.0").to_dict()},
            token="tok-b")
        assert code == 403 and "tenant-a" not in body
        denied_b = [e for e in await _events(call, "tok-b")
                    if e["subject"].startswith("a-secret")]
        assert denied_b == []
        # Visible to tenant-b but owned by tenant-a: plain 403.
        code, _ = await call("POST", "/capabilities/shared-ab@1.0.0/state",
                             {"to": "DISABLED"}, token="tok-b")
        assert code == 403
    finally:
        await srv.stop()
        await orch.close()
