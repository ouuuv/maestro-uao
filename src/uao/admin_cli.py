"""Administrative commands of the unified ``uao`` CLI (Work ID UAO-X05-002, ADR-0023).

Every command talks to the control-plane HTTP API, so the CLI never gets more authority than the
token it is given; authorization stays server-side (RBAC, tenant scope, audit).

Connection (flags or environment)::

  --cp URL[,URL...]   UAO_CP          control-plane URL(s); failover across replicas
  --token-file PATH   UAO_TOKEN_FILE  bearer token file (recommended)
                      UAO_TOKEN       bearer token from the environment (never accepted on argv)
  --ca/--cert/--key                   TLS CA bundle and mTLS client certificate

Output is JSON on stdout. Exit codes: 0 ok, 1 negative result (verification failed, workflow ended
non-SUCCEEDED, wait timed out), 2 usage/input error, 3 HTTP error from the API, 4 unreachable.
Tokens created by ``tokens create`` / ``enrollment create`` are written to ``--out`` with mode 0600
and are never printed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from .distributed.http import Client, HTTPError

GROUPS = ("health", "whoami", "cluster", "nodes", "workflows", "tasks", "approvals", "audit", "dlq",
          "tokens", "enrollment", "quotas", "persons", "tenants")
TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")  # workflow terminal states (service.py)


class UsageError(Exception):
    pass


def _connection(a: argparse.Namespace) -> Client:
    urls = [u.strip().rstrip("/") for u in (a.cp or os.environ.get("UAO_CP") or "").split(",") if u.strip()]
    if not urls:
        raise UsageError("no control plane: pass --cp URL or set UAO_CP")
    token = None
    path = a.token_file or os.environ.get("UAO_TOKEN_FILE")
    if path:
        try:
            token = Path(path).read_text(encoding="utf-8").strip()
        except OSError as e:
            raise UsageError(f"cannot read token file: {e.strerror}") from None
    elif os.environ.get("UAO_TOKEN"):
        token = os.environ["UAO_TOKEN"].strip()
    return Client(urls, token, ca=a.ca, cert=a.cert, key=a.key, timeout=a.timeout, retries=a.retries)


def _q(path: str, **params: Any) -> str:
    qs = {k: v for k, v in params.items() if v is not None}
    return path + ("?" + urllib.parse.urlencode(qs) if qs else "")


def _seg(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _read_json(path: str) -> Any:
    try:
        text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise UsageError(f"cannot read {path}: {e.strerror}") from None
    try:
        if path.endswith((".yaml", ".yml")):
            import yaml
            return yaml.safe_load(text)
        return json.loads(text)
    except ValueError as e:
        raise UsageError(f"{path}: invalid JSON: {e}") from None


def _write_secret(path: str, value: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite an existing secret
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(value)


def _without_token(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "token"}


def _wait(c: Client, wid: str, timeout: float, interval: float = 0.25) -> tuple[dict, bool]:
    end = time.monotonic() + timeout
    while True:
        wf = c.get(f"/v1/workflows/{_seg(wid)}")
        if wf.get("status") in TERMINAL:
            return wf, True
        if time.monotonic() >= end:
            return wf, False
        time.sleep(interval)


# ----------------------------------------------------------------------------- handlers
# Each handler returns (payload, exit_code).

def h_health(c: Client, a) -> tuple[Any, int]:
    health, ready = c.get("/healthz"), None
    try:
        ready = c.get("/readyz")
    except HTTPError as e:
        ready = {"ready": False, "status": e.status, "error": e.code}
    return {"health": health, "ready": ready}, 0 if ready.get("ready") else 1


def h_workflows(c: Client, a) -> tuple[Any, int]:
    if a.action == "submit":
        body = _read_json(a.file)
        if not isinstance(body, dict) or not isinstance(body.get("tasks"), list):
            raise UsageError("workflow file must be an object with a tasks list")
        wf = c.post("/v1/workflows", body)
        if not a.wait:
            return wf, 0
        wf, done = _wait(c, wf["workflow_id"], a.wait_timeout)
        return wf, 0 if done and wf["status"] == "SUCCEEDED" else 1
    if a.action == "list":
        return c.get(_q("/v1/workflows", status=a.status, limit=a.limit)), 0
    if a.action == "get":
        return c.get(f"/v1/workflows/{_seg(a.id)}"), 0
    if a.action == "wait":
        wf, done = _wait(c, a.id, a.wait_timeout)
        return wf, 0 if done and wf["status"] == "SUCCEEDED" else 1
    return c.post(f"/v1/workflows/{_seg(a.id)}/{a.action}", {"reason": a.reason or ""}), 0


def h_tasks(c: Client, a) -> tuple[Any, int]:
    if a.action == "get":
        return c.get(f"/v1/tasks/{_seg(a.id)}"), 0
    body = {"outcome": a.outcome, "note": a.note or ""}
    if a.output is not None:
        body["output"] = json.loads(a.output)
    return c.post(f"/v1/tasks/{_seg(a.id)}/reconcile", body), 0


def h_nodes(c: Client, a) -> tuple[Any, int]:
    if a.action == "list":
        return c.get(_q("/v1/nodes", tenant_id=a.tenant)), 0
    if a.action == "revoke":
        return c.post(f"/v1/admin/nodes/{_seg(a.id)}/revoke", {}), 0
    return c.post(f"/v1/admin/nodes/{_seg(a.id)}/drain", {}), 0


def h_approvals(c: Client, a) -> tuple[Any, int]:
    if a.action == "list":
        return c.get(_q("/v1/approvals", status=a.status)), 0
    body = {"decision": a.decision, "note": a.note or ""}
    if a.command_hash:
        body["command_hash"] = a.command_hash
    return c.post(f"/v1/approvals/{_seg(a.id)}/decide", body), 0


def h_audit(c: Client, a) -> tuple[Any, int]:
    if a.action == "list":
        return c.get(_q("/v1/audit", limit=a.limit, after=a.after)), 0
    res = c.get("/v1/audit/verify")
    return res, 0 if res.get("ok") else 1


def h_dlq(c: Client, a) -> tuple[Any, int]:
    if a.action == "list":
        return c.get(_q("/v1/dlq", status=a.status)), 0
    return c.post(f"/v1/dlq/{int(a.id)}/replay", {}), 0


def _read_private_key(path: str) -> dict:
    key = _read_json(path)
    if not isinstance(key, dict) or not key.get("d") or not key.get("n"):
        raise UsageError(f"{path}: not a person private key file (see persons keygen)")
    return key


def h_tokens(c: Client, a) -> tuple[Any, int]:
    if a.action == "revoke":
        return c.post(f"/v1/admin/tokens/{_seg(a.id)}/revoke", {}), 0
    if os.path.exists(a.out):
        raise UsageError(f"{a.out} exists; refusing to overwrite a credential")
    from .distributed import identity as identity_mod
    roles = [r for r in (a.roles or "").split(",") if r]
    attrs = json.loads(a.attrs) if a.attrs else {}
    body: dict[str, Any] = {"tenant_id": a.tenant, "principal": a.principal, "roles": roles, "attrs": attrs}
    if a.kind:
        body["kind"] = a.kind
    ttl_s = a.ttl
    if set(roles) & identity_mod.SAFETY_ROLES and ttl_s is None:
        ttl_s = identity_mod.SAFETY_TOKEN_DEFAULT_TTL_S
    if ttl_s is not None:
        body["ttl_s"] = ttl_s
    if a.person_id:
        body["person_id"] = a.person_id
        if not a.private_key:
            raise UsageError("person-bound/safety tokens need --private-key to sign the mint proof "
                             "(the key stays on this machine; only the signature is sent)")
        private = _read_private_key(a.private_key)
        stmt = {"action": "token.create", "tenant_id": a.tenant, "person_id": a.person_id,
                "principal": a.principal, "roles": sorted(roles), "attrs": attrs, "ttl_s": ttl_s}
        body["proof"] = identity_mod.new_proof(private, stmt)
    elif set(roles) & identity_mod.PROOF_REQUIRED_ROLES:
        raise UsageError("safety/approver roles need --person-id and --private-key "
                         "(person-held proof)")
    resp = c.post("/v1/admin/tokens", body)
    _write_secret(a.out, resp["token"])
    return dict(_without_token(resp), token_file=a.out), 0


def h_persons(c: Client, a) -> tuple[Any, int]:
    from .distributed import identity as identity_mod
    if a.action == "keygen":
        for path in (a.private_out, a.public_out):
            if os.path.exists(path):
                raise UsageError(f"{path} exists; refusing to overwrite a key")
        public, private = identity_mod.generate_keypair()
        _write_secret(a.private_out, json.dumps(private))
        Path(a.public_out).write_text(json.dumps(public), encoding="utf-8")
        n, e = identity_mod.parse_public_key(public)
        return {"fingerprint": identity_mod.key_fingerprint(n, e),
                "private_key_file": a.private_out, "public_key_file": a.public_out}, 0
    if a.action == "enroll":
        private = _read_private_key(a.private_key)
        public = {"kty": "RSA", "n": private["n"], "e": private["e"]}
        stmt = {"action": "person.enroll", "tenant_id": a.tenant, "person_id": a.person_id,
                "principal": a.principal, "public_key": public}
        body = {"tenant_id": a.tenant, "person_id": a.person_id, "principal": a.principal,
                "public_key": public, "proof": identity_mod.new_proof(private, stmt)}
        return c.post("/v1/admin/persons", body), 0
    return c.post(f"/v1/admin/persons/{_seg(a.person_id)}/disable", {"tenant_id": a.tenant}), 0


def h_tenants(c: Client, a) -> tuple[Any, int]:
    return c.post(f"/v1/admin/tenants/{_seg(a.tenant)}/{a.action}", {}), 0


def h_enrollment(c: Client, a) -> tuple[Any, int]:
    if a.action == "revoke":
        return c.post(f"/v1/admin/enrollment-tokens/{_seg(a.id)}/revoke", {}), 0
    if os.path.exists(a.out):
        raise UsageError(f"{a.out} exists; refusing to overwrite a credential")
    body = {"tenant_id": a.tenant, "pool": a.pool, "trust": a.trust, "ttl_s": a.ttl, "max_uses": a.max_uses}
    if a.labels:
        body["labels"] = json.loads(a.labels)
    resp = c.post("/v1/admin/enrollment-tokens", body)
    _write_secret(a.out, resp["token"])
    return dict(_without_token(resp), token_file=a.out), 0


def h_quotas(c: Client, a) -> tuple[Any, int]:
    quotas = json.loads(a.quotas)
    if not isinstance(quotas, dict):
        raise UsageError("quotas must be a JSON object")
    return c.post(f"/v1/admin/tenants/{_seg(a.tenant)}/quotas", quotas), 0


HANDLERS: dict[str, Callable[[Client, argparse.Namespace], tuple[Any, int]]] = {
    "health": h_health,
    "whoami": lambda c, a: (c.get("/v1/whoami"), 0),
    "cluster": lambda c, a: (c.get("/v1/cluster"), 0),
    "nodes": h_nodes, "workflows": h_workflows, "tasks": h_tasks, "approvals": h_approvals,
    "audit": h_audit, "dlq": h_dlq, "tokens": h_tokens, "enrollment": h_enrollment, "quotas": h_quotas,
    "persons": h_persons, "tenants": h_tenants,
}


# ----------------------------------------------------------------------------- parser

def add_parsers(sub: argparse._SubParsersAction) -> None:
    conn = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    g = conn.add_argument_group("connection")
    g.add_argument("--cp", help="control-plane URL(s), comma separated (env UAO_CP)")
    g.add_argument("--token-file", help="bearer token file (env UAO_TOKEN_FILE; or UAO_TOKEN)")
    g.add_argument("--ca", help="CA bundle for https")
    g.add_argument("--cert", help="client certificate (mTLS)")
    g.add_argument("--key", help="client key (mTLS)")
    g.add_argument("--timeout", type=float, default=10.0, help="per-request timeout seconds")
    g.add_argument("--retries", type=int, default=2, help="transport retries across replicas")

    # allow_abbrev=False everywhere: "--token X" must not silently become "--token-file X".
    class Leaves:
        """Sub-command group whose leaf commands all accept the connection options."""

        def __init__(self, action: argparse._SubParsersAction):
            self.action = action

        def add_parser(self, name: str, **kw: Any) -> argparse.ArgumentParser:
            return self.action.add_parser(name, parents=[conn], allow_abbrev=False, **kw)

    def group(name: str, help_: str) -> Leaves:
        p = sub.add_parser(name, help=help_, allow_abbrev=False)
        return Leaves(p.add_subparsers(dest="action", required=True))

    sub.add_parser("health", help="liveness and readiness of the control plane", parents=[conn], allow_abbrev=False)
    sub.add_parser("whoami", help="principal behind the token", parents=[conn], allow_abbrev=False)
    sub.add_parser("cluster", help="members, partitions and nodes summary", parents=[conn], allow_abbrev=False)

    n = group("nodes", "worker nodes")
    n.add_parser("list").add_argument("--tenant")
    n.add_parser("drain").add_argument("id")
    n.add_parser("revoke").add_argument("id")

    w = group("workflows", "submit and control workflows")
    s = w.add_parser("submit")
    s.add_argument("file", help="workflow JSON/YAML file, or - for stdin")
    s.add_argument("--wait", action="store_true", help="block until terminal; exit 1 unless SUCCEEDED")
    s.add_argument("--wait-timeout", type=float, default=300.0)
    ls = w.add_parser("list")
    ls.add_argument("--status")
    ls.add_argument("--limit", type=int, default=100)
    w.add_parser("get").add_argument("id")
    wt = w.add_parser("wait")
    wt.add_argument("id")
    wt.add_argument("--wait-timeout", type=float, default=300.0)
    for action in ("cancel", "pause", "resume"):
        x = w.add_parser(action)
        x.add_argument("id")
        x.add_argument("--reason")

    t = group("tasks", "inspect and reconcile tasks")
    t.add_parser("get").add_argument("id")
    r = t.add_parser("reconcile", help="resolve a task whose side effect is UNKNOWN")
    r.add_argument("id")
    r.add_argument("--outcome", required=True)
    r.add_argument("--note")
    r.add_argument("--output", help="JSON output to record")

    ap = group("approvals", "human approvals")
    ap.add_parser("list").add_argument("--status", default="PENDING")
    d = ap.add_parser("decide")
    d.add_argument("id")
    d.add_argument("decision", choices=["approve", "reject"])
    d.add_argument("--command-hash", help="hash of the exact command being approved (required for OT)")
    d.add_argument("--note")

    au = group("audit", "audit log")
    al = au.add_parser("list")
    al.add_argument("--limit", type=int, default=200)
    al.add_argument("--after", type=int, default=0)
    au.add_parser("verify", help="verify the hash chain; exit 1 if broken")

    dq = group("dlq", "dead letters")
    dq.add_parser("list").add_argument("--status", default="OPEN")
    dq.add_parser("replay").add_argument("id")

    tk = group("tokens", "API tokens")
    tc = tk.add_parser("create")
    tc.add_argument("--tenant", required=True)
    tc.add_argument("--principal", required=True)
    tc.add_argument("--roles", required=True, help="comma separated roles")
    tc.add_argument("--attrs", help="JSON attributes")
    tc.add_argument("--kind", choices=["human", "service"], help="service tokens need an svc: principal")
    tc.add_argument("--ttl", type=float, help="token lifetime seconds (safety roles: default 1d, max 7d)")
    tc.add_argument("--person-id", help="enrolled person_id (required for safety roles)")
    tc.add_argument("--private-key", help="person private key file; signs the mint proof locally")
    tc.add_argument("--out", required=True, help="file to write the token to (mode 0600, must not exist)")
    tk.add_parser("revoke").add_argument("id", help="public token_id to revoke")

    pe = group("persons", "enrolled persons (safety-role identity)")
    kg = pe.add_parser("keygen")
    kg.add_argument("--private-out", required=True, help="private key file (mode 0600, must not exist)")
    kg.add_argument("--public-out", required=True, help="public key file")
    enr = pe.add_parser("enroll")
    enr.add_argument("--tenant", required=True)
    enr.add_argument("--person-id", required=True)
    enr.add_argument("--principal", required=True)
    enr.add_argument("--private-key", required=True, help="signs proof of possession locally")
    dis = pe.add_parser("disable")
    dis.add_argument("--tenant", required=True)
    dis.add_argument("--person-id", required=True)

    tn = group("tenants", "tenant administration")
    tn.add_parser("disable").add_argument("tenant")
    tn.add_parser("enable").add_argument("tenant")

    en = group("enrollment", "worker enrollment tokens")
    ec = en.add_parser("create")
    ec.add_argument("--tenant", required=True)
    ec.add_argument("--pool", default="default")
    ec.add_argument("--trust", default="standard")
    ec.add_argument("--labels", help="JSON labels")
    ec.add_argument("--ttl", type=float, default=3600.0)
    ec.add_argument("--max-uses", type=int, default=1)
    ec.add_argument("--out", required=True, help="file to write the token to (mode 0600, must not exist)")
    en.add_parser("revoke").add_argument("id", help="public enrollment token_id to revoke")

    q = group("quotas", "tenant quotas")
    qs = q.add_parser("set")
    qs.add_argument("tenant")
    qs.add_argument("quotas", help="JSON object, e.g. {\"max_running\": 10}")


def run(a: argparse.Namespace) -> int:
    try:
        if a.cmd == "persons" and a.action == "keygen":
            payload, code = h_persons(None, a)  # local only: no control plane, no token
        else:
            client = _connection(a)
            payload, code = HANDLERS[a.cmd](client, a)
    except UsageError as e:
        print(json.dumps({"error": "usage", "message": str(e)}), file=sys.stderr)
        return 2
    except ValueError as e:  # malformed JSON argument
        print(json.dumps({"error": "usage", "message": f"invalid value: {e}"}), file=sys.stderr)
        return 2
    except HTTPError as e:
        print(json.dumps({"error": e.code, "status": e.status, "message": e.message}), file=sys.stderr)
        return 3
    except ConnectionError as e:
        print(json.dumps({"error": "unreachable", "message": str(e)}), file=sys.stderr)
        return 4
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    return code
