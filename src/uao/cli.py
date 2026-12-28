"""``uao`` command line.

  uao validate MANIFEST.json            validate a capability manifest
  uao serve [--fleet fleet.json] [--db uao.db] [--host H] [--port P]
  uao run PLAN.json [--fleet fleet.json] [--inputs '{...}']
  uao import PATH --actor NAME [--root DIR]
  uao bench [--capabilities N] [--agents N] [--invocations N]

Distributed runtime (UAO-X05-002, ADR-0023)::

  uao control-plane ...        run a control-plane replica   (= python -m uao.distributed.controlplane)
  uao worker ...               run a worker node             (= python -m uao.distributed.worker)
  uao backup create|restore|verify --dsn DSN --dir DIR
  uao health|whoami|cluster    [--cp URL] [--token-file F]
  uao nodes list|drain         uao workflows submit|list|get|wait|cancel|pause|resume
  uao tasks get|reconcile      uao approvals list|decide     uao audit list|verify
  uao dlq list|replay          uao tokens create             uao enrollment create
  uao quotas set

Admin commands call the control-plane API with the given token (UAO_CP, UAO_TOKEN_FILE); see
``uao <command> --help`` and docs/INSTALL.md.

A *fleet* file lists capabilities to load at start-up::

  {"capabilities": [
     {"manifest": {...}, "factory": "package.module:callable", "activate": true},
     {"manifest_file": "manifests/search.json"}
  ]}
"""
from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import sys
from pathlib import Path
from typing import Any

from .core.manifest import parse_manifest
from .core.orchestrator import Orchestrator
from .core.store import MemoryStore, SQLiteStore
from .core.types import UAOError


def _load_obj(spec: str) -> Any:
    mod, _, attr = spec.partition(":")
    obj: Any = importlib.import_module(mod)
    for part in attr.split("."):
        obj = getattr(obj, part)
    return obj


def _read(path: str) -> Any:
    p = Path(path)
    text = p.read_text()
    if p.suffix in (".yaml", ".yml"):
        import yaml
        return yaml.safe_load(text)
    return json.loads(text)


def load_fleet(orch: Orchestrator, path: str) -> int:
    base = Path(path).parent
    data = _read(path)
    n = 0
    for item in data.get("capabilities", []):
        raw = item.get("manifest") or _read(str(base / item["manifest_file"]))
        factory = _load_obj(item["factory"]) if item.get("factory") else None
        # Fleet file is operator-authored: ``shared``/``owner_tenant``
        # here are the operator's provisioning decision (A1378-C-001),
        # never read from the manifest itself.
        orch.registry.register(parse_manifest(raw), factory=factory, activate=item.get("activate", True),
                               actor="fleet-loader",
                               owner_tenant=item.get("owner_tenant", "default"),
                               shared=item.get("shared", False))
        n += 1
    return n


def _orch(args: argparse.Namespace) -> Orchestrator:
    import os
    from .core.orchestrator import OrchestratorConfig
    store = SQLiteStore(args.db) if getattr(args, "db", None) else MemoryStore()
    # Operator network policy (A1378-C-002): exact host:port entries from
    # --allow-network-host and/or UAO_OPERATOR_NETWORK_ALLOW (comma list).
    entries = list(getattr(args, "allow_network_host", None) or ())
    entries += [e.strip() for e in
                os.environ.get("UAO_OPERATOR_NETWORK_ALLOW", "").split(",") if e.strip()]
    orch = Orchestrator(store=store, config=OrchestratorConfig(
        operator_network_allow=tuple(entries)))
    if getattr(args, "fleet", None):
        n = load_fleet(orch, args.fleet)
        print(f"loaded {n} capabilities from {args.fleet}", file=sys.stderr)
    return orch


async def _serve(args: argparse.Namespace) -> None:
    from .api.server import APIServer
    orch = _orch(args)
    srv = APIServer(orch, args.host, args.port, allow_anonymous=args.allow_anonymous,
                    tokens_file=args.tokens_file,
                    allow_insecure_token_file_permissions=(
                        True if args.allow_insecure_token_file_permissions else None))
    await srv.start()
    print(f"maestro-uao listening on http://{srv.host}:{srv.port}", file=sys.stderr)

    async def housekeeping() -> None:
        while True:
            await asyncio.sleep(30)
            await orch.maintenance()
    hk = asyncio.create_task(housekeeping())
    try:
        await asyncio.Event().wait()
    finally:
        hk.cancel()
        await srv.stop()
        await orch.close()


async def _run(args: argparse.Namespace) -> int:
    orch = _orch(args)
    run = await orch.run(_read(args.plan), inputs=json.loads(args.inputs or "{}"))
    print(json.dumps(run.to_dict(include_plan=False), indent=2, default=str, ensure_ascii=False))
    await orch.close()
    return 0 if run.status.value == "SUCCEEDED" else 1


# Long-running services keep their own argument parsers; ``uao <name> ...`` forwards verbatim.
DELEGATES = {
    "control-plane": ("uao.distributed.controlplane", "run a control-plane replica"),
    "worker": ("uao.distributed.worker", "run a worker node"),
    "backup": ("uao.distributed.backup", "create, restore or verify a state-store backup"),
}


def _delegate(name: str, rest: list[str]) -> int:
    mod = importlib.import_module(DELEGATES[name][0])
    return int(mod.main(rest) or 0)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] in DELEGATES:
        return _delegate(argv[0], argv[1:])
    from . import admin_cli
    ap = argparse.ArgumentParser("uao", description="Maestro UAO orchestrator", allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="services: " + "; ".join(f"uao {k} --help ({v[1]})"
                                                                 for k, v in DELEGATES.items()))
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, (_, help_) in DELEGATES.items():
        sub.add_parser(name, help=help_, add_help=False)  # listed in --help; handled above
    v = sub.add_parser("validate")
    v.add_argument("manifest")
    s = sub.add_parser("serve")
    s.add_argument("--fleet")
    s.add_argument("--db")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8700)
    s.add_argument("--allow-anonymous", action="store_true",
                   help="explicitly allow anonymous API access on a non-loopback host")
    s.add_argument("--allow-insecure-token-file-permissions", action="store_true",
                   help="start even if the tokens file is group/world-accessible "
                        "(default: refuse startup; the file holds bearer tokens)")
    s.add_argument("--allow-network-host", action="append", metavar="HOST:PORT",
                   help="operator policy: exact host:port a capability may reach on a "
                        "private address or non-standard port when its manifest "
                        "requests allow_private (repeatable; A1378-C-002)")
    s.add_argument("--tokens-file",
                   help="file of API token entries (token:actor:tenant[;exp=<unix>], "
                        "one per line), re-read on change for no-downtime rotation; "
                        "equivalent to UAO_API_TOKENS_FILE")
    r = sub.add_parser("run")
    r.add_argument("plan")
    r.add_argument("--fleet")
    r.add_argument("--db")
    r.add_argument("--inputs")
    r.add_argument("--allow-network-host", action="append", metavar="HOST:PORT",
                   help="operator host:port network policy (see serve)")
    i = sub.add_parser("import")
    i.add_argument("path")
    i.add_argument("--actor", required=True)
    i.add_argument("--root")
    b = sub.add_parser("bench")
    b.add_argument("--capabilities", type=int, default=1_000_000)
    b.add_argument("--agents", type=int, default=1_000_000)
    b.add_argument("--invocations", type=int, default=200_000)
    admin_cli.add_parsers(sub)
    args = ap.parse_args(argv)
    if args.cmd in admin_cli.HANDLERS:
        return admin_cli.run(args)

    try:
        if args.cmd == "validate":
            m = parse_manifest(_read(args.manifest))
            print(json.dumps({"valid": True, "key": m.key, "digest": m.digest}))
            return 0
        if args.cmd == "serve":
            try:
                asyncio.run(_serve(args))
            except ValueError as e:  # e.g. non-loopback bind without tokens (C-001)
                print(json.dumps({"error": str(e)}), file=sys.stderr)
                return 2
            return 0
        if args.cmd == "run":
            return asyncio.run(_run(args))
        if args.cmd == "import":
            from .core.registry import CapabilityRegistry
            from .importer import Importer
            rep = Importer(CapabilityRegistry(), args.root).import_path(args.path, actor=args.actor)
            print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
            return 1 if rep.blocking else 0
        if args.cmd == "bench":
            sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
            from scale import run_all  # type: ignore[import-not-found]
            asyncio.run(run_all(args.capabilities, args.agents, args.invocations))
            return 0
    except UAOError as e:
        print(json.dumps({"error": e.info().to_dict()}), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
