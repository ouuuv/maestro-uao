"""Connector scaffolding (UAO-P04-011).

Generates a minimal, fail-closed custom-connector package: a manifest that
parses against the real capability schema, a ``Connector`` subclass whose
``invoke`` refuses until implemented, and a conformance test skeleton wired
to the P04-012 probes. Generation never registers a protocol, never writes
over existing files, and never embeds a credential value -- only an
``env:NAME`` auth-profile *reference* is accepted.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .core.manifest import parse_manifest
from .core.types import ErrorCategory, UAOError

_CAPABILITY_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,127}$")
_PROTOCOL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_OPERATION = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_AUTH_REF = re.compile(r"^env:[A-Z_][A-Z0-9_]{0,127}$")
_CLASS_NAME = re.compile(r"^[A-Z][A-Za-z0-9]{0,63}$")
_OWNER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")


def _invalid(message: str) -> UAOError:
    return UAOError(ErrorCategory.INVALID_INPUT, message, code="scaffold_invalid",
                    retryable=False)


def _class_name(capability_id: str) -> str:
    parts = re.split(r"[^a-z0-9]+", capability_id)
    name = "".join(p[:1].upper() + p[1:] for p in parts if p) + "Connector"
    if not _CLASS_NAME.fullmatch(name):  # pragma: no cover - id regex bounds this
        raise _invalid(f"cannot derive a class name from {capability_id!r}")
    return name


def render_connector_scaffold(
    capability_id: str,
    *,
    protocol: str,
    operations: list[str] | tuple[str, ...] = ("run",),
    kind: str = "tool",
    owner: str = "local",
    auth_profile: str | None = None,
) -> dict[str, str]:
    """Return ``{relative_path: content}`` for a new connector package.

    The manifest is validated with :func:`parse_manifest` before anything is
    returned, so a scaffold that the platform would reject is never emitted.
    """
    if not _CAPABILITY_ID.fullmatch(capability_id):
        raise _invalid(f"capability_id {capability_id!r} does not match the manifest pattern")
    if not _PROTOCOL.fullmatch(protocol):
        raise _invalid(f"protocol {protocol!r} does not match the protocol-name pattern")
    ops = list(operations)
    if not ops or len(set(ops)) != len(ops) or not all(_OPERATION.fullmatch(o) for o in ops):
        raise _invalid("operations must be non-empty, unique, lowercase identifiers")
    if auth_profile is not None and not _AUTH_REF.fullmatch(auth_profile):
        raise _invalid("auth_profile must be an env:NAME reference, never a credential value")
    if not _OWNER.fullmatch(owner):
        raise _invalid("owner must be a plain identifier (letters, digits, . _ @ -)")

    manifest: dict[str, Any] = {
        "manifest_version": "1.0",
        "capability_id": capability_id,
        "name": capability_id,
        "description": f"Custom connector for {capability_id} (scaffold: describe me).",
        "kind": kind,
        "version": "0.1.0",
        "publisher": owner,
        "source": {"type": "internal"},
        "protocol": protocol,
        "operations": [
            {"name": op, "input_schema": {"type": "object"},
             "output_schema": {"type": "object"}, "idempotent": False,
             "timeout_seconds": 30}
            for op in ops
        ],
        "permissions": {},
        "resource_limits": {},
        "risk_class": "low",
        "owner": owner,
        "auth_profile": auth_profile,
    }
    parse_manifest(manifest)  # fail closed: never emit an unparseable manifest

    cls = _class_name(capability_id)
    ops_literal = ", ".join(repr(op) for op in ops)
    connector_py = f'''"""Custom connector for {capability_id!r} (UAO-P04-011 scaffold).

Implement ``invoke`` for each declared operation, then run the generated
conformance test. Registration is explicit and fail-closed: import this
module and call ``register_protocol({cls})`` from trusted host code only --
generating or importing this file registers nothing by itself.
"""
from __future__ import annotations

from typing import Any

from uao.adapters.base import Connector
from uao.core.types import ErrorCategory, InvocationContext, UAOError

OPERATIONS = ({ops_literal},)


class {cls}(Connector):
    protocols = ({protocol!r},)

    async def invoke(self, operation: str, input: Any, ctx: InvocationContext) -> Any:
        if operation not in OPERATIONS:
            raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                           f"unknown operation {{operation!r}}",
                           code="unsupported_operation", retryable=False)
        # TODO: implement. Resolve credentials only via self.secrets.resolve(
        # self.manifest.auth_profile); never log or return a credential value.
        raise UAOError(ErrorCategory.UNSUPPORTED_OPERATION,
                       "connector scaffold is not implemented yet",
                       code="not_implemented", retryable=False)
'''
    test_py = f'''"""Conformance skeleton for {capability_id!r} (UAO-P04-011/P04-012).

Replace the placeholder case with a real input/expected-output pair once
``invoke`` is implemented; the probes (validate_config/health/discover)
must pass before any invoke case runs.
"""
import asyncio
import json

import pytest
from pathlib import Path

from uao.core.manifest import parse_manifest
from uao.core.registry import CapabilityRegistry
from uao.adapters.base import register_protocol
from uao.testing import ContractCase, contract_test

from connector import {cls}

HERE = Path(__file__).parent


def test_manifest_parses_and_probes_pass():
    manifest = parse_manifest(json.loads((HERE / "manifest.json").read_text()))
    conn = {cls}(manifest)
    # Explicit checks, not assertion statements: these probes must
    # also fail under python -O, where assertions are stripped.
    problems = asyncio.run(conn.validate_config())
    if problems != []:
        raise AssertionError(f"validate_config reported {{problems!r}}")
    health = asyncio.run(conn.health())
    if health["status"] != "unknown":  # no healthcheck implemented
        raise AssertionError(f"unexpected health status {{health!r}}")
    discovered = asyncio.run(conn.discover())
    if discovered["capability_id"] != manifest.capability_id:
        raise AssertionError(f"discovered capability {{discovered!r}}")
    if discovered["operations"] != list(manifest.operations):
        raise AssertionError(f"discovered operations {{discovered!r}}")


@pytest.mark.xfail(reason="scaffold not implemented yet: replace the placeholder "
                          "case with a real one and remove this marker", strict=True)
def test_contract():
    manifest = parse_manifest(json.loads((HERE / "manifest.json").read_text()))
    register_protocol({cls})
    registry = CapabilityRegistry()
    registry.register(manifest)
    # TODO: one real case per operation, e.g.
    # ContractCase({ops[0]!r}, {{"...": "..."}}, expect_output={{...}})
    report = asyncio.run(contract_test(
        registry, manifest.key,
        [ContractCase({ops[0]!r}, {{}}, expect_output={{"TODO": "real expected output"}})]))
    if not report.ok:
        raise AssertionError(report.failed)
'''
    readme = f"""# {capability_id} connector (scaffold)

Generated by `uao.scaffold.render_connector_scaffold` (UAO-P04-011).

1. Describe the capability in `manifest.json` (schemas, risk class,
   permissions, resource limits). Credentials are references only
   (`auth_profile: env:NAME`), never values.
2. Implement `invoke` in `connector.py` for: {", ".join(ops)}.
3. Replace the placeholder case in `test_connector.py` and run it; the
   P04-012 probes must pass before invoke cases run.
4. Register explicitly from trusted host code:
   `register_protocol({cls})`. Nothing is auto-activated.
"""
    return {
        "manifest.json": json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        "connector.py": connector_py,
        "test_connector.py": test_py,
        "README.md": readme,
    }


def write_connector_scaffold(dest: str | Path, capability_id: str, **kwargs: Any) -> list[Path]:
    """Write a scaffold under ``dest``; refuse to overwrite anything.

    All target paths are checked before the first write, so a refusal
    leaves the destination untouched.
    """
    files = render_connector_scaffold(capability_id, **kwargs)
    root = Path(dest)
    targets = {root / rel: content for rel, content in files.items()}
    existing = [str(p) for p in targets if p.exists() or p.is_symlink()]
    if existing:
        raise _invalid(f"refusing to overwrite existing file(s): {', '.join(sorted(existing))}")
    root.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for path, content in targets.items():
        # O_EXCL: atomic no-overwrite, and a symlink at the target is refused
        # rather than followed (the exists() pre-check above is only for a
        # clean error message listing every conflict at once).
        try:
            with open(path, "x", encoding="utf-8") as fh:
                fh.write(content)
        except FileExistsError:
            raise _invalid(f"refusing to overwrite existing file: {path}") from None
        written.append(path)
    return written
