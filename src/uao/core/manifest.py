"""Capability manifest parsing and validation (UAO-DOC-04 §5).

Rules enforced here:
* the manifest must match the capability-manifest schema;
* ``lifecycle_state`` supplied by an importer is ignored (the platform decides);
* raw secrets are rejected -- only ``auth_profile`` *references* are allowed;
* ``latest`` is never accepted as a pinned production version.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from .schema import validate
from .types import CapabilityKind, ErrorCategory, RiskClass, UAOError

MANIFEST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["manifest_version", "capability_id", "name", "description", "kind",
                 "version", "publisher", "source", "protocol", "operations",
                 "permissions", "resource_limits", "risk_class", "owner"],
    "properties": {
        "manifest_version": {"const": "1.0"},
        "capability_id": {"type": "string", "pattern": r"^[a-z0-9][a-z0-9._-]{2,127}$"},
        "name": {"type": "string", "minLength": 1, "maxLength": 160},
        "description": {"type": "string", "minLength": 1, "maxLength": 2000},
        "kind": {"enum": [k.value for k in CapabilityKind]},
        "version": {"type": "string", "minLength": 1, "maxLength": 80},
        "publisher": {"type": "string"},
        "source": {
            "type": "object", "required": ["type"],
            "properties": {"type": {"enum": ["git", "file", "registry", "url", "internal"]},
                           "repository": {"type": "string"}, "revision": {"type": "string"},
                           "digest": {"type": "string"}},
        },
        "protocol": {"type": "string", "minLength": 1},
        "entrypoint": {"type": ["object", "null"]},
        "endpoint": {"type": ["string", "null"]},
        "operations": {
            "type": "array", "minItems": 1,
            "items": {"type": "object", "required": ["name"],
                      "properties": {"name": {"type": "string", "minLength": 1},
                                     "input_schema": {"type": ["object", "boolean", "null"]},
                                     "output_schema": {"type": ["object", "boolean", "null"]},
                                     "idempotent": {"type": "boolean"},
                                     "timeout_seconds": {"type": "number", "exclusiveMinimum": 0}}},
        },
        "permissions": {"type": "object"},
        "resource_limits": {"type": "object"},
        "risk_class": {"enum": [r.value for r in RiskClass]},
        "license": {"type": ["string", "null"]},
        "dependencies": {"type": "array"},
        "healthcheck": {"type": ["object", "null"]},
        "owner": {"type": "string", "minLength": 1},
        "provenance": {"type": ["object", "null"]},
        "tags": {"type": "array", "items": {"type": "string"}},
        "auth_profile": {"type": ["string", "null"]},
        "cost": {"type": "object"},
        "config": {"type": "object"},
    },
}

_SECRET_KEYS = re.compile(r"(?i)(api[_-]?key|secret|password|passwd|private[_-]?key|access[_-]?token|bearer)")
_SECRET_VALUES = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{10,})")


def find_secrets(obj: Any, path: str = "$") -> list[str]:
    """Locate fields that look like raw credentials."""
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}"
            if isinstance(k, str) and _SECRET_KEYS.search(k) and isinstance(v, str) and v:
                hits.append(p)
            hits.extend(find_secrets(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hits.extend(find_secrets(v, f"{path}[{i}]"))
    elif isinstance(obj, str) and _SECRET_VALUES.search(obj):
        hits.append(path)
    return hits


@dataclass(slots=True)
class Operation:
    name: str
    input_schema: dict[str, Any] | bool | None = None
    output_schema: dict[str, Any] | bool | None = None
    idempotent: bool = False
    timeout_seconds: float = 30.0


@dataclass(slots=True)
class Manifest:
    capability_id: str
    name: str
    description: str
    kind: CapabilityKind
    version: str
    publisher: str
    protocol: str
    owner: str
    risk_class: RiskClass
    operations: dict[str, Operation]
    source: dict[str, Any] = field(default_factory=dict)
    entrypoint: dict[str, Any] | None = None
    endpoint: str | None = None
    permissions: dict[str, Any] = field(default_factory=dict)
    resource_limits: dict[str, Any] = field(default_factory=dict)
    license: str | None = None
    dependencies: list[Any] = field(default_factory=list)
    healthcheck: dict[str, Any] | None = None
    provenance: dict[str, Any] = field(default_factory=dict)
    tags: tuple[str, ...] = ()
    auth_profile: str | None = None
    cost: dict[str, Any] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)
    digest: str = ""

    @property
    def key(self) -> str:
        return f"{self.capability_id}@{self.version}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_version": "1.0", "capability_id": self.capability_id, "name": self.name,
            "description": self.description, "kind": self.kind.value, "version": self.version,
            "publisher": self.publisher, "source": self.source, "protocol": self.protocol,
            "entrypoint": self.entrypoint, "endpoint": self.endpoint,
            "operations": [{"name": o.name, "input_schema": o.input_schema,
                            "output_schema": o.output_schema, "idempotent": o.idempotent,
                            "timeout_seconds": o.timeout_seconds} for o in self.operations.values()],
            "permissions": self.permissions, "resource_limits": self.resource_limits,
            "risk_class": self.risk_class.value, "license": self.license,
            "dependencies": self.dependencies, "healthcheck": self.healthcheck,
            "owner": self.owner, "provenance": self.provenance, "tags": list(self.tags),
            "auth_profile": self.auth_profile, "cost": self.cost, "config": self.config,
        }


def canonical_digest(data: dict[str, Any]) -> str:
    blob = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def parse_manifest(data: dict[str, Any], *, allow_latest: bool = False) -> Manifest:
    """Validate a raw manifest mapping and build a :class:`Manifest`."""
    if not isinstance(data, dict):
        raise UAOError(ErrorCategory.INVALID_INPUT, "manifest must be a mapping")
    data = dict(data)
    data.pop("lifecycle_state", None)  # never trusted from the importer
    errors = validate(data, MANIFEST_SCHEMA)
    if errors:
        raise UAOError(ErrorCategory.INVALID_INPUT, "invalid manifest: " + "; ".join(errors[:5]),
                       code="manifest_invalid")
    secrets = find_secrets(data)
    if secrets:
        raise UAOError(ErrorCategory.SECURITY_BLOCK,
                       "manifest contains raw secrets at: " + ", ".join(secrets[:5]),
                       code="manifest_secret")
    if not allow_latest and data["version"].strip().lower() == "latest":
        raise UAOError(ErrorCategory.INVALID_INPUT, "'latest' is not a pinned version",
                       code="manifest_unpinned")
    ops: dict[str, Operation] = {}
    for op in data["operations"]:
        if op["name"] in ops:
            raise UAOError(ErrorCategory.INVALID_INPUT, f"duplicate operation {op['name']!r}")
        ops[op["name"]] = Operation(op["name"], op.get("input_schema"), op.get("output_schema"),
                                    bool(op.get("idempotent", False)),
                                    float(op.get("timeout_seconds", 30)))
    return Manifest(
        capability_id=data["capability_id"], name=data["name"], description=data["description"],
        kind=CapabilityKind(data["kind"]), version=data["version"], publisher=data["publisher"],
        protocol=data["protocol"], owner=data["owner"], risk_class=RiskClass(data["risk_class"]),
        operations=ops, source=data.get("source") or {}, entrypoint=data.get("entrypoint"),
        endpoint=data.get("endpoint"), permissions=data.get("permissions") or {},
        resource_limits=data.get("resource_limits") or {}, license=data.get("license"),
        dependencies=data.get("dependencies") or [], healthcheck=data.get("healthcheck"),
        provenance=data.get("provenance") or {}, tags=tuple(data.get("tags") or ()),
        auth_profile=data.get("auth_profile"), cost=data.get("cost") or {},
        config=data.get("config") or {}, digest=canonical_digest(data),
    )


def quick_manifest(capability_id: str, *, kind: str = "tool", version: str = "1.0.0",
                   operations: list[dict[str, Any]] | None = None, protocol: str = "python",
                   risk_class: str = "low", tags: list[str] | None = None,
                   **extra: Any) -> Manifest:
    """Convenience builder for programmatic / in-process capabilities."""
    data: dict[str, Any] = {
        "manifest_version": "1.0", "capability_id": capability_id,
        "name": extra.pop("name", capability_id), "description": extra.pop("description", capability_id),
        "kind": kind, "version": version, "publisher": extra.pop("publisher", "local"),
        "source": extra.pop("source", {"type": "internal"}), "protocol": protocol,
        "operations": operations or [{"name": "run"}], "permissions": extra.pop("permissions", {}),
        "resource_limits": extra.pop("resource_limits", {}), "risk_class": risk_class,
        "owner": extra.pop("owner", "local"), "tags": tags or [],
    }
    data.update(extra)
    return parse_manifest(data)
