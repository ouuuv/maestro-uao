"""Worker-local secret provider (Work ID UAO-X09-006, ADR-0028).

Task input never carries secret values: callers pass *references* (input keys ending in ``_ref``,
values ``secretref:<name>``). The control plane stores and forwards the reference unchanged; only the
worker that executes the task resolves it, lazily, when the handler asks for it
(``ctx.secret("api_key_ref")``). Resolution is governed by a worker-local policy file the task
cannot influence:

.. code-block:: json

    {"version": 1,
     "secrets": {
       "openai": {"file": "openai.key", "tenants": ["acme"], "capabilities": ["model.chat"]},
       "erp":    {"env": "UAO_SECRET_ERP", "tenants": ["acme", "beta"], "capabilities": ["erp.sync"]}}}

* A reference names a **logical secret**; the task cannot choose a file path or environment variable.
  ``file`` sources are relative to the secrets directory, must not escape it (``..``, absolute paths
  and symlinks are refused) and must not be readable by group/other. ``env`` sources must be named in
  the policy, so a task cannot read the worker's own environment.
* Each secret lists the tenants and capabilities allowed to use it explicitly (no wildcards).
  Anything else is denied (fail closed) with a non-retryable error.
* The policy file and the secrets directory must be owned by the worker user and not accessible to
  group/other, otherwise the provider refuses to start.
* Every decision is logged by name only (``uao.worker.secrets``); values are never logged. The worker
  scrubs every value revealed to a handler from its output, errors and checkpoints before they are
  buffered on disk or sent to the control plane.
* Values are read on each resolution, so a rotated file takes effect for the next task without a restart.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

log = logging.getLogger("uao.worker.secrets")

REF_PREFIX = "secretref:"
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_ENV = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
MAX_SECRET_BYTES = 64 * 1024


class SecretError(Exception):
    """Resolution refused or impossible. ``reason`` is a stable machine-readable code."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


class SecretPolicyError(ValueError):
    """The worker-local policy or secrets directory is unsafe or malformed; the worker must not start."""


@dataclass(frozen=True)
class SecretGrant:
    name: str
    source: str  # "file" | "env"
    locator: str
    tenants: frozenset[str]
    capabilities: frozenset[str]


def _private(path: Path, what: str) -> None:
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise SecretPolicyError(f"{what} must not be a symlink")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise SecretPolicyError(f"{what} must be owned by the worker user")
    if st.st_mode & 0o077:
        raise SecretPolicyError(f"{what} must not be accessible to group/other (chmod go-rwx)")


def _str_set(value: Any, field: str, name: str) -> frozenset[str]:
    if not isinstance(value, list) or not value or not all(isinstance(x, str) and x for x in value):
        raise SecretPolicyError(f"secret {name!r}: {field} must be a non-empty list of names")
    if any(x == "*" for x in value):
        raise SecretPolicyError(f"secret {name!r}: wildcard {field} are not allowed (least privilege)")
    return frozenset(value)


class SecretProvider:
    def __init__(self, policy_path: str, secrets_dir: str | None = None, *,
                 environ: Mapping[str, str] | None = None):
        self.policy_path = Path(policy_path)
        self.secrets_dir = Path(secrets_dir) if secrets_dir else self.policy_path.parent
        self._environ = os.environ if environ is None else environ
        self._lock = threading.Lock()
        self.stats = {"granted": 0, "denied": 0, "unavailable": 0}
        _private(self.policy_path, "secret policy file")
        _private(self.secrets_dir, "secrets directory")
        try:
            doc = json.loads(self.policy_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SecretPolicyError(f"secret policy unreadable: {type(exc).__name__}") from exc
        if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("secrets"), dict):
            raise SecretPolicyError("secret policy must be {\"version\": 1, \"secrets\": {...}}")
        self.grants: dict[str, SecretGrant] = {}
        for name, spec in doc["secrets"].items():
            if not isinstance(name, str) or not _NAME.match(name):
                raise SecretPolicyError(f"invalid secret name {name!r}")
            if not isinstance(spec, dict) or len({"file", "env"} & spec.keys()) != 1:
                raise SecretPolicyError(f"secret {name!r}: exactly one of file/env is required")
            unknown = set(spec) - {"file", "env", "tenants", "capabilities", "description"}
            if unknown:
                raise SecretPolicyError(f"secret {name!r}: unknown fields {sorted(unknown)}")
            if "file" in spec:
                loc = spec["file"]
                if not isinstance(loc, str) or not loc or os.path.isabs(loc) or ".." in Path(loc).parts:
                    raise SecretPolicyError(f"secret {name!r}: file must be a relative path inside the secrets dir")
                source = "file"
            else:
                loc = spec["env"]
                if not isinstance(loc, str) or not _ENV.match(loc):
                    raise SecretPolicyError(f"secret {name!r}: env must be an upper-case variable name")
                source = "env"
            self.grants[name] = SecretGrant(name, source, loc, _str_set(spec.get("tenants"), "tenants", name),
                                            _str_set(spec.get("capabilities"), "capabilities", name))

    # ------------------------------------------------------------------ resolution
    def _count(self, key: str) -> None:
        with self._lock:
            self.stats[key] += 1

    def _deny(self, reason: str, message: str, **ctx: Any) -> SecretError:
        self._count("unavailable" if reason == "unavailable" else "denied")
        log.warning("secret %s: %s %s", reason, message, ctx)
        return SecretError(reason, message)

    def resolve(self, ref: Any, *, tenant_id: str, capability: str, task_id: str = "") -> str:
        audit = {"tenant": tenant_id, "capability": capability, "task": task_id}
        if not isinstance(ref, str) or not ref.startswith(REF_PREFIX):
            raise self._deny("unsupported_ref", "secret reference must look like secretref:<name>", **audit)
        name = ref[len(REF_PREFIX):]
        grant = self.grants.get(name) if _NAME.match(name) else None
        if grant is None:
            raise self._deny("unknown_secret", f"secret {name[:64]!r} is not provisioned on this worker", **audit)
        if tenant_id not in grant.tenants:
            raise self._deny("tenant_denied", f"tenant may not use secret {name!r}", secret=name, **audit)
        if capability not in grant.capabilities:
            raise self._deny("capability_denied", f"capability may not use secret {name!r}", secret=name, **audit)
        value = self._read(grant, audit)
        self._count("granted")
        log.info("secret granted %s", {"secret": name, **audit})
        return value

    def _read(self, grant: SecretGrant, audit: dict) -> str:
        if grant.source == "env":
            value = self._environ.get(grant.locator)
            if not value:
                raise self._deny("unavailable", f"secret {grant.name!r} is not set on this worker",
                                 secret=grant.name, **audit)
            return value
        base = self.secrets_dir.resolve()
        path = (self.secrets_dir / grant.locator)
        try:
            real = path.resolve(strict=True)
        except OSError:
            raise self._deny("unavailable", f"secret {grant.name!r} is not present on this worker",
                             secret=grant.name, **audit) from None
        if base not in real.parents:
            raise self._deny("unsafe_secret", f"secret {grant.name!r} escapes the secrets directory",
                             secret=grant.name, **audit)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            raise self._deny("unsafe_secret", f"secret {grant.name!r} could not be opened safely (symlink?)",
                             secret=grant.name, **audit) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or (
                    hasattr(os, "getuid") and st.st_uid != os.getuid()):
                raise self._deny("unsafe_secret", f"secret {grant.name!r} file must be a private regular file",
                                 secret=grant.name, **audit)
            data = os.read(fd, MAX_SECRET_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_SECRET_BYTES:
            raise self._deny("unsafe_secret", f"secret {grant.name!r} is too large", secret=grant.name, **audit)
        value = data.decode("utf-8").rstrip("\r\n")
        if not value:
            raise self._deny("unavailable", f"secret {grant.name!r} is empty", secret=grant.name, **audit)
        return value


def scrub(value: Any, revealed: set[str] | frozenset[str]) -> tuple[Any, int]:
    """Replace every revealed secret value inside ``value`` (recursively); return (clean, replacements)."""
    if not revealed:
        return value, 0
    secrets = sorted((s for s in revealed if s), key=len, reverse=True)

    def walk(v: Any) -> tuple[Any, int]:
        if isinstance(v, str):
            n = 0
            for s in secrets:
                if s in v:
                    n += v.count(s)
                    v = v.replace(s, "[REDACTED]")
            return v, n
        if isinstance(v, dict):
            out, total = {}, 0
            for k, x in v.items():
                ck, n1 = walk(k) if isinstance(k, str) else (k, 0)
                cx, n2 = walk(x)
                out[ck] = cx
                total += n1 + n2
            return out, total
        if isinstance(v, (list, tuple)):
            items = [walk(x) for x in v]
            return [x for x, _ in items], sum(n for _, n in items)
        return v, 0

    return walk(value)
