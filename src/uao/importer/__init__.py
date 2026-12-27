"""Import pipeline: incoming -> quarantine -> inspected -> tested -> approved -> active.

Importing **never executes** anything from the imported source. It copies files
into quarantine (no symlinks followed, size-capped), fingerprints them, scans for
secrets / risky hooks / licences / runtime indicators and produces a report.
Activation requires a passing contract test *and* an approver who is not the
importer (UAO-DOC-04 §4, §9).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.manifest import find_secrets, parse_manifest
from ..core.registry import CapabilityRegistry
from ..core.types import ErrorCategory, LifecycleState as L, UAOError, new_id

MANIFEST_NAMES = ("uao.json", "uao.yaml", "uao.yml", "capability.json", "capability.yaml", "capability.yml")
INDICATORS = {
    "pyproject.toml": "python", "setup.py": "python", "requirements.txt": "python",
    "package.json": "node", "go.mod": "go", "Cargo.toml": "rust", "pom.xml": "java",
    "build.gradle": "java", "Dockerfile": "container", "agent-card.json": "a2a",
    "openapi.json": "openapi", "openapi.yaml": "openapi", "openapi.yml": "openapi",
    "mcp.json": "mcp", "Gemfile": "ruby", "composer.json": "php", "CMakeLists.txt": "c/c++",
}
SENSITIVE_GLOBS = (".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", "*.p12", "*.pfx",
                   ".npmrc", ".pypirc", "credentials*", ".netrc", "*.kdbx")
SECRET_RX = re.compile(r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|"
                       r"-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{35})")
LICENSE_HINTS = {"Apache License": "Apache-2.0", "MIT License": "MIT", "GNU GENERAL PUBLIC LICENSE": "GPL",
                 "GNU LESSER GENERAL PUBLIC": "LGPL", "Mozilla Public License": "MPL-2.0",
                 "BSD 3-Clause": "BSD-3-Clause", "BSD 2-Clause": "BSD-2-Clause"}
RISKY_NODE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")


@dataclass
class ImportReport:
    import_id: str
    source: str
    actor: str
    digest: str = ""
    files: int = 0
    bytes: int = 0
    indicators: list[str] = field(default_factory=list)
    license: str | None = None
    findings: list[dict[str, str]] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)
    manifest_key: str | None = None
    state: str = "QUARANTINED"
    quarantine_path: str = ""

    @property
    def blocking(self) -> list[dict[str, str]]:
        return [f for f in self.findings if f["severity"] in ("high", "critical")]

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["blocking"] = self.blocking
        return d


class Importer:
    def __init__(self, registry: CapabilityRegistry, root: str | os.PathLike[str] | None = None, *,
                 max_bytes: int = 200 * 1024 * 1024, max_files: int = 50_000):
        self.registry = registry
        self.root = Path(root or tempfile.mkdtemp(prefix="uao-ecosystem-"))
        for d in ("incoming", "quarantine", "approved", "reports"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.max_files = max_files
        self.reports: dict[str, ImportReport] = {}

    # ------------------------------------------------------------- intake
    def import_path(self, src: str | os.PathLike[str], *, actor: str) -> ImportReport:
        src = Path(src)
        if not src.exists():
            raise UAOError(ErrorCategory.INVALID_INPUT, f"path not found: {src}", retryable=False)
        rep = ImportReport(new_id("imp_"), str(src), actor)
        dest = self.root / "quarantine" / rep.import_id
        self._copy_safely(src, dest, rep)
        return self._inspect(dest, rep)

    def import_git(self, url: str, revision: str, *, actor: str) -> ImportReport:
        if not re.fullmatch(r"[0-9a-f]{7,40}|v?[0-9][\w.\-]*", revision):
            raise UAOError(ErrorCategory.INVALID_INPUT, "git revision must be a commit SHA or version tag",
                           retryable=False)
        rep = ImportReport(new_id("imp_"), f"{url}@{revision}", actor)
        tmp = Path(tempfile.mkdtemp(prefix="uao-git-"))
        env = {"PATH": os.environ.get("PATH", ""), "GIT_TERMINAL_PROMPT": "0", "HOME": str(tmp)}
        try:
            subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
                            "clone", "--no-recurse-submodules", "--quiet", url, str(tmp / "src")],
                           check=True, env=env, timeout=300, capture_output=True)
            subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "checkout", "--quiet", revision],
                           cwd=tmp / "src", check=True, env=env, timeout=60, capture_output=True)
            commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp / "src", check=True, env=env,
                                    capture_output=True, text=True).stdout.strip()
            shutil.rmtree(tmp / "src" / ".git", ignore_errors=True)
            rep.source = f"{url}@{commit}"
            dest = self.root / "quarantine" / rep.import_id
            self._copy_safely(tmp / "src", dest, rep)
            return self._inspect(dest, rep)
        except subprocess.CalledProcessError as e:
            raise UAOError(ErrorCategory.PERMANENT_FAILURE, f"git import failed: {e.stderr[-300:]!r}",
                           retryable=False) from None
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _copy_safely(self, src: Path, dest: Path, rep: ImportReport) -> None:
        dest.mkdir(parents=True)
        root = src if src.is_dir() else src.parent
        paths = [src] if src.is_file() else sorted(src.rglob("*"))
        total = 0
        for p in paths:
            rel = p.relative_to(root)
            if p.is_symlink():
                rep.findings.append({"severity": "medium", "rule": "symlink",
                                     "detail": f"symlink not followed: {rel}"})
                continue
            if p.is_dir():
                continue
            if not p.is_file():
                rep.findings.append({"severity": "medium", "rule": "special-file", "detail": str(rel)})
                continue
            size = p.stat().st_size
            total += size
            rep.files += 1
            if rep.files > self.max_files or total > self.max_bytes:
                raise UAOError(ErrorCategory.SECURITY_BLOCK, "import exceeds size/file limits", retryable=False)
            out = dest / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, out)  # content only: no permissions/exec bits carried over
            if p.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
                rep.findings.append({"severity": "low", "rule": "executable",
                                     "detail": f"executable bit stripped: {rel}"})
            os.chmod(out, 0o440)
        rep.bytes = total
        rep.quarantine_path = str(dest)

    # ------------------------------------------------------------- inspection
    def _inspect(self, dest: Path, rep: ImportReport) -> ImportReport:
        h = hashlib.sha256()
        manifest_file: Path | None = None
        for p in sorted(dest.rglob("*")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(dest))
            data = p.read_bytes()
            h.update(rel.encode() + b"\0" + hashlib.sha256(data).digest())
            name = p.name
            if name in INDICATORS and INDICATORS[name] not in rep.indicators:
                rep.indicators.append(INDICATORS[name])
            if name in MANIFEST_NAMES and manifest_file is None:
                manifest_file = p
            if any(fnmatch.fnmatch(name, g) for g in SENSITIVE_GLOBS):
                rep.findings.append({"severity": "high", "rule": "sensitive-file", "detail": rel})
            if len(data) <= 2 * 1024 * 1024:
                text = data.decode(errors="ignore")
                if SECRET_RX.search(text):
                    rep.findings.append({"severity": "critical", "rule": "embedded-secret", "detail": rel})
                if rep.license is None and name.upper().startswith(("LICENSE", "COPYING")):
                    rep.license = next((v for k, v in LICENSE_HINTS.items() if k.lower() in text.lower()),
                                       "unknown")
                if name == "package.json":
                    try:
                        scripts = json.loads(text).get("scripts", {})
                        for s in RISKY_NODE_SCRIPTS:
                            if s in scripts:
                                rep.findings.append({"severity": "medium", "rule": "install-hook",
                                                     "detail": f"package.json '{s}' script (never run outside sandbox)"})
                    except (json.JSONDecodeError, AttributeError):
                        pass
                if name == "setup.py":
                    rep.findings.append({"severity": "medium", "rule": "install-hook",
                                         "detail": "setup.py executes code at build time"})
        rep.digest = "sha256:" + h.hexdigest()
        if rep.license is None:
            rep.unverified.append("license not detected")
        if manifest_file is None:
            rep.unverified.append("no UAO manifest found; an adapter or manifest must be authored")
        else:
            self._register_manifest(manifest_file, rep)
        if rep.blocking:
            rep.state = "REJECTED"
        self.reports[rep.import_id] = rep
        (self.root / "reports" / f"{rep.import_id}.json").write_text(json.dumps(rep.to_dict(), indent=2))
        return rep

    def _register_manifest(self, path: Path, rep: ImportReport) -> None:
        text = path.read_text()
        if path.suffix in (".yaml", ".yml"):
            try:
                import yaml  # optional dependency
            except ImportError:
                rep.unverified.append("PyYAML not installed; YAML manifest not parsed")
                return
            raw = yaml.safe_load(text)
        else:
            raw = json.loads(text)
        if isinstance(raw, dict) and find_secrets(raw):
            rep.findings.append({"severity": "critical", "rule": "manifest-secret", "detail": path.name})
            return
        try:
            raw = dict(raw)
            raw.setdefault("provenance", {})
            raw["provenance"] = {**(raw["provenance"] or {}), "source_digest": rep.digest,
                                 "import_id": rep.import_id, "source": rep.source}
            m = parse_manifest(raw)
        except UAOError as e:
            rep.findings.append({"severity": "high", "rule": "manifest-invalid", "detail": e.safe_message[:300]})
            return
        # Operator/host path (not HTTP-exposed): imported capabilities are
        # owned by tenant "default"; the gate transitions below are the
        # documented trusted-host exception (tenant=None), with the
        # lifecycle triple still separating registrar from approver.
        rec = self.registry.register(m, actor=rep.actor, owner_tenant="default")
        self.registry.transition(rec.key, L.QUARANTINED, actor=rep.actor, reason=rep.import_id)
        rep.manifest_key = rec.key
        if rep.blocking:
            self.registry.transition(rec.key, L.REJECTED, actor="importer",
                                     reason=f"{len(rep.blocking)} blocking findings")
            rep.state = "REJECTED"
        else:
            self.registry.transition(rec.key, L.INSPECTED, actor="importer", reason="scan clean")
            rep.state = "INSPECTED"

    # ------------------------------------------------------------- gates
    def mark_tested(self, key: str, *, evidence: str, actor: str) -> None:
        """Record a passing contract/sandbox test (see :func:`uao.testing.contract_test`)."""
        if not evidence:
            raise UAOError(ErrorCategory.INVALID_INPUT, "test evidence is required", retryable=False)
        # A1378-C-003: evidence is a server-issued record, not a string
        # citing the digest; the free text rides as the record's note.
        record = self.registry.record_evidence(key, "inspection", actor=actor,
                                               note=evidence[:2000])
        self.registry.transition(key, L.TESTED, actor=actor, reason=evidence,
                                 evidence_ref=record["record_id"])

    def approve(self, key: str, *, approver: str) -> None:
        rep = next((r for r in self.reports.values() if r.manifest_key == key), None)
        if rep and rep.actor == approver:
            raise PermissionError("the importer cannot approve their own import")
        note = f"import:{rep.import_id}" if rep else f"manual:{approver}"
        record = self.registry.record_evidence(key, "approval", actor=approver,
                                               note=note)
        self.registry.transition(key, L.APPROVED, actor=approver, reason="approved",
                                 approval_ref=record["record_id"])

    def activate(self, key: str, *, actor: str) -> None:
        self.registry.transition(key, L.ACTIVE, actor=actor, reason="activated")
