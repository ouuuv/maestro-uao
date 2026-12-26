#!/usr/bin/env python3
"""Release-package preparation check (completion item 7; no tag, no publish).

Builds the sdist and wheel from this tree, reviews their contents against
an explicit policy, writes SHA-256 digests, then installs **from the built
package itself** (wheel, then sdist) into a clean venv and runs the
``docs/INSTALL.md`` install-test smoke verbatim via
``tools/install_check.py --package``. Finally it emits an SBOM from the
wheel-installed environment (``tools/supply_chain.py sbom``).

This prepares evidence for an owner tag decision; it creates no tag,
publishes nothing, and signs nothing (channel/signing/tag timing are
owner decisions). Exit code 0 only if every stage passes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_wheel_contents(names: list[str]) -> list[str]:
    """Wheel policy: kernel + ui assets + entry point; no tests/evidence."""
    problems = []
    if not any(n == "uao/__init__.py" for n in names):
        problems.append("wheel missing uao/__init__.py")
    if not any(n.startswith("uao/ui/static/") and n.endswith(".js") for n in names):
        problems.append("wheel missing ui static assets (uao/ui/static/*.js)")
    if not any(n.endswith(".dist-info/entry_points.txt") for n in names):
        problems.append("wheel missing entry_points.txt (uao console script)")
    for prefix in ("tests/", "TEST_EVIDENCE/", "examples/", "docs/", "tools/"):
        if any(n.startswith(prefix) for n in names):
            problems.append(f"wheel must not contain {prefix}")
    return problems


def check_sdist_contents(names: list[str]) -> list[str]:
    """sdist policy: rebuildable tree per MANIFEST.in; no evidence/CI."""
    problems = []
    stripped = [n.split("/", 1)[1] if "/" in n else n for n in names]
    for required in ("pyproject.toml", "MANIFEST.in", "src/uao/__init__.py",
                     "docs/INSTALL.md", "README.md", "LICENSE"):
        if required not in stripped:
            problems.append(f"sdist missing {required}")
    for prefix in ("TEST_EVIDENCE/", ".github/"):
        if any(n.startswith(prefix) for n in stripped):
            problems.append(f"sdist must not contain {prefix}")
    return problems


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def build(out: Path) -> tuple[Path, Path]:
    """Build wheel + sdist into ``out`` with pip build isolation."""
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PIP_DISABLE_PIP_VERSION_CHECK="1")
    r = _run([sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(out), str(ROOT)],
             env=env, timeout=900)
    if r.returncode != 0:
        raise RuntimeError(f"wheel build failed:\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    # sdist via the PEP 517 backend in a throwaway venv that has setuptools,
    # so the result does not depend on the caller's environment
    with tempfile.TemporaryDirectory(prefix="uao-sdist-") as tmp:
        venv = Path(tmp) / "venv"
        r = _run([sys.executable, "-m", "venv", str(venv)], timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"venv creation failed:\n{r.stderr[-1000:]}")
        py = venv / "bin" / "python"
        r = _run([str(py), "-m", "pip", "install", "--quiet", "setuptools>=68"],
                  env=env, timeout=900)
        if r.returncode != 0:
            raise RuntimeError(f"setuptools install failed:\n{r.stderr[-2000:]}")
        code = ("from setuptools import build_meta; "
                f"print(build_meta.build_sdist({str(out)!r}))")
        r = _run([str(py), "-c", code], cwd=ROOT, env=env, timeout=900)
        if r.returncode != 0:
            raise RuntimeError(f"sdist build failed:\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    wheels = sorted(out.glob("*.whl"))
    sdists = sorted(out.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RuntimeError(f"expected one wheel and one sdist in {out}, got "
                           f"{[p.name for p in wheels + sdists]}")
    return wheels[0], sdists[0]


def smoke_from_package(package: Path, port: str) -> str:
    """INSTALL.md install-test blocks with UAO_SRC=<built package>."""
    r = _run([sys.executable, str(ROOT / "tools" / "install_check.py"),
              "--package", str(package), "--port", port], timeout=1200)
    if r.returncode != 0:
        raise RuntimeError(f"install smoke from {package.name} failed:\n{r.stdout[-4000:]}")
    return r.stdout


def sbom_from_wheel(wheel: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="uao-sbom-") as tmp:
        venv = Path(tmp) / "venv"
        r = _run([sys.executable, "-m", "venv", str(venv)], timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"venv creation failed:\n{r.stderr[-1000:]}")
        py = venv / "bin" / "python"
        env = dict(os.environ, PIP_DISABLE_PIP_VERSION_CHECK="1")
        r = _run([str(py), "-m", "pip", "install", "--quiet", "--no-deps", str(wheel)],
                  env=env, timeout=900)
        if r.returncode != 0:
            raise RuntimeError(f"wheel install for SBOM failed:\n{r.stderr[-2000:]}")
        r = _run([str(py), str(ROOT / "tools" / "supply_chain.py"), "sbom"],
                 env=env, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"sbom failed:\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
        return r.stdout


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="directory for dist artifacts + evidence")
    ap.add_argument("--port", default="8711", help="base port for install smokes")
    ap.add_argument("--skip-smoke", action="store_true",
                    help="build + contents + digests only (smoke is the default)")
    a = ap.parse_args(argv)
    out = Path(a.out).resolve()
    wheel, sdist = build(out)
    with zipfile.ZipFile(wheel) as z:
        wheel_names = z.namelist()
    with tarfile.open(sdist) as t:
        sdist_names = t.getnames()
    problems = check_wheel_contents(wheel_names) + check_sdist_contents(sdist_names)
    (out / "wheel-contents.txt").write_text("\n".join(sorted(wheel_names)) + "\n")
    (out / "sdist-contents.txt").write_text("\n".join(sorted(sdist_names)) + "\n")
    digests = {p.name: _sha256(p) for p in (wheel, sdist)}
    (out / "SHA256SUMS").write_text(
        "".join(f"{d}  {n}\n" for n, d in sorted(digests.items())))
    report = {"wheel": wheel.name, "sdist": sdist.name, "sha256": digests,
              "wheel_files": len(wheel_names), "sdist_files": len(sdist_names),
              "content_problems": problems, "smoke": {}, "sbom": None}
    if problems:
        print(json.dumps(report, indent=2))
        return 1
    if not a.skip_smoke:
        for i, pkg in enumerate((wheel, sdist)):
            text = smoke_from_package(pkg, str(int(a.port) + i))
            (out / f"smoke-{pkg.suffix.lstrip('.')}.txt").write_text(text)
            report["smoke"][pkg.name] = "PASS"
        sbom = sbom_from_wheel(wheel)
        (out / "sbom.cdx.json").write_text(sbom)
        report["sbom"] = "sbom.cdx.json"
    (out / "release-check.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
