#!/usr/bin/env python3
"""Run the ``bash install-test`` blocks of docs/INSTALL.md verbatim in a fresh environment (B-13-CLEAN-INSTALL).

The blocks are concatenated in document order into one ``bash -euo pipefail`` script, executed in a new
temporary directory with ``UAO_HOME`` pointing inside it and ``UAO_SRC`` pointing at this repository, so the
documented steps (including ``pip install .`` into a new venv) are exactly what is tested. Inherited ``UAO_*``
variables are dropped so the run cannot reuse an existing cluster or token.

Exit code: 0 if every step succeeded, otherwise the failing exit code. ``--report`` writes the transcript with
commit, platform and timing so the result can be kept as evidence.
"""
from __future__ import annotations

import argparse
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "INSTALL.md"
BLOCK = re.compile(r"^```bash install-test[ \t]*\n(.*?)^```[ \t]*$", re.S | re.M)


def blocks(text: str) -> list[str]:
    return [b.rstrip("\n") for b in BLOCK.findall(text)]


def script(parts: list[str]) -> str:
    out = ["set -euo pipefail", "trap 'kill $(jobs -p) 2>/dev/null || true' EXIT"]
    for i, b in enumerate(parts, 1):
        out.append(f"echo '### install-test step {i}/{len(parts)}'")
        out.append(b)
    out.append("echo '### install-test OK'")
    return "\n".join(out) + "\n"


def package_env(src: str, home: str, port: str) -> dict:
    """Environment for the install-test script.

    ``src`` is what step 2 pip-installs: the repository tree by default,
    or a built wheel/sdist path with ``--package`` -- the same verbatim
    smoke, proving the package itself rather than the source tree.
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith("UAO_")}
    env.update(UAO_HOME=home, UAO_SRC=src, UAO_PORT=str(port),
               HOME=os.path.dirname(home) or home,
               PIP_DISABLE_PIP_VERSION_CHECK="1",
               PATH=os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", ""))
    return env


def commit() -> str:
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--doc", default=str(DOC))
    ap.add_argument("--timeout", type=float, default=900.0)
    ap.add_argument("--port", default="8700", help="UAO_PORT for the control plane")
    ap.add_argument("--report", help="write the transcript and environment here")
    ap.add_argument("--print-script", action="store_true", help="print the generated script and exit")
    ap.add_argument("--package", help="install this built wheel/sdist instead of the source tree")
    a = ap.parse_args(argv)

    parts = blocks(Path(a.doc).read_text(encoding="utf-8"))
    if not parts:
        print(f"no 'bash install-test' blocks in {a.doc}", file=sys.stderr)
        return 2
    sh = script(parts)
    if a.print_script:
        print(sh, end="")
        return 0

    with tempfile.TemporaryDirectory(prefix="uao-install-") as tmp:
        env = package_env(a.package or str(ROOT), os.path.join(tmp, "home"), a.port)
        env["HOME"] = tmp
        t0 = time.time()
        try:
            p = subprocess.run(["bash", "-c", sh], cwd=tmp, env=env, capture_output=True, text=True,
                               timeout=a.timeout)
            rc, out = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired as e:
            rc = 124
            out = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            out += f"\nTIMEOUT after {a.timeout}s"
        dt = time.time() - t0
        logs = ""
        if rc != 0:
            for name in ("cp.log", "worker.log"):
                f = Path(tmp, "home", name)
                if f.exists():
                    logs += f"\n--- {name} (tail) ---\n" + "\n".join(f.read_text(errors="replace").splitlines()[-40:])
    out = out.replace(tmp, "$TMP")
    header = (f"# docs/INSTALL.md clean-install check\ncommit: {commit()}\n"
              f"platform: {platform.platform()}; python {platform.python_version()}; single host; {os.cpu_count()} CPU\n"
              f"steps: {len(parts)}; result: {'PASS' if rc == 0 else f'FAIL rc={rc}'}; duration: {dt:.1f}s\n"
              f"command: python tools/install_check.py\n\n")
    text = header + out + logs.replace(tmp, "$TMP")
    print(text)
    if a.report:
        Path(a.report).write_text(text, encoding="utf-8")
    return rc


if __name__ == "__main__":
    sys.exit(main())
