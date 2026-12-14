"""docs/INSTALL.md stays executable: blocks are extracted, valid bash, and only use real ``uao`` commands.

The full clean-install run (fresh venv + ``pip install .``) is the CI job ``clean-install``
(``python tools/install_check.py``); it needs network access for the build backend, so it is not part of
the offline unit suite.
"""
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import install_check  # noqa: E402

from uao import cli  # noqa: E402

DOC = (ROOT / "docs" / "INSTALL.md").read_text(encoding="utf-8")
BLOCKS = install_check.blocks(DOC)


def test_install_doc_has_ordered_lifecycle_blocks():
    assert len(BLOCKS) >= 7
    joined = "\n".join(BLOCKS)
    order = ["pip install", "uao control-plane", "uao enrollment create", "uao worker",
             "uao workflows submit", "uao audit verify", "uao backup create", "uao nodes drain"]
    pos = [joined.index(s) for s in order]
    assert pos == sorted(pos)
    # secrets never on the command line
    assert "--token " not in joined and "UAO_TOKEN=" not in joined


def test_non_test_blocks_are_not_extracted():
    text = "```bash\necho no\n```\n```bash install-test\necho yes\n```\n"
    assert install_check.blocks(text) == ["echo yes"]


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_generated_script_is_valid_bash():
    sh = install_check.script(BLOCKS)
    assert sh.startswith("set -euo pipefail\n")
    p = subprocess.run(["bash", "-n"], input=sh, text=True, capture_output=True)
    assert p.returncode == 0, p.stderr


def test_every_documented_uao_command_exists(capsys):
    calls = set(re.findall(r"(?m)^(?:[A-Z_]+=\S+\s+)?uao ([a-z][a-z-]*)(?: ([a-z]+)\b)?", "\n".join(BLOCKS)))
    assert len(calls) >= 12, calls
    for cmd, sub in calls:
        if cmd in cli.DELEGATES:
            assert cmd != "backup" or sub in ("create", "verify", "restore")
            continue
        with pytest.raises(SystemExit) as e:
            cli.main([cmd] + ([sub] if sub else []) + ["--help"])
        assert e.value.code == 0, (cmd, sub)
    capsys.readouterr()
