import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT / "tools"))
FIXTURES = Path(__file__).parent / "fixtures"

# A121-F-012: fixed skipped ceiling, enforced under CI by the existing
# pytest jobs (no workflow change). See tools/skip_gate.py.
from skip_gate import (  # noqa: E402,F401
    pytest_collectreport,
    pytest_runtest_logreport,
    pytest_sessionfinish,
    pytest_sessionstart,
    pytest_terminal_summary,
)
