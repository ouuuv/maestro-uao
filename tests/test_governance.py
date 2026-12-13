"""Governance/integrity checks for the baseline package, roadmap and traceability (UAO-X00-002..005)."""
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = "b18175a25d6bb08547284a8031d73bed61e522b04c9cf789a5a561c452d9f2f2"


def test_baseline_zip_digest():
    data = (ROOT / "spec/baseline/UAO_Architecture_Package_v0.1.0.zip").read_bytes()
    assert hashlib.sha256(data).hexdigest() == EXPECTED


def test_roadmap_integrity():
    r = subprocess.run([sys.executable, str(ROOT / "tools/roadmap.py"), "check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_traceability_integrity():
    r = subprocess.run([sys.executable, str(ROOT / "tools/traceability.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
