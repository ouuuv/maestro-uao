"""A1378 medium batch m3 guards: M-023/M-041/M-042/M-044/M-045/M-046.

Docs guards assert the *bound* is stated, not exact prose, so wording can
evolve without breaking them; each fails on the ab6215e base.
"""
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("supply_chain", ROOT / "tools/supply_chain.py")
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)


class _Meta(dict):
    def get_all(self, key):
        return None


class _Dist:
    def __init__(self, name, license_expr, requires=(), version="9.0"):
        self.metadata = _Meta(Name=name, **{"License-Expression": license_expr})
        self.version = version
        self.requires = list(requires)


def _installed(*dists):
    return {sc.norm(d.metadata["Name"]): d for d in dists}


# -- M-023: license policy judges project dependencies, not the host -----------

def test_license_report_ignores_foreign_host_packages():
    # A host/audit tool with an unknown license (the audit's `face` case)
    # must not fail the project's license gate.
    inst = _installed(_Dist("pytest", "MIT"), _Dist("face", "UNKNOWN"))
    rows, bad = sc.licenses_report(inst)
    assert bad == 0
    assert [r["name"] for r in rows if r["verdict"] != "not-installed"] == ["pytest"]


def test_license_report_still_fails_project_dependency_and_transitive():
    inst = _installed(
        _Dist("pytest", "MIT", requires=["pluggy>=1"]),
        _Dist("pluggy", "GPL-3.0-only", version="1.6"),
        _Dist("face", "UNKNOWN"),
    )
    rows, bad = sc.licenses_report(inst)
    assert bad == 1
    assert {r["name"] for r in rows if r["verdict"] != "not-installed"} == {"pytest", "pluggy"}


def test_license_report_declared_but_not_installed_is_named_not_failed():
    rows, bad = sc.licenses_report(_installed(_Dist("pytest", "MIT")))
    assert bad == 0
    missing = {r["name"] for r in rows if r["verdict"] == "not-installed"}
    # Declared in pyproject/tools requirements but absent from this env:
    # named explicitly, never silently dropped and never a host failure.
    assert {"psycopg", "playwright", "setuptools", "wheel"} <= missing


def test_license_report_all_scope_is_explicit_opt_in():
    inst = _installed(_Dist("pytest", "MIT"), _Dist("face", "UNKNOWN"))
    rows, bad = sc.licenses_report(inst, scope="all")
    assert bad == 1
    assert {r["name"] for r in rows} == {"pytest", "face"}


def test_sbom_scoped_to_project_dependencies():
    inst = _installed(_Dist("pytest", "MIT"), _Dist("face", "UNKNOWN"))
    doc = sc.sbom(inst)
    assert {c["name"] for c in doc["components"]} == {"pytest"}


# -- M-041: no live links to the old repository name ----------------------------

# Raw captured CI output is a dated historical record, kept byte-for-byte;
# every other tracked file must link the canonical ouuuv/maestro-uao.
_HISTORICAL = {"TEST_EVIDENCE/phase4/ci-main.txt"}


def test_no_old_repository_links_outside_historical_capture():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT,
                         capture_output=True, check=True).stdout.decode()
    offenders = []
    for rel in [p for p in out.split("\0") if p]:
        if rel in _HISTORICAL or rel == "tests/test_a1378_m3_docs.py":
            continue
        p = ROOT / rel
        if p.is_file() and p.stat().st_size <= 2_000_000:
            if re.search(r"(github\.com[/:]|repos/)uooouy/maestro-uao",
                         p.read_text(encoding="utf-8", errors="replace"), re.I):
                offenders.append(rel)
    assert offenders == []


# -- M-042/M-045/M-046: EXECUTION_STATUS states its bounds ----------------------

def _status():
    return (ROOT / "EXECUTION_STATUS.md").read_text(encoding="utf-8")


def test_status_test_counts_are_labelled_historical_not_current():
    text = _status()
    assert "لا يُحتفظ بعدد اختبارات حالي مكتوب يدويًا" in text
    assert "pytest -q" in text
    for count in ("168 اختباراً", "249 اختباراً", "185 ناجحاً"):
        line = next(ln for ln in text.splitlines() if count in ln)
        assert "تاريخية" in line or "تاريخي" in line, line


def test_status_redaction_and_inline_secret_claims_state_pattern_limits():
    text = _status()
    assert "حدود الأنماط" in text
    # The unqualified pair must not stand alone as the security claim.
    assert "رفض الأسرار المضمنة، تنقيح المخرجات،" not in text


def test_status_tenant_isolation_claim_states_shared_catalog():
    text = _status()
    assert "كتالوج مشترك" in text
    assert "| الأمن | عزل المستأجرين،" not in text


# -- M-044: package description carries its measurement limits ------------------

def test_pyproject_description_not_unqualified_scale_claim():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    desc = next(ln for ln in text.splitlines() if ln.startswith("description ="))
    assert "1M addressable" not in desc
    assert "10k active" not in desc
    assert "single-host" in desc
    assert "not distributed throughput" in desc


def test_license_scope_excludes_unrequested_extra_and_platform_markers():
    inst = _installed(
        _Dist("pytest", "MIT", requires=["face; extra == 'nope'",
                                         "evil; sys_platform == 'win32'",
                                         "pluggy>=1"]),
        _Dist("pluggy", "MIT", version="1.6"), _Dist("face", "UNKNOWN"), _Dist("evil", "UNKNOWN"))
    rows, bad = sc.licenses_report(inst)
    assert bad == 0
    assert {r["name"] for r in rows if r["verdict"] != "not-installed"} == {"pytest", "pluggy"}


def test_license_scope_includes_requested_extra_transitive():
    # psycopg[binary] is declared: its extra-gated transitive is in scope.
    inst = _installed(
        _Dist("psycopg", "LGPL-3.0-only", requires=["psycopg-binary; extra == 'binary'"]),
        _Dist("psycopg-binary", "GPL-3.0-only"))
    rows, bad = sc.licenses_report(inst)
    assert bad == 1  # relicensing of the binary wheel is caught, not hidden
    assert "psycopg-binary" in {r["name"] for r in rows}


def test_license_version_violating_declared_spec_fails():
    d = _Dist("coverage", "Apache-2.0")
    d.version = "0.1"  # pyproject pins coverage==7.18.0
    rows, bad = sc.licenses_report(_installed(d))
    assert bad >= 1
    assert any(r["name"] == "coverage" and r["verdict"] == "fail" for r in rows)


def test_license_zero_judged_is_not_a_pass_and_require_declared():
    rows, bad = sc.licenses_report({})
    assert bad >= 1
    _rows, bad2 = sc.licenses_report(_installed(_Dist("pytest", "MIT")),
                                     require_declared=True)
    assert bad2 >= 1


def test_license_transitive_missing_is_named_and_sbom_declares_missing():
    inst = _installed(_Dist("pytest", "MIT", requires=["pluggy>=1"]))
    rows, _bad = sc.licenses_report(inst)
    assert "pluggy" in {r["name"] for r in rows if r["verdict"] == "not-installed"}
    doc = sc.sbom(inst)
    props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert "pluggy" in props["uao:declared-not-installed"]


def test_scope_validation_and_cli_flag_wiring():
    import pytest as _pytest
    with _pytest.raises(ValueError):
        sc.licenses_report({}, scope="bogus")
    with _pytest.raises(ValueError):
        sc.sbom({}, scope="bogus")
    r = subprocess.run([sys.executable, str(ROOT / "tools/supply_chain.py"),
                        "secrets", "--all"], capture_output=True, text=True)
    assert r.returncode == 2
