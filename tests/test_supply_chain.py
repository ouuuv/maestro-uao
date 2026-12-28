"""Supply-chain tooling (UAO-X09-005, ADR-0021)."""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("supply_chain", ROOT / "tools/supply_chain.py")
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)
POLICY = json.loads((ROOT / "tools/license_policy.json").read_text(encoding="utf-8"))


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "tools/supply_chain.py"), *args], capture_output=True, text=True)


def test_repository_has_no_unallowlisted_secrets():
    r = run("secrets")
    assert r.returncode == 0, r.stdout + r.stderr


def test_secret_patterns_detect_real_shapes():
    # Built at runtime so this file itself never contains a matching literal.
    samples = {
        "private-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "aws-access-key-id": "AKIA" + "ABCDEFGHIJKLMNOP",
        "github-token": "ghp_" + "a" * 36,
        "slack-token": "xoxb-" + "1234567890-abcdef",
        "openai-style-key": "sk-" + "Z" * 32,
        "stripe-live-key": "sk_live_" + "q" * 24,
        "google-api-key": "AIza" + "B" * 35,
    }
    for kind, text in samples.items():
        hits = sc.scan_text("x.py", f"value = {text!r}")
        assert [h["kind"] for h in hits].count(kind) >= 1, kind


def test_secret_scan_ignores_benign_text_and_only_exact_allowlist():
    assert sc.scan_text("x.py", "token = os.environ['UAO_TOKEN']  # secret_ref: vault://x") == []
    fake = "sk-" + "THISSHOULDBEREDACTED123"
    hits = sc.scan_text("tests/fixtures/proc_tool.py", fake)
    assert hits and hits[0]["match"] == fake
    allow = {(a["path"], a["sha256"]) for a in json.loads((ROOT / "tools/secret_allowlist.json").read_text())["allow"]}
    assert ("tests/fixtures/proc_tool.py", sc.fingerprint(fake)) in allow
    assert ("tests/other.py", sc.fingerprint(fake)) not in allow  # same literal elsewhere is not suppressed
    for a in json.loads((ROOT / "tools/secret_allowlist.json").read_text())["allow"]:
        assert a["reason"].strip() and a["path"].startswith("tests/")


def test_secret_findings_are_redacted_in_output(tmp_path, monkeypatch):
    f = tmp_path / "leak.txt"
    key = "ghp_" + "Q" * 36
    f.write_text(f"token={key}\n")
    monkeypatch.setattr(sc, "ROOT", tmp_path)
    monkeypatch.setattr(sc, "ALLOWLIST", ROOT / "tools/secret_allowlist.json")
    findings, _ = sc.scan_repository(["leak.txt"])
    assert len(findings) == 1
    # the same literal under an allowlisted path would still need the exact path+hash pair
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/fixtures").mkdir()
    (tmp_path / "tests/fixtures/proc_tool.py").write_text("x = " + repr("sk-" + "THISSHOULDBEREDACTED123"))
    findings2, suppressed2 = sc.scan_repository(["tests/fixtures/proc_tool.py"])
    assert findings2 == [] and len(suppressed2) == 1
    # the raw literal never leaves the scanner: not in the record, not in its JSON form
    assert key not in json.dumps(findings) and "Q" * 4 not in json.dumps(findings)
    assert findings[0]["sha256"] == sc.fingerprint(key)
    red = sc.redact(key)
    # no substring of the secret beyond its fixed public prefix may appear (CodeQL py/clear-text-logging)
    assert key not in red and key[:6] not in red and "Q" * 4 not in red
    assert red.startswith("sha256:") and red.endswith(f"({len(key)} chars)")


def test_license_policy_verdicts():
    ev = sc.evaluate_license
    assert ev("x", "MIT", POLICY)[0] == "allow"
    assert ev("x", "Apache-2.0 OR BSD-2-Clause", POLICY)[0] == "allow"
    assert ev("x", "GPL-3.0-only OR MIT", POLICY)[0] == "allow"  # disjunction: pick MIT
    assert ev("x", "GPL-3.0-only", POLICY)[0] == "fail"
    assert ev("x", "MIT AND GPL-3.0-only", POLICY)[0] == "fail"
    assert ev("x", "UNKNOWN", POLICY)[0] == "fail"
    assert ev("x", "LGPL-3.0-only", POLICY)[0] == "fail"  # review class needs an exception
    assert ev("psycopg", "LGPL-3.0-only", POLICY)[0] == "review-ok"
    assert ev("psycopg", "GPL-3.0-only", POLICY)[0] == "fail"  # relicensing upstream is caught


def test_project_dependencies_pass_license_policy():
    # Scoped to declared project dependencies (A1378-M-023): foreign host
    # packages sharing this environment must not fail the project's gate.
    r = run("licenses")
    assert r.returncode == 0, r.stdout + r.stderr


def test_sbom_is_cyclonedx_and_deterministic(monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    a, b = sc.sbom(), sc.sbom()
    assert a == b
    assert a["bomFormat"] == "CycloneDX" and a["specVersion"] == "1.5"
    assert a["metadata"]["component"]["name"] == "maestro-uao"
    refs = {c["bom-ref"] for c in a["components"]}
    names = {c["name"].lower() for c in a["components"]}
    assert "pytest" in names
    assert all(c["purl"].startswith("pkg:pypi/") for c in a["components"])
    for d in a["dependencies"]:  # every edge points at a declared component
        assert all(t in refs for t in d["dependsOn"])
    assert a["serialNumber"].startswith("urn:uuid:")


def test_supply_chain_job_is_hash_pinned_and_least_privilege():
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    job = ci.split("  supply-chain:", 1)[1]
    assert "--require-hashes" in job and "pip-audit" in job and "--strict" in job
    assert "contents: read" in job and "write" not in job.split("steps:", 1)[0]
    req = (ROOT / "tools/requirements-supply-chain.txt").read_text(encoding="utf-8")
    pins = [ln for ln in req.splitlines() if "==" in ln and not ln.startswith("#")]
    blocks = [b for b in req.split("\n") if b and not b.startswith((" ", "#"))]
    assert all("==" in b for b in blocks)
    assert req.count("--hash=sha256:") >= len(pins)


def _fake_dist(tmp_path, name, license_text, meta_extra=""):
    di = tmp_path / f"{name}-1.0.dist-info"
    (di / "licenses").mkdir(parents=True)
    (di / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: 1.0\nLicense-File: LICENSE\n{meta_extra}")
    (di / "licenses" / "LICENSE").write_text(license_text)
    from importlib import metadata
    return metadata.PathDistribution(di)


def test_license_detected_from_bundled_text_when_metadata_is_silent(tmp_path):
    mit = ("Permission is hereby granted, free of charge, to any person obtaining a copy\n"
           "of this software and associated documentation files ...")
    d = _fake_dist(tmp_path, "silentpkg", mit)
    assert sc.license_of(d) == "MIT"
    assert sc.license_provenance(d) == "license text in LICENSE"
    assert sc.evaluate_license("silentpkg", sc.license_of(d), POLICY)[0] == "allow"


def test_license_text_detection_refuses_gpl_family_and_unknown_text(tmp_path):
    gpl = ("GNU GENERAL PUBLIC LICENSE Version 3 ... Permission is hereby granted, free of charge, "
           "to any person obtaining a copy")  # a GPL text must never be laundered into MIT
    assert sc.license_of(_fake_dist(tmp_path / "a", "gplpkg", gpl)) == "UNKNOWN"
    assert sc.license_of(_fake_dist(tmp_path / "b", "oddpkg", "All rights reserved.")) == "UNKNOWN"
    assert sc.evaluate_license("oddpkg", "UNKNOWN", POLICY)[0] == "fail"


def test_dependabot_config_has_no_duplicate_pip_entry_and_groups_codeql():
    # Textual on purpose: PyYAML is an optional dependency, not core.
    cfg = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    # The "/" pip entry scans recursively into tools/; a second "/tools"
    # entry duplicated every tools update as an identical PR pair
    # (#39-#48). Exactly one pip entry may exist.
    assert cfg.count("package-ecosystem: pip") == 1
    assert 'directory: "/tools"' not in cfg
    # codeql-action init/analyze must update in one PR (#37/#38 split).
    assert cfg.count('"github/codeql-action/*"') == 2
    assert "applies-to: version-updates" in cfg
    assert "applies-to: security-updates" in cfg
    # Both codeql.yml lines pin the same SHA, or the codeql check fails.
    codeql = (ROOT / ".github/workflows/codeql.yml").read_text(encoding="utf-8")
    pins = [ln.split("@", 1)[1].split()[0] for ln in codeql.splitlines() if "github/codeql-action/" in ln]
    assert len(pins) == 2 and pins[0] == pins[1], pins
