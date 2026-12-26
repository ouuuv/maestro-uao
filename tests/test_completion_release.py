"""Completion items 3+7: PG-ceiling measurement metadata; release package prep.

Item 7 acceptance: sdist+wheel built from a declared tree with reviewed
contents, installed from the package itself into a clean venv and smoked,
SBOM + SHA-256 digests, draft release notes with honest limits, no tag.
The heavy build/install run lives in ``tools/release_check.py`` (evidence,
not unit test); here the content policy and tooling contracts are pinned.
Item 3: the load benchmark records the CPU model so repeated runs can be
shown to be on the same CPU class (the PostgreSQL ceiling runs themselves
are evidence under TEST_EVIDENCE, gated on a PostgreSQL host).
"""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_manifest_in_declares_sdist_contents_explicitly():
    text = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    # evidence dumps and CI config never ride along silently
    assert "prune TEST_EVIDENCE" in text
    assert "prune .github" in text
    for needle in ("CHANGELOG.md", "docs", "examples", "tests", "tools"):
        assert needle in text


def test_release_check_content_policy():
    rc = _load("release_check", "tools/release_check.py")
    wheel = ["uao/__init__.py", "uao/ui/static/app.js",
             "maestro_uao-0.1.0.dist-info/entry_points.txt",
             "maestro_uao-0.1.0.dist-info/METADATA"]
    assert rc.check_wheel_contents(wheel) == []
    bad = wheel + ["tests/test_core.py", "TEST_EVIDENCE/x.json"]
    problems = rc.check_wheel_contents(bad)
    assert any("tests/" in p for p in problems)
    assert any("TEST_EVIDENCE" in p for p in problems)
    missing_ui = [w for w in wheel if "ui/static" not in w]
    assert any("ui" in p for p in rc.check_wheel_contents(missing_ui))

    sdist = ["maestro_uao-0.1.0/pyproject.toml", "maestro_uao-0.1.0/src/uao/__init__.py",
             "maestro_uao-0.1.0/docs/INSTALL.md", "maestro_uao-0.1.0/MANIFEST.in",
             "maestro_uao-0.1.0/README.md", "maestro_uao-0.1.0/LICENSE"]
    assert rc.check_sdist_contents(sdist) == []
    leaked = sdist + ["maestro_uao-0.1.0/TEST_EVIDENCE/phase4/x.json"]
    assert rc.check_sdist_contents(leaked)


def test_install_check_accepts_package_path():
    ic = _load("install_check", "tools/install_check.py")
    assert hasattr(ic, "package_env")
    env = ic.package_env("/tmp/maestro_uao-0.1.0-py3-none-any.whl", "/tmp/home", "8701")
    assert env["UAO_SRC"].endswith(".whl")
    assert env["UAO_HOME"] == "/tmp/home"


def test_release_notes_draft_states_limits_and_no_tag():
    text = (ROOT / "docs" / "RELEASE_NOTES_DRAFT.md").read_text(encoding="utf-8")
    for needle in ("blk-", "c-003", "not production"):
        assert needle in text.lower()
    assert "no tag" in text.lower()


def test_load_benchmark_records_cpu_model():
    bench = _load("distributed_load", "benchmarks/distributed_load.py")

    class Args:
        replicas = 1
        workers = 2
        concurrency = 8
    env = bench.environment("sqlite", Args())
    assert "cpu_model" in env and env["cpu_model"]


def test_build_backend_pinned_exact_with_hashes():
    rc = _load("release_check_pin", "tools/release_check.py")
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'"{rc.BUILD_BACKEND}"' in pyproject
    assert ">=" not in rc.BUILD_BACKEND  # exact pin, never floating
    req = (ROOT / "tools" / "build-requirements.txt").read_text(encoding="utf-8")
    assert '"wheel==0.45.1"' in pyproject and "wheel==0.45.1" in req
    assert rc.BUILD_BACKEND in req
    assert req.count("--hash=sha256:") >= 4  # wheel+sdist per pinned package
    src = (ROOT / "tools" / "release_check.py").read_text(encoding="utf-8")
    assert "--require-hashes" in src
    assert "--no-build-isolation" in src
    assert "setuptools>=" not in src  # no floating fetch at build time


def test_network_env_preflight_and_diagnosis():
    rc = _load("release_check_net", "tools/release_check.py")
    # dangling CA path and scheme-less proxy are caught up front,
    # with variable names only, never values
    problems = rc.check_network_env(
        {"SSL_CERT_FILE": "/nonexistent/ca.pem",
         "https_proxy": "proxy.invalid:8080"})
    assert any("SSL_CERT_FILE" in p for p in problems)
    assert any("https_proxy" in p for p in problems)
    assert all("proxy.invalid" not in p for p in problems)
    # a direct-network environment (nothing set) is legitimate
    assert rc.check_network_env({}) == []
    # opaque pip SSL failure becomes an actionable diagnosis
    diag = rc.diagnose_network_failure(
        "SSLError(1, '[SSL: WRONG_VERSION_NUMBER] wrong version number')", {})
    assert "https_proxy" in diag and "SSL_CERT_FILE" in diag
    assert "env -i" in diag
    # unrelated failures get no network diagnosis
    assert rc.diagnose_network_failure("error: no such file", {}) == ""
