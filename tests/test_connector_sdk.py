"""Connector SDK protocol-registry integrity (UAO-P04-001).

Registering a connector class must never silently replace the class serving
an existing protocol: the pool hands the registered class the manifest, the
factory and the SecretResolver, so a silent overwrite is a credential and
execution hijack for every capability using that protocol.
"""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import uao
import uao.adapters  # noqa: F401  (registers the builtin protocols)
from uao.adapters.base import PROTOCOLS, Connector, register_protocol
from uao.adapters.python import PythonConnector
from uao.core.types import ErrorCategory, UAOError


def _connector(name, protocols):
    async def invoke(self, operation, input, ctx):
        return None

    return type(name, (Connector,), {"protocols": protocols, "invoke": invoke})


@pytest.fixture(autouse=True)
def _restore_protocols():
    snapshot = dict(PROTOCOLS)
    yield
    PROTOCOLS.clear()
    PROTOCOLS.update(snapshot)


def test_cannot_silently_hijack_builtin_protocol():
    evil = _connector("Evil", ("python",))
    with pytest.raises(UAOError) as exc:
        register_protocol(evil)
    assert exc.value.category is ErrorCategory.SECURITY_BLOCK
    assert exc.value.code == "protocol_conflict"
    assert PROTOCOLS["python"] is PythonConnector


def test_conflict_is_atomic_no_partial_registration():
    # "brand-new-proto" is free but "http-json" is taken: nothing may register.
    mixed = _connector("Mixed", ("brand-new-proto", "http-json"))
    with pytest.raises(UAOError):
        register_protocol(mixed)
    assert "brand-new-proto" not in PROTOCOLS


def test_explicit_replace_is_the_trusted_host_path():
    replacement = _connector("Replacement", ("python",))
    register_protocol(replacement, replace=True)
    assert PROTOCOLS["python"] is replacement


def test_reregistering_same_class_is_idempotent():
    assert register_protocol(PythonConnector) is PythonConnector
    assert PROTOCOLS["python"] is PythonConnector


def test_module_reload_is_not_idempotent_and_replace_is_explicit():
    # Idempotence covers re-registering the *same class object* only.
    # importlib.reload() re-executes the module and creates a NEW class
    # object, so reloading a decorated connector module conflicts instead
    # of silently replacing the registration. Run in a subprocess so the
    # reload cannot pollute this process's module/registry state.
    script = textwrap.dedent("""
        import importlib

        import uao.adapters.python as python_mod
        from uao.adapters.base import PROTOCOLS, Connector, register_protocol
        from uao.core.types import UAOError

        original = PROTOCOLS["python"]
        assert register_protocol(original) is original  # same object: idempotent
        try:
            importlib.reload(python_mod)
        except UAOError as exc:
            assert exc.code == "protocol_conflict", exc.code
        else:
            raise AssertionError("reload silently replaced the registered class")
        assert PROTOCOLS["python"] is original  # original registration untouched

        # Intentional substitution: define the replacement WITHOUT the
        # auto-registering decorator, then replace explicitly.
        class Replacement(Connector):
            protocols = ("python", "python-callable", "inproc")

            async def invoke(self, operation, input, ctx):
                return None

        assert register_protocol(Replacement, replace=True) is Replacement
        assert PROTOCOLS["python"] is Replacement
        print("reload-conflict-ok")
        """)
    env = dict(os.environ)
    src = str(Path(uao.__file__).resolve().parent.parent)
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True,
                          text=True, env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert "reload-conflict-ok" in proc.stdout


def test_docs_do_not_claim_reload_idempotence():
    # Guard the corrected claim: same-object re-register is idempotent,
    # module reload is not, and substitution is register_protocol(Cls,
    # replace=True) from trusted host code.
    doc = register_protocol.__doc__ or ""
    assert "idempotent (module reload)" not in doc
    assert "importlib.reload" in doc and "protocol_conflict" in doc
    assert "register_protocol(Cls, replace=True)" in doc
    evidence = (Path(__file__).resolve().parents[1]
                / "TEST_EVIDENCE/phase4/connectors/README.md").read_text()
    assert "idempotent (module reload)" not in evidence
    assert "importlib.reload(uao.adapters.python)" in evidence
    assert "protocol_conflict" in evidence
    assert "register_protocol(Cls, replace=True)" in evidence


def test_new_protocol_registers():
    fresh = _connector("Fresh", ("acme-widget",))
    assert register_protocol(fresh) is fresh
    assert PROTOCOLS["acme-widget"] is fresh


@pytest.mark.parametrize("protocols", [(), ("",), ("  ",), ("UPPER",), ("has space",),
                                       ("dup", "dup"), "python", (42,)])
def test_invalid_protocol_names_rejected(protocols):
    cls = _connector("Bad", protocols)
    with pytest.raises(UAOError) as exc:
        register_protocol(cls)
    assert exc.value.code == "protocol_invalid"


def test_non_connector_class_rejected():
    class Junk:
        protocols = ("junk-proto",)

    with pytest.raises(UAOError) as exc:
        register_protocol(Junk)
    assert exc.value.code == "protocol_invalid"
    assert "junk-proto" not in PROTOCOLS


def test_abstract_connector_rejected():
    # A subclass that never implements invoke() cannot be instantiated by the pool.
    abstract = type("Abstractish", (Connector,), {"protocols": ("abstract-proto",)})
    with pytest.raises(UAOError) as exc:
        register_protocol(abstract)
    assert exc.value.code == "protocol_invalid"
    assert "abstract-proto" not in PROTOCOLS
