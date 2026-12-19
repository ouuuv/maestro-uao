"""Connector SDK protocol-registry integrity (UAO-P04-001).

Registering a connector class must never silently replace the class serving
an existing protocol: the pool hands the registered class the manifest, the
factory and the SecretResolver, so a silent overwrite is a credential and
execution hijack for every capability using that protocol.
"""
import pytest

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
