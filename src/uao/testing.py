"""Contract testing for capabilities (gate INSPECTED -> TESTED).

UAO-P04-012 conformance probes: before any invoke case runs, the connector
must pass ``validate_config`` / ``health`` / ``discover`` probes. A connector
with an invalid config, a down health status, or a discover identity that
does not match its manifest fails closed with a diagnostic instead of
passing on invoke cases alone. Discover payloads without identity fields
(A2A agent cards, MCP tool lists) are shape-checked only -- no single
schema is forced on foreign protocols. Probes can be disabled explicitly
(``probes=False``) for offline runs; the default is fail-closed.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from .adapters.base import OPTIONAL_METHODS, PROTOCOLS, Result, redact
from .core.registry import CapabilityRegistry
from .core.schema import validate
from .core.types import ErrorCategory, InvocationContext, UAOError, new_id

_HEALTH_OK = frozenset({"ok", "unknown"})  # "unknown": no healthcheck declared (HTTP)


@dataclass
class ContractCase:
    operation: str
    input: Any
    expect_error: str | None = None  # ErrorCategory value expected, if any
    expect_output: Any = None
    check: Any = None  # optional callable(output) -> bool


@dataclass
class ContractReport:
    key: str
    passed: int = 0
    failed: list[str] = field(default_factory=list)
    #: optional contract methods the connector inherits as base-class
    #: defaults (declared absences, see ``Connector.declared_features``);
    #: named here so a passing report never implies they were implemented
    inherited_defaults: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failed and self.passed > 0

    def evidence(self) -> str:
        base = f"contract-test {self.key}: {self.passed} passed, {len(self.failed)} failed"
        if self.inherited_defaults:
            base += f"; inherited defaults: {', '.join(self.inherited_defaults)}"
        return base


def _diag(text: Any) -> str:
    return redact(str(text))[:120]


async def _probe(rep: ContractReport, name: str, coro: Any, timeout: float,
                 check: Any) -> None:
    """Run one conformance probe; append a diagnostic on any failure."""
    try:
        out = await asyncio.wait_for(coro, timeout)
    except (asyncio.TimeoutError, TimeoutError):
        rep.failed.append(f"probe {name}: timeout after {timeout}s")
        return
    except UAOError as e:
        rep.failed.append(f"probe {name}: error {e.category.value}: {_diag(e.safe_message)}")
        return
    except Exception as e:  # unclassified connector failure: fail, never crash the gate
        rep.failed.append(f"probe {name}: unclassified exception {type(e).__name__}")
        return
    problem = check(out)
    if problem:
        rep.failed.append(f"probe {name}: {problem}")


def _check_validate_config(out: Any) -> str | None:
    if not isinstance(out, list) or not all(isinstance(x, str) for x in out):
        return f"validate_config must return list[str], got {type(out).__name__}"
    if out:
        return f"invalid config: {_diag(out[0])}" + (f" (+{len(out) - 1} more)" if len(out) > 1 else "")
    return None


def _check_health(out: Any) -> str | None:
    if not isinstance(out, dict) or not isinstance(out.get("status"), str):
        return "health must return a dict with a string 'status'"
    if out["status"] not in _HEALTH_OK:
        return f"health status {_diag(out['status'])!r} is not ok/unknown"
    return None


def _check_discover(m: Any) -> Any:
    def check(out: Any) -> str | None:
        if not isinstance(out, dict) or not out:
            return "discover must return a non-empty dict"
        cid = out.get("capability_id")
        if cid is not None and cid != m.capability_id:
            return f"discover capability_id {_diag(cid)!r} != manifest {m.capability_id!r}"
        ver = out.get("version")
        if cid is not None and ver is not None and ver != m.version:
            return f"discover version {_diag(ver)!r} != manifest {m.version!r}"
        ops = out.get("operations")
        if ops is not None:
            if not isinstance(ops, (list, tuple, set)) or not all(isinstance(o, str) for o in ops):
                return "discover operations must be a list of strings"
            if set(ops) != set(m.operations):
                return (f"discover operations {sorted(set(ops))} != "
                        f"manifest operations {sorted(m.operations)}")
        return None
    return check


async def contract_test(registry: CapabilityRegistry, key: str, cases: list[ContractCase],
                        timeout: float = 30, *, probes: bool = True,
                        require_explicit: tuple[str, ...] = (),
                        probe_stream: tuple[str, Any] | None = None,
                        probe_cancel: bool = False) -> ContractReport:
    """Run cases directly against the connector (bypasses ACTIVE gate, used pre-activation).

    With ``probes`` (default), validate_config/health/discover must conform
    first; any probe failure skips the invoke cases (no side effects against
    a misconfigured or misidentified connector) and fails the report. The
    report always names the optional methods inherited as base-class
    defaults; ``require_explicit`` turns any of those named defaults into a
    failure (for capabilities whose contract really needs e.g. ``cancel``).
    ``probe_stream=(operation, input)`` additionally collects ``stream()``
    for that call (must yield at least one chunk within ``timeout``);
    ``probe_cancel=True`` calls ``cancel()`` on an execution id that never
    existed and requires ``False`` -- claiming to cancel the nonexistent is
    a fabricated success. Both probes are opt-in because they can have
    side effects on a live connector. Authentication and per-kind
    isolation are not probed here and remain the host's gate.
    """
    rep = ContractReport(key)
    m = registry.manifest(key)
    cls = PROTOCOLS.get(m.protocol)
    if cls is None:
        rep.failed.append(f"protocol {m.protocol!r} is not registered")
        return rep
    feats = cls.declared_features()
    rep.inherited_defaults = [n for n in OPTIONAL_METHODS if feats[n] == "default"]
    for name in require_explicit:
        if name not in OPTIONAL_METHODS and name != "invoke":
            rep.failed.append(f"require_explicit: {name!r} is not a contract method")
        elif feats.get(name) == "default":
            rep.failed.append(f"require_explicit: {name} is an inherited default, "
                              "not implemented by this connector")
    if rep.failed:
        return rep
    try:
        conn = cls(m, factory=registry.factory(key))
    except Exception as e:
        rep.failed.append(f"connector construction failed: {type(e).__name__}")
        return rep
    try:
        if probes:
            await _probe(rep, "validate_config", conn.validate_config(), timeout,
                         _check_validate_config)
            await _probe(rep, "health", conn.health(), timeout, _check_health)
            await _probe(rep, "discover", conn.discover(), timeout, _check_discover(m))
            if rep.failed:
                rep.failed.append("invoke cases skipped: conformance probes failed")
                return rep
        if not cases:
            rep.failed.append("no contract cases provided")
            return rep
        categories = {c.value for c in ErrorCategory}
        for i, c in enumerate(cases):
            op = m.operations.get(c.operation)
            label = f"case[{i}] {c.operation}"
            if op is None:
                rep.failed.append(f"{label}: operation not declared")
                continue
            if c.expect_error is not None and c.expect_error not in categories:
                rep.failed.append(f"{label}: expect_error {c.expect_error!r} is not an ErrorCategory")
                continue
            ctx = InvocationContext(new_id("trc_"), "contract-test", f"ct-{i}", "contract-test", 1,
                                    new_id(), None, "test")
            try:
                if op.input_schema and validate(c.input, op.input_schema):
                    raise UAOError(ErrorCategory.INVALID_INPUT, "input violates schema")
                out = await asyncio.wait_for(conn.invoke(c.operation, c.input, ctx), timeout)
                if isinstance(out, Result):
                    out = out.output
            except (asyncio.TimeoutError, TimeoutError):
                if c.expect_error == ErrorCategory.TIMEOUT.value:
                    rep.passed += 1
                else:
                    rep.failed.append(f"{label}: timeout after {timeout}s")
                continue
            except UAOError as e:
                if c.expect_error == e.category.value:
                    rep.passed += 1
                else:
                    rep.failed.append(f"{label}: unexpected error {e.category.value}: {e.safe_message[:120]}")
                continue
            except Exception as e:
                rep.failed.append(f"{label}: unclassified exception {type(e).__name__}")
                continue
            if c.expect_error:
                rep.failed.append(f"{label}: expected error {c.expect_error}, got success")
                continue
            errs = validate(out, op.output_schema) if op.output_schema else []
            if errs:
                rep.failed.append(f"{label}: output schema: {errs[0]}")
            elif c.expect_output is not None and out != c.expect_output:
                rep.failed.append(f"{label}: output mismatch")
            elif c.check is not None:
                try:
                    checked = c.check(out)
                except Exception as e:
                    rep.failed.append(f"{label}: check raised {type(e).__name__}")
                    continue
                if not checked:
                    rep.failed.append(f"{label}: check failed")
                else:
                    rep.passed += 1
            else:
                rep.passed += 1
        if probe_stream is not None:
            op_name, op_input = probe_stream
            ctx = InvocationContext(new_id("trc_"), "contract-test", "ct-stream",
                                    "contract-test", 1, new_id(), None, "test")
            try:
                async def _collect() -> int:
                    n = 0
                    async for _chunk in conn.stream(op_name, op_input, ctx):
                        n += 1
                    return n
                chunks = await asyncio.wait_for(_collect(), timeout)
                if chunks < 1:
                    rep.failed.append("probe stream: yielded no chunks")
                else:
                    rep.passed += 1
            except (asyncio.TimeoutError, TimeoutError):
                rep.failed.append(f"probe stream: timeout after {timeout}s")
            except UAOError as e:
                rep.failed.append(f"probe stream: error {e.category.value}: {_diag(e.safe_message)}")
            except Exception as e:
                rep.failed.append(f"probe stream: unclassified exception {type(e).__name__}")
        if probe_cancel:
            try:
                cancelled = await asyncio.wait_for(
                    conn.cancel("contract-test-nonexistent-execution"), timeout)
                if cancelled is not False:
                    rep.failed.append("probe cancel: returned "
                                      f"{cancelled!r} for a nonexistent execution; "
                                      "only an actual cancellation may return True")
                else:
                    rep.passed += 1
            except (asyncio.TimeoutError, TimeoutError):
                rep.failed.append(f"probe cancel: timeout after {timeout}s")
            except UAOError as e:
                rep.failed.append(f"probe cancel: error {e.category.value}: {_diag(e.safe_message)}")
            except Exception as e:
                rep.failed.append(f"probe cancel: unclassified exception {type(e).__name__}")
    finally:
        try:
            await asyncio.wait_for(conn.close(), timeout)
        except Exception as e:
            rep.failed.append(f"close: {type(e).__name__}")
    return rep
