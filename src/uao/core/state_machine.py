"""Explicit state machines: invalid transitions are impossible, not just discouraged."""
from __future__ import annotations

from .types import ErrorCategory, LifecycleState as L, TaskStatus as T, UAOError

TASK_TRANSITIONS: dict[T, frozenset[T]] = {
    T.DRAFT: frozenset({T.PLANNED, T.CANCELED}),
    T.PLANNED: frozenset({T.READY, T.WAITING_DEPENDENCY, T.CANCELED, T.SKIPPED}),
    T.WAITING_DEPENDENCY: frozenset({T.READY, T.CANCELED, T.SKIPPED}),
    T.READY: frozenset({T.RUNNING, T.WAITING_APPROVAL, T.CANCELED, T.SKIPPED}),
    T.WAITING_APPROVAL: frozenset({T.READY, T.CANCELED, T.FAILED}),
    T.RUNNING: frozenset({T.SUCCEEDED, T.FAILED, T.CANCELED, T.RETRY_SCHEDULED,
                          T.WAITING_APPROVAL, T.WAITING_DEPENDENCY}),
    T.RETRY_SCHEDULED: frozenset({T.RUNNING, T.CANCELED, T.FAILED}),
    T.SUCCEEDED: frozenset(), T.FAILED: frozenset(), T.CANCELED: frozenset(), T.SKIPPED: frozenset(),
}

CAPABILITY_TRANSITIONS: dict[L, frozenset[L]] = {
    L.DISCOVERED: frozenset({L.QUARANTINED, L.REJECTED}),
    L.QUARANTINED: frozenset({L.INSPECTED, L.REJECTED}),
    L.INSPECTED: frozenset({L.TESTED, L.REJECTED}),
    L.TESTED: frozenset({L.APPROVED, L.REJECTED}),
    L.APPROVED: frozenset({L.ACTIVE, L.REJECTED}),
    L.ACTIVE: frozenset({L.DISABLED, L.DEPRECATED, L.REVOKED}),
    L.DISABLED: frozenset({L.ACTIVE, L.REVOKED, L.ARCHIVED}),
    L.DEPRECATED: frozenset({L.ACTIVE, L.REVOKED, L.ARCHIVED}),
    L.REVOKED: frozenset({L.ARCHIVED}),
    L.REJECTED: frozenset({L.ARCHIVED}),
    L.ARCHIVED: frozenset(),
}

#: The gated path a capability must walk to become invocable.
ACTIVATION_PATH = (L.QUARANTINED, L.INSPECTED, L.TESTED, L.APPROVED, L.ACTIVE)


def check_task_transition(src: T, dst: T) -> None:
    if dst not in TASK_TRANSITIONS[src]:
        raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                       f"invalid task transition {src.value} -> {dst.value}",
                       code="invalid_transition", retryable=False)


def check_capability_transition(src: L, dst: L) -> None:
    if dst not in CAPABILITY_TRANSITIONS[src]:
        raise UAOError(ErrorCategory.PERMANENT_FAILURE,
                       f"invalid capability transition {src.value} -> {dst.value}",
                       code="invalid_transition", retryable=False)
