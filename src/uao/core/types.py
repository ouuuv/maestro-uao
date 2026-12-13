"""Core domain types for the UAO orchestration kernel.

All hot-path records use ``__slots__`` so that millions of registered
capabilities / tasks keep a small, predictable memory footprint.
"""
from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


def new_id(prefix: str = "") -> str:
    """Return a compact, collision-resistant identifier."""
    return f"{prefix}{uuid.uuid4().hex}"


def now() -> float:
    return time.time()


class CapabilityKind(str, enum.Enum):
    AGENT = "agent"
    MODEL = "model"
    TOOL = "tool"
    API = "api"
    LIBRARY = "library"
    ALGORITHM = "algorithm"
    WORKFLOW = "workflow"
    DATA = "data"
    HUMAN = "human"
    OTHER = "other"


class LifecycleState(str, enum.Enum):
    """Trust lifecycle (UAO-DOC-04 §9). Only ACTIVE capabilities are invocable."""

    DISCOVERED = "DISCOVERED"
    QUARANTINED = "QUARANTINED"
    INSPECTED = "INSPECTED"
    TESTED = "TESTED"
    APPROVED = "APPROVED"
    ACTIVE = "ACTIVE"
    REJECTED = "REJECTED"
    DISABLED = "DISABLED"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"
    ARCHIVED = "ARCHIVED"


class RiskClass(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNASSESSED = "unassessed"


RISK_ORDER = {RiskClass.LOW: 0, RiskClass.MEDIUM: 1, RiskClass.HIGH: 2,
              RiskClass.CRITICAL: 3, RiskClass.UNASSESSED: 4}


class TaskStatus(str, enum.Enum):
    """Task lifecycle (UAO-DOC-03 §6)."""

    DRAFT = "DRAFT"
    PLANNED = "PLANNED"
    READY = "READY"
    RUNNING = "RUNNING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    WAITING_DEPENDENCY = "WAITING_DEPENDENCY"
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELED = "CANCELED"
    SKIPPED = "SKIPPED"

    @property
    def terminal(self) -> bool:
        return self in TERMINAL_TASK_STATES


TERMINAL_TASK_STATES = frozenset({TaskStatus.SUCCEEDED, TaskStatus.FAILED,
                                  TaskStatus.CANCELED, TaskStatus.SKIPPED})


class WorkflowStatus(str, enum.Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELED = "CANCELED"


class ErrorCategory(str, enum.Enum):
    """Unified error taxonomy (UAO-DOC-04 §8)."""

    AUTHENTICATION = "AUTHENTICATION"
    AUTHORIZATION = "AUTHORIZATION"
    INVALID_INPUT = "INVALID_INPUT"
    UNSUPPORTED_OPERATION = "UNSUPPORTED_OPERATION"
    RATE_LIMITED = "RATE_LIMITED"
    TIMEOUT = "TIMEOUT"
    TRANSIENT_UNAVAILABLE = "TRANSIENT_UNAVAILABLE"
    PERMANENT_FAILURE = "PERMANENT_FAILURE"
    CANCELED = "CANCELED"
    OUTPUT_INVALID = "OUTPUT_INVALID"
    SECURITY_BLOCK = "SECURITY_BLOCK"
    UNKNOWN = "UNKNOWN"


RETRYABLE_BY_DEFAULT = frozenset({ErrorCategory.RATE_LIMITED, ErrorCategory.TIMEOUT,
                                  ErrorCategory.TRANSIENT_UNAVAILABLE})


class ExecutionStatus(str, enum.Enum):
    ACCEPTED = "accepted"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELED = "canceled"
    NEEDS_APPROVAL = "needs_approval"


@dataclass(slots=True)
class ErrorInfo:
    code: str
    category: ErrorCategory
    retryable: bool
    safe_message: str
    diagnostic_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "category": self.category.value,
                "retryable": self.retryable, "safe_message": self.safe_message,
                "diagnostic_ref": self.diagnostic_ref}


class UAOError(Exception):
    """Base exception carrying a classified, safe error."""

    def __init__(self, category: ErrorCategory, message: str, *, code: str | None = None,
                 retryable: bool | None = None, diagnostic_ref: str | None = None):
        super().__init__(message)
        self.category = category
        self.code = code or category.value.lower()
        self.retryable = (category in RETRYABLE_BY_DEFAULT) if retryable is None else retryable
        self.safe_message = message
        self.diagnostic_ref = diagnostic_ref

    def info(self) -> ErrorInfo:
        return ErrorInfo(self.code, self.category, self.retryable, self.safe_message,
                         self.diagnostic_ref)


@dataclass(slots=True)
class Usage:
    duration_ms: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    cost: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {"duration_ms": round(self.duration_ms, 3), "tokens_in": self.tokens_in,
                "tokens_out": self.tokens_out, "cost": self.cost}


@dataclass(slots=True)
class Envelope:
    """Unified response envelope (UAO-DOC-04 §7)."""

    execution_id: str
    capability_id: str
    capability_version: str
    status: ExecutionStatus
    output: Any = None
    artifact_refs: list[str] = field(default_factory=list)
    error: ErrorInfo | None = None
    usage: Usage = field(default_factory=Usage)
    provenance: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status is ExecutionStatus.SUCCEEDED

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "capability_id": self.capability_id,
            "capability_version": self.capability_version,
            "status": self.status.value,
            "output": self.output,
            "artifact_refs": list(self.artifact_refs),
            "error": self.error.to_dict() if self.error else None,
            "usage": self.usage.to_dict(),
            "provenance": dict(self.provenance),
        }


@dataclass(slots=True)
class ResourceBudget:
    max_seconds: float | None = None
    max_cost: float | None = None
    max_tokens: int | None = None
    max_parallel: int | None = None


@dataclass(slots=True)
class InvocationContext:
    """The minimal context handed to a connector (least-context principle)."""

    trace_id: str
    workflow_id: str
    task_id: str
    tenant: str
    attempt: int
    idempotency_key: str
    deadline: float | None
    policy_version: str
    context_snapshot: dict[str, Any] = field(default_factory=dict)
    actor_id: str | None = None

    def remaining(self) -> float | None:
        if self.deadline is None:
            return None
        return max(0.0, self.deadline - now())
