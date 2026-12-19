"""Resource limits and budgets (B-11, THR-EXHAUST, ADR-0011).

Limits exist at several levels; each is enforced by the control plane inside the
same transaction that admits work, so concurrent replicas cannot overshoot:

* tenant: ``max_queued_tasks`` (backpressure, 429), ``max_workflows_per_minute``,
  ``max_running_tasks`` (claim-time), ``max_cost_per_day`` (budget ledger below),
  ``max_running_per_capability`` (claim-time, e.g. ``{"model.chat": 4}``);
* workflow: ``MAX_TASKS_PER_WORKFLOW``, payload size, ``deadline_s``;
* task: ``timeout_s`` -> lease, ``max_attempts`` with capped exponential backoff;
* node: ``max_concurrency`` advertised at enrollment;
* sandbox: rlimits (address space, CPU, file size) and wall-clock timeout.

The budget ledger uses the ``usage`` table keyed by (tenant, scope, window_start).
"""
from __future__ import annotations

import time

from .db import Cursor

DAY = 86400.0
# Maximum interval between worker lease renewals (_renew_loop clamps to this);
# shared with the control plane, whose renewal-silence floor is a multiple of it
# (ADR-0030), so the two sides cannot drift apart.
MAX_LEASE_RENEW_INTERVAL_S = 5.0


class LimitExceeded(Exception):
    def __init__(self, scope: str, used: float, amount: float, limit: float):
        super().__init__(f"{scope}: used {used:g} + {amount:g} exceeds limit {limit:g}")
        self.scope, self.used, self.amount, self.limit = scope, used, amount, limit


def window_start(now: float, window_s: float) -> float:
    return float(int(now // window_s) * window_s)


def used(c: Cursor, tenant: str, scope: str, window_s: float = DAY, now: float | None = None) -> float:
    ws = window_start(now or time.time(), window_s)
    v = c.execute("SELECT used FROM usage WHERE tenant_id=? AND scope=? AND window_start=?",
                  (tenant, scope, ws)).scalar()
    return float(v or 0)


def charge(c: Cursor, tenant: str, scope: str, amount: float, limit: float | None, *, window_s: float = DAY,
           now: float | None = None) -> float:
    """Atomically add ``amount`` to the window; raise LimitExceeded (and add nothing) if it would exceed ``limit``."""
    if amount < 0:
        raise ValueError("amount must be >= 0")
    ws = window_start(now or time.time(), window_s)
    c.execute("INSERT INTO usage(tenant_id, scope, window_start, used) VALUES (?,?,?,0) ON CONFLICT DO NOTHING",
              (tenant, scope, ws))
    lock = " FOR UPDATE" if c.dialect == "postgresql" else ""
    cur = float(c.execute(f"SELECT used FROM usage WHERE tenant_id=? AND scope=? AND window_start=?{lock}",
                          (tenant, scope, ws)).scalar() or 0)
    if limit is not None and cur + amount > float(limit) + 1e-9:
        raise LimitExceeded(scope, cur, amount, float(limit))
    c.execute("UPDATE usage SET used=used+? WHERE tenant_id=? AND scope=? AND window_start=?",
              (amount, tenant, scope, ws))
    return cur + amount
