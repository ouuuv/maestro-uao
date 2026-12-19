"""Partition ownership with leases and fencing epochs (ADR-0007).

The workflow space is split into N partitions. Each control-plane replica holds
time-bound leases on a subset. Every acquisition after expiry increments the
partition ``epoch`` (fencing token). Every authoritative write by the scheduler
runs :meth:`PartitionLeases.fence` *inside the same transaction*: it locks the
partition row (``FOR UPDATE`` on PostgreSQL, ``BEGIN IMMEDIATE`` on SQLite) and
verifies that this replica is still the owner with the same epoch and an
unexpired lease. A paused or partitioned former owner therefore cannot commit a
decision after another replica took over: its write is rejected with
:class:`FencedError` (no split-brain writes). Safety does not depend on clock
synchronisation (owner+epoch comparison); liveness/failover time does.

Lease maintenance is batched (UAO-X10-007 part 3b): a steady-state ``tick()``
used to open one transaction per held partition to renew it (19 transactions /
19 statements per tick at the default 16 partitions), and ``fence()`` cost two
statements per authoritative write. Renewal, acquisition and release are now
single statements per phase inside one transaction each, and ``fence()`` is a
single ``INSERT ... SELECT ... FOR UPDATE`` that records the decision only if
ownership still holds. The semantics above are unchanged: every statement
still predicates on owner+epoch (and lease expiry where it did before), the
partition row is still locked until the caller's transaction commits, and
acquisition still re-checks expiry under ``FOR UPDATE`` before incrementing
the epoch.
"""
from __future__ import annotations

import math
import time

from .db import Cursor, Database


class FencedError(Exception):
    """This replica no longer owns the partition; the write was not applied."""


def _held_pairs(held: dict[int, int]) -> tuple[str, list[int]]:
    """``(part=? AND epoch=?) OR ...`` predicate + params for a held set, in part order."""
    parts = sorted(held)
    cond = " OR ".join("(part=? AND epoch=?)" for _ in parts)
    params: list[int] = []
    for part in parts:
        params += [part, held[part]]
    return cond, params


class PartitionLeases:
    def __init__(self, db: Database, member_id: str, *, ttl: float = 5.0, address: str = "", version: str = ""):
        self.db = db
        self.member_id = member_id
        self.ttl = ttl
        self.address = address
        self.version = version
        self.held: dict[int, int] = {}
        self.fenced_rejections = 0
        self.started_at = time.time()

    # -- membership ----------------------------------------------------
    def _heartbeat(self, c: Cursor, now: float) -> None:
        if c.execute("UPDATE cp_members SET last_seen=?, address=?, version=? WHERE member_id=?",
                     (now, self.address, self.version, self.member_id)).rowcount == 0:
            c.execute("INSERT INTO cp_members(member_id, address, version, started_at, last_seen) VALUES (?,?,?,?,?)",
                      (self.member_id, self.address, self.version, self.started_at, now))

    def heartbeat_member(self) -> None:
        with self.db.tx(lock=True) as c:
            self._heartbeat(c, time.time())

    def live_members(self) -> list[str]:
        cutoff = time.time() - self.ttl * 2
        return [r["member_id"] for r in
                self.db.query("SELECT member_id FROM cp_members WHERE last_seen>=? ORDER BY member_id", (cutoff,))]

    # -- leases --------------------------------------------------------
    def tick(self) -> dict[int, int]:
        """Renew held leases, acquire free ones up to a fair share, release surplus."""
        now = time.time()
        # Phase 1 (one transaction): heartbeat, renew every held lease in a
        # single owner+epoch-predicated UPDATE, then snapshot partitions and
        # live members for the share computation.
        with self.db.tx(lock=True) as c:
            self._heartbeat(c, now)
            lost: list[int] = []
            if self.held:
                cond, params = _held_pairs(self.held)
                renewed = c.execute(
                    f"UPDATE cp_partitions SET lease_until=? WHERE owner=? AND ({cond})",
                    [now + self.ttl, self.member_id, *params]).rowcount
                if renewed != len(self.held):
                    # Rare path (a lease was taken over): identify which held
                    # partitions no longer match owner+epoch.
                    marks = ",".join("?" * len(self.held))
                    still = {r["part"]: int(r["epoch"]) for r in c.execute(
                        f"SELECT part, epoch FROM cp_partitions WHERE owner=? AND part IN ({marks})",
                        [self.member_id, *sorted(self.held)]).all()}
                    lost = [p for p, e in self.held.items() if still.get(p) != e]
            rows = c.execute("SELECT part, owner, epoch, lease_until FROM cp_partitions ORDER BY part").all()
            cutoff = now - self.ttl * 2
            members = [r["member_id"] for r in c.execute(
                "SELECT member_id FROM cp_members WHERE last_seen>=? ORDER BY member_id", (cutoff,)).all()]
        for part in lost:
            self.held.pop(part, None)
        n = len(rows)
        share = math.ceil(n / max(1, len(members or [self.member_id])))
        # Phase 2 (one transaction): acquire expired/free partitions up to the
        # fair share. Candidates are re-checked under FOR UPDATE (another
        # replica may have taken one since the snapshot), then taken with one
        # epoch-incrementing UPDATE and one multi-row decision INSERT.
        want = share - len(self.held)
        if want > 0:
            # Candidates are capped at `want` so the FOR UPDATE set stays
            # small; if another replica took one first, the shortfall is
            # filled on the next tick (<=1s) rather than by locking more rows.
            candidates = [r["part"] for r in rows
                          if r["part"] not in self.held
                          and not (r["owner"] and r["lease_until"] >= now)][:want]
            if candidates:
                acquired: dict[int, int] = {}
                with self.db.tx(lock=True) as c:
                    marks = ",".join("?" * len(candidates))
                    cur = c.execute(
                        "SELECT part, owner, epoch, lease_until FROM cp_partitions"
                        f" WHERE part IN ({marks}) ORDER BY part" + self.db.for_update(),
                        candidates).all()
                    # The re-check predicate must match the UPDATE predicate
                    # exactly, so the decision rows below can never describe
                    # an acquisition the UPDATE did not make.
                    take = [r for r in cur if r["owner"] is None or r["lease_until"] < now]
                    if take:
                        marks = ",".join("?" * len(take))
                        taken = c.execute(
                            "UPDATE cp_partitions SET owner=?, epoch=epoch+1, lease_until=?"
                            f" WHERE part IN ({marks}) AND (owner IS NULL OR lease_until<?)",
                            [self.member_id, now + self.ttl, *[r["part"] for r in take], now]).rowcount
                        if taken != len(take):  # rows are locked; cannot happen unless the lock was bypassed
                            raise RuntimeError("partition acquire race: locked rows changed")
                        values = ",".join("(?,?,?,?,?,?)" for _ in take)
                        params: list = []
                        for r in take:
                            epoch = int(r["epoch"]) + 1
                            acquired[r["part"]] = epoch
                            params += [r["part"], epoch, self.member_id, "acquire", None, now]
                        c.execute(
                            "INSERT INTO cp_decisions(part, epoch, owner, kind, ref, at)"
                            f" VALUES {values}", params)
                self.held.update(acquired)
        # Phase 3 (one transaction): release surplus so newly joined replicas
        # get a share. Highest part numbers first, as before.
        if len(self.held) > share:
            surplus = {p: self.held[p] for p in sorted(self.held, reverse=True)[:len(self.held) - share]}
            cond, params = _held_pairs(surplus)
            with self.db.tx(lock=True) as c:
                c.execute(f"UPDATE cp_partitions SET lease_until=0 WHERE owner=? AND ({cond})",
                          [self.member_id, *params])
            for part in surplus:
                self.held.pop(part, None)
        return dict(self.held)

    def release_all(self) -> None:
        if self.held:
            try:
                cond, params = _held_pairs(self.held)
                with self.db.tx(lock=True) as c:
                    c.execute(f"UPDATE cp_partitions SET lease_until=0 WHERE owner=? AND ({cond})",
                              [self.member_id, *params])
            except Exception:
                pass  # best-effort early release; the lease still expires by TTL
        self.held.clear()

    def fence(self, c: Cursor, part: int, *, kind: str = "write", ref: str | None = None) -> int:
        """Verify ownership inside the caller's transaction and record the decision.

        One statement: the decision row is inserted only if the partition row
        still shows this replica as owner with the held epoch and an unexpired
        lease, and the ``FOR UPDATE`` lock on that row is held until the
        caller's transaction commits (on SQLite the caller's ``BEGIN
        IMMEDIATE`` write lock covers it). Zero rows inserted means fenced;
        the diagnostic SELECT runs only on that failure path.
        """
        epoch = self.held.get(part)
        now = time.time()
        if epoch is not None and c.execute(
                "INSERT INTO cp_decisions(part, epoch, owner, kind, ref, at)"
                " SELECT ?,?,?,?,?,? FROM cp_partitions"
                " WHERE part=? AND owner=? AND epoch=? AND lease_until>=?" + self.db.for_update(),
                (part, epoch, self.member_id, kind, ref, now,
                 part, self.member_id, epoch, now)).rowcount == 1:
            return epoch
        row = c.execute("SELECT owner, epoch, lease_until FROM cp_partitions WHERE part=?",
                        (part,)).one()
        self.held.pop(part, None)
        self.fenced_rejections += 1
        raise FencedError(f"partition {part}: not owner (held epoch {epoch}, db {dict(row) if row else None})")
