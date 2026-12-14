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
"""
from __future__ import annotations

import math
import time

from .db import Cursor, Database


class FencedError(Exception):
    """This replica no longer owns the partition; the write was not applied."""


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
    def heartbeat_member(self) -> None:
        now = time.time()
        with self.db.tx(lock=True) as c:
            if c.execute("UPDATE cp_members SET last_seen=?, address=?, version=? WHERE member_id=?",
                         (now, self.address, self.version, self.member_id)).rowcount == 0:
                c.execute("INSERT INTO cp_members(member_id, address, version, started_at, last_seen) VALUES (?,?,?,?,?)",
                          (self.member_id, self.address, self.version, self.started_at, now))

    def live_members(self) -> list[str]:
        cutoff = time.time() - self.ttl * 2
        return [r["member_id"] for r in
                self.db.query("SELECT member_id FROM cp_members WHERE last_seen>=? ORDER BY member_id", (cutoff,))]

    # -- leases --------------------------------------------------------
    def tick(self) -> dict[int, int]:
        """Renew held leases, acquire free ones up to a fair share, release surplus."""
        self.heartbeat_member()
        now = time.time()
        rows = self.db.query("SELECT part, owner, epoch, lease_until FROM cp_partitions ORDER BY part")
        n = len(rows)
        members = self.live_members() or [self.member_id]
        share = math.ceil(n / max(1, len(members)))
        # renew
        for r in rows:
            part = r["part"]
            if part in self.held:
                with self.db.tx(lock=True) as c:
                    ok = c.execute("UPDATE cp_partitions SET lease_until=? WHERE part=? AND owner=? AND epoch=?",
                                   (now + self.ttl, part, self.member_id, self.held[part])).rowcount
                if not ok:
                    self.held.pop(part, None)
        # acquire expired/free partitions
        for r in rows:
            if len(self.held) >= share:
                break
            part = r["part"]
            if part in self.held or (r["owner"] and r["lease_until"] >= now):
                continue
            with self.db.tx(lock=True) as c:
                cur = c.execute("SELECT owner, epoch, lease_until FROM cp_partitions WHERE part=?" + self.db.for_update(),
                                (part,)).one()
                if cur["owner"] and cur["lease_until"] >= now:
                    continue
                epoch = int(cur["epoch"]) + 1
                c.execute("UPDATE cp_partitions SET owner=?, epoch=?, lease_until=? WHERE part=?",
                          (self.member_id, epoch, now + self.ttl, part))
                c.execute("INSERT INTO cp_decisions(part, epoch, owner, kind, ref, at) VALUES (?,?,?,?,?,?)",
                          (part, epoch, self.member_id, "acquire", None, now))
            self.held[part] = epoch
        # release surplus so newly joined replicas get a share
        while len(self.held) > share:
            part = max(self.held)
            epoch = self.held.pop(part)
            with self.db.tx(lock=True) as c:
                c.execute("UPDATE cp_partitions SET lease_until=0 WHERE part=? AND owner=? AND epoch=?",
                          (part, self.member_id, epoch))
        return dict(self.held)

    def release_all(self) -> None:
        for part, epoch in list(self.held.items()):
            try:
                with self.db.tx(lock=True) as c:
                    c.execute("UPDATE cp_partitions SET lease_until=0 WHERE part=? AND owner=? AND epoch=?",
                              (part, self.member_id, epoch))
            except Exception:
                pass  # best-effort early release; the lease still expires by TTL
        self.held.clear()

    def fence(self, c: Cursor, part: int, *, kind: str = "write", ref: str | None = None) -> int:
        """Verify ownership inside the caller's transaction and record the decision."""
        epoch = self.held.get(part)
        row = c.execute("SELECT owner, epoch, lease_until FROM cp_partitions WHERE part=?" + self.db.for_update(),
                        (part,)).one()
        now = time.time()
        if epoch is None or row is None or row["owner"] != self.member_id or int(row["epoch"]) != epoch \
                or row["lease_until"] < now:
            self.held.pop(part, None)
            self.fenced_rejections += 1
            raise FencedError(f"partition {part}: not owner (held epoch {epoch}, db {dict(row) if row else None})")
        c.execute("INSERT INTO cp_decisions(part, epoch, owner, kind, ref, at) VALUES (?,?,?,?,?,?)",
                  (part, epoch, self.member_id, kind, ref, now))
        return epoch
