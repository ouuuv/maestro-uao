"""Transactional outbox relay, inbox dedupe and dead-letter queue (ADR-0008).

Events are written to ``outbox`` in the same transaction as the state change
that caused them. The partition owner relays them to webhook subscriptions:
at-least-once delivery, HMAC-SHA256 signature, exponential backoff, and after
``max_attempts`` the delivery is dead-lettered (never silently dropped).
Consumers deduplicate with :class:`Inbox` keyed by the CloudEvents ``id``.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from typing import Any, Callable

from .auth import Principal, require
from .db import Database, dumps, loads
from .partitions import FencedError, PartitionLeases

MAX_ATTEMPTS = 6


def sign(secret: bytes, body: bytes, ts: str) -> str:
    return "sha256=" + hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def resolve_secret(ref: str | None) -> bytes | None:
    if not ref:
        return None
    if ref.startswith("env:"):
        v = os.environ.get(ref[4:])
        return v.encode() if v else None
    raise ValueError("unsupported secret reference (use env:NAME)")


def _http_post(url: str, body: bytes, headers: dict[str, str], timeout: float = 3.0,
               pinned: list[str] | None = None) -> int:
    """Default poster: connect only to IPs guard_url already checked.

    The previous urllib poster re-resolved DNS at send time, so a rebinding
    answer could swap a public address for a private one between the guard
    check and the connect (A1109 webhook pinning).  ``pinned`` is required:
    there is no unpinned send path.
    """
    if not pinned:
        raise ValueError("webhook send requires guard_url-pinned IPs")
    from ..adapters.http import pinned_http_post
    return pinned_http_post(url, body, headers, pinned, timeout=timeout)


class Relay:
    def __init__(self, db: Database, leases: PartitionLeases, *, poster: Callable[..., int] = _http_post,
                 base_backoff: float = 0.5, allow_private: bool = False,
                 allowed_ports: tuple[int, ...] = ()):
        self.allow_private = allow_private
        self.allowed_ports = tuple(allowed_ports)
        self.db = db
        self.leases = leases
        self.poster = poster
        self.base_backoff = base_backoff
        self.stats = {"delivered": 0, "failed_attempts": 0, "dead": 0, "events": 0}

    def pass_once(self, limit: int = 200) -> int:
        n = 0
        for part in list(self.leases.held):
            try:
                n += self._relay_part(part, limit)
            except FencedError:
                pass  # partition lost mid-relay; the new owner relays it (fenced)
        return n

    def _relay_part(self, part: int, limit: int) -> int:
        now = time.time()
        rows = self.db.query("SELECT * FROM outbox WHERE status='PENDING' AND part=? AND next_at<=? ORDER BY id LIMIT ?",
                             (part, now, limit))
        for ev in rows:
            subs = [s for s in self.db.query("SELECT * FROM subscriptions WHERE tenant_id=? AND active=1",
                                             (ev["tenant_id"],)) if _topic_match(loads(s["topics"], []), ev["topic"])]
            pending = False
            for s in subs:
                d = self.db.query_one("SELECT * FROM deliveries WHERE event_id=? AND sub_id=?", (ev["event_id"], s["sub_id"]))
                if d and d["status"] in ("DELIVERED", "DEAD"):
                    continue
                if d and d["next_at"] > now:
                    pending = True
                    continue
                attempts = (d["attempts"] if d else 0) + 1
                body = ev["payload"].encode()
                ts = str(int(time.time()))
                headers = {"Content-Type": "application/cloudevents+json", "X-UAO-Event-Id": ev["event_id"],
                           "X-UAO-Timestamp": ts}
                err = None
                try:
                    from ..adapters.http import guard_url
                    # Operator policy from config (A1378-C-002), never a
                    # subscriber-declared manifest field.
                    pinned = guard_url(s["url"], {},
                                       operator_allow_private=self.allow_private,
                                       operator_allow_ports=list(self.allowed_ports))
                    secret = resolve_secret(s["secret_ref"])
                    if secret:
                        headers["X-UAO-Signature"] = sign(secret, body, ts)
                    # Operator-injected posters with the old 3-arg shape
                    # (test doubles / custom transports) still only receive
                    # the URL after the guard passed; the default poster is
                    # the pinned production path.  Signature inspection, not
                    # a TypeError catch, so a failure inside a pinned send
                    # can never fall back to an unpinned resend.
                    import inspect
                    if "pinned" in inspect.signature(self.poster).parameters:
                        code = self.poster(s["url"], body, headers, pinned=pinned)
                    else:
                        code = self.poster(s["url"], body, headers)
                    ok = 200 <= code < 300
                    if not ok:
                        err = f"HTTP {code}"
                except Exception as exc:  # network failure
                    ok, err = False, type(exc).__name__
                with self.db.tx(lock=True) as c:
                    self.leases.fence(c, part, kind="outbox.deliver", ref=ev["event_id"])
                    if ok:
                        status, next_at = "DELIVERED", 0
                        self.stats["delivered"] += 1
                    elif attempts >= MAX_ATTEMPTS:
                        status, next_at = "DEAD", 0
                        self.stats["dead"] += 1
                        c.execute("INSERT INTO dead_letters(source, ref_id, tenant_id, payload, error, created_at)"
                                  " VALUES (?,?,?,?,?,?)", ("webhook", f"{ev['event_id']}:{s['sub_id']}",
                                                            ev["tenant_id"], ev["payload"], err, time.time()))
                    else:
                        status, next_at = "RETRY", time.time() + self.base_backoff * (2 ** (attempts - 1))
                        self.stats["failed_attempts"] += 1
                        pending = True
                    if d:
                        c.execute("UPDATE deliveries SET status=?, attempts=?, next_at=?, last_error=? WHERE event_id=?"
                                  " AND sub_id=?", (status, attempts, next_at, err, ev["event_id"], s["sub_id"]))
                    else:
                        c.execute("INSERT INTO deliveries(event_id, sub_id, status, attempts, next_at, last_error)"
                                  " VALUES (?,?,?,?,?,?)", (ev["event_id"], s["sub_id"], status, attempts, next_at, err))
            with self.db.tx(lock=True) as c:
                self.leases.fence(c, part, kind="outbox.mark", ref=ev["event_id"])
                if pending:
                    nxt = min([d["next_at"] for d in c.execute(
                        "SELECT next_at FROM deliveries WHERE event_id=? AND status='RETRY'", (ev["event_id"],)).all()]
                        or [time.time() + self.base_backoff])
                    c.execute("UPDATE outbox SET attempts=attempts+1, next_at=? WHERE id=?", (nxt, ev["id"]))
                else:
                    c.execute("UPDATE outbox SET status='SENT' WHERE id=?", (ev["id"],))
            self.stats["events"] += 1
        return len(rows)


def _topic_match(patterns: list[str], topic: str) -> bool:
    for p in patterns:
        if p == "*" or p == topic or (p.endswith(".*") and topic.startswith(p[:-1])):
            return True
    return False


def create_subscription(db: Database, p: Principal, *, url: str, topics: list[str], secret_ref: str | None,
                        allow_private: bool = False,
                        allowed_ports: tuple[int, ...] = ()) -> dict:
    from ..adapters.http import guard_url
    require(p, "subscription.create")
    tenant = p.tenant_id
    if tenant == "*":
        raise PermissionError("subscriptions are tenant scoped")
    guard_url(url, {}, operator_allow_private=allow_private,
              operator_allow_ports=list(allowed_ports))
    if secret_ref and not secret_ref.startswith("env:"):
        raise ValueError("secret_ref must be an env: reference; raw secrets are not stored")
    sid = "sub_" + uuid.uuid4().hex[:12]
    with db.tx(lock=True) as c:
        c.execute("INSERT INTO subscriptions(sub_id, tenant_id, url, secret_ref, topics, created_at) VALUES (?,?,?,?,?,?)",
                  (sid, tenant, url, secret_ref, dumps(topics), time.time()))
    return {"sub_id": sid, "url": url, "topics": topics}


def replay_dead_letter(db: Database, p: Principal, dl_id: int) -> dict:
    require(p, "dlq.replay")
    with db.tx(lock=True) as c:
        d = c.execute("SELECT * FROM dead_letters WHERE id=?", (dl_id,)).one()
        if d is None or (p.tenant_id != "*" and d["tenant_id"] != p.tenant_id):
            raise LookupError("not found")
        if d["source"] != "webhook" or d["status"] != "OPEN":
            raise ValueError("only open webhook dead letters can be replayed")
        event_id, sub_id = d["ref_id"].split(":", 1)
        c.execute("UPDATE deliveries SET status='RETRY', attempts=0, next_at=0 WHERE event_id=? AND sub_id=?",
                  (event_id, sub_id))
        c.execute("UPDATE outbox SET status='PENDING', next_at=0 WHERE event_id=?", (event_id,))
        c.execute("UPDATE dead_letters SET status='REPLAYED', resolved_by=?, resolved_at=? WHERE id=?",
                  (p.id, time.time(), dl_id))
    return {"id": dl_id, "status": "REPLAYED"}


class Inbox:
    """Consumer-side dedupe: process each event id at most once per consumer (effectively-once processing)."""

    def __init__(self, db: Database, consumer: str):
        self.db, self.consumer = db, consumer

    def process(self, event: dict, handler: Callable[[dict], Any]) -> bool:
        with self.db.tx(lock=True) as c:
            if c.execute("SELECT 1 FROM inbox WHERE consumer=? AND message_id=?",
                         (self.consumer, event["id"])).one():
                return False
            handler(event)
            c.execute("INSERT INTO inbox(consumer, message_id, received_at) VALUES (?,?,?)",
                      (self.consumer, event["id"], time.time()))
        return True


def verify_signature(secret: bytes, body: bytes, headers: dict[str, str], *, tolerance_s: float = 300) -> bool:
    h = {k.lower(): v for k, v in headers.items()}
    ts = h.get("x-uao-timestamp", "")
    sig = h.get("x-uao-signature", "")
    try:
        if abs(time.time() - int(ts)) > tolerance_s:
            return False
    except ValueError:
        return False
    return hmac.compare_digest(sign(secret, body, ts), sig)


__all__ = ["Relay", "Inbox", "create_subscription", "replay_dead_letter", "sign", "verify_signature", "json"]
