"""Authoritative state store access (ADR-0006).

Two dialects behind one tiny interface:

* ``postgresql://...``  -> PostgreSQL via psycopg 3 (the supported distributed backend)
* ``sqlite:///path`` or a bare path -> SQLite in WAL mode (single host / development only)

SQL is written once with ``?`` placeholders and translated for PostgreSQL. Every
mutation runs inside :meth:`Database.tx`, an explicit transaction. ``tx(lock=True)``
takes a write lock up-front (``BEGIN IMMEDIATE`` on SQLite); on PostgreSQL callers
use ``SELECT ... FOR UPDATE`` on the rows they fence on.
"""
from __future__ import annotations

import importlib

import json
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

_PLACEHOLDER = re.compile(r"\?")


class DatabaseUnavailable(RuntimeError):
    """The state store cannot be reached; callers must fail closed (no decision taken)."""


class ConflictError(RuntimeError):
    """Transaction aborted by a deadlock/serialization conflict; nothing was committed; safe to retry."""


def dumps(value: Any) -> str:
    # Strict JSON, no default=str and no NaN/Infinity literals (allow_nan=False): a non-JSON
    # value (bytes/set/object that could carry a secret, or a non-finite float) must be
    # scrubbed/normalized by the caller (worker scrub, control-plane redact -- both map
    # non-finite floats to None), never stringified into the state store, checkpoint column
    # or outbox payload here. Anything unnormalized fails loudly instead of being stored.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def loads(value: Any, default: Any = None) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    return json.loads(value)


class Cursor:
    def __init__(self, raw: Any, dialect: str):
        self._raw = raw
        self.dialect = dialect

    def execute(self, sql: str, params: tuple | list = ()) -> "Cursor":
        if self.dialect == "postgresql":
            sql = _PLACEHOLDER.sub("%s", sql.replace("%", "%%"))
        self._raw.execute(sql, tuple(params))
        return self

    @property
    def rowcount(self) -> int:
        return self._raw.rowcount

    def _cols(self) -> list[str]:
        return [d[0] for d in (self._raw.description or [])]

    def one(self) -> dict | None:
        row = self._raw.fetchone()
        if row is None:
            return None
        return dict(zip(self._cols(), row, strict=True))

    def all(self) -> list[dict]:
        cols = self._cols()
        return [dict(zip(cols, r, strict=True)) for r in self._raw.fetchall()]

    def scalar(self) -> Any:
        row = self._raw.fetchone()
        return None if row is None else row[0]


class Database:
    def __init__(self, dsn: str, *, connect_timeout: float = 5.0, idle_tx_timeout_ms: int | None = None,
                 statement_timeout_ms: int | None = None):
        self.dsn = dsn
        self.connect_timeout = connect_timeout
        # A frozen process (GC pause, SIGSTOP, VM freeze) that is inside a transaction keeps its row locks and
        # would block lease takeover forever; the server aborts such sessions after this timeout (PostgreSQL).
        self.idle_tx_timeout_ms = int(idle_tx_timeout_ms if idle_tx_timeout_ms is not None
                                      else os.environ.get("UAO_PG_IDLE_TX_TIMEOUT_MS", 10_000))
        self.statement_timeout_ms = int(statement_timeout_ms if statement_timeout_ms is not None
                                        else os.environ.get("UAO_PG_STATEMENT_TIMEOUT_MS", 30_000))
        if dsn.startswith(("postgresql://", "postgres://")):
            self.dialect = "postgresql"
            try:
                importlib.import_module("psycopg")  # availability probe
            except ImportError as exc:  # pragma: no cover - depends on install
                raise RuntimeError("PostgreSQL backend needs `pip install maestro-uao[postgres]`") from exc
        else:
            self.dialect = "sqlite"
            self.path = dsn[len("sqlite:///"):] if dsn.startswith("sqlite:///") else dsn
        self._local = threading.local()
        # Connection pool (UAO-X10-007 part 3, ADR-0027). The HTTP front end is thread-per-request, so a
        # purely thread-local connection meant a fresh PostgreSQL connect (TCP + auth + backend fork) for
        # almost every request. Connections are now checked out for the outermost transaction and returned
        # to a bounded LIFO idle list afterwards; ``_conn()`` called outside a transaction still pins the
        # connection to the calling thread (backups, migrations).
        self.pool_max_idle = int(os.environ.get("UAO_DB_POOL_MAX_IDLE", 16))
        self._idle: list[Any] = []
        self._pool_lock = threading.Lock()
        self.pool_stats = {"connects": 0, "reused": 0, "returned": 0, "discarded": 0, "stale_retries": 0}

    # -- connections -------------------------------------------------
    def _connect(self) -> Any:
        try:
            with self._pool_lock:
                self.pool_stats["connects"] += 1
            if self.dialect == "postgresql":
                import psycopg
                conn = psycopg.connect(self.dsn, autocommit=True, connect_timeout=int(self.connect_timeout),
                                       options=f"-c idle_in_transaction_session_timeout={self.idle_tx_timeout_ms}"
                                               f" -c statement_timeout={self.statement_timeout_ms}")
                return conn
            conn = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute("PRAGMA foreign_keys=ON")
            return conn
        except Exception as exc:
            raise DatabaseUnavailable(f"state store unavailable: {type(exc).__name__}") from exc

    def _healthy(self, conn: Any) -> bool:
        try:
            if self.dialect == "postgresql":
                from psycopg.pq import TransactionStatus
                return (not conn.closed and not conn.broken
                        and conn.info.transaction_status == TransactionStatus.IDLE)
            return not conn.in_transaction
        except Exception:
            return False

    def _checkout(self) -> tuple[Any, bool]:
        """Return (connection, reused). Reused connections may have been closed by the server while idle."""
        with self._pool_lock:
            while self._idle:
                conn = self._idle.pop()
                if self._healthy(conn):
                    self.pool_stats["reused"] += 1
                    return conn, True
                self.pool_stats["discarded"] += 1
        return self._connect(), False

    def _conn(self) -> Any:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn, reused = self._checkout()
            self._local.conn = conn
            self._local.reused = reused
            if getattr(self._local, "depth", 0) == 0:
                self._local.pinned = True  # used outside tx(): keep it for this thread (old behaviour)
        return conn

    def _release(self) -> None:
        """Return the thread's connection to the pool after its outermost transaction."""
        conn = getattr(self._local, "conn", None)
        self._local.conn = None
        if conn is None:
            return
        if self._healthy(conn):
            with self._pool_lock:
                if len(self._idle) < self.pool_max_idle:
                    self._idle.append(conn)
                    self.pool_stats["returned"] += 1
                    return
                self.pool_stats["discarded"] += 1
        try:
            conn.close()
        except Exception:
            pass  # connection already closed

    def _drop_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        self._local.conn = None
        self._local.pinned = False
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass  # connection already closed

    def _flush_idle(self) -> None:
        with self._pool_lock:
            idle, self._idle = self._idle, []
        for conn in idle:
            try:
                conn.close()
            except Exception:
                pass  # connection already closed

    def close(self) -> None:
        self._drop_conn()
        self._flush_idle()

    @contextmanager
    def tx(self, *, lock: bool = True, readonly: bool = False) -> Iterator[Cursor]:
        """Run a transaction (see :meth:`_tx`). The connection is held only for the outermost transaction."""
        local = self._local
        local.depth = getattr(local, "depth", 0) + 1
        try:
            with self._tx(lock=lock, readonly=readonly) as cur:
                yield cur
        finally:
            local.depth -= 1
            if local.depth == 0 and not getattr(local, "pinned", False):
                self._release()

    @contextmanager
    def _tx(self, *, lock: bool = True, readonly: bool = False) -> Iterator[Cursor]:
        """Run a transaction. Connection-level failures surface as DatabaseUnavailable.

        On SQLite every non-readonly transaction takes the write lock up-front (BEGIN IMMEDIATE),
        avoiding lock-upgrade failures; on PostgreSQL row locks are taken explicitly (FOR UPDATE).
        """
        lock = lock and not readonly
        conn = self._conn()
        if self.dialect == "postgresql":
            import psycopg
            try:
                raw = conn.cursor()
                raw.execute("BEGIN")
            except psycopg.OperationalError as exc:
                stale = getattr(self._local, "reused", False) and getattr(self._local, "depth", 0) <= 1
                self._drop_conn()
                if not stale:
                    raise DatabaseUnavailable(str(exc).splitlines()[0] if str(exc) else "pg error") from exc
                # A pooled connection went stale while idle (server restart, idle kill). Nothing has been
                # sent inside a transaction yet, so retrying BEGIN once on a fresh connection is safe; the
                # other idle connections are presumed stale as well.
                with self._pool_lock:
                    self.pool_stats["stale_retries"] += 1
                self._flush_idle()
                try:
                    conn = self._connect()
                    self._local.conn, self._local.reused = conn, False
                    raw = conn.cursor()
                    raw.execute("BEGIN")
                except psycopg.OperationalError as exc2:
                    self._drop_conn()
                    raise DatabaseUnavailable(str(exc2).splitlines()[0] if str(exc2) else "pg error") from exc2
            try:
                yield Cursor(raw, self.dialect)
                raw.execute("COMMIT")
            except psycopg.errors.TransactionRollback as exc:
                try:
                    raw.execute("ROLLBACK")
                except Exception:
                    self._drop_conn()
                raise ConflictError(type(exc).__name__) from exc
            except psycopg.OperationalError as exc:
                self._drop_conn()
                raise DatabaseUnavailable(str(exc).splitlines()[0] if str(exc) else "pg error") from exc
            except BaseException:
                try:
                    raw.execute("ROLLBACK")
                except Exception:
                    self._drop_conn()
                raise
        else:
            raw = conn.cursor()
            for i in range(200):
                try:
                    raw.execute("BEGIN IMMEDIATE" if lock else "BEGIN")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc) or i == 199:
                        raise
                    time.sleep(0.01)
            try:
                yield Cursor(raw, self.dialect)
                raw.execute("COMMIT")
            except BaseException:
                try:
                    raw.execute("ROLLBACK")
                except Exception:
                    pass  # connection already broken; it is discarded by the caller
                raise

    def query(self, sql: str, params: tuple | list = ()) -> list[dict]:
        with self.tx(readonly=True) as c:
            return c.execute(sql, params).all()

    def query_one(self, sql: str, params: tuple | list = ()) -> dict | None:
        with self.tx(readonly=True) as c:
            return c.execute(sql, params).one()

    def execute_script(self, script: str) -> None:
        conn = self._conn()
        if self.dialect == "postgresql":
            with conn.cursor() as cur:
                cur.execute(script)
        else:
            conn.executescript(script)

    def for_update(self) -> str:
        return " FOR UPDATE" if self.dialect == "postgresql" else ""

    def ping(self) -> bool:
        try:
            with self.tx(readonly=True) as c:
                c.execute("SELECT 1").scalar()
            return True
        except Exception:
            return False
