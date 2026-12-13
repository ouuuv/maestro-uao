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
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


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
        return dict(zip(self._cols(), row))

    def all(self) -> list[dict]:
        cols = self._cols()
        return [dict(zip(cols, r)) for r in self._raw.fetchall()]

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
                import psycopg  # noqa: F401
            except ImportError as exc:  # pragma: no cover - depends on install
                raise RuntimeError("PostgreSQL backend needs `pip install maestro-uao[postgres]`") from exc
        else:
            self.dialect = "sqlite"
            self.path = dsn[len("sqlite:///"):] if dsn.startswith("sqlite:///") else dsn
        self._local = threading.local()

    # -- connections -------------------------------------------------
    def _connect(self) -> Any:
        try:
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

    def _conn(self) -> Any:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    def _drop_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        self._local.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass  # connection already closed

    def close(self) -> None:
        self._drop_conn()

    @contextmanager
    def tx(self, *, lock: bool = True, readonly: bool = False) -> Iterator[Cursor]:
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
                self._drop_conn()
                raise DatabaseUnavailable(str(exc).splitlines()[0] if str(exc) else "pg error") from exc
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
