"""Durable state: key-value namespaces and an append-only event table.

``MemoryStore`` is for tests and ephemeral runs. ``SQLiteStore`` uses WAL
mode and batched commits so it can absorb high event rates on a single node;
swap in PostgreSQL/FoundationDB/etc. by implementing the same interface.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Iterator

from .events import Event


class StateStore:
    def get(self, ns: str, key: str) -> Any | None: ...
    def put(self, ns: str, key: str, value: Any) -> None: ...
    def delete(self, ns: str, key: str) -> None: ...
    def keys(self, ns: str) -> Iterator[str]: ...
    def append_event(self, ev: Event) -> None: ...
    def events(self, after_seq: int = 0, limit: int = 1000) -> list[dict[str, Any]]: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


class MemoryStore(StateStore):
    def __init__(self) -> None:
        self._kv: dict[str, dict[str, str]] = {}
        self._events: list[dict[str, Any]] = []

    def get(self, ns: str, key: str) -> Any | None:
        raw = self._kv.get(ns, {}).get(key)
        return None if raw is None else json.loads(raw)

    def put(self, ns: str, key: str, value: Any) -> None:
        self._kv.setdefault(ns, {})[key] = json.dumps(value, default=str)

    def delete(self, ns: str, key: str) -> None:
        self._kv.get(ns, {}).pop(key, None)

    def keys(self, ns: str) -> Iterator[str]:
        return iter(list(self._kv.get(ns, {})))

    def append_event(self, ev: Event) -> None:
        self._events.append(ev.to_dict())

    def events(self, after_seq: int = 0, limit: int = 1000) -> list[dict[str, Any]]:
        return [e for e in self._events if e["seq"] > after_seq][:limit]

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


class SQLiteStore(StateStore):
    def __init__(self, path: str, batch: int = 500):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("CREATE TABLE IF NOT EXISTS kv (ns TEXT, k TEXT, v TEXT, PRIMARY KEY (ns, k))")
        self._db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, "
                         "type TEXT, subject TEXT, workflow_id TEXT, time REAL, hash TEXT, body TEXT)")
        self._db.execute("CREATE INDEX IF NOT EXISTS ev_wf ON events(workflow_id)")
        self._lock = threading.Lock()
        self._buf: list[tuple[Any, ...]] = []
        self._kvbuf: dict[tuple[str, str], str | None] = {}
        self._batch = batch

    def get(self, ns: str, key: str) -> Any | None:
        with self._lock:
            if (ns, key) in self._kvbuf:
                raw = self._kvbuf[(ns, key)]
            else:
                row = self._db.execute("SELECT v FROM kv WHERE ns=? AND k=?", (ns, key)).fetchone()
                raw = row[0] if row else None
        return None if raw is None else json.loads(raw)

    def put(self, ns: str, key: str, value: Any) -> None:
        with self._lock:
            self._kvbuf[(ns, key)] = json.dumps(value, default=str)
            if len(self._kvbuf) >= self._batch:
                self._flush_locked()

    def delete(self, ns: str, key: str) -> None:
        with self._lock:
            self._kvbuf[(ns, key)] = None

    def keys(self, ns: str) -> Iterator[str]:
        self.flush()
        with self._lock:
            rows = self._db.execute("SELECT k FROM kv WHERE ns=?", (ns,)).fetchall()
        return iter([r[0] for r in rows])

    def append_event(self, ev: Event) -> None:
        with self._lock:
            self._buf.append((ev.seq, ev.id, ev.type, ev.subject, ev.workflow_id, ev.time, ev.hash,
                              json.dumps(ev.to_dict(), default=str)))
            if len(self._buf) >= self._batch:
                self._flush_locked()

    def events(self, after_seq: int = 0, limit: int = 1000) -> list[dict[str, Any]]:
        self.flush()
        with self._lock:
            rows = self._db.execute("SELECT body FROM events WHERE seq>? ORDER BY seq LIMIT ?",
                                    (after_seq, limit)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def _flush_locked(self) -> None:
        if not self._buf and not self._kvbuf:
            return
        self._db.execute("BEGIN")
        try:
            if self._buf:
                self._db.executemany("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?)", self._buf)
            ups = [(ns, k, v) for (ns, k), v in self._kvbuf.items() if v is not None]
            dels = [(ns, k) for (ns, k), v in self._kvbuf.items() if v is None]
            if ups:
                self._db.executemany("INSERT INTO kv VALUES (?,?,?) ON CONFLICT(ns,k) DO UPDATE SET v=excluded.v", ups)
            if dels:
                self._db.executemany("DELETE FROM kv WHERE ns=? AND k=?", dels)
            self._db.execute("COMMIT")
        except Exception:
            self._db.execute("ROLLBACK")
            raise
        self._buf.clear()
        self._kvbuf.clear()

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()

    def close(self) -> None:
        self.flush()
        self._db.close()
