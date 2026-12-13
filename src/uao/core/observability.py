"""Lightweight metrics with Prometheus text exposition (no dependencies).

Label cardinality is bounded (``max_series``) so a fleet of millions of
capabilities cannot blow up metric memory: overflow series fold into
``{overflow="true"}``.
"""
from __future__ import annotations

import bisect
import threading
from typing import Iterable

_BUCKETS = (1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000)


class Metrics:
    def __init__(self, max_series: int = 10_000):
        self._c: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._g: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._h: dict[tuple[str, tuple[tuple[str, str], ...]], list[float]] = {}
        self._max = max_series
        self._lock = threading.Lock()

    def _key(self, name: str, labels: dict[str, str] | None, store: dict) -> tuple:
        k = (name, tuple(sorted((labels or {}).items())))
        if k not in store and len(store) >= self._max:
            return (name, (("overflow", "true"),))
        return k

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        with self._lock:
            k = self._key(name, labels, self._c)
            self._c[k] = self._c.get(k, 0.0) + value

    def set(self, name: str, value: float, **labels: str) -> None:
        with self._lock:
            self._g[self._key(name, labels, self._g)] = value

    def observe(self, name: str, value_ms: float, **labels: str) -> None:
        with self._lock:
            k = self._key(name, labels, self._h)
            h = self._h.get(k)
            if h is None:
                h = self._h[k] = [0.0] * (len(_BUCKETS) + 3)  # buckets.., +Inf, sum, count
            h[bisect.bisect_left(_BUCKETS, value_ms)] += 1
            h[-2] += value_ms
            h[-1] += 1

    def counter(self, name: str, **labels: str) -> float:
        return self._c.get((name, tuple(sorted(labels.items()))), 0.0)

    def snapshot(self) -> dict[str, float]:
        out: dict[str, float] = {}
        for (n, lb), v in {**self._c, **self._g}.items():
            out[n + ("{" + ",".join(f"{a}={b}" for a, b in lb) + "}" if lb else "")] = v
        return out

    def prometheus(self) -> str:
        lines: list[str] = []

        def fmt(lb: Iterable[tuple[str, str]]) -> str:
            lb = list(lb)
            return "{" + ",".join(f'{a}="{b}"' for a, b in lb) + "}" if lb else ""
        with self._lock:
            for (n, lb), v in sorted(self._c.items()):
                lines.append(f"uao_{n}_total{fmt(lb)} {v}")
            for (n, lb), v in sorted(self._g.items()):
                lines.append(f"uao_{n}{fmt(lb)} {v}")
            for (n, lb), h in sorted(self._h.items()):
                acc = 0.0
                for i, b in enumerate((*_BUCKETS, "+Inf")):
                    acc += h[i]
                    lines.append(f"uao_{n}_bucket{fmt([*lb, ('le', str(b))])} {acc}")
                lines.append(f"uao_{n}_sum{fmt(lb)} {h[-2]}")
                lines.append(f"uao_{n}_count{fmt(lb)} {h[-1]}")
        return "\n".join(lines) + "\n"
