"""SQL statement/transaction counter for the control plane (Work ID UAO-X10-007).

Profiling aid only, never imported by the product. Activate it for a benchmark run with
``PYTHONPATH=benchmarks/profiling UAO_PROFILE_DIR=<dir>``: every process started by the run
imports this ``sitecustomize``; only control-plane processes write
``<dir>/cp-sql-<pid>.txt`` (cumulative counts, rewritten every 2 s, because the harness stops
processes with SIGKILL and atexit hooks would not run). Rates come from two snapshots:
(statements_t1 - statements_t0) / (elapsed_t1 - elapsed_t0).
"""
import collections
import contextlib
import os
import sys
import threading
import time

_OUT = os.environ.get("UAO_PROFILE_DIR")

if _OUT:
    from uao.distributed import db as _dbm

    _counts: collections.Counter = collections.Counter()
    _tx = [0]
    _orig_execute = _dbm.Cursor.execute
    _orig_tx = _dbm.Database.tx
    _orig_connect = _dbm.Database._connect
    _connects = [0]

    def _connect_count(self, *a, **k):
        _connects[0] += 1
        return _orig_connect(self, *a, **k)

    def _counting(self, sql, *a, **k):
        _counts[" ".join(sql.split())[:110]] += 1
        return _orig_execute(self, sql, *a, **k)

    @contextlib.contextmanager
    def _tx_count(self, *a, **k):
        _tx[0] += 1
        with _orig_tx(self, *a, **k) as c:
            yield c

    _dbm.Cursor.execute = _counting
    _dbm.Database.tx = _tx_count
    _dbm.Database._connect = _connect_count  # new state-store connections (UAO-X10-007 part 3)

    def _loop():
        time.sleep(1)
        if "controlplane" not in " ".join(sys.argv):
            return
        t0 = time.time()
        while True:
            time.sleep(2)
            snap = dict(_counts)
            path = os.path.join(_OUT, "cp-sql-%d.txt" % os.getpid())
            with open(path, "w", encoding="utf-8") as f:
                f.write("elapsed %.1f statements %d transactions %d connects %d\n"
                        % (time.time() - t0, sum(snap.values()), _tx[0], _connects[0]))
                for q, n in sorted(snap.items(), key=lambda kv: -kv[1])[:60]:
                    f.write("%8d  %s\n" % (n, q))

    threading.Thread(target=_loop, daemon=True, name="uao-sql-profile").start()
