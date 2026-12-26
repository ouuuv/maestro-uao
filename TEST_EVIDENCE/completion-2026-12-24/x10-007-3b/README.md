# X10-007 part 3b — PostgreSQL ceiling, repeated measurement

- **Base:** `main` `d4e011d8bd1807926fa0935ee9ab0c8885b1a418` plus the
  completion-1237 working tree (benchmark change is `cpu_model` recording
  only; no scheduling/audit code changed in this item).
- **Environment:** single host, 4 CPU (AMD EPYC 9D25, see `lscpu.txt`),
  7.8 GB RAM, Python 3.12.3, PostgreSQL 16.2 (pgserver-bundled binaries,
  run as an unprivileged user on the same host), 1 control-plane process
  + 2 worker processes × concurrency 8, client and DB on the same host.
  This is a single-host measurement; it does not prove multi-host
  behavior or capacity. `/tmp` is a 512 MB tmpfs and filled up *after*
  run 3 finished (first no-space error 8 s after `pg-run3.json` was
  written); run 3 ran with the disk nearly full, which is a declared
  environment limit on that run.
- **Reproduce:**
  `python benchmarks/distributed_load.py --rates 5,10,20,40 --duration 10 --pg-dsn postgresql://uao@127.0.0.1:55433/postgres -o pg-runN.json`
  (3 runs, raw JSON with per-workflow samples in `pg-run{1,2,3}.json`).

## Results (median of 3, range in brackets)

| Offered wf/s | Throughput wf/s | e2e p50 ms | e2e p95 ms | CP CPU % of 1 core |
|---|---|---|---|---|
| 5 | 5.06 [5.06–5.06] | 77 | 155 | 17 |
| 10 | 10.02 [10.01–10.02] | 76 | 125 | 28 |
| 20 | 16.78 [9.12–19.91] | 81 | 2221 | 53 |
| 40 | 8.19 [7.80–10.05] | 23825 | 40794 | 54 |

All 750 workflows per run reached `SUCCEEDED`; submit errors 0;
not-terminal after drain 0 in every step. Duplicate execution was not
directly counted (attempt rows are not in the benchmark output), so
"no double execution" is **not** claimed from this evidence alone.

## Reading (OBSERVED, not a capacity claim)

- 10 wf/s is stable across all three runs (p95 ≤ 184 ms). 20 wf/s is
  unstable: one run clean (19.91 wf/s, p95 175 ms), one partial
  (16.78, p95 2.2 s), one collapsed into queueing (9.12, p50 8.3 s).
  At 40 wf/s offered, throughput *falls* to ~8–10 wf/s with p50 ~24 s:
  saturation with queueing collapse, not a graceful ceiling.
- The control-plane process is the busiest measured component
  (~53–67% of one core at saturation; workers ≤9% each). PostgreSQL's
  own CPU was not measured (separate process/user), so the bottleneck
  is localized to "control-plane process and/or its DB interaction",
  not proven to be a specific lock. `audit_head` remains 3 statements
  with a global row lock; merging it needs an ADR (hashing in SQL or a
  schema change) — an owner/architecture decision, not taken here.
- No numeric ceiling target was set by the owner, so this closes the
  *measurement* half of 3b on this host class only. A target, a
  dedicated PG host, and the `audit_head` ADR remain owner decisions.
  X10-007 stays IN_PROGRESS; DONE is human (BLK-08).
