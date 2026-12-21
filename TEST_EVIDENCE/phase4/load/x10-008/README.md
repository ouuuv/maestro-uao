# UAO-X10-008 — flaky-test diagnosis

Base: `main` c7d7020. Local environment: Python 3.12.3, isolated venv, SQLite,
single host, no PostgreSQL server available locally (CI is the PostgreSQL gate).

## Documented failures

1. `test_worker_crash_recovery_is_bounded_by_lease_timeout` — failed in CI run
   50426375079 on the same head that later passed; failed once locally on #27;
   4/4 alone on main (third review).
2. `tests/distributed/test_limits.py:62` (`peak == 1`) — failed on PostgreSQL in
   CI run 50463686358 (push), while the pull_request run was green (fourth review).
3. `test_worker_kill9_reroute_without_duplicate_effects` — one intermittent local
   failure under CPU contention during #28 work; passed alone and on full rerun.

CI job logs were not readable through the available connector tools in this
session (no Actions-log tool); the run IDs and failing assertions above are from
the reviewer reports, not re-derived here.

## Local repetition before the fix (unloaded, then 6-way parallel stress)

| Test | Sequential | Parallel stress |
|---|---|---|
| test_limits concurrency (SQLite) | 30/30 passed | — |
| test_worker_kill9 | 15/15 passed | 3/3 passed |
| test_worker_crash_recovery | 15/15 passed | 3/3 passed |

None reproduced locally. The diagnoses below are from code analysis of the
documented failure modes; each fix removes a real race whether or not it was
the exact trigger of the recorded run.

## Root causes and fixes

### test_limits peak == 1 — product race on PostgreSQL (proven by construction)

`ControlPlane.claim` counted RUNNING tasks per tenant/capability with plain
SELECTs inside the claim transaction. On SQLite `BEGIN IMMEDIATE` serializes
claims, so the count is exact. On PostgreSQL the candidate rows are locked
(`FOR UPDATE SKIP LOCKED`) but the quota count is not: two workers claiming
different tasks concurrently can both observe `cap_running = 0` at limit 1 and
both grant, producing peak 2. The same race applied to `max_running_tasks`.

Fix: on PostgreSQL, take a per-tenant advisory transaction lock before the
quota counts. Lock keys are 64-bit hashes (`hashtextextended('uao-claim:<tenant>', 0)`)
taken in sorted KEY order, not sorted tenant order: hash order need not match
tenant order, so tenant-sorted acquisition of 32-bit `hashtext` keys could still
deadlock two multi-tenant claims whose hash orders disagree, and a hash
collision between two tenants makes their claims serialize unnecessarily
(it cannot grant past a quota: counts are re-read after the lock is held).
Sorted-key acquisition gives one global order for the actual lock keys, so
claim locks cannot deadlock each other. The lock is transaction-scoped and
released on commit. SQLite is unchanged (`BEGIN IMMEDIATE` already serializes).

Deterministic A/B (2026-12-21, review conditions): candidate rows are locked
`FOR UPDATE SKIP LOCKED`, so overlapping candidate sets cannot overshoot; the
race needs disjoint sets, e.g. task 2 promoted to READY after claim A locked
task 1. `test_concurrent_claims_cannot_overshoot_capability_cap`
(tests/distributed/test_limits.py, `pg_dsn` fixture) stages exactly that:
claim A is parked after granting task 1 inside its transaction, before commit;
task 2 is submitted and promoted; claim B starts. Locally on a real
PostgreSQL 16.2 server (isolated venv, single host): with the advisory lock
disabled (`if False` arm) B granted task 2 while A was uncommitted --
granted 2, RUNNING 2 at cap 1, test failed as designed; with the lock, B
blocked until A committed, then counted 1 and granted nothing -- granted 1,
RUNNING 1, test passed. The same test runs in the `distributed-postgres` CI
job, which remains the gate on the pushed head.

### test_worker_kill9 — test race (likely)

The victim ran 0.6 s tasks; the test waited for `running > 0`, then started two
replacement workers (seconds of enrollment) and only then killed the victim.
By then the victim could have finished everything it held, leaving nothing to
re-route and flaking `assert rerouted` / `lost >= 1` — exactly the assertions
that make the test meaningful. Under CPU contention the opposite timing
(lease expiry while replacements are still enrolling) is also possible.

Fix: 1.5 s tasks with a 5 s lease, and kill the victim immediately after
observing it running, before starting replacements. The in-flight window
(1.5 s) is an order of magnitude larger than the poll interval (0.1 s) plus
SIGKILL delivery, so a re-route is deterministic. No assertion weakened.

### test_worker_crash_recovery — bench race (likely)

`--kill-worker-step` SIGKILLed worker 0 at the submission midpoint regardless
of whether it held a lease, so `orphaned_tasks >= 1` was a race against task
completion (1.0 s work, 8 slots/worker, 6 wf/s offered).

Fix: the bench now waits (bounded 10 s, polling the DB) until worker 0 holds a
RUNNING task before killing it, and records `waited_for_running` in the
recovery output. If nothing is running within the bound it kills anyway and
records `waited_for_running: false`, so the evidence never overstates.

### CI result on db1ff5e — the wait blocked arrivals (eighth review)

load-benchmark run 50503773307 on `db1ff5e` (kill step 10 wf/s, `--work-s
0.05`) recorded `waited_for_running: false` on both backends and
`orphaned_tasks: 0` on PostgreSQL (8 on SQLite), with step throughput
7.54/8.24 wf/s against ~10 on main. Cause: `drive()` invoked `on_half`
synchronously inside the submission loop, so the 10 s wait stopped arrivals;
running 50 ms tasks drained and no RUNNING task ever appeared. The local test
passed only because it uses `--work-s 1.0`.

Fix: the kill wait now runs in its own thread (`start_kill`), so arrivals
continue while it polls; `drive()` joins the thread after submissions. The
bench also exits nonzero when a kill step ends with
`waited_for_running: false` or `orphaned_tasks: 0`, so load-benchmark fails
loudly instead of reporting green. Local check at CI parameters (SQLite,
10 wf/s, 8 s, `--work-s 0.05`, task-timeout 5): `waited_for_running: true`,
`orphaned_tasks: 2`, `recovered_tasks: 2`, exit 0.

CI result on the fixed head `1ba0b45`: load-benchmark run 50534530075
succeeded on both backends (sqlite and postgresql). With the new exit gate,
success proves `waited_for_running: true` and `orphaned_tasks >= 1` on both,
since either failing now exits nonzero. Full checks 20/20 (pull_request run
50534530074, CodeQL run 50534530077), including distributed-postgres.

## After the fix — repetition evidence (copied into the repository 2026-12-21)

Local repetition after the fix (Python 3.12.3, isolated venv, SQLite, single host):

| Test | Sequential | Parallel stress |
|---|---|---|
| test_limits concurrency (SQLite) | 10/10 passed | — |
| test_worker_kill9 | 10/10 passed | 3/3 passed |
| test_worker_crash_recovery | 10/10 passed | 3/3 passed |

Full suite at that point: 290 passed, 18 skipped; roadmap/traceability/
status-log checks clean.

## Kill-gate success rate (2026-12-21, review conditions)

The non-blocking kill gate (`kill_worker_when_running` thread +
`waited_for_running` + nonzero exit on `waited_for_running: false`,
`orphaned_tasks: 0`, or a recorded `kill_error`) was measured at CI parameters
(`--rates 10 --duration 8 --work-s 0.05 --task-timeout 5 --kill-worker-step 1`,
2 workers x 8 concurrency), 10 runs per backend, single host, isolated venv,
Python 3.12.3; PostgreSQL 16.2 local server. Success = exit 0 AND
`waited_for_running: true` AND `orphaned_tasks >= 1` AND no `kill_error`.

- SQLite: **10/10** (orphaned 1-2, recovered = orphaned, recovery_s 6.18-6.44)
- PostgreSQL: **10/10** (orphaned 1-2, recovered = orphaned, recovery_s 6.21-6.39)

Raw per-run numbers: `kill-gate-runs.json` beside this file. This is a
single-host measurement; it does not prove multi-host behaviour.

Kill-thread failure handling: `kill_worker_when_running` records any exception
(including `KeyError` if the worker is already gone from `pc.procs`) as
`killed["error"]`, surfaced as `recovery.kill_error` in the step output and a
nonzero bench exit, instead of dying silently in the thread or crashing later
on `killed["at"]`. Covered by `test_kill_thread_failure_is_recorded_not_swallowed`
(tests/test_load_bench.py).
