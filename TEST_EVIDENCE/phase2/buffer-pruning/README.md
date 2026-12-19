# UAO-X02-005 — worker buffer retention evidence (2026-12-19)

Defect (measured on main 994372a, synthetic sent reports, ~180 B payload):
buffer.db retained every acknowledged report forever and the pending scan
(`WHERE sent=0`) had no index.

| sent reports | buffer.db bytes | pending COUNT query | plan |
|---|---|---|---|
| 1,000 | 270,336 | 0.091 ms | SCAN reports |
| 10,000 | 2,580,480 | 1.664 ms | SCAN reports |
| 50,000 | 13,529,088 | 8.664 ms | SCAN reports |

~270 B/report retained indefinitely; the forward loop (0.5 s) and drain loop
(0.1 s) both scan linearly in total history.

Fix: `buffer_retention` (default 1000, CLI `--buffer-retention`; 0 = keep
none, negative = unbounded opt-out) prunes acknowledged (`sent=1`) reports
beyond the newest N in one atomic DELETE, at startup and after any forward
pass that sent something. Unsent reports are never pruned. Index
`idx_reports_sent_id(sent, id)` created IF NOT EXISTS (legacy migration).
Pruning is non-fatal: a failure is logged (`log.warning`) and retried on a
later pass, so it cannot block worker startup or kill the forward loop.

Correction (review 2026-12-19 §3.8): the first version of this fix claimed
"gradual incremental_vacuum" returned pages to the OS. That was wrong — a
bare `execute("PRAGMA incremental_vacuum")` steps once and frees a single
page (measured locally before the correction at 50,000 reports: freelist
3,228 pages, file 13,533,184 bytes after pruning to 1,000). Stepping it
with `.fetchall()` was not sufficient either (see Python 3.11 below); the
pragma is now run to completion with
`executescript("PRAGMA incremental_vacuum;")`.

Python 3.11 (CI `test(3.11)`, PR #27): with `.fetchall()`,
`test_large_prune_returns_all_freed_pages` failed `assert 327 == 0` on
`freelist_count` — on Python 3.11 `.fetchall()` does not step
`PRAGMA incremental_vacuum` to completion. Fixed by replacing it with
`executescript("PRAGMA incremental_vacuum;")`, which runs the pragma to
completion and leaves no open cursor/statement lock; atomicity is
unaffected because the connection is autocommit (`isolation_level=None`),
so the single DELETE already committed atomically before this separate,
non-fatal housekeeping step. Local verification is Python 3.12.3 only
(no Python 3.11 locally); CI `test(3.11)` is the gate for this fix.

After (measured locally 2026-12-19, Python 3.12.3 / SQLite 3.45.1, same
synthetic ~180 B payload, retention 1000, one pending report, file size
after `wal_checkpoint(TRUNCATE)`; two runs, sizes identical):

| sent reports seeded | bytes before prune | pruned | kept (sent) | freelist_count | bytes after prune | pending COUNT (min of 50) | plan |
|---|---|---|---|---|---|---|---|
| 1,000 | 290,816 | 0 | 1,000 | 0 | 290,816 | 0.004 ms | SEARCH … COVERING INDEX idx_reports_sent_id |
| 10,000 | 2,715,648 | 9,000 | 1,000 | 0 | 294,912 | 0.004 ms | SEARCH … COVERING INDEX idx_reports_sent_id |
| 50,000 | 13,537,280 | 49,000 | 1,000 | 0 | 294,912 | 0.004–0.006 ms | SEARCH … COVERING INDEX idx_reports_sent_id |

Page return applies to fresh buffer.db files (`auto_vacuum=INCREMENTAL` is
only effective at creation). A legacy file keeps freed pages on the
freelist for reuse — steady-state size is still bounded by
retention + pending peak — and shrinking it to the new bound needs a
one-time operator VACUUM.

Tests: tests/distributed/test_buffer_pruning.py (9 tests: retention bound,
unsent survival, index use, legacy migration, forward + restart resume,
rollback atomicity, bounded disk across cycles, freelist_count == 0 after a
large prune, injected prune failure non-fatal at startup and in forwarding).
The last two fail on the pre-correction code.
