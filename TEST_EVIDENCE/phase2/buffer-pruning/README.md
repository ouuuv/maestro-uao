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
Freed pages are reused, so steady-state file size is bounded by
retention + pending peak; shrinking a legacy oversized file needs a one-time
operator VACUUM. Tests: tests/distributed/test_buffer_pruning.py (7 tests:
retention bound, unsent survival, index use, legacy migration, forward +
restart resume, rollback atomicity, bounded disk across cycles).
