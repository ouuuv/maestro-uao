# Gates statement — completion item 6 (2026-12-26)

Tree: `main` `d4e011d8bd1807926fa0935ee9ab0c8885b1a418` plus this branch.
Counts are machine-derived, reproduced by:

```bash
python tools/roadmap.py check
python tools/traceability.py check
python tools/status_log.py check
```

Raw output: `tools-check.txt` in this directory.

- Traceability: 91 requirements — VERIFIED 59, PARTIAL 26, PLANNED 0,
  UNTESTED_GATE 6. (Before this branch: PARTIAL 25, PLANNED 1; B-12-01
  moved PLANNED -> PARTIAL with the coverage evidence, see below.)
- Active roadmap: 164 items (45 additions), cycles=0 — NOT_STARTED 96,
  IN_PROGRESS 28, IN_REVIEW 34, PROPOSED 5, BLOCKED 1, DONE 0.
- Status log: 76 entries / 63 work ids (one appended by this branch for
  UAO-X10-001), `acceptance_approver` empty everywhere: no DONE, BLK-08
  stands.

## Discrepancies resolved or declared

1. `EXECUTION_STATUS.md` said 90 requirements / PARTIAL 24 and 163 roadmap
   items; the CSVs say 91 / 25 (26 after B-12-01) and 164. The statement
   section added 2026-12-26 carries the machine counts; the older dated
   paragraphs are history and were not rewritten.
2. B-12-01 (Unit+Contract+Integration+E2E) was the sole PLANNED row while
   the suites exist. It is now PARTIAL: unit/contract/integration measured
   with branch coverage (`../coverage/`); browser E2E runs only in CI
   `ui-e2e` (no Chromium locally) and a CI coverage gate awaits workflow
   permission. Not VERIFIED.
3. Roadmap status lags code in places (e.g. UAO-P04-011 NOT_STARTED
   although scaffold+example landed in #32/#33; UAO-P04-001/P04-012 at
   50%). This branch does **not** raise those statuses: raising is a
   status claim for human review, and DONE needs a named human approver
   (BLK-08). Declared remaining, owner/reviewer decision.
4. `docs/BLOCKERS.md` last re-verified 2026-12-19 on an old main; a
   2026-12-26 re-verification line was added. No BLK is closed: no new
   external evidence exists for any of BLK-01..08 in this environment
   (single host, no PostgreSQL DSN, bwrap namespaces unusable, no
   Chromium, no OT, no KMS, no staging, no named DONE approver).

## The six UNTESTED_GATE rows: missing / owner / closing evidence

| req | missing | owner of opening | evidence that closes it |
|---|---|---|---|
| NFR-AVAIL | continuous staging/production run with monitoring over a measurement window | owner (infrastructure + operations) | SLO report over weeks from a monitored deployment (BLK-05) |
| B-8-REAL-OT | authorized OT devices/industrial network, site review, safety officer | owner + site safety | test report against real OPC UA/MQTT equipment in an isolated authorized lab (BLK-03) |
| B-11-ENCRYPT-REST | production storage/DB layer with key management (KMS/HSM) decision | owner (infrastructure) | encryption-at-rest configuration + key-rotation evidence on the deployment (BLK-04); storage-encryption choice itself is an owner decision, not made here |
| B-12-03-VM | two or more authorized hosts/VMs with a real network between them | owner (infrastructure) | multi-host worker test report incl. host failure (BLK-01) |
| B-13-HA-DB | managed PostgreSQL or primary/replica across hosts/zones with automated failover | owner (infrastructure + RPO/RTO) | failover/DR drill report against that topology (BLK-02) |
| B-13-PROD-READY | BLK-01/02/05 closed + independent security review + human acceptance | owner + independent reviewer | all of the above, recorded (BLK-06) |

No production-readiness, HA, multi-host or SLO claim is made anywhere in
this branch.
