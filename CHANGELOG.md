# Changelog

No tagged release exists yet. What is on `main` is unreleased development, not a
version; production readiness is not claimed (see `docs/BLOCKERS.md`, BLK-06).
The first tagged release will start this changelog with its changes, migration
notes, SBOM artifact, and list of untested gates, per `GOVERNANCE.md`.

The package version in `pyproject.toml` is `0.1.0`; that number is a package
version, not a tagged release. The two lists below state what the current
0.1.0 tree does and does not prove, so the number cannot be read as more
than it is.

## Breaking changes (unreleased, pending first tag)

- **Workflow agent instance and run ownership bound to the principal
  (A1378-H-001).** On the authenticated API path a workflow task's
  ``spec.actor`` must name the submitting principal's own virtual-agent
  instance (or be omitted, meaning the principal); naming another
  user's instance is refused ``actor_mismatch`` before any run,
  approval or state change, and ``input.actor_id`` is never an identity
  source on any path. A workflow run is owned by (tenant, actor):
  another actor in the same tenant gets the same 404 as a missing id
  on read/cancel/resume/idempotent-submit, and lists show only the
  caller's runs. Idempotency keys are scoped to tenant+actor. Trusted
  host code (``scopes=None``) keeps named shared agents. Pre-fix state
  under a user's name stays attributed to that user (poisoned writes
  cannot be distinguished and are not migrated); state under a shared
  named agent becomes unreachable through the API, is not migrated,
  and remains reachable only from trusted host code. A pre-fix or
  host checkpoint/run whose plan reached a foreign instance
  (``spec.actor`` or ``input.actor_id``) is refused on API resume and
  not exposed on API read/list/cancel/idempotent-submit, so stored
  outputs from a pre-fix exploit are not delivered after upgrade.
  Another actor's plan goal is redacted from ``/events`` and approval
  ``input_digest`` is no longer shown by the API.


- **Approval grants always expire (A121-F-007).** The granted-approval
  lifetime (`ttl` in the kernel policy engine / `POST /approvals/{id}`,
  `ttl_s` in distributed `create_approval`) defaults to 1 hour in the
  kernel (24 hours distributed) and is hard-capped at 24 hours
  (`APPROVAL_TTL_MAX_S = 86400`). `ttl=None` -- previously a
  non-expiring grant -- and zero, negative, over-cap, non-finite or
  non-numeric values are now rejected before any state change
  (`approval_ttl_invalid` / `invalid_ttl`). Callers relying on
  non-expiring or multi-day approvals must re-request approval within
  the cap.

- **VirtualAgent persisted state: abandoned, not migrated** (owner
  decision 2026-12-26, xuuux-voox decision 4; PR #60, A1109 H-001).
  Tenant isolation moved persisted VirtualAgent state from the
  pre-isolation `actor:{type_key}` namespace to the tenant-bound
  `actor:v2:{len}:{tenant}:{len}:{type_key}` namespace. State written
  under the old namespace has no provable tenant attribution -- reading
  it back for any tenant would re-open the cross-tenant leak H-001
  closed -- so it is **never read back and no migration is provided**:
  on upgrade, virtual agents start from fresh state. Operators who need
  old state must extract it before upgrading, under their own tenant
  attribution judgement; the old records are left in the store
  untouched (not deleted) by this change.

- **Tokens file wider than 0600 refuses startup; public SSRF targets
  restricted to ports 80/443** (A121-F-008/F-005). A group/world-readable
  API tokens file previously started with a warning; it now refuses
  (escape: `--allow-insecure-token-file-permissions` /
  `UAO_API_ALLOW_INSECURE_TOKEN_FILE_PERMISSIONS=1`, warning retained),
  and a rotation replacement that widens the mode keeps the last good
  set. Outbound HTTP/webhook targets with a globally routable answer
  were reachable on any port; they are now restricted to 80/443 unless
  the operator enumerates more (`permissions.network.allow_ports` for
  capabilities, `--webhook-allowed-ports` for subscriptions).
  `allow_private` targets (non-global answers) keep custom ports, so
  local services are unaffected.

## What 0.1.0 proves (with reproduction)

- A universal-coordinator identity decided by the owner on 2026-12-24
  ("منسّق شامل بلا استثناء"), recorded in `docs/OWNER_QUESTIONS.md` Q2/Q3,
  with a falsifiable universality matrix and declared gaps in
  `docs/UNIVERSALITY_MATRIX.md`.
- One composite workflow coordinating a human, a (simulated) device and an
  agent through the same kernel with no domain code in the kernel, in one
  command with no network:
  `PYTHONPATH=src python examples/universal_coordinator.py`
  (covered by `tests/test_universal_example.py`).
- Addressable scale on a single host, single process: 1,000,000 registered
  capabilities, 1,000,000 addressable virtual agents with at most 10,000
  active in memory, 1,000 live connectors, 20,000/20,000 successful
  invocations. Reproduce:
  `python benchmarks/scale.py --capabilities 1000000 --agents 1000000 --invocations 200000`
  (environment and honest reading in `benchmarks/RESULTS.md`).
- Kernel API token expiry and no-downtime rotation (F-005): optional
  `;exp=<unix-seconds>` entry suffix (expired = 401, indistinguishable from
  unknown; `;` is now reserved in token/actor/tenant -- a breaking change
  for entries containing it), overlapping old/new entries for one
  actor:tenant, and a hot-reloaded tokens file (`UAO_API_TOKENS_FILE` /
  `uao serve --tokens-file`) where removing a line revokes the token and a
  malformed/empty/deleted replacement keeps the last good set, never
  anonymous access. Covered by
  `tests/security/test_kernel_token_expiry_rotation.py`.
- Tenant- and scope-bound API tokens
  (`token:actor:tenant:scope+scope`, ADR-0032) with tenant filtering on
  write, read/control and execution paths, per-route role scopes, a
  protocol risk floor at token registration, and classified, contained
  failures with a hash-chained event log (HMAC-SHA256 when
  `UAO_EVENT_HMAC_KEY` is set; without a key it detects naive tampering
  only).

## What 0.1.0 does not prove

- Production readiness, high availability, or multi-host distribution
  (BLK-01, BLK-02, BLK-05, BLK-06).
- Real OT connectors or industrial safety behavior (BLK-03); the OT path is
  a simulator behind a read-only-by-default gateway boundary.
- Encryption at rest with production key management (BLK-04).
- Planner quality with a real language model (BLK-07).
- Human DONE acceptance by a named reviewer (BLK-08).
- Any working model for coordinating a state agency or a state: that class
  is named in the identity and declared as a gap with zero proof in
  `docs/UNIVERSALITY_MATRIX.md`. Coordination grants no authority over any
  person, organization, device or state.
- Complete RBAC: capability ownership (audit-238 C-002) is closed in the
  PR-A base of this stack — a tenant cannot change another tenant's
  capability state, and any valid token may still register its own
  capability — while role scopes (audit-238 C-003) remain open. Also
  exactly-once delivery in the distributed tier
  (at-least-once with idempotency keys; exactly-once is not claimed).

## Blockers statement (BLK)

BLK-01..BLK-08 in `docs/BLOCKERS.md` all remain open. Nothing in this
changelog, the identity decision, or the example above closes any BLK gate;
each gate closes only with the external evidence its record specifies.

## Unreleased

- Identity: universal coordinator ("منسّق شامل بلا استثناء") decided by the
  owner 2026-12-24; README identity, OWNER_QUESTIONS Q2/Q3, universality
  matrix with declared gaps, and the human+device+agent composite example.
  The signed owner statement V7 is unchanged.
- Signed identity decision T0-01 merged (`docs/IDENTITY_DECISION.md`):
  `ouuuv/maestro-uao` is the sole canonical repository.
