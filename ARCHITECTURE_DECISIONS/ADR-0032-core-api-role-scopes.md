# ADR-0032: Core API role scopes (A238-C-003)

Status: ACCEPTED (owner Kas approved the five C-003 proposal
recommendations as-is, 2026-12-24; independent branch, no merge and no
tag by this record alone).

## Context

After tenant binding (H-001), read/control filtering (H-003),
capability ownership (A238-C-002) and execution isolation
(C-011/C-001), one authorization gap remained declared as a strict-xfail
in the tenant-leak matrix: any valid core-API token could call every
endpoint. An invoke-only client could register and activate its own
capabilities, decide approvals, and read global stats; and a capability
that executes code could declare `risk_class: low` and evade invocation
approval. The distributed plane already has its own role model; this
record concerns the core HTTP API only and does not change it.

## Decision

1. **Scope catalog.** Six explicit scopes, no wildcard and no `admin`:
   `read` (capability/workflow/approval/event reads), `invoke`
   (`/invoke`, workflow submit/cancel/resume), `capability:write`
   (register, disable/revoke and other downward transitions),
   `capability:activate` (upward lifecycle transitions),
   `approval:decide`, and `stats:read` (`/stats`, `/metrics`). Every
   route except `/health` maps to exactly one scope in a route table
   pinned by a completeness guard test.
2. **Carriage (breaking).** Token entries are
   `token:actor:tenant:scope+scope` in `UAO_API_TOKENS` and the
   `tokens=` constructor parameter, parsed by one parser. Exactly four
   non-empty parts; the old three-part form, an unknown/duplicate/empty
   scope, `*`/`admin`, a wildcard tenant or a duplicate token refuse
   startup naming the format. No silent dropping, no default scope set
   when tokens exist.
3. **Enforcement.** The HTTP layer gates each route after
   authentication and before the handler; the core re-checks scopes at
   registration, transition, approval decision, invoke and submit
   (defence in depth). State transitions and approval decisions enforce
   in the core after the ownership/tenant hiding check, so another
   tenant's or a hidden id still answers 404 exactly as a missing one.
   A missing scope is 403 with a `security.scope_denied` or
   `capability.*_denied` audit event (actor, tenant, required scope,
   action, subject; never the token or body) and no state change.
4. **No cross-tenant administrator, no grant API.** Consistent with the
   owner's earlier no-wildcard-token decision. Granting and rotating
   scopes is the deployment operator's job: edit the token config and
   restart; rotate without downtime by adding a new entry with the same
   actor/tenant/scopes, deploying, then removing the old one. The
   system does not grant itself roles.
5. **Risk floor.** Token registration refuses a manifest whose declared
   `risk_class` is below its protocol floor: execution protocols
   (`process-json-stdio`, `cli-json`, `mcp-stdio`, `mcp`) minimum
   `high`, gated network protocols minimum `medium`, and `unassessed`
   is not registrable by token at all. Refusal is an explicit
   `risk_below_floor` error with a `capability.registration_denied`
   audit event; the manifest is republished with a correct class (new
   version if already registered), keeping digest and approval bound to
   a truthful declaration.
6. **Separation.** Gated activation requires `capability:activate` and
   an actor different from the registrar; approval decision requires
   `approval:decide` and an actor different from the requester.
   Separation is by actor name, not by token: two tokens for one actor
   with different scopes do not manufacture separation. The registrar
   may decide an invocation of their own capability if they hold
   `approval:decide` and were not the requester, because the decisive
   separation already happened at activation.

## Declared residuals

- **Anonymous loopback.** Without tokens on loopback, principal
  `local` on tenant `default` carries every scope under the ق-2(ب)
  model; scope restriction does not authenticate a local caller, and
  the existing bind + CSRF/Host checks are the protection there.
  C-003 therefore closes in token mode, not absolutely.
  `allow_anonymous=True` on a non-loopback bind stays the operator's
  explicit, loudly warned choice and is not widened here.
- **Trusted host path.** In-process host code (`scopes=None`, like
  `tenant=None` in the registry: built-ins, fleet loader, importer,
  `activate=True` internal registrations) is exempt from scope and
  risk-floor checks, because host code already has full process
  access. It is unreachable from any token. Operators provisioning
  their own fleet remain responsible for truthful risk classes there.
- **Distributed plane** keeps its separate role model, including its
  pre-existing `platform_admin`; nothing here imports it into the core
  API or changes it.
- Storage encryption and token hashing remain separate owner decisions
  and are not part of this change.

## Migration notes

- Add the scope field to every existing token entry before upgrading;
  startup refuses the old form rather than guessing. Example:
  `<generate-a-random-token>:admin:default:read+invoke+capability:write+capability:activate+approval:decide+stats:read` (placeholder only -- generate a fresh random secret, never deploy an example token; A1378-M-020).
  Grant each client only the scopes it needs (an invoke-only client:
  `read+invoke`).
- Correct manifests below the risk floor before re-registering them by
  token (execution below `high`, gated network below `medium`,
  `unassessed` anywhere); already-registered capabilities are not
  retroactively removed.
- No tagged release exists yet, so this breaking config change lands
  before any `v0.1.0` tag; the tag remains a separate owner decision
  after this change is reviewed and merged.

## Consequences

The strict-xfail `test_b_token_without_write_scope_cannot_register` in
the tenant-leak matrix flips to a passing test (403, nothing
registered, denial audited), and `tests/security/test_api_scopes.py`
pins per-scope denial with audit events, the parser, the risk floor,
separation, core re-checks and the route-table completeness guard.
