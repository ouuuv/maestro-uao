# Security Policy / سياسة الأمن

## Reporting a vulnerability

**Do not open public issues for security problems.** Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/ouuuv/maestro-uao/security/advisories/new) (Security → Advisories → "Report a vulnerability").

Please include: affected version/commit, component (control plane, worker, OT gateway, connector, UI), reproduction steps, impact, and any suggested fix. Never include real credentials, production endpoints or personal data in a report; use placeholders.

## Supported versions

| Version | Supported |
|---|---|
| `main` (unreleased) | Best effort only; no tagged release exists yet and production readiness is not claimed (see docs/BLOCKERS.md) |

## Response targets (best effort, maintainers are not a staffed SOC)

| Stage | Target |
|---|---|
| Acknowledge report | 3 business days |
| Initial triage & severity (CVSS v3.1/v4) | 7 business days |
| Fix or mitigation for Critical/High | 30 days |
| Fix for Medium/Low | next minor release |
| Public advisory | after a fix is available, coordinated with the reporter |

## OT / industrial safety disclaimer

Maestro UAO is **not** a PLC, Safety PLC, SIS or any deterministic or safety-rated control system. It must not be used for closed-loop real-time control, emergency commands, bypassing interlocks, or autonomous start/stop of physical equipment. The OT gateway is **read-only by default**; any supervised write path requires a reviewed connector, a local command allowlist, state/constraint checks, rate/range limits, interlocks independent of the orchestrator, digital-twin simulation, an independent local stop, and explicit approval by the facility owner and the safety officer under site procedures (see `ARCHITECTURE_DECISIONS/ADR-0010-ot-safety-boundary.md`). The software is provided "AS IS" under Apache-2.0 without warranty of fitness for any safety function.

## Scope notes

- Secrets must be referenced (e.g. `env:NAME`, `file:/run/secrets/...`), never stored in manifests, configs, logs or Git. GitHub secret scanning / push protection status must be confirmed by the repository owner in repository settings; this document does not claim them. The in-repository supply-chain scan below runs regardless.
- Imported capabilities are untrusted until they pass the lifecycle gates (Discover → Quarantine → Inspect → Validate → Test in isolation → Approve → Activate).
- The API refuses to bind a non-loopback host without `UAO_API_TOKENS` unless `--allow-anonymous` is passed explicitly; loopback without tokens is anonymous local access with a warning, as actor `local` on the single tenant `default`. Token entries are `token:actor:tenant:scope+scope`: the token binds actor, tenant and role scopes (ADR-0032), a request body naming a different tenant is refused 403 on `/invoke` and `/workflows`, malformed entries (including the old three-part form and unknown/duplicate/`*`/`admin` scopes) refuse startup, and there is no wildcard/cross-tenant token and no admin scope. An entry may carry a `;exp=<unix-seconds>` expiry suffix (F-005; valid iff `now < exp`, expired answers 401 exactly like an unknown token, `;` is reserved and may not appear in token/actor/tenant), and entries may instead live in a file (`UAO_API_TOKENS_FILE` / `uao serve --tokens-file`, chmod 600) that is re-read on change, so rotation overlaps old and new tokens and revocation is removing the line -- no restart. A malformed, empty or deleted replacement keeps the last good set in force (audited `token_reload_failed`), never anonymous access; a configured-but-all-expired set is still token-mode, never local anonymous. Every route except `/health` requires exactly one scope (`read`, `invoke`, `capability:write`, `capability:activate`, `approval:decide`, `stats:read`); a missing scope is 403 with a `security.scope_denied`/`capability.*_denied` audit event and no state change, and the core re-checks scopes at registration, transition, approval decision, invoke and submit. Token registration also enforces the protocol risk floor (execution `high`, gated network `medium`, `unassessed` not registrable). Granting/rotating scopes is the deployment operator's job (edit the token config and restart; rotate by adding then removing an entry); there is no grant API. Declared residual: anonymous loopback `local` carries every scope under the ق-2(ب) model, so role scopes close in token mode, not absolutely. Read/control paths after creation are tenant-filtered: workflow lists, events and pending approvals show only the token tenant's, and another tenant's workflow or approval id answers 404, never 403, so its existence is not revealed (resume checks the tenant before resuming). Capabilities are a shared catalog -- entries restricted by manifest `permissions.tenants` to other tenants are hidden -- `/stats` counts attributable to a tenant are tenant-scoped, and `/metrics` plus pool/inflight/event-sequence figures remain global operational aggregates with no tenant labels, by decision. Capability lifecycle writes are owner-gated (A238-C-002, minimal RBAC): registering binds `owner_tenant` from the token's tenant (never the manifest's caller-declared `owner` label; built-in/local capabilities registered by host code belong to tenant `default`), and a state change by a non-owner tenant -- or re-registering a key or a new version of a `capability_id` owned by another tenant -- is refused 403 with a `*_denied` audit event attributed to the owner tenant (visible in the victim's `/events`) and one to the attempting tenant; a capability hidden from the attempting tenant by `permissions.tenants` answers a state change 404 exactly as a missing key (audit event to the owner only), so the refusal does not reveal its existence or owner; execution remains a shared catalog.
- Gated capabilities (process, MCP-stdio including the `mcp` alias, and HTTP-family) require inspection evidence and an approver different from the registrar, with references citing the exact manifest digest (a digest-citing string from a second actor, not yet a queryable evidence record). Process and MCP commands are content-pinned (`entrypoint.script_sha256`, rechecked at invoke), `pass_env` passes only operator-allow-listed names, manifest `cwd` is ignored, and execution is bwrap-isolated or refused unless the operator explicitly declares trusted host code (`UAO_PROCESS_TRUSTED_HOST_EXEC=1`). Manifest `auth_profile: env:NAME` resolves only for operator-allow-listed names (`UAO_AUTH_ENV_ALLOWLIST`); server-owned secrets never resolve through a manifest. Activation and approval decisions require their scopes (`capability:activate`, `approval:decide`) in addition to actor separation from registrar/requester.
- The core HTTP API frames strictly before authentication: any `Transfer-Encoding` header (any value) is refused 400 -- chunked request bodies are unsupported, so there is no second framing to smuggle in -- as are duplicate singleton headers, non-digit/negative `Content-Length`, and obs-fold. Pre-auth caps (constructor parameters, or `UAO_API_*` environment variables of the same name; invalid values refuse startup) bound the request line (8 KiB, 414), header count (100), each header line (8 KiB) and the header block (32 KiB, 431), and the body (8 MiB, 413). Request-line/header/body reads have overall phase deadlines (10 s/10 s/30 s, so dribbling bytes does not extend them; slowloris is cut with 408) and concurrent connections are capped (256, excess 503). JSON is strict: `NaN`/`Infinity`/`-Infinity`, overflowing exponents such as `1e999`, and duplicate keys are refused 400, and `timeout`/`deadline`/`ttl` must be positive and finite in the API and in the core callers alike. Idempotency keys (max 255 chars, tenant-scoped) are bound to a fingerprint of tenant+capability+operation+input+query+context+output_schema+fallback: the same key with a different request is refused 409 and never replays the first result, including after a failed attempt; the same request replays. In anonymous (tokenless) mode, mutating requests are CSRF-checked: a cross-site `Sec-Fetch-Site`, or an `Origin` that is not this server's own loopback origin or an operator-allowlisted origin (`UAO_API_ALLOWED_ORIGINS`), is refused 403, and the `Host` header must name a loopback host (or `UAO_API_ALLOWED_HOSTS`) on this port as DNS-rebinding defence; requests with neither Origin nor Sec-Fetch-Site are non-browser clients and are allowed, since browsers always send Origin on mutating requests. Bearer-token mode is not Origin-gated because tokens are not ambient credentials. Every such rejection, plus 401s and tenant mismatches, emits a `security.http_rejected` audit event (reason, status, method, path, peer; never header values or body), with pre-auth rejections attributed to tenant `default`; error bodies carry no internal detail.
- The event log is an internal hash chain; it is HMAC-SHA256 only when `UAO_EVENT_HMAC_KEY` is set with a key managed outside the database, and with a key configured an algorithm-downgraded/forged chain fails verification. Without a key it detects naive edits only and is not a tamper-proof audit log.

## Supply chain

Every push and PR runs the `supply-chain` CI job (ADR-0021): a high-confidence secret scan of all tracked files, a license policy check (`tools/license_policy.json`), a deterministic CycloneDX 1.5 SBOM (uploaded as the `supply-chain-evidence` artifact), and `pip-audit` against OSV/PyPI advisories using hash-pinned tooling. GitHub Actions are pinned to verified commit SHAs, and Dependabot tracks pip and github-actions updates. Scope: Python dependencies only. Container images and native binaries are not scanned.

## Accepted scanner findings (security record)

- CodeQL `py/weak-sensitive-data-hashing` on the distributed audit chain
  digest (`src/uao/distributed/audit.py`, `_digest`): accepted as a false
  positive by owner decision 2026-12-26, rationale in
  `ARCHITECTURE_DECISIONS/ADR-0034-codeql-weak-sensitive-data-hashing-dismissal.md`.
  The digest is chain integrity over the redacted record, not password
  storage; every audit field is redacted before storage/hashing, pinned
  by the mandatory regression test
  `test_audit_chain_material_is_redacted_in_every_field`. The dismissal
  in the GitHub Security tab is the owner's act; no repository-wide
  query exclusion is used, so a genuine future password-hashing instance
  still alerts.
