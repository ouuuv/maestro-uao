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
- The API refuses to bind a non-loopback host without `UAO_API_TOKENS` unless `--allow-anonymous` is passed explicitly; loopback without tokens is anonymous local access with a warning, as actor `local` on the single tenant `default`. Token entries are `token:actor:tenant`: the token binds both actor and tenant, a request body naming a different tenant is refused 403 on `/invoke` and `/workflows`, malformed entries refuse startup, and there is no wildcard/cross-tenant token. Read/control paths after creation are tenant-filtered: workflow lists, events and pending approvals show only the token tenant's, and another tenant's workflow or approval id answers 404, never 403, so its existence is not revealed (resume checks the tenant before resuming). Capabilities are a shared catalog -- entries restricted by manifest `permissions.tenants` to other tenants are hidden -- `/stats` counts attributable to a tenant are tenant-scoped, and `/metrics` plus pool/inflight/event-sequence figures remain global operational aggregates with no tenant labels, by decision. Registering a capability or changing its lifecycle state still acts on the shared catalog for any authenticated tenant: there are no API roles yet, so that residual is documented here, not closed.
- Gated capabilities (process, MCP-stdio including the `mcp` alias, and HTTP-family) require inspection evidence and an approver different from the registrar, with references citing the exact manifest digest (a digest-citing string from a second actor, not yet a queryable evidence record). Process and MCP commands are content-pinned (`entrypoint.script_sha256`, rechecked at invoke), `pass_env` passes only operator-allow-listed names, manifest `cwd` is ignored, and execution is bwrap-isolated or refused unless the operator explicitly declares trusted host code (`UAO_PROCESS_TRUSTED_HOST_EXEC=1`). Manifest `auth_profile: env:NAME` resolves only for operator-allow-listed names (`UAO_AUTH_ENV_ALLOWLIST`); server-owned secrets never resolve through a manifest. There are no API roles yet: any valid token can call every endpoint.
- The event log is an internal hash chain; it is HMAC-SHA256 only when `UAO_EVENT_HMAC_KEY` is set with a key managed outside the database, and with a key configured an algorithm-downgraded/forged chain fails verification. Without a key it detects naive edits only and is not a tamper-proof audit log.

## Supply chain

Every push and PR runs the `supply-chain` CI job (ADR-0021): a high-confidence secret scan of all tracked files, a license policy check (`tools/license_policy.json`), a deterministic CycloneDX 1.5 SBOM (uploaded as the `supply-chain-evidence` artifact), and `pip-audit` against OSV/PyPI advisories using hash-pinned tooling. GitHub Actions are pinned to verified commit SHAs, and Dependabot tracks pip and github-actions updates. Scope: Python dependencies only. Container images and native binaries are not scanned.
