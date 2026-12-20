# Security Policy / سياسة الأمن

## Reporting a vulnerability

**Do not open public issues for security problems.** Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/ouuuv/maestro-uao/security/advisories/new) (Security → Advisories → "Report a vulnerability").

Please include: affected version/commit, component (control plane, worker, OT gateway, connector, UI), reproduction steps, impact, and any suggested fix. Never include real credentials, production endpoints or personal data in a report; use placeholders.

## Supported versions

| Version | Supported |
|---|---|
| `main` (unreleased) | Yes — fixes land here first |
| main (unreleased) | Best effort only; no tagged release exists yet and production readiness is not claimed (see docs/BLOCKERS.md) |
| 0.1.0 | Best effort only (single-process prototype) |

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

## Supply chain

Every push and PR runs the `supply-chain` CI job (ADR-0021): a high-confidence secret scan of all tracked files, a license policy check (`tools/license_policy.json`), a deterministic CycloneDX 1.5 SBOM (uploaded as the `supply-chain-evidence` artifact), and `pip-audit` against OSV/PyPI advisories using hash-pinned tooling. GitHub Actions are pinned to verified commit SHAs, and Dependabot tracks pip and github-actions updates. Scope: Python dependencies only. Container images and native binaries are not scanned.
