# Governance

## Roles and decision rights

| Role | Holder | Decides |
|---|---|---|
| Project owner | @uooouy | Vision, scope, releases, acceptance of Work Items as DONE, licence |
| Architecture owner | @uooouy (until delegated) | ADR acceptance, trust boundaries, OT safety boundary |
| Maintainers / execution agents | listed in CODEOWNERS | Implementation within accepted ADRs, PR review, CI |
| Security contact | via private advisories | Vulnerability triage and disclosure |

Execution agents may mark Work Items `IN_PROGRESS`/`IN_REVIEW` with evidence, and may mark an item `DONE` when its full scope is implemented, its acceptance criteria hold, the tests pass, the evidence is reproducible, and an **independent** review is recorded in `independent_review` (ADR-0030). A human `acceptance_approver` is optional metadata, not a gate. Operational, safety, production-change, legal and financial approvals are unaffected and remain required wherever policy demands them.

## ADR process

1. Open a PR adding `ARCHITECTURE_DECISIONS/ADR-NNNN-title.md` (next free number, never reused) with context, alternatives, decision, consequences (scale, security, cost, operations).
2. Status flow: `PROPOSED → ACCEPTED → (SUPERSEDED by ADR-MMMM | DEPRECATED)`. ADRs are never deleted.
3. Conflicts with the baseline package are recorded in an ADR; the baseline text is never edited.

## Releases and versioning

- Semantic Versioning. `0.x` releases may change APIs, but every change keeps a compatibility path (see below).
- A release requires: green CI on all declared Python versions, updated `EXECUTION_STATUS.md`, changelog, migration notes, SBOM artifact, and a list of untested gates.
- Tags are immutable once created (enforced by repository rulesets). Create release tags only when final.
- "Production-ready" may only be claimed after the security, reliability, recovery, distribution and operations gates in `EXECUTION_STATUS.md` pass with evidence.

## Deprecation without deletion

- Superseded APIs/modules stay available, marked `Deprecated` in docs and code, with a pointer to the replacement and the release that deprecated them.
- Removal of user-visible behaviour is not performed; unsafe behaviour is disabled behind an auditable policy flag.
- Database migrations are additive (expand-only); application rollback must remain possible.
