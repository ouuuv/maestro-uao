# ADR-0031: Security P0 hardening (C-001..C-008)

Status: ACCEPTED (owner approved the auditor's seven recommendations,
2026-12-22; one security exception for code+tests on an independent
branch from `main`, documentation freeze otherwise unchanged).

## Context

A hostile audit of `3db0c66` proved eight critical paths: fail-open API
auth on non-loopback binds, registrar self-approval of process
capabilities with free-form commands (RCE), approvals not bound to
inputs, an unkeyed event hash chain, SSRF via redirects, and an
`unshare` sandbox fallback without filesystem/environment isolation.

## Decision

1. **Auth (C-001):** non-loopback bind without `UAO_API_TOKENS` refuses
   to start; `--allow-anonymous` is the explicit opt-out. Loopback
   without tokens warns and uses actor `local`.
2. **Lifecycle triple (C-002/C-003):** process capabilities require
   inspection evidence before `TESTED`, approver != registrar with a
   recorded approval reference before `APPROVED`/`ACTIVE`, and an
   allow-listed entrypoint command (default: platform Python running a
   script file; `UAO_PROCESS_COMMAND_ALLOWLIST` extends by exact
   argv[0]). Trusted in-process registration (`activate=True`) is the
   only bypass, because in-process code is already trusted.
3. **Approval binding (C-007/C-008):** approvals carry the SHA-256
   digest of {capability, operation, input}; `valid_for` compares it.
   `POST /approvals/{id}` without a boolean `grant` is 400.
4. **Event chain (C-004):** HMAC-SHA256 when `UAO_EVENT_HMAC_KEY` is
   set (key outside the database); otherwise an internal hash chain,
   documented as such. Periodic signed anchoring is later work.
5. **SSRF (C-005):** outbound HTTP refuses redirects and proxies;
   `guard_url` still checks the initial URL (including DNS).
6. **Isolation (C-006):** no `unshare` fallback; without bwrap,
   untrusted execution is refused.

## Consequences

Breaking: non-loopback anonymous deployments stop starting; free-form
shell entrypoints and registrar self-approval stop working; approval
requests for different inputs no longer deduplicate. Each fix ships
with a test that fails on `3db0c66` (`tests/security/test_p0_remediation.py`).
No release/tag before all six P0 items close; gradual merge is allowed,
the gate is on release.
