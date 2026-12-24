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
2. **Lifecycle triple (C-002/C-003):** gated protocols (process,
   MCP-stdio including the `mcp` alias, and HTTP-family) require
   inspection evidence before `TESTED` and an approver != registrar
   before `APPROVED`/`ACTIVE`; both references must cite the exact
   manifest digest and be supplied at the gate by a non-registrar.
   Honest bound: a reference is a digest-citing string from a second
   actor, not yet a queryable evidence record -- fabricated strings
   from a non-registrar still count, so separation is actor identity,
   and making evidence queryable is later work. Process and MCP
   commands are content-pinned: platform Python running a script whose
   SHA-256 is pinned in `entrypoint.script_sha256` (operator-extended
   binaries likewise via `command_sha256`), rechecked at invoke, so a
   script edited after approval is refused. `pass_env` passes only
   operator-allow-listed names (`UAO_PROCESS_PASS_ENV_ALLOWLIST`),
   manifest `cwd` is ignored, and execution is bwrap-isolated or
   refused (`UAO_PROCESS_TRUSTED_HOST_EXEC=1` is the explicit operator
   declaration of trusted host code). Trusted in-process registration
   (`activate=True`) is the only lifecycle bypass, because in-process
   code is already trusted; `register_many` no longer activates by
   default.
3. **Approval binding (C-007/C-008):** approvals carry the SHA-256
   digest of {capability, operation, input}; `valid_for` requires an
   exact non-empty digest match and exact capability key, grants are
   single-use (consumed on use), and a malformed `ttl` is rejected
   before any state change. `POST /approvals/{id}` without a boolean
   `grant` is 400.
4. **Event chain (C-004):** HMAC-SHA256 when `UAO_EVENT_HMAC_KEY` is
   set (key outside the database); `hash_alg` is inside the signed body
   and persisted, and with a key configured every event must be
   `hmac-sha256` -- flipping the algorithm and recomputing unkeyed
   hashes fails verification. Without a key it is an internal hash
   chain, documented as such. Periodic signed anchoring is later work.
5. **SSRF (C-005):** outbound HTTP refuses redirects and proxies;
   `guard_url` always resolves DNS and blocks metadata/link-local
   answers even under manifest-declared `allow_private`, and the
   connection dials only a checked IP (TLS SNI/cert verification still
   use the hostname), so DNS rebinding cannot swap the target.
6. **Isolation (C-006):** no `unshare` fallback; without bwrap,
   untrusted execution is refused.

## Consequences

Breaking: non-loopback anonymous deployments stop starting (including
`host=""`, which binds all interfaces); free-form shell entrypoints,
unpinned scripts, registrar self-approval/self-testing, manifest
`pass_env`/`cwd`, and host execution without bwrap stop working;
approval requests for different inputs no longer deduplicate and
grants are single-use. Each fix ships with a test that fails on
`3db0c66` (`tests/security/test_p0_remediation.py`), and the hostile
review of the first P0 head added
`tests/security/test_p0_hostile_packet.py` (12 tests failing on
`2ad51f3`), and a second hostile pass on those local fixes added
`tests/security/test_p0_second_pass.py` (MCP gates, `auth_profile`
exfiltration, merged-usr bwrap probe; failing before, passing after).
Breaking, additionally: MCP entrypoints need the same content pin as
process, and `env:` credential references need operator allow-listing. Residual, owner decision: there are no API roles yet --
any valid token can call every endpoint, so separation is actor
identity, not permission; tenant is still caller-declared.
No release/tag before all six P0 items close; gradual merge is allowed,
the gate is on release.
