# ADR-0033: Person-held proof for safety roles (A1109 H-005/H-008/H-007)

Status: implemented on a local branch from `main` `d4e011d`; the eight
identity decisions in the PR body are assumptions Kas may overturn before
merge. ADR-0032 is reserved by the C-003 branch (#59).

## Context

Separation of duties for OT dual approval compared principal *names*, but a
single `tenant_admin` could mint tokens under any names with
`facility_owner`/`safety_officer` roles and complete the dual approval
alone. Tightening `decide()` cannot fix this: the system held no fact
binding either name to a person. Separately, `api_tokens.revoked` and
`tenants.disabled` were read by authentication but written by no code path.

## Decision

- Safety roles require an enrolled person: a stable `person_id` in a
  `persons` registry, enrolled by the platform admin only (outside the
  tenant admin's control) with proof of possession of an RSA-2048+ key.
- Minting a safety token requires the person's signature (RSA PKCS#1
  v1.5/SHA-256, stdlib verification, no new dependency) over the exact
  tenant/person/principal/roles/attrs/TTL, with a single-use nonce and a
  short expiry. This binds platform-admin minting too — no exemption.
- Tokens without `person_id` (legacy/service) are denied safety roles at
  authentication; `decide()` and signed-grant verification compare
  `person_id`, and grants without person-bound approvals fail closed.
- Revocation writers exist for API tokens, tenants, nodes, enrollment
  tokens, and persons (disabling a person revokes their tokens), all
  tenant-scoped and audited.

## Consequences and declared limits

- Legacy safety tokens stop working for safety decisions immediately;
  re-minting requires enrollment plus proof. Safety TTL defaults to one
  day, capped at seven.
- `approver`/`tenant_admin` alias minting by a tenant admin is not closed
  by this decision (non-OT approvals); it is a declared residual for Kas.
- Verifying that an enrolled key belongs to the named human is an
  operational duty of the enrolling platform admin; the audit log records
  who enrolled which fingerprint.
- Key rotation/recovery is not yet a flow: disable plus a new `person_id`
  is the current path.
