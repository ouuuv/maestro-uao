# ADR-0035: Identity key rotation and recovery (person-held safety keys)

Status: owner decision 2026-12-26 (xuuux-voox, decision 5): this ADR is
recorded now and is a **blocker before any tag or production use** —
rotation/recovery must be implemented and tested before either. It is
not implemented by this ADR. Builds on ADR-0033 (person-held proof for
safety roles); target PR is #63's branch (where ADR-0033 lives) or a
follow-up branch from it, at the owner's sequencing.

## Context

Under ADR-0033 a safety role requires an enrolled `person_id` holding an
RSA-2048+ key; minting needs the person's signature. As shipped in #63,
a lost or compromised key has only one path: disable the person (which
revokes their tokens) and enroll a new `person_id`. That breaks identity
continuity — past approvals, grants and audit records name the old
`person_id`, and nothing links the replacement to the same human.
Routine rotation (key ageing, device change) likewise has no path that
keeps the same `person_id`.

## Decision

- **Identity is the `person_id`, not the key.** A person may hold a
  succession of keys over time; exactly one key is active for minting at
  any moment, and the key history (fingerprint, enrolled-at,
  retired-at, reason) is recorded and auditable.
- **Planned rotation** (old key available): the person signs the new
  public key with the old key (proof of possession of both), the
  platform admin approves the rotation, the new key becomes active and
  the old key is retired. Existing safety tokens minted under the old
  key remain valid until their short TTL expires (ADR-0033 caps safety
  TTL at seven days); no new minting under the retired key.
- **Recovery** (key lost, no compromise suspected): the platform admin
  re-enrolls a new key for the **same** `person_id` only after
  out-of-band identity proofing at least as strong as initial
  enrollment; the old key is retired and all outstanding safety tokens
  for the person are revoked. The recovery, its proofing basis and the
  approving admin are audit-recorded. No tenant admin may perform or
  approve recovery (same boundary as enrollment, ADR-0033).
- **Compromise**: disable the person immediately (existing ADR-0033
  revocation path), then recover as above; approvals/grants signed
  under the compromised key after the suspected compromise time are
  treated as untrusted and must be re-decided, not silently carried.
- **No self-service recovery and no bootstrap exemption**: possession of
  a token, a tenant-admin role, or the old `person_id` string alone
  never suffices to attach a new key.

## Consequences and gate

- Until rotation/recovery is implemented with hostile tests (rotation
  without old-key proof refused, recovery by tenant admin refused,
  retired/compromised key cannot mint, continuity of `person_id` across
  rotation, revocation of outstanding safety tokens on recovery), **no
  tag and no production use** of the safety-identity feature, per the
  owner's decision. This is in addition to the standing bar on tagging
  before F-001–F-006 close and `release_check` succeeds.
- Verifying that a recovered key belongs to the named human remains an
  operational duty of the platform admin, as in ADR-0033; the system
  records who approved it, it cannot prove the human.
