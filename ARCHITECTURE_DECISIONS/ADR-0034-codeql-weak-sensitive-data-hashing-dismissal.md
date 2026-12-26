# ADR-0034: CodeQL `py/weak-sensitive-data-hashing` on the audit chain — dismissal rationale

Status: owner decision 2026-12-26 (xuuux-voox, decision 1): the dismissal
rationale is recorded here and in the security record, and the redaction
test is a mandatory regression gate. **The dismissal itself is the
owner's act in the GitHub Security tab and is not performed by the
executor**; until the owner dismisses it with this rationale, PR #63
stays non-green and unmergeable under the owner's own rule (no merge, no
review in the owner's name, on a non-green PR).

## Alert

- Rule: `py/weak-sensitive-data-hashing` — use of a broken or weak
  cryptographic hashing algorithm on sensitive data (password-shaped data
  into a non-expensive SHA-256).
- Location on PR #63 head `7223fb3`: `src/uao/distributed/audit.py:32`,
  `hashlib.sha256(material.encode()).hexdigest()` in `_digest`
  (defined line 20). Earlier branch heads were flagged at lines 27/34
  (code-scanning alerts 121/122); the current head's line is 32.

## What was actually fixed in the branch

`append()` previously redacted only `detail`. It now redacts every field
(`actor`, `action`, `tenant_id`, `target`, `detail`) before storage and
before hashing (audit.py lines 41–47), with the fail-before regression
test `test_audit_chain_material_is_redacted_in_every_field` in
`tests/test_audit_remaining_1109_200.py`. That real part of the alert —
a secret-shaped actor/target could enter the record and its hash — is
closed by redaction, not by this dismissal.

## Rationale for dismissing the remainder as a false positive

- The digest is a hash-chain integrity value over the **redacted**
  record, not password storage and not a credential verifier. After the
  redaction fix above, no secret reaches the digest.
- CodeQL does not model `redact()`/`redact_text()` as a barrier, and this
  query has no model-pack barrier kind, so the taint path cannot be
  closed by annotation. An HMAC formulation was tried on the branch and
  flagged identically.
- Making chain verification computationally expensive (e.g. PBKDF2)
  would tax every append and every full-chain verification to satisfy a
  password-storage rule that does not apply here, and would weaken the
  audit chain's usability as an integrity check.
- No query-filter exclusion is added: excluding the rule repository-wide
  would hide a genuine future password-hashing instance. The dismissal
  is scoped to this alert instance only.

## Mandatory regression gate

`test_audit_chain_material_is_redacted_in_every_field` is a mandatory
regression test for this dismissal: if redaction of any audit field
regresses, the premise of this ADR ("no secret reaches the digest") is
false and the dismissal must be revisited. Removing or weakening that
test requires superseding this ADR.

## Consequences

- The owner dismisses the alert in the Security tab citing this ADR;
  the executor does not dismiss it, and #63 does not merge before the
  check is green, a published approval exists on the then-current head,
  and the owner orders the merge.
- Any future change that lets unredacted caller data reach `_digest`, or
  reuses `_digest` for credential material, invalidates this rationale.
