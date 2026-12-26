# Completion item 7 — release package preparation (no tag)

Base `main` `d4e011d` + completion-1237 tree.

What exists: `MANIFEST.in` declaring sdist contents explicitly (evidence
and CI pruned), `tools/release_check.py` (build sdist+wheel, content
policy, SHA-256 digests, install-from-package smoke via
`tools/install_check.py --package` for wheel then sdist, SBOM from the
wheel-installed env), and `docs/RELEASE_NOTES_DRAFT.md` with honest
limits. Content-policy unit tests pass
(`tests/test_completion_release.py`).

**UNTESTED in the preparation environment:** the actual build +
install-from-package smoke run. A package-build step there triggered an
execution-risk warning, so building/installing was stopped pending
explicit owner confirmation rather than routed around. Run, after that
confirmation or in CI:

`python tools/release_check.py --out TEST_EVIDENCE/completion-2026-12-24/release-package/dist`

and keep `wheel-contents.txt`, `sdist-contents.txt`, `SHA256SUMS`,
`smoke-*.txt`, `sbom.cdx.json`, `release-check.json` from that run as
the evidence. Until then no built-artifact claim is made.

Owner decisions still open: publication channel, artifact signing, tag
timing/condition. No tag was created.
