# Supply-chain evidence (local, UAO-X09-005)

- base commit: 13825d4beaf2a7e3225263c5709e756aa7ce433f + this PR
- host: Linux 6.1.155 x86_64, single host; python 3.14.8; env: pip install -e .[dev,postgres]
- pip-audit 2.10.1 (hash-pinned, tools/requirements-supply-chain.txt), run 2026-12-14T04:34Z: 9 audited, 0 vulnerable
- licenses: 10 distributions, 0 failing
- secrets: 0 findings, 2 allowlisted test fixtures
- SBOM: CycloneDX 1.5, 10 components, sha256 3fb33577c03c3049…

Reproduce: see the supply-chain job in .github/workflows/ci.yml (same commands). Advisory results are time-dependent: a later run may report new CVEs for the same pins.
