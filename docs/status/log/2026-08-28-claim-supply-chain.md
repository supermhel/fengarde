---
date: 2026-08-28
area: [supply-chain]
prs: []
migrated: true
---
# Proven vs. claim: Supply chain: pip hash-pinning enforceable

Moved verbatim from `SSOT.md` section 2 (old line 192) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Supply chain: pip hash-pinning enforceable | **Proven** | WP-0.3-A2: `pip download --require-hashes --no-deps -r <file>` succeeds for all 8 services (real PyPI hashes, redis 8.1.0 + PyYAML 6.0.2 unified); corrupting one hash → `ERROR: THESE PACKAGES DO NOT MATCH THE HASHES` exit 1 → restore → green. |
