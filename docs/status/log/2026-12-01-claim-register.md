---
date: 2026-12-01
area: [governance, site-docs]
prs: [217]
migrated: true
---
# Claim register (roadmap R1, 2026-12-01, branch wp/r1-claim-register, merged as PR #217)

Moved verbatim from `SSOT.md` section 1 (old line 26) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Claim register (roadmap R1, 2026-12-01, branch `wp/r1-claim-register`, merged as PR #217)** | `docs/claims.yml` -> `docs/CLAIMS.md` (`tools/claims.py --check`) and `tools/check_counts.py`, both in `run_all_tests.sh` tier fast; `tools/test_claims.py` plants each mismatch. 58 rows once R2 (PR #218) is on top: 37 PASS, 4 FAIL, 8 INSUFFICIENT, 5 NOT TESTED, 4 AHEAD-OF-EVIDENCE. AHEAD-OF-EVIDENCE: the NIS2 incident draft's "Causal timeline" heading over an entity-linked edge (R2), the unqualified "causal graph" in the README intro, the Why bullet and the capability row (ADR-012 caps main at "key-linked", scope asserted). FAIL: AI triage quality (bullet and row), the project page counts (46 rules / 45 MITRE / 19 parsers vs 58 / 55 / 21; pinned exception, page not edited by owner decision) and the README "RFC 5424, TCP/TLS syslog: Planned, UDP RFC 3164 only" row (a plaintext TCP listener ships). INSUFFICIENT: the hero line (no single raw-to-NIS2 run until R2, and "verified" is a same-call consistency check, not tamper evidence), `make demo` timing, the console e2e (last 90/90 predates PR #165), chaos (first run FAIL, re-scoped; second run PASS with an uninvestigated counter), both performance tables (46-rule build). Corrected by independent review: the README said Sentinel promotion "about 1 s"; recorded runs show 5-7 s. |
