---
date: 2026-12-04
area: [site-docs, governance]
prs: [286]
migrated: true
---
# README positioning pass (roadmap P2, 2026-12-04, branch wp/p2-positioning, merged as PR #286 on 2026-12-04)

Moved verbatim from `SSOT.md` section 1 (old line 18) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **README positioning pass (roadmap P2, 2026-12-04, branch `wp/p2-positioning`, merged as PR #286 on 2026-12-04)** | Owner decision (d), 2026-12-01: FENGARDE's own category leads ("security evidence pipeline"), "SIEM" is the comparison anchor only; no rename of the `siem.*` contract fields or the `siem-*` container names. README hero and intro rewritten to match the project site; two new register rows: `hero-siem-anchor` (PASS, manual: the SIEM job, not scale or breadth; the pipeline core runs in the gate, indexing into OpenSearch and the console are proven by the L1 live run) and `intro-limits` (the limits against a SIEM, laptop-scale throughput and the repo's own rule set, each with its next step). "What is real" gains rows for the features merged since 2026-12-02 (sender identity S2, agent session links S12, hardened profile S3/S3b, ISM retention S7, release signature check; after the resync with main on 2026-12-04 also the signed sender id #283, per-sender tokens in the hardened profile #279, S7b date buckets #260 and the ADR-013 sealing core #259/#264, claimed as library and core only) and Performance the CI runner envelope (S4), each with a register row (74 claims). Present-tense "46 rules" docstrings fixed; dated measurements on the 46-rule build keep their number. **Proven (zero infra):** `claims.py --check`, `check_counts.py`, `test_claims.py`, `build_site.py --check`, `changelog.py --check`, `run_all_tests.sh`. **Not done here:** the GitHub description and topics (owner setting; text drafted in the PR body) and the `CLAUDE.md` one-line description (left for the owner). |
