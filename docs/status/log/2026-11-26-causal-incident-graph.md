---
date: 2026-11-26
area: [causal-keys, correlation]
prs: [203]
migrated: true
---
# Causal incident graph: status 2026-11-26 (ADR-011 and ADR-012 Accepted 2026-11-13, implemented through PR #203)

Moved verbatim from `SSOT.md` section 1 (old line 43) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Causal incident graph: status 2026-11-26 (ADR-011 and ADR-012 Accepted 2026-11-13, implemented through PR #203)** | **Built and merged:** the ADR-012 key contract (#184), parser keys for Sysmon, Windows, AD, Suricata flow_id and Zeek uid (#193, #195), `causal_keys` on alerts (#194), `links[]` on `incident.graph` (#196), edge evidence intervals (#191), the timed edge-order metric and controls (#185), the causal-link grader and four key controls (#201), eight `flow_*` and keyed-Sysmon storylines (#190, #192) and the spawn-chain `process_tree` truth (#203). **Measured (synthetic twin data, seeds 7 and 11, real WS-8; figures are PR #203's report, not re-run for this pass; the 40 truth links are verified in the five `oracle_*.yaml` files at 8 each):** the `process_tree` basis has 40 gradable links over 5 storylines (20% each); precision, recall and direction accuracy are all 1.0 (Wilson lower bound 0.912 pooled); `key_shuffle` collapses precision and recall to at most 0.25 x baseline (0.107 / 0.075 at seed 7, 0.167 / 0.125 at seed 11), so the control does its job. **[Superseded by the W3b row directly above: the pooled gate is now measured and passes]** The gate verdict was `insufficient_n` at the time of PR #203 (only `process_tree` had 15 or more gradable links; PR #201's run of the three `flow_*` storylines had 3 gradable links of 17 truth links, 1 emitted). **Claim vs proof:** every one of these records is authored by this repo's own builders (builder-minted ProcessGuids, `meta.twin_synthetic`), so a 1.0 shows the plumbing and the grader work on data constructed to be gradable; it is NOT evidence about real Sysmon traffic, and no real Sysmon or Security capture exists in the repo. At the time of PR #203 the grader and controls were not wired into `eval/twin/report.py`, the ratchet or `eval/SCORECARD.md`; W3b (row above) wires them. The older rows below that say ADR-011/012 are "Proposed", "no code" or "not done" describe 2026-11-06 and are superseded by this row. |
