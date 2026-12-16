---
date: 2026-11-26
area: [causal-keys]
prs: [205, 213]
migrated: true
---
# ADR-012 pooled causal-link gate wired and measured (W3b, 2026-11-26, branch wp/w3b-causal-gate, stacked on PR #205; merged as PR #213)

Moved verbatim from `SSOT.md` section 1 (old line 38) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **ADR-012 pooled causal-link gate wired and measured (W3b, 2026-11-26, branch `wp/w3b-causal-gate`, stacked on PR #205; merged as PR #213)** | `report.grade_causal_links` / `report.causal_links_pooled` + `scenario_matrix.py` section `causal_links` + ratchet atoms `causal/...` + 12 cross-cutting rows and one new limit on `eval/SCORECARD.md`; test `eval/twin/test_causal_gate_wiring.py`. **Measured, pooled, seed 7, SYNTHETIC builder-authored telemetry (every record is authored by this repo's builders; no real Sysmon, Zeek or Suricata capture exists in the repo):** 61 gradable links (40 `process_tree` + 21 `network_flow`) over 9 keyed storylines, largest storyline share 0.131 (cap 0.40); precision, recall and direction accuracy all 1.0 (61/61, Wilson 95% lower bound 0.941); `key_shuffle` at the pre-registered seed 7 takes precision to 0.125 and recall to 0.098 (<= 0.25 x baseline); `key_drop` and `key_collide` hold on every keyed storyline. **Verdict: `pass` at the unchanged ADR-012 thresholds.** **Caveats that travel with the pass:** (1) the shuffle collapse has a chance component: the same control over seeds 0-19 collapses at 19 of 20 seeds, and seed 1 leaves precision 0.275 (above 0.25); the verdict uses seed 7, fixed before the run, and the sweep is informational. (2) Coverage over all attack alerts of all 20 storylines is 126/297 = 0.424; the 11 storylines whose logs carry no keys count as 0. (3) `key_forge` is not run on the real storylines (ws4 hashes the raw key material away); it is exercised on the synthetic fixture only. (4) The builder mints the keys AND derives the truth from them, so 1.0 shows the linker follows keys, not that real logs carry usable keys. (5) Sender scope is asserted by the record, so ADR-012 s.3 caps the wording at 'key-linked'; `logon_session` and `agent_session` have no storyline. |
