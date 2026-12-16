---
date: 2026-09-03
area: [adversarial]
prs: []
migrated: true
---
# Proven vs. claim: Phase 4 adversarial mutation lane (WP-4-A) is deterministic, blocking, and measured

Moved verbatim from `SSOT.md` section 2 (old line 189) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Phase 4 adversarial mutation lane (WP-4-A) is deterministic, blocking, and measured | **Proven (zero-infra), shipped 2026-09-03** | `eval/adversarial/` + `run_all_tests.sh` stanzas. **Layer A** (`mutate.py` — 8 composable axes, 36-entry deterministic catalogue, 3 cross-axis compositions; same-seed → byte-identical variants proven in `--selfcheck`) replayed through the REAL WS-2→WS-4→WS-8 path per variant (`layer_a.py`): **mutation_robustness = 0.6111 (22/36)**, per-axis identity/timing 1.0, network 0.75, protocol/tool 0.667, credential/telemetry 0.5, composition 0.333, **prompt 0.4** (whitespace/homoglyph/equiv-phrase/language-switch/URL-encode/base64 all evade the bounded ASCII injection regex — a real measured coverage gap, reported raw with per-row detail, never hidden). **causal-join-break = FAILURE, not pass**: `segment_ips` (fidelity 0.6→0.2, FCR 1.0→0.5) and comp-3 `actor_split+segment_ips` are graded `causal_join_broken=True`, pass=False — the roadmap verify's "keeps the alert, breaks the join → failure" is machine-enforced. Acceptance `test_layer_a.py`: matrix byte-deterministic across two full runs (the license to block), evasion goes red / survivor stays green (both directions), the weakened `agent_prompt_injection_indicator` rule measurably stops firing (stock fires, weak doesn't). **Layer B** (`corpus_b.py`): 8 curated cases, 6/6 hard positives fired, 1 homoglyph evasion documented + 1 no-URL negative control silent; WS-8 leg — the deliberate shared-attacker merge (c06+c07) promotes exactly one incident and NO incident spans two corpus groups. **Layer C** (`adversary_c.py` + `nightly-adversary.yml`): adaptive local-LLM composer, NEITHER blocking NOR in the gate — stochastic output stays out of `run_all_tests.sh` (the single most important Phase-4 constraint); deterministic `--dry-run` stub proves the lane. `mutation_robustness` wired into the twin scorecard (`eval/twin/report.py` reads the gitignored `matrix.latest.json`, per-axis context + documented null reason). **[historical numbers - current: eval/SCORECARD.md]** |
