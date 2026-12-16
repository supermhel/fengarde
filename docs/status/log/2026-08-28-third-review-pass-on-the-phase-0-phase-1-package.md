---
date: 2026-08-28
area: [eval-harness, governance]
prs: [80]
migrated: true
---
# Third review pass on the Phase 0 + Phase 1 package (2026-08-28, PR #80 — adversarial 3-reviewer deep review)

Moved verbatim from `SSOT.md` section 1 (old line 91) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Third review pass on the Phase 0 + Phase 1 package (2026-08-28, PR #80 — adversarial 3-reviewer deep review) | An adversarial review (3 concurrent fresh-session reviewers: guard+twin, supply-chain+workflows, docs-vs-code+scope) verified the shipped claims empirically and found 6 confirmed defects, all fixed in this round. **Data integrity (2):** the frozen `eval/twin/baseline.json` enshrined the pre-fix FABRICATED constants (fpr 0.25, chain_fidelity/fcr/arr = 0.0 — the exact values this table labels "hand-picked constants labeled harness-measured") with no code reading it — **regenerated from a REAL seed-7 run** (TPR=1.0 FPR=0.0 chain_fidelity=null evidence=0.9375, header now records the replacement honestly) and `report.py` now implements the WP-1-G **baseline-delta contract** (`delta_vs_baseline` with honest null→n/a, verified live); the fabricated pilot row in `eval/trend.jsonl` is now annotated **in-file** (`# NOTE 2026-08-28`) instead of only in SSOT. **Guard (2):** A2(a)'s fixture check was a loose substring scan (deleting a parser's real fixture stayed green — mutation-proven removed) — now requires the source_type in the REAL corpora (`tools/check_rule_producers.py::FIXTURES` + parsed ws2 mocks); A6 silently skipped services with no requirements.txt (ws7-dashboard) and never checked hash presence — now checks requirements completeness (`REQUIREMENTS_EXCLUSIONS`), `--hash=` presence per pin (`[FAIL] A6(hash)`), and reports accurate per-package counts. **Docs (2):** `SECURITY.md` §11 + the runner's inline marker falsely claimed the metrics server "binds loopback by default" while `runner.py:524` binds `0.0.0.0` — corrected to state all-interfaces + aggregate-only + Compose-network confinement; a garbled edit from the second pass ("webhook `OLLAMA_URL`") fixed; MSSP (WP-0.4-A) scope riding in the diff is now disclosed in the quickstart doc + PR description. Full directory of this round's changes: `CHANGELOG.md` "third review-fix round" block. Gate: **ALL TESTS PASS, exit 0**. |
