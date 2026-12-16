---
date: 2026-12-01
area: [nis2]
prs: [226]
migrated: true
---
# NIS2 incident draft timeline wording (roadmap S10, owner decision 2026-12-01, branch wp/s10-nis2-timeline-wording, merged as PR #226)

Moved verbatim from `SSOT.md` section 1 (old line 29) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **NIS2 incident draft timeline wording (roadmap S10, owner decision 2026-12-01, branch `wp/s10-nis2-timeline-wording`, merged as PR #226)** | Heading "Causal timeline" / "Kausaler Ablauf" replaced by "Timeline of the incident" / "Zeitlicher Ablauf"; every line carries its ADR-012 kind (`evidence_kind.py`, same rules as the console panel: agent_session never causal, ties causal-eligible on process_tree only, asserted caps at key-linked); every member alert is listed. **Proven (zero infra):** `test_nis2_timeline_kinds.py` (200 drafts DE+EN: "causal" iff a link is causal by ADR-012; 9 mutations caught), `test_nis2_template.py`, `eval/report_generator/run_eval.py` (72 drafts), `tools/test_fengarde_demo.py` (one-minute path now lists both alerts, no "causal"), `test_build_ai_ot_fixtures.py` after regeneration. Claim row `nis2-draft-causal-heading` -> PASS. **Not changed:** the demo's recorded lab scenario keeps the old heading in its pre-recorded reports until re-recorded on a live stack. |
