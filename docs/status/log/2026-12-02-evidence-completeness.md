---
date: 2026-12-02
area: [evidence, detection]
prs: [251]
migrated: true
---
# Evidence completeness (roadmap S11, 2026-12-02/03, merged as PR #251)

Moved verbatim from `SSOT.md` section 1 (old line 28) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Evidence completeness (roadmap S11, 2026-12-02/03, merged as PR #251)** | Root cause of the demo package's 20 unresolved event ids: WS-4 cited a distinct-count rule's counted values (dst ports) as alert `event_ids`. A distinct-count alert now cites one real event per distinct value (its newest, by ingest id; up to 50, the rest counted as omitted) from a keyed evidence window (`record_keyed`: one entry per value, bounded like the distinct window; Redis zset + hash in one Lua script; never ticks the deque sweep). Every evidence package states `missing_events` incl. `alerts_without_evidence` (recomputed by the verifier, an edited field fails); `fengarde-verify` prints INCOMPLETE for missing events and for alerts citing no event, `--require-complete` fails either; events left uncited by the cap are reported, not failed; the console shows it. Two earlier versions on the branch were fixed before merge: 5292eb05 (12 eval-ratchet regressions in `delivery/shuffle_arrival`, evidence writes ticked the sweep) and d1c3eeda (review F1/F4: unbounded window, citations could all carry one value). **Proven:** `test_design_a_event_ids.py`, `test_window_pipeline.py` (mutation-checked: a revert to `hit()` fails it), `test_window.py`, `test_window_lua.py`, `test_evidence_package.py` (13), `tools/test_verify_evidence.py`; full local gate on 7b0310ca: coverage gate, every eval lane, `ratchet check` (REGRESSED=0), `generate_scorecard --check`; the keyed Lua scripts on real Redis 7.4 in CI's redis-integration job (`test_window_redis_live.py`). **Not proven:** a live-stack run; old alerts already stored keep value ids (not rewritten; their packages report those events missing). Events deleted by retention (90 d) show as missing, by design; sealing them is ADR-013 (Proposed). |
