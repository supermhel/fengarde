# Window set: does more context in `ai.requests` help the model?

**Status, 2026-12-25: draft, not frozen, waiting for an outside review.** The first version was too easy for word
counting (85 of 120 cases); after the one rewrite the owner allowed, every baseline is within its limit. No model has
seen a case. Nothing here supports a claim.

| File | What it is |
|---|---|
| `PROTOCOL.md` | the rules, written before any case, and what deviated |
| `scenarios.py`, `scenarios_b.py`, `raws.py` | the 80 pairs as raw log records, with label and reason |
| `replay.py`, `context.py` | raw records through the real WS-2 and WS-4; reads the proposed `context` from the detector |
| `build_set.py` | builds `scored.json` (60 pairs) and `dev.json` (20 pairs) |
| `baselines.py`, `BASELINES.md` | how far rules without AI get |
| `test_window_set.py` | gate test: the files equal what today's code builds, `context` keeps its form |
