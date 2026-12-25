# Window set: does more context in `ai.requests` help the model?

**Status, 2026-12-25: measured once, no gain shown.** `qwen2.5:14b` got both partners right in 4 of 60 pairs without
`context` and in 6 with it ([`RESULTS.md`](RESULTS.md)). The rule asked for 34 and for p < 0.05 in two parts; neither part
holds. The review found faults that stay in the set (protocol, section 9). Nothing here supports a claim.

| File | What it is |
|---|---|
| `PROTOCOL.md` | the rules, written before any case, and what deviated |
| `scenarios.py`, `scenarios_b.py`, `raws.py` | the 80 pairs as raw log records, with label and reason |
| `replay.py`, `context.py` | raw records through the real WS-2 and WS-4; reads the proposed `context` from the detector |
| `build_set.py` | builds `scored.json` (60 pairs) and `dev.json` (20 pairs) |
| `baselines.py`, `BASELINES.md` | how far rules without AI get |
| `test_window_set.py` | gate test: the files equal what today's code builds, `context` keeps its form |
| `MANIFEST.json` | sha256 of both sets; no case changes any more |
| `prompts.py`, `run_window.py` | the three prompt candidates and the runner |
| `statistic.py` | the decision rule: exact paired test, the 34 pairs, the strict subset |
| `test_run_window.py` | gate test of runner and statistic on made-up answers |
| `results/`, `render_window.py`, `RESULTS.md` | every answer, and the figures computed from them |
| `PROMPT.json` | the chosen prompt with its hash |
