# eval/llm_triage: WS-5 verdict-quality harness

Measures whether WS-5 AI triage gives the right verdict, and how often the stub silently answered
instead of the model. Results and caveats: [`RESULTS.md`](RESULTS.md) (generated, do not edit).

| File | Role |
|---|---|
| `build_labelled_set.py` | Builds `labelled_cases.json` from repo material (twin storyline attack steps, curated adversarial corpus, storyline decoys, twin negative controls) through the real WS-2 -> WS-4 path. `--check` fails if the committed file is stale. Slow (~70 s), so it runs in the `eval-twin` gate tier. |
| `labelled_cases.json` | 54 cases: label, expected level, provenance, the exact `ai.requests` payload. Committed. Frozen snapshot: event fields added after the measured run (`POST_SNAPSHOT_FIELDS` in the builder, e.g. the ADR-012 causal keys) are projected out of the stored payload, so the sha256 pinned by the committed real-model results stays valid; detection still sees them. **The eval cases show `metadata.version` `1.1.0` while live events carry `1.10.0`** (roadmap S6): the builder pins the stored value (`FROZEN_OCSF_VERSION`), and the committed results hold no model measurement on the new string. |
| `run_eval.py` | Sends each case through the real `AiWorker.handle()`; scores accuracy (Wilson CI), per-class precision/recall, confusion matrix, abstain/error/stub share, severity, latency. Each result JSON records `provenance`: `git_head`, `git_dirty` (a tracked file differs from HEAD; untracked files ignored; both `null` outside a git checkout) and the exact `argv`, taken before the first case runs. Results committed before this field have none. |
| `render_results.py` | Renders `RESULTS.md` from `results/*.json`. |
| `PLAN_qwen2.5-14b.md` | Plan, deviations and result of the `qwen2.5:14b` run (2026-12-24); the plan was committed before the run. |
| `improve/` | Development runs with `qwen2.5:14b` (2026-12-24): why it abstains and three prompt and input changes. Best step 29 of 54 cases, bar missed; counts for no claim. |
| `window_set/` | Does more context in `ai.requests` help? One scored run with `qwen2.5:14b` on 60 made pairs (2026-12-25): 4 pairs right without it, 6 with it, no gain shown (`window_set/RESULTS.md`). Counts for no claim. |
| `test_llm_triage_eval.py` | Zero-infra contract tests (stub + loopback fake Ollama). Wired in `run_all_tests.sh`. |

```sh
python eval/llm_triage/run_eval.py                                   # stub baseline, zero infra
python eval/llm_triage/run_eval.py --ollama-url http://localhost:11434 --all-local --direct --timeout 120
python eval/llm_triage/render_results.py                             # then commit results/ + RESULTS.md
```

Rules of reading a result: look at `stub share` first (a high value means the "model" run was mostly the
stub), then `n` and the interval, then the always-malicious baseline, then accuracy. Without `--direct`
you measure the production path including its silent fallback; with it you measure the model alone.
The harness never pulls a model.

A second set, [`unseen/`](unseen/README.md), holds 112 cases that no prompt was tuned against. `run_eval.py`
takes it with `--set unseen`; the default stays the 54 cases above. It may be scored **once per model**, and no
model has run on it yet.

## The bar (WP-4.6: "seam, not a feature" until cleared)

AI triage ships with a labelled **stub** as the default. A model may be called
"the triage feature" only when it clears ALL of these on the committed
54-case set, measured with `run_eval.py --all-local --direct` and rendered
into `RESULTS.md` (owner chooses/buys the model; this repo only states the
bar; the thresholds below are a maintainer-chosen policy, not derived from the data):

1. accuracy strictly better than the **always-malicious baseline**;
2. accuracy strictly better than the **score-driven stub**;
3. **abstain < 20 %** and **error < 5 %** (abstentions and errors are honest
   answers, but a model that mostly abstains is not a triage feature);
4. **stub share = 0 %** under `--direct` (the run must be the model alone —
   a production run may still fall back silently, which is exactly why the
   console and the alert report name the engine per verdict).

**No model has cleared it. All four models measured miss the bar** on the 54 cases with the shipped prompt:

| Model | Date | Correct of 54, production | Correct of 54, `--direct` | Abstained | Attacks called benign (of 44) |
|---|---|---|---|---|---|
| `qwen2.5:3b` | 2026-10-28 | 1 | 1 | 52 / 52 | 1 / 1 |
| `qwen2.5:7b` | 2026-10-28 | 7 | not run | 39 | 8 |
| `llama3.1:8b` | 2026-12-02 | 7 | 9 | 12 / 7 | 35 / 38 |
| `qwen2.5:14b` | 2026-12-24 | 5 | 6 | 47 / 46 | 2 / 2 |

Two numbers in a cell are production / `--direct`. For comparison: always answering malicious gets 44 of 54, the
stub 13. Each pass ran once on synthetic, public cases, so this says nothing about unseen alerts, and even a pass
on this set would still need them.

Until a model clears the bar, the console (Alarms view) and the per-alert incident report name
the engine — `stub` vs `ollama/<model>` — on every verdict, and the feature
is documented as a seam: the number that counts is the labelled-set result,
not the engine's existence.
