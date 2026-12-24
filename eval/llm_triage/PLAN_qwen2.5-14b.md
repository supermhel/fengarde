# Plan: one measurement of qwen2.5:14b on the 54 labelled cases

Written on 2026-12-24 and committed before any of the 54 cases was sent to this model. The commit that
adds this file is the code state of the run (`provenance.git_head` in the result file).

**The first complete run counts.** A fail is a valid result.

## What is measured

| | |
|---|---|
| Model | `qwen2.5:14b` from registry.ollama.ai (14.8B parameters, Q4_K_M, 9.0 GB) |
| Model digest | `7cdf5a0187d5c58cc5d369b255592f7841d1c4696d45a8c8a9489440385b22f6` |
| Weights digest | `2049f5674b1e92b4464e5729975c9689fcfbf0b0e4443ccf10b5339f370f9a54` |
| Ollama | 0.40.25, Linux build, default settings (context 4096, default sampling) |
| Cases | `labelled_cases.json`, sha256 `13340f708cfe20dc2288ed686af13be1f258fbc72f3b2f6272d982d45749e4bd`, the same as in every committed result |
| Prompt | the shipped WS-5 prompt, unchanged |
| Machine | cloud VM, 4 vCPUs (Intel Xeon 2.30 GHz with AMX), 15.7 GiB memory, no swap, no graphics card |

## Command

Run once, from a checkout with no changed tracked file:

```sh
python eval/llm_triage/run_eval.py --ollama-url http://localhost:11434 --model qwen2.5:14b --direct --timeout 120
```

The command runs three passes in turn: the stub, the production path (model with stub fallback) and
`--direct` (the model alone). The result file is then renamed to `results/<date>_qwen2.5-14b.json` and gets
a `notes` field, like the earlier results.

## The bar

From [README.md](README.md), section "The bar". The `--direct` pass decides. The production pass is reported
next to it and cannot rescue or sink the result.

| Condition | On 54 cases this means |
|---|---|
| accuracy strictly better than always-malicious (44 of 54) | at least 45 correct |
| accuracy strictly better than the stub (13 of 54) | at least 14 correct |
| abstain below 20 % | at most 10 cases |
| error below 5 % | at most 2 cases |
| stub share 0 % | 0 cases |

All five must hold. The 95 % Wilson intervals are reported too. The bar compares plain counts, so a narrow
pass would still have an interval that overlaps the always-malicious level.

## Rules for this run

- No other prompt, temperature, context size, timeout or model, and no second run because the first looks bad.
- A repeat is allowed only if the run broke off for a technical reason: the runner, the Ollama server or the
  machine died. The broken run is reported as well. Slow answers, timeouts and unusable answers are results, not
  technical reasons.
- If the bar is missed, the errors are described from the result file: attacks called benign, abstentions, and
  whether they gather in one storyline, log source or tier. That description explains the result and does not
  change it.

## Checked before the run

Two requests of our own through the shipped adapter, neither taken from the 54 cases: a made-up toner alert
took 34.7 s including loading the model, a made-up print-queue alert of 1836 characters took 53.6 s. The longest
of the 54 cases has 1278 characters, so 120 s per call should be enough. Memory available: 15.4 GB before the
model was loaded, 5.7 GB with it loaded.

## What this run cannot show

The 54 cases are synthetic, public and already known, and other models were measured on them. A pass would still
need cases the model and the project have not seen. One run says nothing about the spread between runs.
