# Plan and result: one measurement of qwen2.5:14b on the 54 labelled cases

**Result: the bar is missed, 6 of 54 correct.** Details in [Result](#result). The sections before
"Deviations" were written before any case was sent to the model.

Written on 2026-12-24 and committed before any of the 54 cases was sent to this model. Commit `37b3a396`
added this file; the first attempt ran on it. The run that counts was made on the next commit, `26dc53c7`
(`provenance.git_head` in the result file), which changes only this file: it records the broken first attempt.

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

## Deviations

**2026-12-24, attempt 1 broke off, no score exists.** It started at 08:03:11 UTC on commit `37b3a396`. The last
machine sample is from 08:24:01 UTC; at 11:12 UTC the machine had just been restarted. The likely cause is that the
session driving it was halted by a usage limit and an idle machine is paused; the exact cause was not recorded.
By then 37 of the 108 model calls had been answered (all in the production pass, mean 32.1 s, slowest 39.0 s, no
failed call). `run_eval.py` writes its file only at the end, so there is no result file and no verdict of
attempt 1 was stored or seen. The machine stopping is a technical reason under the rules above, so the run is
started again from the first case with the same command.

**2026-12-24, swap file.** The table above says "no swap". Ollama's inference process keeps finished prompts in a
cache of up to 8192 MiB, and during attempt 1 available memory fell from 5.5 GB to 3.0 GB in 21 minutes. To keep the
machine from running out of memory, a 12 GB swap file was added during attempt 1 (unused until it stopped) and is
active from the start of attempt 2. No setting of Ollama, the model or the runner was changed.

## Result

Attempt 2 ran from 11:19:20 to 12:03:50 UTC on commit `26dc53c7` (clean checkout, exit code 0, 108 of 108 model
calls answered). File: `results/2026-12-24_qwen2.5-14b.json`, rendered in [RESULTS.md](RESULTS.md).

| Condition | `--direct` (decides) | 95 % interval | Met? | Production pass |
|---|---|---|---|---|
| better than always-malicious (44 of 54) | 6 of 54 (11.1 %) | 5.2 % to 22.2 % | **no** | 5 of 54 (9.3 %; 4.0 % to 19.9 %) |
| better than the stub (13 of 54; 14.6 % to 37.0 %) | 6 of 54 (11.1 %) | 5.2 % to 22.2 % | **no** | 5 of 54 |
| abstain below 20 % | 46 of 54 (85.2 %) | 73.4 % to 92.3 % | **no** | 47 of 54 (87.0 %) |
| error below 5 % | 0 of 54 | 0 % to 6.6 % | yes | 0 of 54 |
| stub share 0 % | 0 of 54 | | yes | 0 of 54 |

**The bar is missed on three of five conditions.** The model is clearly below always-malicious. It is also below
the stub, but there the intervals overlap, so this run does not prove that it is worse than the stub.

### What went wrong (`--direct`, 48 wrong answers)

- **It hardly ever decides.** 46 answers were `suspicious`, all at level `medium`: 37 of the 44 attacks and 9 of the
  10 false alarms. The bar counts that as an abstention.
- **2 attacks were called benign**: a port scan and a new device on the OT segment.
- **The abstentions do not belong to one kind of case.** They occur in all 10 attack groups, in 8 of the 9
  false-alarm groups and in all three tiers.
- **When it said `malicious`, it was right**, but only 5 times: four AI-agent tool calls and one unauthorised Modbus
  write. All three alerts with the rule "non-allowlisted domain" are among them. For a destructive command and for an
  unauthorised Modbus write it said `malicious` in one case and `suspicious` in others with the same rule.
- Both passes gave the same verdict on 53 of 54 cases.

This is a different failure than `llama3.1:8b`, which called 38 of 44 attacks benign. It resembles `qwen2.5:7b`, which
abstained on 72 % of the cases. For `qwen2.5:3b` an earlier test found that the shipped prompt causes part of the
abstentions; whether that holds for the 14B model was not tested here.

### What this means for the claims

- `why-ai-quality` stays **FAIL**. Its next step, a model of 14B or more measured with `--direct`, is now done and
  did not clear the bar.
- `cap-ai-triage` stays **FAIL**: wired and local-only, and now four models measured instead of three.

The commit with this result left `docs/claims.yml` and `README.md` unchanged on purpose. A later commit brought the
public texts up to date; no status changed.
