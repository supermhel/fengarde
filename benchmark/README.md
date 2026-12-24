# FENGARDE detection benchmark

An externally-presentable snapshot of what FENGARDE's detection layer
measures on replayable inputs — real attack corpora, an independent oracle,
and a deterministic AI-to-OT twin. Every number here is a measured run, with
units documented in [`results.json`](results.json) and honest scope
limitations in [`methodology.md`](methodology.md).

> **Read the method first.** Macro-F1 here is *engine-vs-oracle agreement on
> hand-labeled corpora*, not a field-trial detection rate. The benchmark's
> credibility is exactly this boundary being stated, not blurred.
>
> **Scope:** the real-corpus numbers below grade **6 of the 58 rules** (nightly 2026-12-01 and full-corpus run
> 2026-12-02, both on the 58-rule build). The other 52 have no oracle label in these corpora: 13 of them fire on
> corpus files with no label (neither TP nor FP, listed below), the rest never fire there. What evidence exists for
> each rule, what is not measured anywhere, and the plan to close the gap: [`rule-evidence.md`](rule-evidence.md).

> **Throughput and saturation** (zero-infra per-stage rates, live-stack ramp/soak, bottleneck): see [`loadtest.md`](loadtest.md). The detection numbers below are a separate lane.

## Current snapshot (nightly corpus run **2026-12-01**, Nightly Eval run 46738677661 on `cdddafd` — the CI log reports `rules loaded : 58`; pinned corpora EVTX `4ceed2f` / splunk `800ef65`, the pre-registered Q13 LFS subset, now 59 files (57 on the 46-rule build: the pre-registered predicate in `fetch_corpora.py` selects by the technique families of the rules in `contracts/rules`, capped at 60 files, so it moved with the rule set; it never looks at what fires); twin run **2026-12-01T20:36Z**, same run)

| Metric | Value | Meaning (see methodology.md) |
|---|---|---|
| Rules loaded / graded on real data | **58 / 6** (5 with real positives; `password_spray` negatives only) | the corpus oracle labels only `bruteforce`, `password_spray`, `lateral_movement`, `priv_grant`, `after_hours_admin`, `bruteforce_sourceless` |
| Detection macro-F1 | **0.875** | unweighted mean per-rule F1, engine-vs-labels, 10-event canary (4 scored rules); unchanged since the 36-rule build |
| Corpus records replayed | **3,346** | EVTX-ATTACK-SAMPLES 2,082 (278 files) + splunk/attack_data 1,264 (59 raw-XML files, the Q13 subset); 0 parser dead-letters, 0 oracle mismatches. **Not comparable to the full-corpus runs** (263,261 splunk records, below) |
| Per-rule confusion (corpus files) | `priv_grant` TP=3 (EVTX 1 + splunk 2), `after_hours_admin` TP=4 (EVTX), `bruteforce_sourceless` TP=2 (splunk); **FP=0, FN=0 everywhere** | TP/FP/FN/TN per rule, counted in corpus FILES (not events); synthetic fixtures excluded |
| Untested in this nightly | `bruteforce`, `password_spray`, `lateral_movement` | zero expected-positive files in the 59-file subset or the EVTX corpus. `bruteforce` and `lateral_movement` ARE graded in the full-corpus run (TP=3 each, 2026-12-02, below); `password_spray` is graded only by a committed synthetic fixture (TP=1) |
| Parser coverage | **43.2%** | % of Security+Sysmon records in the EVTX corpus a parser can normalize (corpus-shape-limited; Security-only 10.9%) |
| Twin TPR / FPR | **1.0 / 0.0** | deterministic PLC-sim replay, seed 7 |
| Twin time to detect | **60 s** | chain start → first expected detection, seed-derived timestamps of one scenario |
| Twin MTTI | 360 s | **modeled**: 12 measured investigation steps × a documented 30 s/step constant |
| Chain fidelity | **0.6** | share of the oracle's allowed causal pairs joined in the incident graph |
| Evidence completeness | 0.9375 | share of expected evidence fields present |
| False-correlation rate | **1.0 (worst possible)** | share of oracle-*forbidden* causal pairs the graph joined anyway — 2 of 2; lower is better |
| Alert-reduction ratio | 0.7143 | 1 − incidents/raw alerts (7 alerts → 2 incidents) |

The graded results of the six rules are the same as on the 46-rule build: the twelve rules added since (Sysmon EID 1
process rules, flow rules, AD and OT rules) change none of them. The 2026-12-01 corpus and twin rows are synced into
`eval/trend.jsonl` from that run's `detection-accuracy-trend` artifact, and `results.json` is regenerated from them.

## Earlier snapshot: nightly, 46 rules (corpus run **2026-10-22**, nightly CI run 39747085824 on `25f22ba` — the first nightly after the 46-rule build of PR #112 (the CI log reports `rules loaded : 46`); pinned corpora EVTX `4ceed2f` / splunk `800ef65`, the pre-registered Q13 LFS subset; twin run **2026-10-22T08:24Z**, same run)

| Metric | Value | Meaning (see methodology.md) |
|---|---|---|
| Detection macro-F1 | **0.875** | unweighted mean per-rule F1, engine-vs-labels, 10-event canary (4 scored rules) |
| Corpus records replayed | **3,317** | EVTX-ATTACK-SAMPLES 2,082 (278 files) + splunk/attack_data 1,235 (57 raw-XML files, the pre-registered Q13 subset) supported records; 0 parser dead-letters, 0 oracle mismatches. **Not comparable to the earlier 265,404-record snapshot (2026-10-14, 36 rules, full 1,055-file splunk corpus)**: the nightly no longer reads that corpus, and no full-corpus run on the 46-rule build exists |
| Per-rule confusion (corpus files) | `priv_grant` TP=3, `after_hours_admin` TP=4, `bruteforce_sourceless` TP=2; **FP=0, FN=0 everywhere** | TP/FP/FN/TN per rule, counted in corpus FILES (not events); synthetic fixtures excluded |
| Untested in the corpora | `bruteforce`, `password_spray`, `lateral_movement` | zero expected-positive files in the 57-file splunk subset or the EVTX corpus. `password_spray` is graded only by a committed synthetic fixture (below); `bruteforce` and `lateral_movement` were TP=3 each on the full 1,055-file corpus (2026-10-14, 36 rules) and have **not** been re-measured at that scale on the 46-rule build |
| Parser coverage | **43.2%** | % of Security+Sysmon records in the EVTX corpus a parser can normalize (corpus-shape-limited — stated plainly) |
| Twin TPR / FPR | **1.0 / 0.0** | deterministic PLC-sim replay, seed 7 |
| Twin time to detect | **60 s** | chain start → first expected detection, seed-derived timestamps of one scenario |
| Twin MTTI | 360 s | **modeled**: 12 measured investigation steps × a documented 30 s/step constant |
| Chain fidelity | **0.6** | share of the oracle's allowed causal pairs joined in the incident graph |
| Evidence completeness | 0.9375 | share of expected evidence fields present |
| False-correlation rate | **1.0 (worst possible)** | share of oracle-*forbidden* causal pairs the graph joined anyway — 2 of 2; lower is better |
| Alert-reduction ratio | 0.7143 | 1 − incidents/raw alerts (7 alerts → 2 incidents) |

Full machine-readable detail with per-metric units:
[`results.json`](results.json). Sources for numbers not in it: per-lane record
counts, dead-letters and mismatches come from that run's CI log; the twin's 2/2 forbidden
pairs, 12 investigation steps and 7 alerts → 2 incidents from the committed
[`eval/twin/report.json`](../eval/twin/report.json) `context`.

## Earlier snapshot: full corpus, 36 rules (2026-10-14)

The 2026-10-22 table above is a nightly (46 rules, 57-file splunk subset, because the nightly pulls only the pre-registered Q13
LFS subset; a full clone is over 9 GB), so it is **not comparable** with the table below, the last CI run on the **full**
splunk corpus before the ten recall rules of PR #112. The full corpus has since been re-measured on 46 rules (next section).

Run **2026-10-14**, nightly CI run 38619447630, pinned corpora EVTX `4ceed2f` / splunk `eac2f8f`, 36 rules.

| Metric | Value |
|---|---|
| Corpus records replayed | **265,404** (EVTX 2,082 in 278 files + splunk 263,322 in 1,055 raw-XML files); 0 parser dead-letters, 0 oracle mismatches |
| Per-rule confusion (corpus files) | `bruteforce` TP=3, `lateral_movement` TP=3, `priv_grant` TP=5, `after_hours_admin` TP=12, `bruteforce_sourceless` TP=8; **FP=0, FN=0 everywhere** |
| Untested in the corpora | `password_spray` (graded only by the committed synthetic fixture) |
| Detection macro-F1 / parser coverage | 0.875 (10-event canary, 4 scored rules) / 43.2% |

### Full corpus on the 46-rule build (measured 2026-10-23, Linux container)

The same lanes (`evtx_eval.py`, `splunk_eval.py`) on the 46-rule build of `main` plus PR #126, run inside a `python:3.12` Linux
container (so no antivirus host can quarantine corpus files), with **every** `datasets/attack_techniques/**/*.log` Git LFS file pulled.
Two Splunk pins were run, so the comparison with the 36-rule snapshot is on the **identical** corpus:

| Metric | 36 rules, 2026-10-14 (pin `eac2f8f`) | 46 rules, same pin `eac2f8f` | 46 rules, current manifest pin `800ef65` |
|---|---|---|---|
| EVTX files / supported records | 278 / 2,082 | 278 / 2,082 | 278 / 2,082 |
| Splunk raw-XML files / supported records | 1,055 / 263,322 | **1,055 / 263,322** | 1,034 / 263,261 |
| Dead-letters / oracle mismatches | 0 / 0 | 0 / 0 | 0 / 0 |
| `bruteforce` / `lateral_movement` TP (splunk) | 3 / 3 | 3 / 3 | 3 / 3 |
| `priv_grant` TP (EVTX + splunk) | 5 | 1 + 4 = 5 | 1 + 4 = 5 |
| `after_hours_admin` TP (EVTX + splunk) | 12 | 4 + 8 = 12 | 4 + 8 = 12 |
| `bruteforce_sourceless` TP (splunk) | 8 | 8 | 8 |
| FP / FN | 0 / 0 | 0 / 0 | 0 / 0 |
| `password_spray` | untested in the corpora | untested (TP=FP=FN=0) | untested (TP=FP=FN=0) |

Reading it:

- On the identical corpus (middle column) the ten rules added since 2026-10-14 change **none** of the six graded results.
- The 21-file difference between the middle and right columns is the splunk pin (`800ef65` vs `eac2f8f`): checking the same
  container out at `eac2f8f` reproduces the snapshot's 1,055 files and 263,322 records exactly.
- Both lanes grade only the six oracle-backed rules. The other 40 rules (of 46 then) fire on Sysmon files with no oracle label
  (neither TP nor FP), so "FP = 0" holds for the six graded rules only, never for all 46 (or, today, all 58).
- Commands: `fetch_corpora.py --corpus evtx-attack-samples --corpus splunk-attack-data --no-lfs`, then
  `git lfs pull --include="datasets/attack_techniques/**/*.log"` in the splunk checkout, then `evtx_eval.py` and `splunk_eval.py`
  (EVTX pin `4ceed2f`; about 17 min LFS pull, 7 min EVTX lane, 10 to 16 min splunk lane in the container).
- Local runs on a Windows host with antivirus are not supported: Defender quarantined 13 of these `.log` files in an earlier attempt.

## Full-corpus manual run (workflow_dispatch)

[`.github/workflows/full-corpus.yml`](../.github/workflows/full-corpus.yml) (WP-4.3) is a
`workflow_dispatch`-only lane that runs the **same three corpus lanes as the nightly** —
`evtx_eval.py`, `splunk_eval.py`, `blind_recall.py --require-corpus` — but with the **full**
splunk/attack_data corpus instead of the nightly's 57-file pre-registered LFS subset. The splunk
clone is blobless + sparse (`git clone --filter=blob:none --sparse`, then `sparse-checkout set
--no-cone` exactly the manifest's `datasets/attack_techniques` + `LICENSE`) and **every**
`datasets/attack_techniques/**/*.log` Git LFS object is pulled (a complete clone is over 9 GiB;
expect roughly 17 min for the pull plus the lane runtimes — a full clone does **not** fit the
runner and is never attempted). EVTX-ATTACK-SAMPLES and EVTX-to-MITRE-Attack are fetched unchanged
via `fetch_corpora.py`: they carry no LFS selection in `corpus_manifest.json`, so the nightly
already runs them in full.

> **NOT comparable with the nightly numbers.** The splunk lane here grades ~1,055 raw-XML files
> instead of the nightly's 57 (at pin `800ef65`: 1,034 files / 263,261 records versus 57 files /
> 1,235 in the latest nightly row), and this lane does **not** append to `eval/trend.jsonl` /
> `benchmark/results.json` — that committed series stays the nightly's. Full-corpus results ride
> the `full-corpus-eval-results` artifact only (the three lane result JSONs plus
> `full_corpus_run_commits.txt`) and land in git when whoever runs the lane commits them locally,
> same no-auto-commit convention as the nightly.

**Pinned corpus commit.** The corpus is pinned at **`800ef65739e6d2ed61043ccb313623441a3778ae`**
(splunk/attack_data; EVTX-ATTACK-SAMPLES `4ceed2f4706daf601c212a8f91c113dd85349a2c`;
EVTX-to-MITRE-Attack `474856008f037ccd42753f02a631b42690195829`, unpinned at the time of the run below and
pinned to the commit that run read since 2026-12-24). The workflow itself verifies the splunk checkout against
`corpus_manifest.json`'s `splunk-attack-data.pin` and fails if they differ. To obtain the actual
commit a run read: download the `full-corpus-eval-results` artifact and read
`full_corpus_run_commits.txt`, or read the `splunk/attack_data HEAD=<sha>` line in the
"Full splunk/attack_data checkout" step log. The commits above are the ones the first CI run read.

**First CI run (measured 2026-11-04, GitHub Actions run 41860733387, 46-rule build, workflow from PR #145).** Splunk lane:
1,034 files, 263,261 supported records (3,751 Security, 259,510 Sysmon), 0 oracle mismatches, 0 parser dead letters. EVTX lane:
278 files, 2,082 supported records, 0 mismatches, 0 dead letters. 0 false positives and 0 false negatives on all 6 graded rules
in both lanes. True positives: Splunk bruteforce 3, lateral_movement 3, priv_grant 4, after_hours_admin 8, bruteforce_sourceless 8;
EVTX priv_grant 1, after_hours_admin 4. These match the 2026-10-23 container run above. Blind recall fetched 1,387 of 1,509
labelled units (177 scoreable) and found a hit for 6 of 331 fetched techniques (58 techniques have a rule); that is a fetch
figure, not a recall rate. As everywhere in this file: only the 6 graded rules are graded on real data; the other 40 fire on the
same files unlabelled. A first attempt (run 41859200473) failed in the workflow's own pointer check, not in the lanes; fixed in #145.

**Run on the 58-rule build (measured 2026-12-02, GitHub Actions run 46898645052 on `362e4c2`, workflow_dispatch).** Same
pins (splunk `800ef65`, every `datasets/attack_techniques/**/*.log` LFS object materialized: 1,881 `.log` files, 0
un-fetched pointers; EVTX `4ceed2f`; EVTX-to-MITRE `4748560`). Splunk lane: 1,034 raw-XML files, 263,261 supported records
(3,751 Security, 259,510 Sysmon), 0 oracle mismatches, 0 dead letters. EVTX lane: 278 files, 2,082 supported records, 0
mismatches, 0 dead letters, parser coverage 43.2%. **0 false positives and 0 false negatives on all 6 graded rules in both
lanes**, true positives identical to the 46-rule runs: splunk `bruteforce` 3, `lateral_movement` 3, `priv_grant` 4,
`after_hours_admin` 8, `bruteforce_sourceless` 8; EVTX `priv_grant` 1, `after_hours_admin` 4. `password_spray`: untested
(TP=FP=FN=0; fixture only).

| | 46 rules, run 41860733387 (2026-11-04) | 58 rules, run 46898645052 (2026-12-02) |
|---|---|---|
| Graded rules / FP / FN | 6 / 0 / 0 | 6 / 0 / 0 |
| Splunk files / supported records | 1,034 / 263,261 | 1,034 / 263,261 |
| Blind recall: fetched units / scoreable | 1,387 of 1,509 / 177 | 1,387 of 1,509 / 196 |
| Blind recall: techniques with a hit, of 331 fetched | 6 | **15** (units: 51 exact hits, 10 family hits, 135 misses) |
| Blind recall: techniques with a rule | 58 techniques have a rule | 62 techniques have a rule (46 rules declare an enterprise ATT&CK technique and are indexed) |

Ungraded rules that fire on corpus files (file-level fires, neither TP nor FP for that rule; 13 rules, 161 fires in 136 files: 130 files with no oracle label, plus 6 labelled files where an ungraded rule fired next to the graded one):
`win_powershell_encoded_command` 69, `common_beaconing` 29, `win_scheduled_task_created` 14, `win_service_created_cmdline`
13, `win_office_spawns_shell` 11, `win_local_account_created` 7, `win_shadow_copy_deleted` 5, `win_lsass_dump_cmdline` 3,
`win_certutil_download` 2, `common_password_spray_by_source` 2, `common_lateral_movement_by_source` 2,
`win_event_log_cleared_cmdline` 2, `common_bruteforce_by_account` 2. Blind recall is a FETCH and hit count, not a recall
rate: 794 units have no parser, 383 no rule. As before, this lane does not append to `eval/trend.jsonl`; its numbers are
read from the run log (the `full-corpus-eval-results` artifact holds the lane JSONs).

**Reproduction.** GitHub Actions → **Full-Corpus Eval (manual, WP-4.3)** → *Run workflow*. Locally,
the identical corpus + lanes are the documented 2026-10-23 container procedure in the section
above: `fetch_corpora.py --corpus evtx-attack-samples --corpus splunk-attack-data --no-lfs`, then
`git lfs pull --include="datasets/attack_techniques/**/*.log"` in the splunk checkout, then the
three lane scripts. A Windows host with antivirus is not supported (Defender quarantines the
`.log` corpus files — see the container note above).

## The honest boundaries (full text in methodology.md)

- **Parser coverage (43.2% in this snapshot) is real and disclosed.** It
  measures this corpus — Security/Sysmon-centric — not FENGARDE's reach; most
  of the 21 shipped parsers cover IT/OT sources these corpora never contain.
- **`password_spray` is untested by the corpora** — neither public corpus
  contains the one-account-many-IPs shape. A committed synthetic fixture
  (`eval/detection_accuracy/attack_fixtures.py`) exercises that shape through
  the same oracle + real pipeline (TP, 0 mismatches — pinned by
  `test_evtx_eval.py`); published separately as `fixture_per_rule_confusion`
  (`password_spray` TP=1) / `fixture_tested_rules`, never in the corpus
  confusion, record counts or coverage.
- **False-correlation rate 1.0 is a real weakness, not a typo.** The WS-8
  entity-presence join cannot yet tell causal direction, so both forbidden
  relationships in the twin scenario get joined.
- **Twin metrics are harness-measured** on a deterministic simulation —
  repeatable and honest, not a field deployment result. MTTI is a model
  (measured step count × a stated constant), not a wall-clock measurement.

## Regeneration

`benchmark/results.json` is regenerated nightly
(`.github/workflows/nightly-eval.yml`, 03:00 UTC) from the latest rows in
`eval/trend.jsonl`, and by hand via `make benchmark`. It is a committed
snapshot: the nightly run publishes the fresh file as an artifact, and the
row lands in git when someone syncs it — exactly the convention
`eval/trend.jsonl` itself follows. The zero-infra gate fails if the committed
`results.json` drifts from a fresh render (`generate_benchmark.py --check`).
Recipe: [`reproduction.md`](reproduction.md).

## Files

- `results.json` — the machine-readable snapshot (schema v1.0, units in-file)
- `methodology.md` — definitions, the parser-coverage number stated plainly, limits
- `reproduction.md` — exact commands to regenerate every number
- `README.md` — this summary
