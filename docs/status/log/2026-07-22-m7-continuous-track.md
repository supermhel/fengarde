---
date: 2026-07-22
area: [detection]
prs: []
migrated: true
---
# M7 continuous track: MITRE empirical firing check (2026-07-22)

Moved verbatim from `SSOT.md` section 1 (old line 148) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| M7 continuous track: MITRE empirical firing check (2026-07-22) | `eval/attack/fire_check.py` (new) closes the gap between `coverage_layer.py`'s DECLARED coverage scorecard and `eval/detection_accuracy/`'s dataset-gated real-world replay: every MITRE-tagged rule is replayed against its own real anti-dormancy producer fixture through the actual WS-4 `Rule.evaluate()` (rule-condition level only — `Detector` is used as a rule loader, so `Detector.process()`'s `class_uid` prefilter and per-tenant disable are NOT exercised; see the §2 row for what that excludes). **Result: 26/26 tagged rules fire** (was 25/25 at first run, +1 from PR#24's Modbus rule). Found and fixed a real harness bug in the process (not a rule bug): stateful-rule synthetic repetitions stepped FORWARD from an already-"now" timestamp and tripped `engine.py`'s 5-minute anti-poisoning clock-skew guard past the first repetition, showing 2 real rules (`common_beaconing`, `common_rapid_account_lifecycle`) as falsely SILENT; fixed by anchoring the last repetition at wall-clock "now" and stepping earlier ones backward into the past. Wired into `make attack-scorecard`, CI's `attack-scorecard` job (blocking), and `run_all_tests.sh`. Full design + the three-claims distinction (declared vs. fired-on-fixture vs. fired-on-real-traffic) in `docs/archive/superpowers/specs/2026-07-22-mitre-fire-check.md`. |
