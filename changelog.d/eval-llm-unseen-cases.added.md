- `eval/llm_triage/unseen/`: a second set of labelled alerts for measuring AI triage, 112 cases in 56 matched pairs
  (one malicious, one harmless, same rules, source and score) over 31 detection rules and 12 log sources. We made
  the cases up; they are not real incidents. The rules for making and using them were committed before the first
  case. Each case is raw log input sent through the real parsers and the detection engine, and the gate repeats
  that and checks the sha256 (`eval/llm_triage/unseen/test_unseen_set.py`). `eval/llm_triage/unseen/CHECKS.md`
  states how far simple rules get and how close the cases are to the 54 old ones. No model has run on the set, so it
  proves nothing about a model yet, and the claims about AI triage are unchanged.
- `eval/llm_triage/run_eval.py --set unseen`: scores one named model on that set, without the stub, and prints
  `PASS` or `FAIL` (at least 80 of 112 right and both partners right in at least 32 of 56 pairs). It refuses a second
  run of the same model by name and digest, starts only from a clean commit, and records every started run. The
  default stays the old set.
