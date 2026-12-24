- `eval/llm_triage/`: `qwen2.5:14b` measured once on the 54 labelled alerts, with the plan and the bar committed before the
  run (`PLAN_qwen2.5-14b.md`). It misses the bar: 6 of 54 correct with `--direct`, below the stub (13) and far below
  always-malicious (44). It answers `suspicious` on 46 of 54 alerts; no errors, no stub answers. A new alert took about
  30 s on 4 CPU cores without a graphics card. AI triage stays a seam, and no prompt or default changed. Not covered:
  the spread between runs and unseen cases.
- AI triage texts (README, capability table, claim register, SSOT, project site in both languages, eval README, bug
  template and guides) now say that all four models measured, from 3B to 14B, miss the bar, and that AI triage is an
  optional helper whose quality is not proven. The Mittelstand page still spoke of two models. No claim status changed.
  Corrected: the register said every model's interval overlaps the stub's; that of `qwen2.5:3b` lies below it. The bug
  template no longer calls a wrong AI verdict a bug.
