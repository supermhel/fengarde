- ws4 lineage tracker (`services/ws4-detection/lineage.py`): an exit (4689) that finds no start at or before it on
  its PID, or only a start already closed, is now HELD for up to 10 s of the host's event time (`EXIT_HOLD_MS`, at
  most 512 per host, `EXIT_HOLD_CAP`) instead of dropped. When the late start of that PID arrives, the held exit
  closes it, so a reused PID no longer stays open after an exit that was delivered before its start. A held exit is
  only applied within 10 s of the host's present (a clock step back forgets those dated past it). An exit earlier than
  the one a lifetime was closed with now ends it there, and the later exit is held again. Held exits count against
  `MAX_LIFETIMES`. New metrics: `lineage_exit_held_total`, `lineage_exit_held_applied_total`,
  `lineage_exit_held_expired_total`, `lineage_exit_held_capped_total`, `lineage_exit_displaced_total` and
  `lineage_exits_held`. Contract tests in `services/ws4-detection/test_lineage.py` (`held_exit_cases`).
- `eval/real/rd1_capture_grade.py` runs all 12 proposal 6.3 controls on the real records (swap, pid_shuffle,
  pid_compress, drop_parent_starts, arrival_jitter, state_loss, clock_step, cross_host and ancestor_chain added, with
  the twin's bars) and re-measures every control with the cold-host guard off (reported, never gated). A control
  with nothing to exercise on the capture (no pair to swap, no graded cell, an empty baseline, no link across the
  step) is not ok. The committed RD1 result is regenerated; both gates still say `insufficient_n` and `controls_ok`
  stays false.
