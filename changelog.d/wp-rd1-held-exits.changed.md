- ws4 lineage tracker (`services/ws4-detection/lineage.py`): an exit (4689) that finds no start at or before it on
  its PID, or only a start already closed, is now HELD for up to 10 s of the host's event time (`EXIT_HOLD_MS`, at
  most 512 per host, `EXIT_HOLD_CAP`) instead of dropped. When the late start of that PID arrives, the held exit
  closes it, so a reused PID no longer stays open after an exit that was delivered before its start. Held exits count
  against `MAX_LIFETIMES`; new metrics `lineage_exit_held_total`, `lineage_exit_held_applied_total`,
  `lineage_exit_held_expired_total` and `lineage_exits_held`. Contract tests in `services/ws4-detection/test_lineage.py`.
- `eval/real/rd1_capture_grade.py` runs all 12 proposal 6.3 controls on the real records (swap, pid_shuffle,
  pid_compress, drop_parent_starts, arrival_jitter, state_loss, clock_step, cross_host and ancestor_chain added, with
  the twin's bars unchanged) and re-measures every control with the cold-host guard off (reported, never gated). The
  committed RD1 result is regenerated; both gates still say `insufficient_n` and `controls_ok` stays false.
