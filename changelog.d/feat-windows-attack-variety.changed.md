- `lab/windows`: the capture kit runs four different attacks (takeover, document host, destruction, persistence) in 13
  runs, not one process tree five times. `eval/real/storyline_gate.py` counts all runs of one attack as ONE storyline, and
  a marker the plan gives no attack is not gradable. Proven on simulated captures (`lab/windows/test_capture_kit.py`,
  `eval/real/test_storyline_gate.py`); the kit has not been run on a Windows machine since this change.
