- `eval/real/storyline_gate.py`: the ADR-012 order controls `mirror`, `swap` and `shift_1h` now run per storyline on
  real captures, before the first recording. The result's `order_controls` reads `ok`, `failed` or `not testable` per
  storyline and per basis. Each truth pair ws8 draws must read what its alert times say, with no exception. A basis is
  named as evidence for direction only if a key carries the direction there (`process_tree`) and `mirror` and `swap`
  read `ok` on every planned storyline. A `failed` control makes a real recording `fail` (owner decision 2026-12-24, fixed
  before the first recording); `not testable` fails nothing and is listed next to the outcome. The synthetic gate is
  unchanged. Proven on simulated captures only
  (`eval/real/test_storyline_order_controls.py`); nothing real has been recorded and no claim changes.
- `eval/real/storyline_gate.py`: the label of a result comes from the recording's own description: "own lab" or
  "own cloud lab", both "not independent" (owner decision 2026-12-24). Any other value refuses the run, and so does a
  real network recording without one. `lab/network/check.py` writes the run's label into `network-truth.json`.
