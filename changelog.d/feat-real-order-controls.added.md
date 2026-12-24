- `eval/real/storyline_gate.py`: the ADR-012 order controls `mirror`, `swap` and `shift_1h` now run per storyline on
  real captures, before the first recording. The result's `order_controls` reads `ok`, `failed` or `not testable` per
  storyline and per basis, and names as evidence for direction only a basis on which a key carries it (`process_tree`).
  An `ok` on `network_flow` is reported as weak and never counted. The gate verdict is unchanged. Proven on simulated
  captures only (`eval/real/test_storyline_order_controls.py`); nothing real has been recorded and no claim changes.
