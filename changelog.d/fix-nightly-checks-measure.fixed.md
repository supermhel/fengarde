- Nightly rule health: the step skipped unless `PROMETHEUS_METRICS_URL` was set, and with it set it passed on any
  rule-health series, `rule_never_fired:` included. `tools/rule_health_check.py` now replays every loaded rule
  through WS-4's `Detector.process` and fails on each one that never fires, by id. A distinct-count rule only gets
  events whose parser output carries its `distinct_field`.
- Nightly determinism: `ratchet.py trend-diff` always exits 0 and a runner holds one row. `tools/determinism_check.py`
  now runs the Layer C stub twice (different hash seeds, reversed grading order) and fails on each differing field of the grades, raw
  alerts and incidents.
- The `evtx-to-mitre` corpus is pinned to `474856008f037ccd42753f02a631b42690195829`, and `fetch_corpora.py`
  refuses a corpus without a pin. Proven by `tools/test_nightly_checks.py`; no live nightly run yet.
