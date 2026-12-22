- `docs/design/proposals/2026-12-ocsf-conformance.md` (roadmap S6b, accepted plan; owner decisions D1-D6 taken 2026-12-04): the plan from S6's declared
  FENGARDE mapping to strict OCSF 1.10.0. It defines four levels (L2 structural validity against the pinned official
  schema, L3 upstream meaning) and measures the gap with `measure_gaps.py` against the official 1.10.0 export
  (sha256-pinned): 0 of 1243 events pass on 2026-12-04 (21 sources at `c77b5fb2`; `siemens_netsyslog` and `ruggedcom_ros` came later and are re-measured after 2026-12-22), with per-parser and per-class tables in
  `gap-measurement.json`. It also covers the two-layer CI design (in-repo validator in the gate, `ocsf-server`
  cross-check), eight work packages (WP0-WP7), risks and six owner decisions. Three guard rows are added to the claims register
  at NOT TESTED (`ocsf-strict-structural`, `ocsf-upstream-semantics`, `ocsf-fengarde-extension`). No code, rule or
  contract changed.
