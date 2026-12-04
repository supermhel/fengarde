---
date: 2026-12-04
area: [evidence]
prs: [251, 244]
claims: [cap-evidence-package, evidence-tamper-evident]
---
# Truth pass 2026-12-04: evidence package and sealing

State on main `3664cd0c`; "CI run 47344555255" is the CI run on that commit (`full-gate` = the whole
`run_all_tests.sh`).

| Item | On main now | Evidence | Level |
|---|---|---|---|
| #251 (S11) | Alerts cite real event ids (a distinct-count rule no longer cites its counted values as events), and every evidence package states `missing_events` | `services/ws4-detection/test_design_a_event_ids.py`, `services/ws3-indexer/test_evidence_package.py` (gate, `full-gate`) | PROVEN |
| #244 (S1) | ADR-013 evidence sealing at ingest is Accepted (2026-12-03): a separate ws10-sealer holds the only signing key; the sealing topics in `contracts/bus-topics.md` are marked planned, not produced | `docs/adr/013-evidence-sealing.md` line 3: "Status: Accepted (2026-12-03)" | PROVEN (decision recorded) |
| ADR-013 build | No ws10-sealer and no sealed package on main; the package is still rebuilt per request and unsigned, so `evidence-tamper-evident` stays NOT TESTED | `services/` has no ws10 directory | PROVEN (absence) |
| Roadmap decision 27 | The owner approved `cryptography` as a dependency for ws10-sealer | no requirement or lock file on main lists it yet; the decision is recorded in the roadmap, not in this repo | ASSUMED |
