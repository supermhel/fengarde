---
date: 2026-12-04
area: [evidence]
prs: [251, 244, 259, 264]
claims: [cap-evidence-package, evidence-tamper-evident, sealing-core]
---
# Truth pass 2026-12-04: evidence package and sealing

State on main `f83662fd`. "CI run 47411476305" is the CI run on `063bc3d4`, the main just before #286 (a
README, docs and docstring pass); its `full-gate` job runs the whole `run_all_tests.sh`, and every job named here
passed in it.

| Item | On main now | Evidence | Level |
|---|---|---|---|
| #251 (S11) | Alerts cite real event ids (a distinct-count rule no longer cites its counted values as events), and every evidence package states `missing_events` | `services/ws4-detection/test_design_a_event_ids.py`, `services/ws3-indexer/test_evidence_package.py` (gate, `full-gate`) | PROVEN |
| #244 (S1) | ADR-013 evidence sealing at ingest is Accepted (2026-12-03): a separate ws10-sealer holds the only signing key; the sealing topics in `contracts/bus-topics.md` are marked planned, not produced | `docs/adr/013-evidence-sealing.md` line 3: "Status: Accepted (2026-12-03)" | PROVEN (decision recorded) |
| #259 (ADR-013 WP-1) | `services/shared/sealing.py`: standard-library raw and document leaf encodings and an append-only Merkle tree with inclusion and consistency proofs | `services/shared/test_sealing.py`: Certificate Transparency reference roots, parity with a naive implementation up to 70 leaves, every proof up to 40 leaves, 20,566 tampered variants rejected (gate) | PROVEN |
| #264 (ADR-013 WP-2a) | `services/ws10-sealer/`: per-tenant append-only logs, signed checkpoints (every 60 s or 10,000 leaves), Ed25519 signing through PyCA `cryptography`, verify-on-open and crash repair; the test signer is refused outside tests | `services/ws10-sealer/test_sealer_core.py`, `test_ed25519_signer.py` (RFC 8032 vector) (gate; ws10 is in the CI mypy loop) | PROVEN (library and core) |
| ADR-013 wiring | ws10-sealer has no `main.py`, Dockerfile, compose entry or bus topic (WP-2b); nothing in the pipeline seals, and the evidence package is still rebuilt per request and unsigned, so `evidence-tamper-evident` stays NOT TESTED | `services/ws10-sealer/` holds the core modules and tests only | NOT WIRED (checked) |
| Roadmap decision 27 | The owner approved `cryptography` as a dependency for ws10-sealer; it is used now | `cryptography==51.0.0`, hash-pinned in `services/ws10-sealer/requirements.txt` (#264) | PROVEN |
