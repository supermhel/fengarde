---
date: 2026-12-15
area: [evidence]
prs: [319]
claims: [sealing-core, evidence-tamper-evident]
---
# ADR-013 WP-3: WS-3 seals events and alerts at ingest

WS-3 publishes a `seal.leaves` message for every event and alert message it acks, after the write and before
the ack, hashing the document without `triage` (the only field changed after the write). It stores the
sealer's `seal.checkpoints` and `seal.receipts` create-only in per-tenant `seal-*` indices (400-day ISM
policy); a different checkpoint at the same tree size is kept beside the first. The sealer keeps its tree
on disk now (the tile store), so its memory stays flat and sealing is on in every profile, homelab included.

| Item | Evidence | Level |
|---|---|---|
| Leaf after the write, before the ack; failed publish unacked; triage unsealed | `services/ws3-indexer/test_seal.py` | PROVEN (zero infra) |
| WS-3 -> WS-10 -> WS-3: every stored event and alert verifies against a signed checkpoint by inclusion proof; a document changed to content no sealed version had does not | `test_seal.py` end-to-end case, `tools/integration_e2e.py` | PROVEN (memory bus) |
| Sealer memory flat as the log grows; restart restores roots, proofs and checkpoints; `nodes.bin` rebuilt at open | `services/ws10-sealer/test_tile_store.py` (`tracemalloc`) | PROVEN (zero infra) |
| Sealer start time at a million leaves | `test_tile_store.py --bench 1000000`, three runs on a development laptop: 8.4 s, 4.3 s, and 7.9 s with a checkpoint per 10,000 leaves as in production; 1 MiB peak | MEASURED (three runs) |
| Sealing path on a live stack (Redis, OpenSearch) | none | NOT TESTED |
| Evidence package detects a changed store | packages do not cite receipts or checkpoints until WP-4 | NOT TESTED |
| A rollback to an earlier sealed version is detected | every version is sealed; needs WP-4's verifier to report a document's versions | NOT BUILT |

Next: WP-4 (sealed package, `fengarde-verify` v2), WS-3 reading proofs from the sealer's tree, a live run
of the path.
