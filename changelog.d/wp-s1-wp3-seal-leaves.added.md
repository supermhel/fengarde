- **Evidence sealing at ingest, WS-3 side (ADR-013 WP-3).** WS-3 now feeds the sealer and stores what it
  returns; evidence packages do not cite it yet (WP-4), so the row `evidence-tamper-evident` stays NOT TESTED.
  - `seal.leaves`: one message per event or alert message WS-3 acks (`normalized.events`, `scored.events`,
    `alerts`; `ai.results` payloads do not route today, so nothing there is sealed), sent after the write
    and before the ack; a failed publish leaves the message
    unacked and the redelivery publishes the same leaf again. The hash covers the document as WS-3 wrote it
    from the bus without `triage`, the only field changed afterwards (`seal.UNSEALED_FIELDS`); every version
    (an event's normalized and scored copies, each alert re-emission) is sealed on its own. Incidents, graphs,
    entities and reports are not sealed. In a batch, repeats of one id get one leaf, for the payload written.
    `WS3_SEAL_LEAVES=0` turns it off.
  - `seal.checkpoints` and `seal.receipts` are stored create-only in `seal-checkpoints[-{tenant}]-YYYY.MM.DD`
    and `seal-receipts[-{tenant}]-YYYY.MM.DD` (new index templates, 400-day ISM policy `ism-seal-400d.json`,
    installed by `infra/provision.sh`; the hardened `fengarde_indexer` role gains `seal-*`). A different
    checkpoint at the same tree size is kept beside the first, never over it. Malformed messages are dropped
    and counted, logged by field name only.
  - The sealer keeps its tree on disk (`services/ws10-sealer/tile_store.py`): `nodes.bin` beside `leaves.bin`
    holds the tree's interior hashes, rebuilt from the leaves at open if it is missing or wrong, and checkpoints
    are read back from their file. What it keeps in memory on purpose stays bounded (about 20 MiB per tenant for the
    dedupe window); what one checkpoint needs grows with the leaves it covers, at most 10,000 (`services/ws10-sealer/INTERFACE.md`, Capacity); disk grows with every leaf and every start re-verifies every leaf (cost:
    `docs/guides/sizing.md`, Sealing). So sealing is on in the homelab profile too. Tests: `services/ws10-sealer/test_tile_store.py`.
  - Tests: `services/ws3-indexer/test_seal.py` (in the gate) runs WS-3, the real WS-10 service with an Ed25519
    key and WS-3 again on one memory bus: every stored event and alert verifies against a signed checkpoint
    by inclusion proof, a triaged alert still does, a document changed to content no sealed version had does
    not. A rollback to an earlier sealed version still has a receipt until WP-4's verifier reports versions.
    `tools/integration_e2e.py` runs the same leg after WS-1 to WS-4. On a live stack only by hand (2026-12-24, `docs/reports/sealer-upgrade-live-2026-12-24.md`).
