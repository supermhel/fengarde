- **Evidence sealing at ingest, WS-3 side (ADR-013 WP-3).** WS-3 now feeds the sealer and stores what it
  returns; evidence packages do not cite it yet (WP-4), so the row `evidence-tamper-evident` stays NOT TESTED.
  - `seal.leaves`: one message per event or alert message WS-3 acks (`normalized.events`, `scored.events`,
    `alerts`, `ai.results`), sent after the write and before the ack; a failed publish leaves the message
    unacked and the redelivery publishes the same leaf again. The hash covers the document as WS-3 wrote it
    from the bus without `triage`, the only field changed afterwards (`seal.UNSEALED_FIELDS`); every version
    (an event's normalized and scored copies, each alert re-emission) is sealed on its own. Incidents, graphs,
    entities and reports are not sealed. `WS3_SEAL_LEAVES=0` turns it off.
  - `seal.checkpoints` and `seal.receipts` are stored create-only in `seal-checkpoints[-{tenant}]-YYYY.MM.DD`
    and `seal-receipts[-{tenant}]-YYYY.MM.DD` (new index templates, 400-day ISM policy `ism-seal-400d.json`,
    installed by `infra/provision.sh`; the hardened `fengarde_indexer` role gains `seal-*`). A different
    checkpoint at the same tree size is kept beside the first, never over it. Malformed messages are dropped
    and counted, logged by field name only.
  - The homelab profile sets `WS3_SEAL_LEAVES=0`: the sealer holds every leaf in memory (256 MiB there) until
    its tile store lands.
  - Tests: `services/ws3-indexer/test_seal.py` (in the gate) runs WS-3, the real WS-10 service with an Ed25519
    key and WS-3 again on one memory bus: every stored event and alert verifies against a signed checkpoint
    by inclusion proof, a triaged alert still does, a document changed in the store does not.
    `tools/integration_e2e.py` runs the same leg after WS-1 to WS-4. Not run on a live stack yet.
