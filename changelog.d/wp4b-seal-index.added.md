- **Evidence sealing: newest version signed (ADR-013 Amendment 1, WP-4b).**
  - WS-10 keeps a per-document index beside its log (`inputs.log`, `catchup.log`, `map.bin`) and every
    checkpoint signs the map's root, size and `map_from` (checkpoint v2). The full open and the background
    verify replay the map and refuse any changed byte.
  - Evidence package v3: each sealed or superseded block carries a map lookup proof, so `fengarde-verify`
    proves a sealed block is the newest version as of the checkpoint. A block stated sealed while the signed
    map names a newer version fails; a sealed block whose newest version is not proven (below `map_from`, or
    any v2 package) fails with a pinned key unless `--allow-unsealed` is given.
  - WS-3 reads the checkpoint, map and inputs from WS-10's store (no longer the largest checkpoint in
    OpenSearch), queries receipts per document, and leaves documents of another tenant out of a package. A
    rollback reads superseded even with the newer receipt deleted; pending comes only from WS-10.
  - The 409 detail is now "changed after sealing (WS-10 has no record of this version)", in the API and the
    console (EN and DE).
  - `services/ws3-indexer/seal_catchup.py` (opt-in): replays stored receipts below the index start onto the
    new `seal.catchup` topic, gap-free.
  - Measured map growth (ADR-013): about 816 MB a day at 13 leaves a second; both owner thresholds are
    crossed, so map compaction is next and no release is tagged until it lands. WS-10 reports `map_bytes`
    on `/metrics`.
