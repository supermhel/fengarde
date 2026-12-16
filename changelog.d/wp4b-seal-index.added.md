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
  - Review of #340: a document id too long to seal no longer opens a gap in WS-10's index (which moved
    `map_from` up for good and failed older evidence with a pinned key). WS-4 hashes a stateful alert's group
    value over 128 characters into the id (`#len:sha256`; shorter ids are unchanged), WS-3 does not publish
    such a leaf (`leaves_unsealable`), WS-10 dead-letters it (`unsealable_deadlettered`); the document reads
    unsealed. `seal_catchup.py` confirms what WS-10 took and exits 3 on a refused record; WS-10 warns once
    per catch-up stop. ADR-013 notes that `inputs.log` grows outside the map figures.
