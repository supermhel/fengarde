- **Evidence sealing: a checkpoint no longer signs over a changed map record.** WS-10 keeps a signed map of each
  document's newest version in `map.bin`. A checkpoint read the stored records on the paths it changes without
  comparing them with the signed map, so a record changed on the sealer's own disk was only noticed by the next
  background verify (`SEAL_REVERIFY_S`, one day by default). Such a writer is outside what the sealing claim covers
  (the store is local, not write-once), so no claim changes.
  - WS-10 now checks every map record a checkpoint reads against the hash its parent holds, up to the last signed
    `map_root`. On a mismatch nothing is signed and the log halts as after a failed verify: `HALT` with the reason,
    exit 3, `/health` and `verify_failures`. What an operator does then is in `services/ws10-sealer/INTERFACE.md`.
  - WS-3's map lookup also checks the root record and its position against the signed `map_root`. A block whose
    lookup fails is marked `unsealed` with the reason; before, a changed root record could give a `sealed` block
    whose proof `fengarde-verify` then refused.
  - Signed roots and the bytes of `map.bin` are unchanged for the same inputs. A checkpoint now maps `map.bin` into
    memory to read it: for 800 changed documents in a map of 75,000 the median CPU time went from 359 to 266 ms.
    The background verify, which makes the same check with ordinary reads, took 25.4 instead of 22.3 s CPU for
    87,000 leaves (one run each, development laptop under other load).
  - Not checked by a checkpoint: records it does not read, and a pointer it only copies. Neither changes what is
    signed; a lookup through such a record is refused, and the next background verify halts the log.
  - Tests: `services/ws10-sealer/test_seal_index.py` sections 8 to 10 and `services/ws3-indexer/test_evidence_v2.py`
    (`test_changed_map_record`).
