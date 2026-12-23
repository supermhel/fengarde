- **Evidence sealing: a checkpoint checks what it reads back from disk before it signs.** WS-10 keeps a signed map
  of each document's newest version. A checkpoint builds it from the sealer's own files: the stored map records, and
  the leaves and inputs that waited since the last checkpoint. It did not compare them with what the sealer holds in
  memory, so a file changed on the sealer's own disk in between could put a wrong version into the signed map, or
  raise `map_from`. The next background verify (`SEAL_REVERIFY_S`, one day by default) noticed the first, not the
  second. Such a writer is outside what the sealing claim covers (the store is local, not write-once), so no claim
  changes.
  - WS-10 now checks the leaves a checkpoint applies, new and caught up, against the tree in memory whose root the same
    checkpoint signs; every input line against its leaf, and where the lines end and their highest gap against the
    sealer's own count; and every map record it reads against the hash its parent holds, up to the last signed
    `map_root`. On a mismatch, or when one of the files is missing or cut, nothing is signed and the log halts as
    after a failed verify: `HALT` with the reason, exit 3, `/health` and `verify_failures`. What an operator does then
    is in `services/ws10-sealer/INTERFACE.md`. A halt stops sealing for every tenant, not only the damaged one.
  - A log that the running sealer reopens (after a failed write or fsync, a file of an unexpected size, or to rebuild
    `nodes.bin`) must now hold exactly the leaves and inputs the open log had fsynced, which the sealer keeps in
    memory. Before, it took those waiting for a checkpoint as they stood on disk. A difference stops the service and
    nothing is signed; `HALT` is written too, unless a leaf no longer fits its stored input, which every start
    refuses anyway. Leaves and inputs that were never fsynced are now cut at every reopen; their messages were not
    acked and are delivered again. Before, only a failed fsync cut them. The comparison also holds while the
    verify after a start is still running, so a start now reads the waiting leaves from `leaves.bin`, not
    `nodes.bin`. Opening a log also fsyncs its inputs, not only its leaves.
  - WS-3's map lookup also checks the root record and its position against the signed `map_root`. A block whose
    lookup fails is marked `unsealed` with the reason; before, a changed root record could give a `sealed` block
    whose proof `fengarde-verify` then refused. A checkpoint line whose unsigned position in `inputs.log` is not one
    in that file, or a missing or unreadable `inputs.log`, now gives `unsealed` blocks with the reason (200). Before,
    with a position past the end or a missing file, a version waiting for its checkpoint read `mismatch` (409), and
    an absurd number ended the evidence build with an error.
  - Signed roots and the bytes of `map.bin` are unchanged for the same inputs. A checkpoint now maps `map.bin` into
    memory to read it, which saves more than the checks cost. Median CPU time to prepare one, before and after: 800
    changed documents in a map of 75,000, about 305 and 250 ms; 10,000 new leaves in a log of 130,000, about 2.8 and
    2.5 s, of which the leaf check takes about 0.1 s. The background verify, which makes the same record check with
    ordinary reads, took 25.4 instead of 22.3 s CPU for 87,000 leaves (one run). Development laptop under other load.
  - Not checked by a checkpoint: map records it does not read, and a pointer it only copies. Neither changes what is
    signed; a lookup through such a record is refused, and the next background verify halts the log. A changed pointer
    that later checkpoints have copied is not repaired by putting the original records back, and there is no tool yet
    that rebuilds the map.
  - Still not seen: a change to leaves and inputs that no checkpoint covers yet, if it is made while the sealer is
    stopped, or if the sealer stops before a checkpoint or a reopen has noticed it. Nothing signed says what they were.
  - Tests: `services/ws10-sealer/test_seal_index.py` sections 8 to 12, `test_checked_leaves` in
    `services/ws10-sealer/test_tile_store.py`, and `test_changed_map_record` in
    `services/ws3-indexer/test_evidence_v2.py`.
