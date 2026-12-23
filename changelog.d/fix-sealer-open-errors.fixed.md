- **Evidence sealing: a disk error while a log is opened no longer turns into a verdict or a block that stays.**
  - A read error on the per-document index files while the running sealer reopens a log is retried, and the
    comparison with what the open log had fsynced is kept, as for `leaves.bin`. Before, it stopped the service. At a
    start it still refuses to open the log, and a missing file is still a verdict.
  - A failed first write of a tenant's `tenant` file no longer makes every later start refuse that directory. The
    file is written under another name and renamed; an empty one in a directory without leaves and checkpoints is
    replaced. A wrong one is refused as before.
  - The count of durable leaves is now the one the reopen compares with, so an error between the two cannot later
    stop the service over leaves that were never acknowledged.
  - Every open writes the last checkpoint line again, the same bytes, and fsyncs it. Before, a line whose fsync had
    failed could stay only in the page cache, and a later power cut could leave a hole that refused the start.
  - While the service runs, a tenant's first message may only create a log. A directory that already holds leaves
    or checkpoints is not opened: `HALT` is written and the service stops. See
    `services/ws10-sealer/INTERFACE.md`.
  - A log whose reopen failed is no longer reported as verified: `vouching` is false, and `/metrics` counts it in
    `tenants_unvouched` and the new `tenants_awaiting_reopen`. The verify thread retries it with a back-off, so its
    waiting leaves are signed without a further message.
  - A failed `open()` before the fsync at open is retried like other I/O errors, and a halted directory is checked
    before anything is written into it.
  - No format change. Tests: `services/ws10-sealer/test_poison_restart.py`, with the fault layer
    `services/ws10-sealer/fault_disk.py`, and `services/ws10-sealer/test_seal_index.py` section 12.
