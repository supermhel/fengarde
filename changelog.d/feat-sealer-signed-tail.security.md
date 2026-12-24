- **Upgrade note (evidence sealer, ADR-013 Amendment 3): an existing `ws10-sealer` store needs one command.** After the
  upgrade the sealer refuses a store that has entries but no signed tail records, and nothing is sealed until you have
  run it; new documents wait on the bus. Build the new image, stop WS-10, run `python main.py --accept-unsigned` in the
  new container, read the list, run it again with `--yes`, and start WS-10. An older image ignores the option and starts
  the old service. There is no way back to an older WS-10 on the same store, only a copy from before. The steps are at the
  top of `services/ws10-sealer/INTERFACE.md`. A new store needs nothing.
- **Evidence sealing: what waits for the next checkpoint is signed too.** After every batch and every checkpoint, before
  the receipts and the ack, `ws10-sealer` writes a small signed record of what the log holds (`tail.sig`: the leaves and
  their root, where the input files end, the number of checkpoint lines and the last one). A start compares the files
  with it.
  - Entries after the last checkpoint that were changed or removed while the sealer was stopped, a missing checkpoint
    line or a changed last one: the start is refused (exit 2) and the log is not changed. The same for a log whose record
    is missing, damaged, or signed for another tenant.
  - Below the last checkpoint a start does not read the entries and lines. A change there is found by the full verify
    that follows, before a checkpoint is signed: `HALT`, exit 3. That includes a checkpoint line replaced by a copy of
    another one.
  - At most one batch past the record, as a crash leaves it before the ack: it is moved to a `*.torn-<ns>` file, logged
    and counted in the new metric `tail_cut_leaves`, and its messages are delivered again.
  - A `checkpoints.jsonl` that somebody else added to or cut while the sealer runs is noticed before the next checkpoint
    is written or published. An older line changed without changing the file's size is not: the next full verify finds it
    (at a start, and once a day by default).
  - A marker file in the store's root, and `tail: 1` in the unsigned part of each checkpoint line, make an older WS-10
    refuse the store. A backup must include the marker.
  - `--accept-unsigned --tenant ID` accepts one log whose record is lost, after an incident. The list names everything
    that `--yes` would cut or move.
  - Both forms of the command refuse a log whose files do not fit its last checkpoint, and change nothing. What lies below
    that checkpoint is checked by the full verify after the next start. If a checkpoint's signature does not verify, the
    refusal names the key id: an intact log is refused too while a retired key is missing from `SEAL_TRUSTED_KEYS_FILE`.
  - Every open log keeps one file open. Compose sets the limit `nofile` to 16,384 for `ws10-sealer`; a start with more
    logs than the limit allows is refused with the reason.
  - Checkpoints, bus messages, evidence packages and `fengarde-verify` do not change.
  - Not stopped by it: an earlier state of the directory put back together with its record, the loss of the last batch,
    a store made to look as if it had never been upgraded, and a host admin with the key. The storage warning stays.
  - Cost on one Windows laptop (NVMe, NTFS): 3.2 ms more per batch in the median, 12 ms at worst (1,000 batches of
    100); the start of a log of a million leaves with 10,000 waiting took 0.44 s. Not measured on Linux.
  - Tests: `test_tail_start.py`, `test_tail_command.py`, `test_tail_crash.py` (the product's code stopped or failed at
    every write, fsync and rename, with unsynced writes lost) and `test_tail_record.py` in `services/ws10-sealer/`.
- **Evidence sealing: a retry after a failed first write of a log file fsyncs the directory again.** Before, the file's
  name could be missing after a power cut although its entries had been acknowledged.
