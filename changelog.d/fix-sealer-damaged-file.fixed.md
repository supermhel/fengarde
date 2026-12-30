- **Evidence sealer: a damaged log stops its own tenant, no longer everybody.** A changed, cut or missing file in one
  tenant's sealing log, or one that cannot be read, kept WS-10 from starting or stopped it, and then nothing was sealed for
  any tenant. Now that tenant is halted and the others go on. The checks are the same: a halted log is not repaired, begun
  anew or signed. An error line (`THIS TENANT IS NOT SEALED`, at once and every hour) names the tenant, the reason and what to
  do; `/health` and `/metrics` have the new `tenants_halted` and `tenants_unreadable`. **If you watched for a sealer that
  exits, alert on these two instead.** WS-10 still stops for what concerns the whole store, and when no log is left.
- A log that could not be read at the start (permission, input/output error) is tried again without a restart. Its messages,
  and those of a halted log, wait on the bus, go to the dead letters after a while, and can be put back.
- What a crash leaves behind in a log's directory (`.tail.sig.new` and others) is removed at the next start if its content
  shows that it is that; anything else, a damaged one too, is left alone and logged. The files of a log must now be plain files: a link in place
  of one halts that tenant.
- `--accept-unsigned --tenant ID` no longer refuses because the log of another tenant is halted or damaged.
- `seal.catchup`: a batch that failed for a moment made WS-10 acknowledge and drop all records behind it as a gap. They now
  wait for it, but not for ever: when the missing one cannot come any more, they are counted as a gap. Records that are
  dropped for another reason leave a line in the log that names the tenants, not only a number.
- A log that cannot be opened, or whose writes keep failing, holds up the other tenants less: it is tried again after 5
  seconds, then after twice as long each time, up to an hour (5 minutes if writes fail only now and then).
  Each try still reads the whole log, and all tenants wait for that.
- New files of a log and of its second copy can be read and written only by the sealer's own user (0600); existing files keep
  their rights. In the Compose stack nothing else changes: the indexer runs as the same user. **If another user reads the
  logs in your setup, for example for a backup, run it as the sealer's user or as root.**
- `BUS_REFUSED_MAX_WAIT_HOURS` now reaches the sealer in the Compose stack too; before, only the indexer got it.
- Proven by `services/ws10-sealer/test_damaged_log.py` (each kind of damage at a start, with and without a second copy, and
  while running) and the other sealer tests, on the memory bus and Linux; the waiting
  of catch-up records and of a log that cannot be opened also on a real Redis. Not run: Docker, a disk that really fails.
