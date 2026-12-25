- **Evidence sealer: a damaged log stops its own tenant, no longer everybody.** A changed, cut or missing file in one
  tenant's sealing log, or one that cannot be read, kept WS-10 from starting or stopped it, and then nothing was sealed for
  any tenant. Now that tenant is halted and the others go on. The checks are the same: a halted log is not repaired, begun
  anew or signed. An error line (`THIS TENANT IS NOT SEALED`, at once and every hour) names the tenant, the reason and what to
  do; `/health` and `/metrics` have the new `tenants_halted` and `tenants_unreadable`. **If you watched for a sealer that
  exits, alert on these two instead.** WS-10 still stops for what concerns the whole store, and when no log is left.
- A log that could not be read at the start (permission, input/output error) is tried again without a restart. Its messages,
  and those of a halted log, wait on the bus, go to the dead letters after a while, and can be put back.
- What a crash leaves behind in a log's directory (`.tail.sig.new` and others) is removed at the next start if its content
  shows that it is that; anything else is left alone and logged. The files of a log must now be plain files: a link in place
  of one halts that tenant.
- `--accept-unsigned --tenant ID` no longer refuses because the log of another tenant is halted or damaged.
- `seal.catchup`: a batch that failed for a moment made WS-10 acknowledge and drop all records behind it as a gap. They now
  wait for it. Records that are dropped for another reason leave a line in the log, not only a number.
- Proven by `services/ws10-sealer/test_damaged_log.py` (each kind of damage at a start, with and without a second copy, and
  while running) and the other sealer tests, on the memory bus and Linux. Not run: Redis, Docker, a disk that really fails.
