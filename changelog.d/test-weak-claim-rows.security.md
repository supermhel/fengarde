- Agent rules R1 and R5: `DELETE FROM x`, `TRUNCATE x` without the word `TABLE`, and paths ending in `.pem` or `.key`
  are flagged whatever other arguments the tool call has. Until now a second argument hid the first and the last, and
  `TRUNCATE x` was never flagged. `DELETE FROM x WHERE ...` and ordinary text such as "truncate the output"
  stay quiet; an argument that is only "truncate logs" reads like the statement and is flagged.
- `tools/check_open_surfaces.py` reports the open HTTP ingest for any value of `FENGARDE_INGEST_DEV_LOOPBACK`, `0`
  included, because that is how ws1 reads the switch. Until now it called `0` off.
