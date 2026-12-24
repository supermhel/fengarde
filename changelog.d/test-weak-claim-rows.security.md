- Agent rules R1 and R5 no longer miss a listed pattern because another argument follows it. `DELETE FROM x` without a
  `WHERE` and `TRUNCATE x` are flagged in arguments that hold SQL or a command, when handed to a SQL client, or as a
  statement closed with `;`; a `WHERE` after a quoted name or a comment is seen. `.key` counts as a file only (a path, a
  file argument, `cat server.key`). **Quieter than before:** `{"q": "delete from users"}` or a bare `server.key` in an
  argument with another name, as the last argument, used to be flagged and is not any more, because "delete from list"
  and `issue.key` look the same. `docs/guides/agent-monitoring.md` says where each one counts.
- The parser of agent tool calls spends a bounded time on calls with very many empty arguments (200,000: under 0.2 s,
  measured); such an event says `args_truncated`.
- `tools/check_open_surfaces.py` reports the open HTTP ingest for any value of `FENGARDE_INGEST_DEV_LOOPBACK`, `0`
  included, because that is how ws1 reads the switch. Until now it called `0` off.
