- `services/ws1-collectors/main.py`: under `FENGARDE_PROFILE=prod`, ws1 now refuses to start while the developer switch
  `FENGARDE_INGEST_DEV_LOOPBACK` is set. Before, the production start-up check ignored it, and the HTTP ingest took
  events without a token from the machine itself (`POST /v1/ingest` answered 200). Any value counts, `0`, `false` and
  misspelled ones too, with or without a token next to it. ws1 exits 1 with one message, in the same numbered list as
  the other production checks. Outside `prod` nothing changes. Without a token, the log no longer recommends the switch
  under `prod`. Proven by `tools/test_prodcheck.py` with real ws1 processes on the memory bus, not on a live stack.
- `tools/check_open_surfaces.py`: lists that switch as OPEN under `prod`, also next to a token. Outside `prod` it now
  counts any non-empty value as on, as ws1 does; before, `0` or `on` read as a closed ingest. The built-in renderer (no
  Docker CLI) now takes a variable passed by name only (`- NAME` or `NAME:`) from the caller's environment, as
  `docker compose config` does; before, it read it as empty. The check reads the repository's own Compose files, not an
  override file of the operator. Proven by `tools/test_check_open_surfaces.py`, with both renderers.
- **Upgrade note (`FENGARDE_PROFILE=prod`, WS-1): remove `FENGARDE_INGEST_DEV_LOOPBACK` before the update.** An install
  that sets it, even to `0` or next to a token, no longer starts ws1, and with it syslog intake stops as well. Delete the
  variable and set `FENGARDE_INGEST_TOKEN` or `FENGARDE_INGEST_SENDER_TOKENS_FILE`; local senders that posted without a
  token then need one. The Compose files of this repository never set the switch.
