- `make rotate-hardened ROTATE_ARGS="--rotate-sender <id>"`, then `--finish-sender <id>`: rotates one
  per-sender ingest token with an overlap. The first run adds a second token and keeps the old one, so the
  sender is not refused while its shipper switches; the second drops the old one. Each run changes only the
  env file and restarts the running stack (renderer and ws1). `tools/hardened_env.py` has the same two
  options for a stopped stack. The env list, the renderer and the strict check now accept one id up to 4
  times (ws1's own limit). Gate-tested with a fake stack and the real renderer; not yet run on a live stack.
