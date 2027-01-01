- Guides corrected to what is proven. The Incidents view has an entity graph with event-time evidence, not a "causal
  graph". The syslog and HTTP ingest spools are size-capped (64 MiB each on homelab), not "zero-loss"; the word is gone
  from the guides, `SECURITY.md`, the compose files and three ws1 log messages ("... spool enabled").
- `docs/guides/ingest-http.md` lists the status codes in their real order and names the 403 for a refused client
  certificate. `docs/guides/syslog-tcp.md` says which variables count when UDP runs too.
  `docs/guides/running-the-stack.md` lists port 8554, and `docs/guides/hardened-profile.md` says nine gated services.
- New gate checks: every published port but UDP 5514 is on loopback and in the guides (`tools/test_published_ports.py`);
  the hardened-profile table, the console view table and the recipe table's Parser column agree with the code; the TCP
  syslog defaults, its truncated-frame counter and drop counter; the 405, 403 and precedence of the HTTP ingest.
- `docs/guides/sizing.md`: the Linux table of the sealer's verify time was measured again with the raw output committed
  (`benchmark/raw/sealer-verify-2026-12-24-cloud.txt`), now with a million leaves and a cold page cache.
  `test_tile_store.py --bench-docs N --cold` measures the second.
