---
date: 2026-11-06
area: [pipeline-core]
prs: []
migrated: true
---
# HTTP ingest spool drain (2026-11-06)

Moved verbatim from `SSOT.md` section 1 (old line 51) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **HTTP ingest spool drain (2026-11-06)** | `INGEST_HTTP_SPOOL_PATH` (WS-1 `HttpJsonCollector`) wrote a bounded on-disk spool but nothing ever replayed it — only the UDP (then TCP) syslog loops owned drain threads. Fix: the collector starts its own `http-json-spool-drain` thread (`spool_drain_interval_s`, default 5 s; sleeps on its own stop event) that replays the spool via `drain_into`. **Delivery is at-least-once**: a hard crash replays events produced since the last spool rewrite; the HTTP loop checkpoints every 500 events so that window is ≤500 (was the whole snapshot). Duplicates collapse because WS-1 keeps `meta.ingest_id`, WS-2 maps it to `siem.ingest_id` and WS-3 indexes on it — proven in `MemoryStore` only, not against OpenSearch. An event the bus keeps rejecting is moved to `<spool>.dead` (heuristic, see CHANGELOG) rather than wedging the spool; replay order is FIFO within the spool only (live events can overtake). New `http_spool_*` metrics + throttled warning make a stuck spool visible. Test `test_http_spool_drain.py` (fast tier) covers replay, interval honored (fails on the old busy-spin), crash bound, downstream dedupe, poison vs outage. Enablement `infra/docker-compose.homelab.yml` (new) sets the env in the ws1-spool volume; **it conflicts with PR #154's file of the same name (add/add)** — resolve by hand at merge. Not run: live Docker stack, real Redis/OpenSearch. |
