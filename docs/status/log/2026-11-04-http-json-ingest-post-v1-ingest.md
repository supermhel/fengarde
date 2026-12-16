---
date: 2026-11-04
area: [parsers]
prs: []
migrated: true
---
# HTTP/JSON ingest POST /v1/ingest (2026-11-04, branch wp/1.1-http-json-ingest)

Moved verbatim from `SSOT.md` section 1 (old line 68) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **HTTP/JSON ingest `POST /v1/ingest` (2026-11-04, branch `wp/1.1-http-json-ingest`)** | WS-1 accepts structured JSON over HTTP (new `collectors/http_json_collector.py`), loopback `127.0.0.1:8554`, compose-published `127.0.0.1:8554:8554`. Bearer token `FENGARDE_INGEST_TOKEN` REQUIRED (refuses to start without it; explicit loopback-only dev switch `FENGARDE_INGEST_DEV_LOOPBACK=1`); unknown `source_type`/`format` → 400 (server validates against a frozen snapshot of ws2's parser registry, cross-checked by the contract test); body cap (default 1 MiB) → 413; per-source token bucket (same machinery as syslog) → 429; malformed lines counted + skipped, batch never aborts; bus down → spool (202) or 503 without spool; idempotent redelivery via `X-Fengarde-Idempotency-Key` (deterministic `ingest_id`); `meta.format` stamped; partition key = peer IP. Contract test `services/ws1-collectors/test_http_json_ingest.py` (memory bus, wired in the fast tier): `[OK]`, exit 0 — `GATE_TIER=fast` green on the branch. Live curl example verified against the compose stack (redis + ws1), output in `docs/guides/ingest-http.md`. |
