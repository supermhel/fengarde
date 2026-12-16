---
date: 2026-07-22
area: [pipeline-core]
prs: []
migrated: true
---
# M7 continuous track: observability -- Prometheus + Grafana (2026-07-22)

Moved verbatim from `SSOT.md` section 1 (old line 150) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| M7 continuous track: observability -- Prometheus + Grafana (2026-07-22) | New `/metrics/prom` route on `services/shared/runner.py`'s existing health server (`render_prometheus()`) -- hand-rolled plain-text exposition format against stdlib only, deliberately NOT the `prometheus_client` dependency the original plan sketch named, to avoid adding a new runtime dependency to every service's requirements.txt for a handful of counters this module already tracks in-process. Same per-topic acked/failed/deadlettered counts as the existing JSON `/metrics` route (unchanged, additive). Only WS-1..WS-5 use `shared/runner.py`'s `serve()` loop -- WS-6/WS-7 have their own HTTP surfaces and are NOT scraped, disclosed in `infra/prometheus.yml`'s own comment, not silently omitted. `infra/docker-compose.yml` gained `prometheus`+`grafana` services under a new opt-in `observability` compose profile (default `docker compose up` byte-for-byte unaffected, same convention as `docker-compose.auth.yml`); Grafana auto-provisions the Prometheus datasource and one starter dashboard (`infra/grafana/dashboards/fengarde-overview.json` -- throughput/DLQ-depth/failed-rate panels, all backed by real counters; a "backpressure gauges" panel was DROPPED before shipping because no service currently wires the optional `extra_metrics_fn` hook, and a panel with no real data source would be exactly the overclaiming this project's honesty convention exists to prevent). **Live-verified on Docker Desktop 2026-07-22**: `docker compose --profile observability up`, all 5 scrape targets `up` in Prometheus (`/api/v1/targets`), real pipeline counters queryable (`ws4-detection` alone showed 39,802 acked `normalized.events` from the devkit-feeder's live burst), Grafana dashboard auto-loaded (`/api/search` confirms `fengarde-overview`) with the datasource auto-provisioned (`/api/datasources` confirms `Prometheus` -> `http://prometheus:9090`). **OTel tracing is explicitly OUT of scope for this pass** -- it needs collector wiring across all 7 services, a materially bigger lift than the other M7 items; still an ADR-only aspiration (`docs/design/adr/004-microservice-split-bus-only-coupling.md`), not silently rolled into "observability done." |
