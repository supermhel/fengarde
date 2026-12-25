- `docs/guides/homelab.md`, Redis memory cap: the table of how long 768 MB last while OpenSearch is down was 10 to 14 % too
  high for 5 and 50 events per second and is corrected. Measured on a running homelab stack at 50 events per second until Redis refused writes: 57 minutes
  with 4 KB events (was 1.1 hours) and 2.35 hours with 1.7 KB (was 2.6). The rows for 1 and 5 per second are calculated
  from the same runs.
- Same place: the way out of a Redis that is full when OpenSearch comes back. Raising the limit alone, as the guide said,
  left the indexer standing still when the spools were full too. The guide now also stops `ws2-normalization` and
  `ws4-detection` for the catch-up and lets `ws3-indexer` clean up every 5 seconds; that brought a completely full stack
  back in 9 minutes and one with an almost empty spool in 5.5, without losing a line that ws1 had taken.
- `docs/guides/deployment.md`: the optional visit counter was recorded with a packet capture. Visitors get no cookie and the
  container opened no connection; signing in to its dashboard does set a cookie.
- Claim register: `visit-counter-cookies` goes from INSUFFICIENT to PASS. `homelab-outage-buffer` stays INSUFFICIENT with its
  corrected table, until the 50 events/s row is repeated on a second machine and the owner has decided on the calculated rows.
  Report: `docs/reports/live-claims-2026-12-25-cloud.md`.
