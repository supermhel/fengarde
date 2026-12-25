---
date: 2026-12-25
area: [performance, ha, site-docs, evidence]
prs: []
claims: [perf-live, perf-measured-capacity, homelab-outage-buffer, visit-counter-cookies]
---
# Three claims proven, one measured, and a fault in the sealer's memory

| Claim | Before | Now | Evidence |
|---|---|---|---|
| `perf-live` | INSUFFICIENT: one busy laptop, before evidence sealing | PASS for 100 events/s over 12 minutes, three runs, shared 4-vCPU cloud machines; 500 did not hold in four runs | `benchmark/loadtest.md` sections 11d, 11g, 11i |
| `perf-measured-capacity` | INSUFFICIENT: 46-rule build | PASS for the new table: also 150 events/s with one WS-4 replica, and 300 in a 40-second step | section 11j |
| `homelab-outage-buffer` | INSUFFICIENT: calculated, and 10 to 14 % too high at 5 and 50 events/s | Still INSUFFICIENT, with a corrected table: 50 events/s is measured on one cloud machine, the rows for 1 and 5 are calculated. PASS needs the 50 events/s row again on a second machine within 5 %, and the owner's yes to the calculated rows | `docs/reports/live-claims-2026-12-25-cloud.md` section 1 |
| `visit-counter-cookies` | INSUFFICIENT: the makers' word | PASS: visitors get no cookie, the container opened no connection | same report, section 2 |

**Known fault, not fixed here:** the memory of `ws10-sealer` was called flat and is not. It grows between full passes of
Python's garbage collector. With the homelab profile's 256 MiB limit a test at about 100 events/s was killed after the
leaves of 15 to 23 minutes; the live service was not killed in 25 minutes at 300 events/s, but had filled 242 MB
(`benchmark/loadtest.md` section 11h).

Not measured: server hardware, runs longer than 12 minutes, the live stack after WS-2's parsers changed (only WS-2's CPU
time per event was compared), the 1 and 5 events/s rows over their full time.
