# Raw files: split votes in the Sentinel failover, 2026-12-25 to 2026-12-29

The first set behind `docs/reports/sentinel-split-vote-2026-12-29.md`: 5 s against 7 s. The final value is 6.5 s,
measured in [the second set](../sentinel-split-vote-2026-12-31-cloud/README.md). Shared cloud machine, 4 vCPU Intel Xeon 2.10 GHz, 15.7 GiB RAM, kernel
6.18.44, redis:7-alpine (7.4.12). One line per kill: `promotion_s` from the container's exit to the first `+switch-master`;
`events`: per Sentinel the seconds after the kill at which each event was first logged; `late_ms`: down-after of Sentinel 3.
`n` starts again after an interruption, and `label` says which part it is.

| File | What |
|---|---|
| `quiet.jsonl`, `loaded.jsonl` | 100 kills per setting each |
| `slowdisk.jsonl`, `slowsync.c` | 37 and 36 kills; the library that makes each sync of the Sentinels 30 ms longer |
| `merged429.jsonl`, `merged429.txt` | 10 kills on the trial merge with PR 429 (head `c041415f`), Sentinels with a login; before them the guide's command and restarts |
| `full-stack-after-429.txt` | 2026-12-30, code `406f4a34`: complete HA stack, one kill, one full restart. Local overlay: OpenSearch without memory lock, its three nodes in one network namespace |
| `shakedown.jsonl` | 4 kills that tried the tool out; not counted |
| `ci-ha-live-promotions.jsonl` | every `ha-live` job from 2026-12-15 to 2026-12-28 and the promotion times in its log. Job 153315633545 is a planted fault |
