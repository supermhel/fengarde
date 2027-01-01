# Raw files: a later Sentinel of 6.5, 7 and 7.5 s, one Sentinel down, and lost writes, 2026-12-31

The second set behind `docs/reports/sentinel-split-vote-2026-12-29.md`; the fields are explained in
[the first](../sentinel-split-vote-2026-12-25-cloud/README.md). Same kind of cloud machine, one Redis user per service, Sentinels with a login.
`stopped`: the Sentinel that was down. `writes`: what `tools/ha_loss_writer.py` counted during the kill; `lost` lists each stream whose end
the new master did not have, with what both replicas had before the promotion. The number of kills was fixed before each series.

| File | What |
|---|---|
| `down1-slow.jsonl` | Sentinel 1 down, each sync of the Sentinels 30 ms longer (`slowsync.c` in the first folder): 20 kills each for 6500, 7000, 7500 |
| `allup-slow.jsonl` | the same disk, all three up: 15 each for 6500 and 7500 |
| `down1.jsonl` | Sentinel 1 down, normal disk: 40 each for 6500 and 7500 |
| `allup.jsonl` | all three up, normal disk: 30 each for 6500 and 7500 |
| `down1-more.jsonl` | Sentinel 1 down, normal disk: 80 more for 6500, planned after the four series above, to have 120 |
| `cut.jsonl` | both replicas taken off the network 3 s before the kill and put back after it: 5 kills |
| `settings.txt` | the final compose file: values after a fresh start and after `down` and `up` with the volumes kept |
| `shakedown.jsonl` | 2 kills that tried the tool out; not counted |
