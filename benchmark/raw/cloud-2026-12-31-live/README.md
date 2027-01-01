# The live stack on the code with the cheaper date reading

For the register rows `perf-live` and `perf-measured-capacity`. Same rates, durations, replicas and harness as
`../cloud-2026-12-25-a27545ff/` (loadtest section 11k). The code of `services/`, `contracts/` and `infra/` is that of `e7e251eb`; the commit a run
was made on is in its raw file, and this file and `verdict.py` are part of that commit: the rule is older than the runs.

| # | Run | Rate | WS-2 | WS-4 |
|---|---|---|---|---|
| 1 | `hold100-ws2x1-ws4x3-sealer` | 100 events/s, 12 minutes | 1 | 3 |
| 2 | `soak150-ws4x1-run1` | 150 events/s, 12 minutes | 1 | 1 |
| 3 | `ramp300-ws4x3-run1` | 300, 400, 500, 600 events/s, 40 s each | 1 | 3 |
| 4 | `hold500-ws2x2-ws4x3-run1` | 500 events/s, 12 minutes | 2 | 3 |
| 5 | `ramp300-ws4x3-run2` | as 3 | 1 | 3 |
| 6 | `soak150-ws4x1-run2` | as 2 | 1 | 1 |

## Rule for pass and fail, committed before the first run

`verdict.py` applies it to the raw files.

**A 12-minute run held** when all of these are true:

1. OpenSearch stored at least 95% of the offered rate over the 12 minutes;
2. the backlog of all consumers together was below two seconds of input at every full minute. A stack that is only 0.3% too slow passes that mark within
   the 12 minutes. The held runs of 2026-12-24 and 25 had at most 0.9 seconds, the one of 2026-10-29 whose backlog grew passed it;
3. all consumers were done at most 10 seconds after the last event;
4. OpenSearch then counts exactly the events that were sent, no item failed, no message is in a dead-letter stream, no container restarted.

**A 40-second step held** by the rule that sections 11j and 11k used (`tools/capacity_envelope.py`, `step_held`): at least 95% stored, and less than one
second of input waiting before WS-2 and WS-4 at its end.

**The rows:**

| Row | PASS | FAIL |
|---|---|---|
| `perf-live` | run 1 held | run 1 did not hold |
| `perf-measured-capacity` | runs 1, 2 and 6 held, and the 300 events/s step in both ramps | one of these did not hold |

Run 4 and the steps above 300 decide no row. They are reported as they come out, and the texts about them are changed if they differ from before.

**A run counts whichever way it ends.** None is repeated to get another result. Only a run that was no measurement is made again, once, its files are
kept, and it is named: the harness ended with an error or the machine restarted (`CUT`), it offered less than 95% of the rate, or the machine was not idle
in the minute before the load (below 90% on average). A slow or shared physical host, which cannot be seen from inside, is no such reason.
If the second try is no measurement either, the row stays INSUFFICIENT.

## What came out (written after the runs)

Six runs in the planned order on commit `7dadc7e4`, none cut off, none repeated; `verdict.py` prints this:

```
hold100-ws2x1-ws4x3-sealer: held (100.0 of 100 a second, at most 34 waiting at a full minute, empty after 2.0 s)
soak150-ws4x1-run1: held (150.0 of 150 a second, at most 35 waiting at a full minute, empty after 4.0 s)
soak150-ws4x1-run2: held (150.1 of 150 a second, at most 45 waiting at a full minute, empty after 2.0 s)
hold500-ws2x2-ws4x3-run1: did not hold, 2: 13334 messages waiting at a full minute (497.9 of 500 a second, at most 13334 waiting at a full minute, empty after 8.0 s)
ramp300-ws4x3-run1: 300 held, 400 held, 500 held, 600 held
ramp300-ws4x3-run2: 300 held, 400 held, 500 held, 600 not held
perf-live: PASS
perf-measured-capacity: PASS
```

- `7dadc7e4` differs from `f6af3e96`, the commit with the rule, only in the raw files of the other directory. The images were built from it with an
  overlay that adds the certificate of the session's network to the same base image, as on 2026-12-24 and 25.
- Idle before each load: 29 samples over the last minute, 96 to 97% on average. During the runs steal was 1.6% at most.
- During the first run the session that made the runs read files and computed the zero-infra tables, at the lowest priority. During the others it was quiet.
- The second-by-second samples (`*.samples.jsonl`, `*.streams.jsonl`) are packed in `timeseries.tar.xz`.
