# A Redis that filled up gets going again by itself

**Status:** built, and run in four cases without help ([report](../../reports/redis-full-recovery-2026-12-25-cloud.md)); roadmap D21. **Date:** 2026-12-25.
**Touches:** `services/shared/bus.py`, `services/shared/runner.py`. No contract, no message, no stored document changes.

## What blocks what

A message leaves Redis when every group of its topic has acknowledged it and the clean-up in WS-3 has
deleted it. Every stage acknowledges only after it has written its own message:

| Stage | Reads | Must write first |
|---|---|---|
| WS-2 | `raw.events` | `normalized.events` |
| WS-4 | `normalized.events` | `scored.events`, `alerts` |
| WS-3 | `normalized.events`, `scored.events`, `alerts` | the document, then `seal.leaves` |
| WS-10 | `seal.leaves` | `seal.receipts` |

At `maxmemory` Redis refuses every new entry; reading, acknowledging and deleting still work. So a full Redis
stops the way out as well as the way in.

**The order in which it gets stuck**, as measured on 2026-12-25
([report](../../reports/live-claims-2026-12-25-cloud.md)): OpenSearch stops, WS-3 waits, WS-2 and WS-4 go on
until Redis is full, WS-1 writes to its spool. OpenSearch comes back: WS-3 stores documents, but its seal leaf is
refused, so it acknowledges little or nothing. What the clean-up (every 5 minutes) does free is taken at once by
the spool, WS-2 and WS-4, which are many and quick. WS-3 gets almost none of it.

## Which idea

1. **Clean up at once when Redis refuses writes.** Not enough alone. With a clean-up every 5 s and the limit raised to
   900 MB nothing moved for 18 minutes: the freed room went to the stages in front.
2. **Let the spool wait while Redis is nearly full.** Not enough alone either: WS-2 and WS-4 take the room too, and
   without a clean-up nothing is freed.
3. **Chosen: both, with the second one for every stage.** The nearer a topic is to the store, the fuller Redis may be
   when it is written: `raw.events` to 92 % of `maxmemory`, `normalized.events` 94 %, `scored.events` and `alerts`
   96 %, `seal.leaves` 98 %, everything else 100 % (the operator's one-shot `seal.catchup` 92 %: nothing waits for it). A stage can then always write what frees its input, whichever
   stage was down. The check sits in one place, `_RedisBus.produce`, and raises the error Redis itself would raise,
   so spool, HTTP 503 and the runner's waiting stay as they are. From 85 % on, the clean-up runs every 5 s.

Rejected: writing the leaf past the limit by a Lua script (`allow-oom`): no bound when WS-10 is down, in a container of
1 GiB. Acknowledging before the leaf: that skips the seal.

## What happens to order, loss and the seal

- **Order:** unchanged. A refused message is kept by its writer and tried again, as today.
- **Loss:** no new kind. Lines are lost only when the spool is full as well, and are counted, as today. The intake is
  refused earlier, by the 8 % kept free, so an outage is bridged for a shorter time.
- **Seal:** never skipped. The leaf is still written before the acknowledgement; it only has room now.

## Limits

- `used_memory` is read with `INFO`, at most every 0.5 s or 1 MiB written per process, so each writer can overshoot its
  share by about that much. 2 % of 768 MB is 15 MB.
- A Redis user without the right to `INFO` keeps today's behaviour, with one warning. With one Redis user per service,
  every service that writes one of the topics above needs `+info` (`tools/redis_rights.py` grants it since 2027-01-01).
- Without `maxmemory` there is no share and nothing changes.
- A Redis that is already completely full when this version is installed, or that something outside the shares filled
  (dead letters, for example), still needs the limit raised once.
- Messages stay at least once; the shares do not change what a crash repeats.
