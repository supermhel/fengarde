---
date: 2026-08-11
area: [pipeline-core, performance]
prs: []
migrated: true
---
# Proven vs. claim: B2 backpressure protects Redis under a real flood

Moved verbatim from `SSOT.md` section 2 (old line 212) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| B2 backpressure protects Redis under a real flood | **Load-tested live (2026-08-11) — the broker IS bounded, but NOT by the mechanism the row used to name** | `tools/backpressure_load_test.py`: 120,000 datagrams at ~4,300/s (2.2x the 2,000/s cap) from 12 parallel senders **inside the docker network** against the live ws1 listener. Result: only ~22,000 reached the bus, ws1 stayed healthy, and every non-produced datagram was accounted for. **Measured finding that corrects the previous framing:** B2's token bucket shed *nothing* (`events_shed=0`). What actually bounded the broker was the P0-4 recv→worker queue (`events_queue_full≈85,000`) and the kernel receive buffer. The ordering explains it — `_recv_loop` does `queue.put_nowait` FIRST and counts `events_queue_full` on refusal, while the token bucket lives downstream in `_worker_loop` and only sheds for datagrams that got past the queue. So under sustained overload the **bounded queue is the flood defense and the bucket is the steady-state rate cap**, not the other way round. Both are counted, so nothing is silently lost. Also measured: a host→container flood is useless for this test — Docker Desktop's NAT drops ~75% in transit, arrivals stay under the cap, and no mechanism engages while the test still passes. **Still true:** the 2000/s rate default and 100k depth threshold remain untuned guesses; this proves the mechanism engages and accounts for its loss, not that the number is well chosen. |
