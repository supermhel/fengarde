---
date: 2026-09-03
area: [ai-triage]
prs: []
migrated: true
---
# Proven vs. claim: WS-5 bounded LLM concurrency (WP-3-D) removes the threading.Lock serial ceiling within a bounded budget

Moved verbatim from `SSOT.md` section 2 (old line 186) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| WS-5 bounded LLM concurrency (WP-3-D) removes the `threading.Lock` serial ceiling within a bounded budget | **Proven (zero-infra)** | `services/ws5-ai/main.py` + `test_concurrency.py` (wired). `AiWorker` owns a `ThreadPoolExecutor` (`AI_MAX_WORKERS` default 4) + semaphore admission bound (`AI_QUEUE_CAP` default 4) so the executor's unbounded queue gets hard backpressure; `_TriageCache` thread-safe; per-event-id locks serialize same-event redelivery (concurrent dedup: two threads, same event → ONE LLM call, identical verdict); additive `in_flight` gauge. Mutation-probed: bypassing the pool makes the overlap test RED, restored → green. Ordering guarantee documented honestly (per-request independent/deterministic; cross-request order not guaranteed under concurrency). |
