---
date: 2026-07-21
area: [pipeline-core]
prs: []
migrated: true
---
# Proven vs. claim: B3 dual-backend behavioral test (memory+redis, ack/redelivery/DLQ/poison)

Moved verbatim from `SSOT.md` section 2 (old line 211) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| B3 dual-backend behavioral test (memory+redis, ack/redelivery/DLQ/poison) | **Proven live (2026-07-21)** | `BUS_BACKEND=redis python services/shared/test_runner.py` run against Docker Desktop's real Redis: all six parametrized bodies passed `[redis]` alongside `[memory]` (handler-once, fail-no-ack, redelivery→DLQ, flaky-eventually-acked, multi-topic, threaded serve+health+metrics). Confirms the CI `redis-integration` job's coverage is real, not just passing in CI's specific environment. |
