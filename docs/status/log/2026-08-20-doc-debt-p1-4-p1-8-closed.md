---
date: 2026-08-20
area: [pipeline-core]
prs: []
migrated: true
---
# Doc debt closed: WS-3 double-index (P1-4 remainder) and XACK pipelining (P1-8 remainder)

Moved verbatim from `SSOT.md` section 4 (old lines 309-381) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

- Two perf items from `docs/archive/superpowers/specs/2026-07-21-audit-fix-plan.md` were
  marked "OPEN, deliberately deferred" there and never carried forward into this
  file (found in the 2026-08-13 audit — the audit-fix-plan doc itself is
  historical per §3's trust-level table, so nothing currently re-reads it; these
  two items had nowhere else to live). ~~Still open as of this writing:
  **WS-2/scored.events double-index (P1-4 remainder)** — needs a `runner.py`
  ack-model redesign to batch safely across messages;~~ **P1-4 remainder
  CLOSED 2026-08-20 — and it was never really a batching problem.**
  Investigating it before implementing found the framing above was wrong and
  the item was under-severe: this is a **silent correctness bug**, not a
  wasted-write inefficiency. WS-3 consumes both `normalized.events` and
  `scored.events`, `shared/runner.py` gives each topic its OWN worker thread
  (no ordering guarantee between them), both topics carry the same event so
  `router.py` derives the SAME `(index, doc_id)` from `siem.ingest_id`, and
  `storage/opensearch.py::index()` is a full-document `PUT` replace. Only
  WS-4 sets `siem.score` (`services/ws4-detection/main.py:205`). So whenever
  the normalized write lands AFTER the scored write, it overwrites the scored
  copy and the event stays indexed **with its detection score stripped off** —
  nothing errors, nothing is missing, the score is just gone. Proven by
  execution before any fix was written (both orderings run against the real
  `route()` + real `MemoryStore`: normalized→scored yields `score=70`,
  scored→normalized yields `score=None`), not inferred from reading.
  **Fixed without touching the shared ack model at all** — the deferral above
  assumed a `runner.py` redesign was required; it wasn't. The
  `normalized.events` worker now writes **create-only** (new
  `StorageAdapter.index_if_absent`, `op_type=create` on OpenSearch,
  check-and-write under one lock hold on `MemoryStore`), so it can never
  clobber a scored document. Race-free at the storage layer with no
  check-then-act window, and both orderings converge on the scored doc. The
  frozen `contracts/bus-topics.md:16` contract (which lists WS-3 as a
  `normalized.events` consumer) is preserved — the rejected cheap alternative,
  dropping that topic from WS-3, would have amended a frozen contract AND
  meant nothing gets indexed at all while WS-4 is down. New regression test
  `services/ws3-indexer/test_double_index_order.py` (6 scenarios incl. a
  50-round concurrent two-thread convergence check), independently confirmed
  to go RED when `index_if_absent` is neutered back to a plain `index()`.
  The batch `run()` path was audited too: it is already correct, but only by
  the implicit ordering of the `TOPICS` list — that invariant is now an
  explicit comment on `TOPICS` instead of an accident.
  ~~Still open: **XACK/XADD pipelining
  (P1-8 remainder)** — genuinely the ack-model contract change described,
  untouched since 2026-07-21.~~ **Closed 2026-08-20, in its own commit after
  the P1-4 fix, per the "don't bundle a high-blast-radius change with an
  unrelated correctness fix" call above.** Implemented exactly the scoped
  design: new additive `Bus.ack_batch(msgs, group)` on all three backends
  (`_RedisBus`: one `redis.pipeline(transaction=False)` flush, no MULTI/EXEC
  since XACKs are independent and idempotent, nothing to roll back;
  `_MemoryBus`: a loop, for interface symmetry — no real round-trip to
  batch away; `_RedisSentinelBus`: delegates via the existing
  `_with_failover`). `ack()`'s own signature and every existing caller of it
  are untouched. The wiring lives in `runner.py::_topic_worker`'s two consume
  loops (new-message and claim_pending/redelivery), each now defers acks via
  an `ack_fn` closure passed into `_process_message` (new optional param,
  defaults to `None` → immediate `bus.ack`, so every pre-existing caller
  including `test_runner.py`'s direct calls is provably unaffected — full
  `test_runner.py` suite passed unchanged) and flushes the accumulated batch
  once via `ack_batch()` at the end of each pass — the same natural boundary
  `BUS_XREADGROUP_COUNT` already reads in on the consume side. `run_once()`
  (the third call site the deferral note named) deliberately still acks
  immediately, unbatched — it is the single-pass batch/tooling path with no
  daemon loop to defer across.
  **Correctness property proven, not just the perf win**: a handler failure
  mid-batch must not batch-ack the message that failed, and a failed
  pipeline flush must not silently treat unflushed messages as acked (they
  stay in the PEL for ordinary redelivery — the same at-least-once/
  idempotent-handler contract every other path here already relies on, so a
  failed flush degrades to "slightly late redelivery," never a lost or
  phantom ack). New `services/shared/test_ack_batching.py` (3 scenarios,
  including a spy-bus wrapper around a real `_topic_worker` run that counts
  actual `ack()` vs `ack_batch()` calls — proving the real code path
  batches, not just that `ack_batch()` works in isolation) independently
  confirmed to go RED when `_process_message`'s `ack_fn` is neutered back to
  always-immediate. Full `bash run_all_tests.sh` + ruff + mypy green.
