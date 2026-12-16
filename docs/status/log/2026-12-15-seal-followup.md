---
date: 2026-12-15
area: [evidence]
prs: []
claims: [sealing-core]
---
# ADR-013 WP-3 follow-up: the owner's three sealer decisions

The owner settled three open points after WP-3 (2026-12-15). Every version WS-3 writes stays sealed
(confirmed; the ADR-013 WP-3 note says so, and that WS-3 seals after the write). The sealer limits tenants to an
allow-list instead of a numeric cap. And it starts fast: leaves are taken at once, and nothing is signed for a log
until a background verify has passed, with a daily re-check after that.

| Item | Evidence | Level |
|---|---|---|
| Nothing signed or published for a log before its full verify passes; leaves acked and receipted during it; `/health` and `/metrics` split ingesting from vouching | `services/ws10-sealer/test_deferred_verify.py` | PROVEN (zero infra) |
| A changed leaf, found by the start verify or the periodic re-check, halts the sealer and writes `HALT`; a consistent rewrite of `leaves.bin` and `nodes.bin` is refused at the fast open | `test_deferred_verify.py`, `test_poison_restart.py` | PROVEN (zero infra) |
| Unknown tenants dead-lettered with a metric and a rate-limited error line; no log, no memory or disk growth under a 20,000-id flood | `test_deferred_verify.py` (`tracemalloc`), `services/shared/test_tenant_allowlist.py` | PROVEN (zero infra) |
| The new tests catch the changes they guard | five mutants (verify always passes, publish or sign before vouching, no allow-list, periodic node mismatch rebuilt instead of halting), each fails the suite | PROVEN (mutation runs, not in the gate) |
| WS-3 seals after the write | `services/ws3-indexer/test_seal.py` (failed write, no leaf; batch seals only written versions) | PROVEN (zero infra) |
| Start and time to vouch at a million leaves | `python services/ws10-sealer/test_tile_store.py --bench 1000000`, three runs on a development laptop: fast open 28, 10 and 8 ms; background verify 5.3, 4.5 and 3.5 s (full open 6.9, 5.3 and 3.9 s); 1 MiB peak | MEASURED (three runs) |
| The sealing path on a live stack (Redis, OpenSearch) | none | NOT TESTED |
| A rollback to an earlier sealed version is reported as superseded | WP-4's verifier | NOT BUILT |

Next: WP-4 (sealed package, `fengarde-verify` v2 with the "superseded" result), ws3 and ws4 reading the same
tenant allow-list, a live run of the path.
