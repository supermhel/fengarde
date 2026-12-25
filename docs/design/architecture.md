# Architecture

This section was in the README until 2026-12-16, when the README was shortened; the wording is
unchanged. The README keeps the diagram and a short summary.

```
WS-1 Collectors ─raw.events─▶ WS-2 Normalization ─normalized.events─┬─▶ WS-3 Indexer ─▶ OpenSearch
   (Cisco ASA / AD /          (parsers → OCSF)                      └─▶ WS-4 Detection ─scored.events─▶ WS-3
    VMware / Linux SSH)                                                  │  alerts ─▶ WS-3, WS-8, WS-9
   ─assets.updates─▶ WS-6 Inventory (IP/MAC) ─raw.events─▶ (new device -> WS-2, feedback loop)
                                                                          └─ai.requests─▶ WS-5 AI (real local
                                                                                Ollama triage, stub fallback)
                                                                                ─ai.results/alerts─▶ WS-3
WS-8 Correlation ◀─alerts (2nd consumer group)── multi-tactic entity tracks ─incidents─▶ WS-3
                    └─ incident.graph (typed causal DAG, v2) ─▶ WS-3 (persists + serves; dashboard renders it)
WS-9 Resolver ◀─alerts (3rd consumer group, entity extraction)── entity.updates ─▶ WS-3 (persists + serves `GET /entities/{id}`)
WS-3 Indexer ─seal.leaves─▶ WS-10 Sealer ─signed seal.checkpoints + seal.receipts─▶ WS-3 (indexes them)
WS-7 Dashboard ◀── HTTP only (nginx → WS-3's triage/report/rules/incidents/entities/evidence API + WS-6's inventory API), never the bus
```

The **only** coupling between backend services is the message bus — no
service calls another's code or API directly. Everything else is a frozen
contract under [`contracts/`](../../contracts/). All source-format heterogeneity is
absorbed at the edge (one parser per source in WS-2); the interior of the
system handles a single schema (OCSF). WS-7 is the one exception by
necessity: a browser UI, so it reaches WS-3/WS-6 over HTTP via nginx — it
never touches the bus, and no backend service depends on it.

| WS | Service | Role |
|----|---------|------|
| 1 | `services/ws1-collectors` | Collect logs → `raw.events` |
| 2 | `services/ws2-normalization` | Parsers → validated OCSF events (23 parsers) |
| 3 | `services/ws3-indexer` | Routing + OpenSearch indexing; entity/incident-graph/evidence read routes |
| 4 | `services/ws4-detection` | Correlation rules + scoring + windowing (60 rules) |
| 5 | `services/ws5-ai` | Triage — optional helper: local LLM (Ollama) or labelled stub, bounded concurrency; quality not proven |
| 6 | `services/ws6-inventory` | IP/MAC inventory API (SQLite); stores sector and type; thread-safe reads |
| 7 | `services/ws7-dashboard` | Console (React); a static demo build for the project page |
| 8 | `services/ws8-correlation` | Cross-alert correlation + causal incident graph |
| 9 | `services/ws9-resolver` | Deterministic entity resolution (`entity.updates`) |
| 10 | `services/ws10-sealer` | Evidence sealing: signed Merkle checkpoints over stored events and alerts (ADR-013) |

For current status, see **[SSOT.md](../../SSOT.md)** (read that first). The plan for the next 12 months is in
[ROADMAP.md](../../ROADMAP.md).
For historical design context: [`docs/archive/PHASE0_README.md`](../archive/PHASE0_README.md).
