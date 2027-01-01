# Architecture Decision Records

Backfilled 2026-07-16 (M2, PLAN_C Tier 2.3) for the six standing decisions
already made and shipped — these record reasoning that previously lived only
in commit messages and `docs/archive/superpowers/specs/`, not a retroactive
justification invented after the fact. Each ADR cites the code/doc that
proves the decision is real, not aspirational. (Three ADRs below also cite
a `docs/posts/` write-up as further public-facing rationale; those draft
posts were never published and moved out of this repo's working tree in the
2026-07-31 doc audit — see
`docs/status/log/2026-07-31-doc-debt-public-repo-doc-rule.md`.)

New architecturally-significant decisions going forward get a new ADR here
(by maintainer convention, not a rule in the checked-in `CLAUDE.md`: ask the
maintainer before changing the bus message schema, adding heavyweight
dependencies, or anything with this kind of blast radius — the ADR is where that
conversation gets recorded once made).

| # | Decision | Status |
|---|---|---|
| [001](001-redis-streams-as-the-bus.md) | Redis Streams as the message bus | Accepted, live |
| [002](002-ocsf-as-the-only-normalized-shape.md) | OCSF as the only normalized event shape | Accepted, live |
| [003](003-opensearch-not-elasticsearch.md) | OpenSearch, not Elasticsearch | Accepted, live |
| [004](004-microservice-split-bus-only-coupling.md) | Nine-workstream split (originally seven; ten since WS-10, ADR-013), bus-only coupling | Accepted, live |
| [005](005-fail-closed-rule-evaluation.md) | Fail-closed detection-rule evaluation | Accepted, live |
| [006](006-local-first-llm-triage.md) | Local-first LLM triage (Ollama, optional) | Accepted, live |
| [007](007-cross-alert-correlation-separate-service.md) | Cross-alert correlation as a separate service (WS-8) | Accepted, live |
| [008](008-no-pydantic-shared-schema-package.md) | No shared pydantic schema package (JSON Schema + tolerant-reader stays) | Accepted (declined), live |
| [009](009-entity-plane-bus-topics.md) | Entity/context plane — `entity.updates` + `incident.graph` v1 topics, WS-9 resolver | Accepted, live (Topic B payload superseded by 010) |
| [010](010-incident-graph-v2-typed-causal-dag.md) | `incident.graph` v2 typed causal DAG (WS-9-canonical node identity, typed edge kinds) | Accepted (owner-ratified 2026-09-02, roadmap §5.2), live |
| [011](011-ws8-edge-time-direction.md) | Event time on `incident.graph` v2 edges (optional `first_ts_ms`/`last_ts_ms`/evidence counts; WS-8 edge-time option C) | **Accepted 2026-11-13** (blanket owner decision; checklist items still open). Checked 2026-12-25: the edge fields are built; the timed metric exists but is not wired into the report, ratchet or scorecard |
| [012](012-causal-evidence-keys.md) | Causal evidence keys (process tree, logon session, network flow, agent session): `links[]` on `incident.graph` v2, alert `causal_keys`, key-shuffle control; builds on 011 | **Accepted 2026-11-13** (blanket owner decision; checklist items still open; depends on ADR-011, accepted the same day). Checked 2026-12-25: built and live (keys, `links[]`, controls, Amendments S2 step 1 and S13) |
| [013](013-evidence-sealing.md) | Sealing evidence at ingest: a separate ws10-sealer holds the only key and keeps a per-tenant append-only hash log with signed checkpoints outside OpenSearch, opt-in copies in write-once storage and opt-in RFC 3161 / Rekor anchoring (proofs as a second file; the "local, not write-once" warning stays on every package), evidence package v2 | **Accepted 2026-12-03** (roadmap S1; proposed 2026-12-02; work packages WP-1..WP-9, each its own PR). Amendment 1 (the newest version signed, WS-10 per-document index, WP-4b) accepted 2026-12-16. Amendment 2 (compacting WS-10's map) accepted 2026-12-23 (PR #359), step 1 of 8 built. Amendment 3 (WS-10 signs the entries that wait for a checkpoint) accepted 2026-12-23 (PR #361), steps 1 to 3 built. Amendment 4 (a second copy of the newest record on another volume; proof outside the host by object lock, RFC 3161 and Rekor) proposed 2026-12-23, five owner answers taken in, replaces parts of decisions 2 and 3; checked 2026-12-25: steps 1 and 3 of 7 built, no second copy, object lock, RFC 3161 or Rekor yet |
| [014](014-ws6-asks-ws3-who-is-calling.md) | WS-6 asks WS-3 (`GET /auth/me`) whose login a request carries: the one new exception to 004, no other service may follow without its own decision | Accepted 2026-12-25, live |

Format: lightweight [Michael Nygard-style](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions) ADRs — Context / Decision / Consequences.
