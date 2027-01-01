# ADR 003: OpenSearch, not Elasticsearch

**Status:** Accepted, live. **Date:** v0.1 (2026-06); backfilled 2026-07-16.

## Context

FENGARDE needs a search/analytics store for indexed events and alerts:
full-text + structured query, reasonable ingest throughput, and an index
lifecycle story. The default choice for most SIEM projects is the
Elastic stack, but Elasticsearch/Kibana moved off an OSI-approved license
to the SSPL in 2021 (Elastic-licensed features require a subscription past a
certain point) -- an asterisk that most "open-source SIEM" write-ups eventually
get to in a footnote. Elastic added AGPLv3 as a further licence option for
Elasticsearch and Kibana in 2024 (not re-checked for this ADR); the choice of
OpenSearch here rests on its Apache-2.0 licence and does not depend on how that
licensing question is judged.

Correction 2026-10-20: this ADR originally said Wazuh inherits that asterisk.
For current Wazuh releases it does not: the Wazuh indexer is an OpenSearch fork
too, as the README says (source: Wazuh's public documentation and the
wazuh-indexer repository; the repository's LICENSE file itself was not read when
this was written, so check it before quoting this elsewhere). Earlier Wazuh
releases used Elasticsearch-based components (project history, not re-checked), so
the statement is scoped to current releases. Security Onion 2.4 sits on Elasticsearch and ships its own
components under the Elastic License 2.0, per https://docs.securityonion.net/en/2.4/license.html
(2.4 only; other versions were not checked).

## Decision

FENGARDE's storage layer is **OpenSearch** — the Apache-2.0 fork Amazon and a
community of maintainers took over when Elastic changed its license.
`infra/docker-compose.yml`'s `opensearch` service pulls
`opensearchproject/opensearch:2.13.0`, full stop — no Elastic dependency
anywhere in the stack. Storage is a thin adapter
(`services/ws3-indexer/storage/`) with two backends: an in-memory store for
the entire zero-infra test suite (`STORAGE_BACKEND=memory`, the default for
`make test`), and the real `OpenSearchStore` for the live stack
(`STORAGE_BACKEND=opensearch`).

## Consequences

- **Positive:** no license asterisk to defend or explain — a real property of
  the dependency graph anyone can check, not a marketing claim. Also a real
  operational property for a security tool: OpenSearch's roadmap and plugin
  ecosystem move independent of a single vendor's commercial incentives,
  relevant when "will this feature still be free/open in two years" isn't
  hypothetical for a project that expects to run in regulated environments.
- **Trade-off, documented (SECURITY.md §2, not an oversight):** the
  OpenSearch security plugin ships **disabled** by default
  (`DISABLE_SECURITY_PLUGIN=true`) — a deliberate scope cut for the
  local/air-gapped deployment tier this repo currently targets, layered with
  FENGARDE's own opt-in auth (`FENGARDE_API_KEY`, v0.4 Track S) and
  loopback-only port binding rather than OpenSearch's own RBAC. Re-evaluate
  when the multi-tenant tier (ADR 001's Kafka trigger, M4's RBAC work) is
  built — that tier likely needs OpenSearch's security plugin enabled for
  real per-tenant index isolation.
  Checked 2026-12-25: still the default. The opt-in hardened profile
  (`infra/docker-compose.hardened.yml`) turns the plugin on, with TLS and
  its own users; WS-3 uses one account for all tenants, so it does not
  isolate tenants by index.
- **Trade-off (stale, corrected 2026-09-04):** this row said "no
  replica/cluster design yet" — false since 2026-08-05: a 3-node OpenSearch
  HA profile (`docker-compose.ha.yml` / `make ha-up`) is live and proven,
  including a real node-kill test confirming a write still succeeds via
  round-robin to a surviving node. Single-instance stays the *default* tier;
  the HA profile is opt-in, not unbuilt.
- A `docs/posts/opensearch-not-elastic.md` draft write-up expanded on this
  rationale for a public audience; it was never published and moved out of
  this repo's working tree in the 2026-07-31 doc audit
  (`docs/status/log/2026-07-31-doc-debt-public-repo-doc-rule.md`).
