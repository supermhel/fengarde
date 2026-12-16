---
date: 2026-09-03
area: [correlation]
prs: []
migrated: true
---
# Proven vs. claim: incident.graph v2 typed causal DAG (WP-3-A) actually emits the canonical form the bus contract + ADR-010 declare

Moved verbatim from `SSOT.md` section 2 (old line 184) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| `incident.graph` v2 typed causal DAG (WP-3-A) actually emits the canonical form the bus contract + ADR-010 declare | **Proven (zero-infra)** | `services/ws8-correlation/correlator.py` + `test_incident_graph_v2.py` (wired in the gate). WS-8 now emits `version: 2` payloads: nodes are WS-9-canonical sha256 `entity_id` digests (`entity_type`/`entity_value`/`label` preserved), edges carry typed kinds (`caused_by`/`invoked`/`authenticated_as`/`wrote_to`/`changed`) derived from the evidencing alert's own `mitre`/`unmapped.ot` signal, never a transitive join. v1 builder byte-for-byte (source-hash-pinned `test_v1_builder_byte_for_byte_unchanged`); `incidents` payload untouched; determinism (same incident promoted twice → byte-identical v2), member-set boundedness + dead-track-sweep pruning mirror v1. Mutation-probed: neutering `_typed_kind` makes the kind test go RED, restored → green. Identifier-agreement test pins ws8's node digests == ws9's `compute_entity_id` (inc. IPv6 spelling collapse). |
