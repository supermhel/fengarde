---
date: 2026-07-05
area: [parsers]
prs: []
migrated: true
---
# Enrichment (A5)

Moved verbatim from `SSOT.md` section 1 (old line 129) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Enrichment (A5) | WS-2 post-normalize stage (`services/ws2-normalization/enrichment/`) adds OCSF-additive `src_endpoint.reputation` (local IOC list) + `src_endpoint.location` (local CIDR→country map). Offline/air-gap-safe, additive, fail-open. **Consumed as of v0.4**: `common_impossible_travel.yml` (P4) is the first rule reading `src_endpoint.location.country`. |
