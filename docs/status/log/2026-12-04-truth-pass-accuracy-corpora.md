---
date: 2026-12-04
area: [accuracy-corpora]
prs: [241]
---
# Truth pass 2026-12-04: accuracy corpora

State on main `f83662fd`.

| PR | On main now | Evidence | Level |
|---|---|---|---|
| #241 (RD2) | OpTC is dropped for causal grading (owner decision 2026-12-02): its ETW process-start records carry PID and parent PID only, no process GUID and no parent key, so no ADR-012 key can be extracted, and the 288 GB download is not spent. Detection-only use would need an ETW parser, which is not planned | `docs/ungraded-data-licences.md`, the OpTC verdict (a 2 GB head sample read on 2026-12-02; numbers only, no data in the repo) | PROVEN (recorded desk check) |
