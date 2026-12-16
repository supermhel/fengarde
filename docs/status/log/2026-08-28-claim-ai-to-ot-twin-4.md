---
date: 2026-08-28
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: AI-to-OT twin: telemetry degradation rig is deterministic and loss-only-shrinks

Moved verbatim from `SSOT.md` section 2 (old line 181) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| AI-to-OT twin: telemetry degradation rig is deterministic and loss-only-shrinks | **Proven (zero-infra)** | `eval/twin/degradation.py` — same seed → byte-identical output per injector; loss keeps a strict subset (never fabricates events); standalone CLI entry point. |
