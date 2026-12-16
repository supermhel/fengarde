---
date: 2026-08-28
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: AI-to-OT twin: simulated PLC is deterministic (same seed → byte-identical trace)

Moved verbatim from `SSOT.md` section 2 (old line 177) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| AI-to-OT twin: simulated PLC is deterministic (same seed → byte-identical trace) | **Proven (zero-infra)** | `eval/twin/plc_sim.py` — `python eval/twin/plc_sim.py --seed 1 --ticks 100` twice → `cmp` identical, exit 0; `--seed 2` → differs. Loopback-only enforced (`_LOOPBACK_BIND`, `_bind_host()` raises). Stdlib-only. |
