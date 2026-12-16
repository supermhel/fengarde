---
date: 2026-12-01
area: [demo]
prs: [218]
migrated: true
---
# One-minute path (roadmap R2, 2026-12-01, branch wp/r2-one-minute-path, stacked on R1, merged as PR #218)

Moved verbatim from `SSOT.md` section 1 (old line 25) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **One-minute path (roadmap R2, 2026-12-01, branch `wp/r2-one-minute-path`, stacked on R1, merged as PR #218)** | `pip install -e .` then `fengarde-demo` (= `python tools/fengarde_demo.py`, `make one-minute`): 32 SYNTHETIC raw lines -> real WS-2/4/5(stub)/8/3 on the memory bus -> incident on 203.0.113.5 with TA0006+TA0007 -> 16-block evidence package via WS-3 `_build_incident_evidence` -> `verify_evidence_package()` 0 failures -> NIS2 incident draft DE+EN; 2.3-3.0 s on the dev laptop. `tools/test_fengarde_demo.py` fails if any of 8 stages is skipped or the package is tampered (14 checks). CI job `one-minute-path` runs the stranger path on a clean runner. Known limits: IT sources only (OT/AI chains are in the twin); the draft's causal timeline lists 1 of the 2 member alerts (the port-scan alert has no actor, so WS-8 draws no edge for it). Claim register: new row `try-one-minute` PASS; `hero` stays INSUFFICIENT (the chain is proven; "verified" is a same-call consistency check); new row `nis2-draft-causal-heading` AHEAD-OF-EVIDENCE. |
