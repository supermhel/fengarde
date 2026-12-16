---
date: 2026-08-28
area: [eval-harness]
prs: []
migrated: true
---
# Proven vs. claim: AI-to-OT twin: negative controls measure a REAL FPR, not a claimed zero

Moved verbatim from `SSOT.md` section 2 (old line 180) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| AI-to-OT twin: negative controls measure a REAL FPR, not a claimed zero | **Proven (zero-infra) — UPDATED 2026-08-28, second code-review pass** | `eval/twin/negative_controls.py` — 4 scenarios through the REAL `Detector`. **Originally measured FPR = 1/4 = 0.25**: the approved-maintenance-window control fired `ot_modbus_unauthorized_write` (9c1d2e3f) on the coil-space write, and address/source-IP/time-of-day could not discriminate it from the attack chain's identical write (same coil, same IP, same business hours) — a real, structural gap, not a tunable false positive. First fix pass added an out-of-band `changeTicketId` field + a new `exists` rule operator + an `authorized_change` predicate that fully SUPPRESSED the alert — a second, independent review found this was a silent, unvalidated, forgeable bypass of a HIGH-severity OT rule (empirically confirmed: any string in `changeTicketId` dropped the alert, no audit trail, undisclosed in SECURITY.md). **Redesigned to a DOWNGRADE, not a suppression**: the ticketed write now fires `ot_modbus_unauthorized_write_ticketed.yml` instead (`bc313d43`, `level: low`) — still indexed, still huntable, just not scored as an incident (`negative_controls.is_incident()` filters level=low/informational). Trust boundary now documented in `SECURITY.md` §12: whoever can populate `changeTicketId` moves a write from HIGH to LOW with no cross-check; the twin proves the mechanism, not real-world OT change-authorization. **FPR (incident-level) is now 0/4 = 0.0.** The attack chain (`scenario.py`) never sets the field and still fires the HIGH rule. **[historical numbers - current: eval/SCORECARD.md]** |
