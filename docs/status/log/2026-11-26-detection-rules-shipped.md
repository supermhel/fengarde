---
date: 2026-11-26
area: [detection]
prs: []
migrated: true
---
# Detection rules shipped (corrected 2026-11-26: 58 rule files on disk, 55 MITRE-tagged, 53 stable and 5 experimental, counted by script; was 46 / 45 / 43 / 3 on 2026-10-22 and 36 / 35 on 2026-10-16 [historical numbers - current: eval/SCORECARD.md]; the family list in this cell is the old 28-rule snapshot)

Moved verbatim from `SSOT.md` section 1 (old line 123) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Detection rules shipped (corrected 2026-11-26: 58 rule files on disk, 55 MITRE-tagged, 53 stable and 5 experimental, counted by script; was 46 / 45 / 43 / 3 on 2026-10-22 and 36 / 35 on 2026-10-16 [historical numbers - current: eval/SCORECARD.md]; the family list in this cell is the old 28-rule snapshot) | 28 (+1 from PR#24's Modbus OT expansion, +1 new OT inventory-diff rule 2026-08-05): brute-force, brute-force-sourceless (P0-2, groups on target host instead of source IP so a sourceless local-auth spray is still caught -- live-proven on real Splunk attack_data, closes 5 of 6 false negatives the audit found), port-scan, lateral-movement, password-spray, privileged-group grant, after-hours admin, bank DB priv-esc, DC mass-VM-delete, impossible-travel (v0.4 P4), agent credential-file access / tool-call burst / prompt-injection indicator / destructive-command / egress-non-allowlisted-domain (v0.4-v0.5 P1), OT write-outside-maintenance / new-engineering-connection / config-change / Modbus unauthorized-write / new OT device on segment (v0.4 P2 + M7 + M7 Track Y), n8n new-webhook-exposed / workflow-modified-after-hours (v0.4 P3), DNS exfil / privileged-container-create / cloud-root-console-login / mass-DB-object-read / rapid-account-lifecycle (v0.5 A4), beaconing (v0.5 A3, periodicity primitive). 27 of 28 carry an optional, shape-validated MITRE ATT&CK/ATT&CK-ICS/ATLAS tag (confirmed 27/27 tagged rules empirically fire, `eval/attack/fire_check.py`, PR#24 + OT inventory-diff rule); `agent_tool_call_burst` deliberately has none (no defensible single-technique mapping). `ot_new_device_on_segment` (M7 Track Y) now has a real producer (WS-6's `bus_consumer.py`, M7 Track Y follow-up, 2026-08-05) — see its row below for what's zero-infra-proven vs. still not live-Docker-verified. |
