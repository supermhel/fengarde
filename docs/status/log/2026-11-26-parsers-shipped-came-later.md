---
date: 2026-11-26
area: [parsers]
prs: []
migrated: true
---
# Parsers shipped (count corrected 2026-11-26: 21 are registered today; the list in this cell is the older 19-parser snapshot, suricata_eve and zeek_json (WP-1.5) came later)

Moved verbatim from `SSOT.md` section 1 (old line 121) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Parsers shipped (count corrected 2026-11-26: 21 are registered today; the list in this cell is the older 19-parser snapshot, `suricata_eve` and `zeek_json` (WP-1.5) came later) | 19: Linux SSH, Cisco ASA, Active Directory, VMware vSphere, generic syslog, Windows Event Log (incl. account-change 4720/4722/4726/4728/4732), DB audit, MCP/AI-agent tool-call audit (v0.4 P1), OPC UA/OT audit (v0.4 P2), n8n automation-platform audit (v0.4 P3), DNS query log / Kubernetes audit / CEF / AWS CloudTrail (v0.5 A4), Sysmon process/network/file (P0-3, 2026-07-21 audit fix plan — the first class-1001 File System Activity producer, closing a documented total gap), Modbus/TCP protocol-anomaly detector (M7 OT expansion, 2026-07-22), inventory-diff OT device detector (M7 Track Y, 2026-08-05 — normalizes the inventory worker's new-device notifications into OCSF Network Activity events), mail gateway (2026-10-14), M365 audit (2026-10-14) |
