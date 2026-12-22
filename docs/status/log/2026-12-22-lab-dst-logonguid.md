---
date: 2026-12-22
area: [parsers, causal-keys]
prs: [348]
---
# Lab: real DST boundary with Fluent Bit winevtlog, and Sysmon LogonGuid on real records

Two Windows facts the docs listed as unverified were measured on 2026-12-22. The raw captures stay private and are not
in the repository; only aggregates are recorded here.

DST: one `Europe/Berlin` host, Fluent Bit 4.2.8, `System` and `Application`, 436 records around the 2026-10-25 switch.
Through the adapter at `1079e1f4`, `FENGARDE_WINEVTLOG_TZ` unset dated the 50 records from before the switch 3600 s
late; `Europe/Berlin` dated all 436 exactly. Not covered: the repeated autumn hour (no record in it), `Security` and
Sysmon channels, Winlogbeat. Detail: [windows.md](../../guides/shipping/windows.md#time-zone-and-dst).

Sysmon `LogonGuid`: present on every Sysmon 1 record and one to one with `LogonId` within each capture. Two Sandbox
launches with the same computer name shared it for the three service logons, so it is not unique across machines and
scoping by host does not separate them; a logon basis must drop those three ids anyway, and no user-logon collision was
seen. It was all zeros on the Security 4624 records of service and local-account logons. `logon_session` stays
unclaimed; whether this is enough for a boot-epoch source is an owner decision. Detail and limits:
[ADR-012](../../design/adr/012-causal-evidence-keys.md), Status.
