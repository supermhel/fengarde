---
date: 2026-11-21
area: [detection, causal-keys]
prs: []
migrated: true
---
# Sysmon EID 1 process-creation rules (2026-11-21, branch wp/eid1-process-rules, owner-approved)

Moved verbatim from `SSOT.md` section 1 (old line 44) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Sysmon EID 1 process-creation rules (2026-11-21, branch `wp/eid1-process-rules`, owner-approved)** | Eight single-event rules whose trigger event is a process creation, so ADR-012 process-tree links can join two ALERTS that are a direct parent and child (the child's trigger carries `actor.process.parent_process.uid`, the Sysmon `ParentProcessGuid`): `win_powershell_encoded_command`, `win_lsass_dump_cmdline`, `win_event_log_cleared_cmdline`, `win_service_created_cmdline`, `win_shadow_copy_deleted`, `win_scheduled_task_created`, `win_certutil_download`, `win_local_account_created`. Plain case-folded substring tests on new `unmapped.process_launch.image_base` / `command_line_lc` (the only parser change; additive), not classifiers; each rule file lists what it does not cover and which legitimate tools fire it. Windows 4688 with command-line auditing fires them too (no GUID there, so no process key). **Proven:** `services/ws4-detection/test_process_creation_rules.py` (positives with case variants, near-misses, parent/child alert key join); producer fixtures are hand-written, not captures. **Not proven:** no real Sysmon capture exists in the repo, so nothing here shows how the rules behave on real traffic; the sc / schtasks / net rules will be noisy on estates that script with them. Two frozen storylines now fire them (phishing_bec, ransomware); the answer keys, mutation baseline and ratchet were refreshed with recorded reasons, six rules are dated technique waivers, and the WS-5 triage labelled set is held frozen (these rules are disabled for it). |
