---
date: 2026-09-10
area: [accuracy-corpora, detection]
prs: []
migrated: true
---
# Detection-accuracy eval lanes: two backlog items closed for real (2026-09-10) — Sysmon coverage +1.4pp, Splunk lane 4→57 usable files

Moved verbatim from `SSOT.md` section 1 (old line 84) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Detection-accuracy eval lanes: two backlog items closed for real (2026-09-10) — Sysmon coverage +1.4pp, Splunk lane 4→57 usable files | `fengarde-sec`'s `2026-08-27-forward-roadmap.md` Part 4-D had carried both since 2026-08-19/2026-09-02 as "OPEN — not re-derived", stuck purely on nobody picking the item up. **Sysmon**: `sysmon.py` gained EventID 5 (ProcessTerminate → class 1002 activity 3, a clean sibling of EventID 1's Launch under the same class Contract A leaves open 0-99); `parsers/__init__.py`'s content-sniff `_SYSMON_EVENTIDS` and `evtx_eval.py`'s `SYSMON_IDS` updated to match. Re-run against the real EVTX-ATTACK-SAMPLES corpus: `sysmon_supported` 1864/3241 (57.5%) → **1910/3241 (58.9%)**, combined Security+Sysmon 42.3%→43.2%, still 0 mismatches against the independent oracle. Module docstring now names every remaining excluded Sysmon ID (7/8/10/12/13/14/18) with the specific reason none fits Contract A's restricted profile — closing further needs a schema decision (a Module/Process-Access/Registry class), not another parser tweak; not attempted here. **Splunk lane** (`eval/detection_accuracy/splunk_eval.py`): the file loader required the filename to contain "security" AND content to start `<Event` — re-derivation found the filename check was the wrong signal (57 genuinely raw-XML `.log` files exist in `attack_techniques/`, only 4 had "security" in the name) and the lane never read the Sysmon channel at all, even inside files it did load. Dropped the filename gate, added Sysmon-channel routing identical to the EVTX lane's (`E.SYSMON_IDS`). Usable files 4→**57**, supported records 20→**12,561** (security=47, sysmon=12,514), still 0 mismatches. Every other corpus format (Splunk plaintext export, CrowdStrike Falcon/Zeek JSON, PowerShell transcripts, Linux auditd) stays an honest, disclosed gap — different schema, not forced through this extractor. New test `test_sysmon.py::test_process_terminate_maps_to_kernel_process_distinct_activity` + extended unmapped-ID/content-sniff tests; `bash run_all_tests.sh` full gate + ruff + mypy clean on touched files. |
