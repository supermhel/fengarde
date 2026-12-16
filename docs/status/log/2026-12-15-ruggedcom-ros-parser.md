---
date: 2026-12-15
area: [parsers]
prs: [326]
claims: [cap-parsers, notdone-s7]
---
# WS-2 parser for Siemens RUGGEDCOM ROS security syslog (`ruggedcom_ros`)

Recorded after the fact by the SSOT split M2 from PR #326's changelog fragment (`changelog.d/wp-ruggedcom-ros.added.md`)
and claim rows `cap-parsers` and `notdone-s7`; no run was repeated for this entry.

| Item | Evidence | Level |
|---|---|---|
| Logons (console, network, password or SSH key), failed logons and logouts map to Authentication (3002); password changes and an account deleted by emptying its name map to Account Change (3003); other message families return None | `parsers/test_ruggedcom_ros.py`, `test_contract.py`, `test_ruggedcom_ros_e2e.py` (ws1 syslog -> WS-2 -> WS-4), fuzz harness `tools/fuzz/fuzz_ruggedcom_ros.py` | PROVEN (synthetic lines only, no device capture) |
| Written from the public RUGGEDCOM ROS v5.5 Configuration Manual's message templates (section 1.3) | PR #326's changelog fragment | STATED, not checked against a device |
| WS-2 content routing tries every sniffed parser in turn for a `generic_syslog` line, so another product's marker in an account name no longer dead-letters or misroutes it | `services/ws2-normalization/parsers/__init__.py`; `parsers/test_ruggedcom_ros.py` (foreign-marker account names) | PROVEN (gate) |

23 parsers. The README's S7/PROFINET row now names what each Siemens parser reads (SCALANCE and RUGGEDCOM RX1400 by
`siemens_netsyslog`, RUGGEDCOM ROS by `ruggedcom_ros`, synthetic lines only); `cap-parsers` and `notdone-s7` follow.
