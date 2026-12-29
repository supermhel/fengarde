- **WS-2: an event's class and activity now say only what the record says.** Fourteen kinds of record claimed more than
  they say: a plain syslog line was a process launch, a CEF line without an action an accepted connection, an operation
  a parser does not know a read. An unknown operation is now activity 99 with the source's own name in `activity_name`
  (cut at 64 characters), none stated is activity 0. No rule loses an alert:
  `services/ws4-detection/test_corrected_activities.py` compares all 60 rules on the old and the new values, also for
  a burst that spans the update. Severities are unchanged. Two Cisco ASA faults remain (a closed connection, a line that
  is no traffic).

  | Record | `type_uid` before | now |
  |---|---|---|
  | plain syslog line (`generic_syslog`) | 100201 | 0 |
  | Sysmon connection (event 3) | 400107 | 400101 |
  | CEF, another action / none stated | 400107 | 400199 / 400100 |
  | new device (`inventory_diff`) | 400101 | 500102, with a `device` object |
  | OPC UA certificate accepted | 300201 | 300299 |
  | OPC UA method call | 600301 | 600399 |
  | unknown operation in CloudTrail, Microsoft 365, n8n, MCP, vSphere / none stated (vSphere) | 600302 | 600399 / 600300 |
  | unknown database operation / none stated | 600501 | 600599 / 600500 |

  **What to do when you update:**
  - Update WS-4 (rules) before or together with WS-2. The new rules read both forms, the old rules only the old one.
  - Own rules, tenant rules and plugin rules that select a value of the middle column: select the new value as well.
  - Stored events keep their old values. Saved searches, dashboards and exports by class or `type_uid` need both
    values for as long as old events are kept.
  - Class 0 is a real value. A consumer that reads 0 as "missing" must be corrected.
  - A behaviour baseline over `type_uid` meets the new values as new behaviour once and then learns them.
  - The AI assistant's category of a plain syslog event becomes "other", that of a new device "inventory".
