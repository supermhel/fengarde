- **AWS logging or a key turned off raises an alert.** Four new rules (experimental) read CloudTrail:
  `cloud_logging_turned_off` (CloudTrail stopped, deleted or set to record less, GuardDuty or Config stopped or deleted;
  T1562.008, high) and `cloud_key_turned_off` (a KMS key disabled or scheduled for deletion; T1485, medium). Calls that AWS
  refused raise `cloud_logging_turn_off_refused` (medium) and `cloud_key_turn_off_refused` (low) instead. The alert names
  who called, what was turned off and whether AWS did it. These calls were stored as harmless reads; they are now
  updates and deletes. Every alert whose event names a resource carries `message`, `api` and `resources`, and the
  console shows them as "What happened".
- Key rotation, starting a trail and other everyday calls raise nothing (22 such calls, 0 alerts). An infrastructure tool
  that takes down a test account raises 4 alerts; list its role in `contracts/allowlists/cloud_automation_principals.yml`.
  The project's harmless recordings hold no such call, so the rate in a real account is not measured. Record shapes come
  from AWS's API definitions, not from a real account. `docs/guides/running-the-stack.md` has the exclusion and the limits.
- **Kerberos and n8n login failures count in the brute-force, spray and stuffing rules.** Windows 4768 was always stored as
  a success; with a failure code it is now a failure. 4768 and 4771 count as a failed logon for a wrong password (0x18)
  and an unknown account (0x6). A clock difference, an expired password, a locked or disabled account and the other
  codes are stored as failures with their reason but do not count: they are not password guesses. 4771 with such a code
  counted before and no longer does. n8n's `user.login.failed` and `user.login.success` are logons, also in the
  `n8n.audit.*` form of its log streaming.
  Proven by `services/ws4-detection/test_failed_logon_sources.py` and
  `services/ws4-detection/test_cloud_controls_turned_off.py`.
