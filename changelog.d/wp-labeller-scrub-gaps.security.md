- **`tools/alert_labeller.py`: the scrub missed private values, and `publish` could not see them.** Profile paths quoted
  twice, SIDs glued to text, IPv6 and MAC addresses behind a label, `DOMAIN\name`, LDAP names, labelled names (`acct=`,
  `Account Name:`), UNC and share servers, service principals, mail-gateway senders and cloud account numbers came
  through unchanged or cut, as did `siem.tenant` and four parser-written name fields. The `publish` re-scan used the same
  patterns, so it reported nothing. All of these are now replaced or refused.
- `scrub` now checks its own output: if a name it learned is still readable once escapes are undone, the whole field is
  replaced. It also refuses an input file named after one, replaces free text under `missing_event_ids`, survives a cut
  emoji (it left an empty `alerts.jsonl` that `publish` accepted) and no longer slows down with the square of a long
  input's length.
- The re-scan has its own patterns. `publish` also refuses a private-looking file name (a host name too), a file with no
  records and a number under a name key, and writes the records it scanned instead of copying the file. It can refuse
  harmless text; then correct the review file and scrub again.
- Service, logon-session and Entra ID SIDs are now pseudonymised; before, only `S-1-5-21-…` was.
- **A scrubbed set that an earlier version accepted is not proven clean.** Run `publish` on it again, and read it. No
  scrubbed set is in this repository, and its one labelled set is synthetic.
- Still passing, among others: passwords and other secrets, GUIDs, and names in running text with no label. The list is in
  `docs/guides/labelling.md`, "What can still get through".
