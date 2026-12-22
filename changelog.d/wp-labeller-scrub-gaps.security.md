- **`tools/alert_labeller.py`: the scrub missed private values, and `publish` could not see them.** A profile path quoted
  twice (four backslashes), a SID glued to text and an IPv6 or MAC address behind a label (`mac:…`, iptables `MAC=`) came
  through unchanged; `C:\Users\Sean O'Neill\` kept the part after the apostrophe. The `publish` re-scan used the same
  patterns, so it reported nothing. The patterns for profile paths, SIDs, e-mail, IPv4, IPv6, MAC, host names and `user=`
  are fixed, and `user@host`, URL accounts, UNC servers, Windows default computer names and AWS ARNs are new.
- The re-scan now shares no pattern with the scrub and is stricter: it undoes escapes first and refuses text that still
  looks like an identifier, including shapes the scrub does not handle (then correct the review file and scrub again).
  `publish` also refuses a private-looking file name and a number under a name key, and writes the records it scanned
  instead of copying the file, so a repeated JSON key cannot carry a value past the check.
- Service, logon-session and Entra ID SIDs are now pseudonymised; before, only `S-1-5-21-…` was.
- **If you published a scrubbed set with an earlier version, run `publish` on it again:** a refusal names the record and
  the kind of value. No scrubbed set is in this repository, and its one labelled set is synthetic.
- Proven by `tools/test_alert_labeller.py` (58 fabricated shapes; one test turns every scrub pattern off and the re-scan
  still sees all of them). Not looked for: passwords and other secrets, GUIDs, bare names in prose. The list is in
  `docs/guides/labelling.md`.
