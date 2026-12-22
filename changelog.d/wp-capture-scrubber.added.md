- `tools/scrub_capture.py`: scrubs the Fluent Bit `records.ndjson` of a Windows lab capture into a
  folder outside the repository, with a counts-only report. Computer and account names, non-constant
  SIDs, profile paths, IP and MAC addresses, e-mail addresses, device ids and the Sysmon GUID machine
  prefix become pseudonyms under a random key that is never saved; GUID joins survive. It writes
  nothing when a line or field is not understood or an identifier is left. Proven on fabricated
  records by `tools/test_scrub_capture.py`. Not covered: a name that appears only in free text in a
  shape no pattern matches, and encodings other than base64; the owner reviews every output.
