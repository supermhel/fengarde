- `tools/scrub_capture.py`: scrubs the Fluent Bit `records.ndjson` of a Windows lab capture into a
  folder outside the repository. Computer, domain and account names, non-constant SIDs, profile paths,
  IP and MAC addresses, e-mail addresses, device ids, the Sysmon GUID machine prefix, and passwords and
  tokens in known command-line places become pseudonyms under a random key that is never saved; GUID
  joins survive. Nothing is written when a line, field, event type or structure is not understood. Every
  word left that is neither on a list of public words (`tools/scrub_public_words.txt`, built from
  Windows' own files) nor a pseudonym goes to a private review list, and the run ends with exit code 3,
  "not cleared for publication", until the owner has read the list and cleared exactly that output.
  Proven on fabricated records by `tools/test_scrub_capture.py`. Not covered: a name or password made
  only of public words. It fits the sandbox kit's events, not a normal machine's full System log.
