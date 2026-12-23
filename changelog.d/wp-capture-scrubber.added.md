- `tools/scrub_capture.py`: scrubs the Fluent Bit `records.ndjson` of a Windows lab capture into a
  folder outside the repository. Computer, domain and account names, non-constant SIDs, profile paths,
  IP and MAC addresses, e-mail addresses, device ids, the Sysmon GUID machine prefix, and passwords and
  tokens in known command-line places become pseudonyms under a random key that is never saved; GUID
  joins survive. Nothing is written when a line, field, event type or structure is not understood. Every
  word left that is neither on a list of public words (`tools/scrub_public_words.txt`, built from
  Windows' own files and the lab kit) nor a pseudonym goes to a private review list, and the run ends
  with exit code 3, "not cleared for publication". `--clear` marks exactly that output as cleared.
  Proven on fabricated records by `tools/test_scrub_capture.py`. It fits the sandbox kit's events, not a
  normal machine's full System log. What can still be in the output:
  A value made only of public words (`service-admin`), or of single letters and numbers of one or
  two digits with fewer than four of these in a row (`a-7`), or of both: neither the scrubber nor
  the list shows it. A name that is also a Windows word: many common names are taken off the list of
  public words, but not every name. A number or an id in a field that holds only numbers or ids.
  Signs that are neither letters nor digits (emoji), and forms that are the same on every machine:
  loopback addresses, `0.0.0.0`, netmasks, constant SIDs, the names of Windows' own accounts, and the
  numbered markers of the lab kit. A word on the review list that the reader takes for harmless. Times,
  process and logon ids, file hashes, versions, port numbers, the message language and the names of
  installed software: they stay as they are.
