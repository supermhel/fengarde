- `tools/scrub_capture.py`: scrubs the Fluent Bit `records.ndjson` of a Windows lab capture into a
  folder outside the repository. Computer, domain and account names, non-constant SIDs, profile paths,
  IP and MAC addresses, e-mail addresses, device ids, the Sysmon GUID machine prefix, and passwords and
  tokens in known command-line places become pseudonyms under a random key that is never saved; GUID
  joins survive. A separate, stricter check (`tools/scrub_verify.py`) stops the run on a suspicious
  leftover, and nothing is written when a line, field or structure is not understood. The output has a
  counts-only report and a short list of every distinct command and text shape for the owner to read.
  Proven on fabricated records by `tools/test_scrub_capture.py`. Not covered: a bare name or password in
  a place that does not say what it is, and unusual encodings; the owner reviews every output.
