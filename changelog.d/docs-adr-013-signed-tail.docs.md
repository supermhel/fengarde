- ADR-013 Amendment 3 (proposed, not accepted, nothing built): WS-10 signs the entries that still wait for a checkpoint.
  After each batch, before the receipts and the ack, it writes a small signed record of how many leaves the log holds and
  their root; a start refuses files that do not match it, and a log that has none. It covers a crash at each step, every
  combination of record and files at a start, existing stores, seven options, a test plan with pass criteria, three
  steps and the owner's answer to one question.
  - Measured on one Windows laptop: about 3 ms more per batch, 0.2 ms of it for the signature. Not measured on Linux.
  - Not stopped by it: an earlier state of the directory put back together with its record, and a host admin with the key.
  - It also records three smaller findings in WS-10's error handling, to be fixed in the first step.
