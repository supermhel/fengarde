- ADR-013 Amendment 3 (accepted 2026-12-23, PR #361): WS-10 signs the entries that still wait for a
  checkpoint. After each batch, before the receipts and the ack, it writes a small signed record of how many leaves
  the log holds, their root and the number of checkpoint lines; a start refuses files that do not match it, and a log
  that has none. An existing store needs one command after the upgrade, and an older WS-10 then refuses it. The text
  covers a crash at each step, every combination of record and files at a start, seven options, 19 rules checked with
  a model, a test plan with pass criteria, three steps and the owner's answer to one question. Revised after a
  security review by a separate AI session.
  - Measured on one Windows laptop: about 3.5 ms more per batch, most of it the fsync. Not measured on Linux.
  - Not stopped by it: an earlier state of the directory put back together with its record, the loss of the last batch,
    a store made to look as if it had never been upgraded, and a host admin with the key.
