- **Evidence sealer: the check for files that are no plain files costs less.** WS-10 asks for the type of a log's 13 files before every append and every sync. It
  built 13 path objects each time, which cost more than the question. The files, the moments and the verdicts are the same. Sealing in batches of 20 leaves takes 6.6% less
  CPU time (loadtest section 11o).
