- ADR-013 Amendment 4 (proposed 2026-12-23, the owner's five answers taken in, nothing built): where proof of the
  sealer's newest state is kept outside its own directory.
  - **A second copy** of each signed tail record on another volume (`SEAL_COPY_DIR`, off by default), written before the
    receipts and the ack. A start then refuses a store that was put back to an earlier state, as long as the copy was not
    changed too. Which record counts is decided by what the records say, not by their number. A copy that fails does not
    stop sealing; a start that cannot read it is refused as "not available". With the start tables, the operator's steps,
    a command that lists lost entries from WS-3's receipts, and 13 rules checked with a model (100,000 runs).
  - **Outside the host,** opt-in: a separate courier process without the sealing key sends signed checkpoints to an
    object-lock bucket, and one hash an hour to an RFC 3161 timestamp service or Rekor. What it proves and against whom,
    what leaves the deployment, and what stays unverified. This replaces parts of decisions 2 and 3: the proofs come as a
    second file next to the evidence package, and every package keeps the warning "local, not write-once", also with a
    bucket.
  - **Steps ready to build,** checked against the signed tail as merged (PR #363): files, signatures, the tests that fail
    first, and what each step must not touch. The pure functions and the list of lost entries share no file.
  - Not stopped by the second copy: a change to both places, and a host admin. The next release waits for the second copy
    only.
