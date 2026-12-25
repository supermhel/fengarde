- Claim rows whose evidence ran in no gate now have one of two things. `tools/test_claim_records.py` (gate) computes
  their numbers again from the committed raw files and is shown to go red on a changed copy; that is not a repeat.
  `claim-repeats-nightly.yml` and `claim-repeats-weekly.yml` run the measurements again on GitHub runners and compare
  them with pass marks written in the row (`repeat:` in `docs/claims.yml`, judged by `tools/claim_repeat.py`). A row
  whose run cannot be repeated there says why.
