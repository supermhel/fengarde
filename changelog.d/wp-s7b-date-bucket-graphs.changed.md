- WS-3: `entities` and `incident-graphs` are now day-bucketed by first-seen time and have 365-day ISM policies
  (S7b); until now they were flat and grew without bound. One id stays one document: an existing record is updated
  where it lives, and is moved to today's bucket when its own bucket nears retention. Existing flat indices are not
  moved and get no policy; see the migration note in `docs/sizing.md`. Proven zero-infra
  (`test_canonical_bucketing.py`, `test_ism_coverage.py`); the policy patterns were not tried on a live OpenSearch.
