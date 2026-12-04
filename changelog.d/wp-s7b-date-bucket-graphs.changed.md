- WS-3: `entities` and `incident-graphs` are now day-bucketed by first-seen time and have 365-day ISM policies
  (S7b); until now they were flat and grew without bound. One id stays one document: an existing record is updated
  where it lives, and is moved to today's bucket when its own bucket nears retention; a new id whose first-seen time
  is already that old (a backfill) starts in today's bucket. When the placement lookup fails for a message, every
  later message for the same id in that batch is left unacked too, so the redelivered older version cannot overwrite
  a newer one. Existing flat indices are not moved and get no policy; see the migration note in `docs/sizing.md`.
  Proven zero-infra
  (`test_canonical_bucketing.py`, `test_ism_coverage.py`) and in the live OpenSearch CI lane (patterns, lookup across
  buckets); the delete itself and the migration steps were not exercised.
