- Hardened profile: the `fengarde_indexer` OpenSearch role now covers `incident-graphs*` (S7b follow-up F4).
  `incidents*` does not match `incident-graphs-...`, so before this WS-3 could neither write nor look up incident
  graphs under the hardened profile, and those messages were redelivered until the dead-letter cap.
  `infra/opensearch/hardened-entrypoint.sh` writes the role only on the first boot of an empty volume: an
  existing install has to add the pattern through the security REST API (`docs/guides/hardened-profile.md`,
  "Upgrading the `fengarde_indexer` role"; that step has not been rehearsed live). `tools/test_ism_coverage.py`
  now fails when an index WS-3 writes, or a flat pre-S7b index it still reads, matches none of the role's
  patterns, and it pins the role's pattern list (no catch-all, no system index). It was shown failing with the
  new pattern removed and with the patterns widened to `*`. The upgrade adds the pattern with a JSON-patch `add`,
  so patterns an operator added stay. Not checked against a live hardened stack.
