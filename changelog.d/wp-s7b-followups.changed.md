- WS-3 places a batch of entities and incident graphs with one lookup per family instead of one search per id
  (S7b follow-up F2): `canonical.place_many` asks the new `StorageAdapter.locate_canonical`, which on OpenSearch
  is one `terms` search on `_id` per 500 uncached ids, with `_source` off. A page holding fewer hits than
  `hits.total` falls back to per-id lookups. A failed lookup fails every uncached message of that family in the
  batch, so two versions of one id still fail together (review F1). Proven by
  `services/ws3-indexer/test_canonical_locate.py` (500 ids make one lookup, the cache skips it, the
  OpenSearch wire format, chunking, the truncation fallback and errors) and a new case in
  `storage/test_opensearch_live.py` for the CI `opensearch-integration` lane. Not measured under load: each
  search still fans out to every bucket's shards.
- New index templates `contracts/opensearch-mappings/entities.json` (`entities-*`) and `incident-graphs.json`
  (`incident-graphs-*`), installed by `infra/provision.sh` and `tools/migrate_opensearch.py` (S7b follow-up F5).
  Every new day bucket gets one shard, one replica and one mapping (`dynamic: false`: ids, tenant and times are
  mapped, the record body stays in `_source`), instead of guessing its own. Buckets created before the template
  keep their guessed mapping. `tools/test_ism_coverage.py` now also fails when an index WS-3 writes matches no
  template, or more than one, or when `provision.sh` does not install a template file. Checking that a new
  bucket on a real cluster takes the template is left to the live CI lane.
- `docs/sizing.md` explains why entity and graph buckets keep the source's first-seen day (S7b follow-up F6),
  how long late and backfilled records are kept, and how the new lookup and the templates behave. A floor on
  source time would have to cover every day-bucketed family (`events-*`, `alerts-*` and `incidents-*` spread the
  same way), so it is a follow-up and not built. `test_canonical_bucketing.py` pins the behaviour: one bucket
  per recent source day, and today's bucket for first-seen times older than 330 days.
