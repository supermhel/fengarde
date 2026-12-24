- On a fresh install `ws3-indexer` could start before the index templates and retention policies were installed (seen on
  5 of 5 plain first starts on a fast machine). The `seal-receipts-*` index of that day then got wrong field types and every
  evidence export of that day answered 409. `ws3-indexer` now waits until `provision` has succeeded, in the base file
  and in the HA file (`provision-ha`); a gate test (`tools/test_indexer_waits_for_setup.py`) notices if that is lost.
- `infra/provision.sh` no longer waits forever for OpenSearch and no longer gives up at the first refused request. When it
  fails it names the reason and what to do, because the indexer stays stopped until it has succeeded
  (docs/guides/ops-lifecycle.md).
- The stream clean-up in `ws3-indexer` could delete bus entries that the indexer had never read: on its first start, when
  the other services had already finished with them (measured live with the indexer's consumer groups removed before each
  start: 3 of 12 starts, 0 of 24 with the fix). It now registers its own consumer groups before it trims.
