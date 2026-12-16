---
date: 2026-11-04
area: [accuracy-corpora]
prs: []
migrated: true
---
# Full-corpus manual eval lane (2026-11-04, WP-4.3, branch wp/4.3-full-corpus-workflow)

Moved verbatim from `SSOT.md` section 1 (old line 69) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Full-corpus manual eval lane (2026-11-04, WP-4.3, branch `wp/4.3-full-corpus-workflow`)** | `.github/workflows/full-corpus.yml` adds a `workflow_dispatch`-only lane that runs the SAME three corpus lanes as the nightly (`evtx_eval.py`, `splunk_eval.py`, `blind_recall.py --require-corpus`) but on the FULL splunk/attack_data corpus instead of the nightly's 57-file pre-registered LFS subset. The splunk clone is blobless + sparse (`git clone --filter=blob:none --sparse`, then `sparse-checkout set --no-cone` exactly the manifest's `datasets/attack_techniques` + `LICENSE`), every `datasets/attack_techniques/**/*.log` Git LFS object is pulled on the ubuntu runner (over 9 GiB; a full plain clone is never attempted), and the two EVTX corpora are fetched unchanged via `fetch_corpora.py` (already full nightly). Results ride the `full-corpus-eval-results` artifact (the three lane result JSONs + `full_corpus_run_commits.txt`). Numbers are explicitly NOT comparable with the nightly 57-file-subset rows and are NOT appended to `eval/trend.jsonl` / `benchmark/results.json` (that series stays the nightly's). `benchmark/README.md` gained the "Full-corpus manual run (workflow_dispatch)" section with the `corpus pinned at COMMIT_SET_BY_THE_RUN` placeholder and how to fill it from the run. Status: committed locally, actionlint-clean; first manual run pending the integrator's push of this branch (the run cannot be dispatched before it is on origin). |
