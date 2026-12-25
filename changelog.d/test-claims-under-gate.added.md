- Checks for register rows whose evidence ran in no gate. `tools/test_claim_records.py` (gate) computes the numbers of
  twelve rows again from the committed raw files and regrades the committed network recording; every case is shown to go
  red on a changed copy. CI job `claim-live` runs the pinned visit counter (no visitor cookie, no packet past the
  docker host) and fills a capped Redis to compare the homelab outage table, which promises 4 to 11 % more time
  than `redis:7-alpine` held in five of six cells.
