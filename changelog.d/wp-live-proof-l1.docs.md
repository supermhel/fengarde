- `docs/reports/live-checks-2026-12-11.md`: recorded live run on a quiet host (main `5004f333`). Per-sender token
  rotation on a running hardened stack: after `--rotate-sender` the old and the new token both 200, after
  `--finish-sender` the new token 200 and the old one 401. `docs/guides/sizing.md` option 2 in full, bucket lookup
  included, for `entities` and `incident-graphs`: the lookup found the one id already in a bucket, then the
  reindex with `op_type: create` copied every record with no conflict. `make demo` with the OpenSearch start
  period: first alert 45-54 s after `compose up` with images prebuilt; `try-make-demo` stays FAIL (console, cold
  build and fresh clone not measured). Status-log entries, claim notes, `docs/guides/sizing.md` and
  `docs/guides/hardened-profile.md` updated to match. Not covered: tenant flat indices, the shipped ISM policies'
  own ages (90 to 400 days), Grafana and the rollback paths live, the slow-boot case.
