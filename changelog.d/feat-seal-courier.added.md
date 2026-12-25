- `services/ws10-courier/` (ADR-013 Amendment 4, step 4): sends every signed checkpoint of the evidence sealer to an S3
  bucket with object lock outside the host. Off by default; `make up-hardened SEAL_OUTSIDE=1` adds it
  (`infra/docker-compose.seal-outside.yml`). It reads the sealer's store read-only, has no signing key, and refuses to
  start if the bucket says that it has no lock or no default retention. If the storage is down, sealing goes on and the
  rest is sent later. A store that was put back or replaced shows as `conflict`. What leaves the host: tenant ids, sizes,
  roots and times, no documents. Once an hour it asks whether the newest object of each tenant is still in the bucket, as
  it was sent (`FENGARDE_SEAL_OBJECT_CHECK_S`, 0 = never), and shows `missing`, `different` or `not checked`; older objects
  are for `fengarde-verify --outside`. Its credentials need `s3:PutObject`, `s3:GetObject`,
  `s3:GetBucketObjectLockConfiguration` and `s3:ListBucket`; whoever set up a bucket with an earlier state adds the last
  one, without which S3 does not say that an object is gone. Setup and limits: `services/ws10-courier/INTERFACE.md`.
- `fengarde-verify --outside DIR`: compares an evidence package with the copies an auditor downloaded from that bucket.
  Another history fails (exit 1); what cannot be compared says "cannot be checked" (exit 3), never that it is in order.
  That includes a download that is not complete by the bucket's own list (version ids and sizes), or has no such list.
- Proven against an S3 server written for the tests (`services/ws10-courier/test_courier.py`,
  `tools/test_verify_outside.py`) and in three runs by hand against MinIO with object lock on the same machine. Not tried:
  another product, AWS S3 included, and a bucket on another host.
