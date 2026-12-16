- Evidence package v2 (ADR-013 WP-4): `GET /incidents/{id}/evidence` now builds
  `fengarde.evidence-package.v2`. Each alert and event block carries a seal status (sealed,
  superseded, pending, unsealed or mismatch); sealed blocks carry an inclusion proof against a
  WS-10 checkpoint, and a manifest block covers the envelope and every seal. WS-3 reads WS-10's
  tiles read-only (`WS3_SEAL_TILES_DIR`; the compose mounts the `seal-log` volume `:ro`). A stored
  alert or event that matches no sealed version makes the route answer 409 naming the block.
  Proven by `services/ws3-indexer/test_evidence_v2.py` (real WS-3 and WS-10 in one process); not
  run on a live stack.
- `fengarde-verify` v2: `--trusted-key HEX` (repeatable), `--trusted-keys-file FILE` and
  `--require-sealed`. It checks the Ed25519 checkpoint signature against the pinned keys and every
  inclusion proof offline, prints the storage warning and the pending and unsealed blocks, and
  exits 3 for a superseded block (neither pass nor tamper). The signature check needs the optional
  extra `pip install -e ".[sealed]"`; without it the output says "SEALS NOT CHECKED". v1 packages
  verify as before.
- Claim row `evidence-tamper-evident` moves from NOT TESTED to PASS for sealed blocks against a
  pinned key only; its limits (receipts stored in OpenSearch, incident and graph blocks unsealed,
  no consistency proof or revocation list yet) are listed in the row and in ADR-013's WP-4 note.
